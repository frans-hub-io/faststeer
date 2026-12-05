//! CDP routes (`30-interfaces.md` §4.3):
//!
//! - `GET /cdp` (WebSocket): an implicit session for one connection, like `/playwright`:
//!   `Authorization` header only, team and policy checks, admission, then the browser socket.
//! - `/cdp/{id}/json/*` and `/cdp/{id}/devtools/*`, and the same under `/cdp/{id}/t/{token}/`:
//!   an existing CDP session, for the owner (principal auth) or a holder of its session token.
//!
//! Every refusal is `text/plain`. `Origin`, when present, must be an allowed origin; the `Host`
//! allow-list runs before routing. Nothing here creates a pod except `GET /cdp`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::request::Parts;
use axum::http::{Method, Response, StatusCode, header};
use chrono::Utc;
use faststeer_core::access::SessionAction;
use faststeer_core::audit::{AttachAuth, AuditRecord, DenyReason};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::hooks::{ConnInfo, ConnKind, ProxyHooks};
use faststeer_core::ids::{ClientRef, SessionId, TargetId, TeamName};
use faststeer_core::limits;
use faststeer_core::metrics as m;
use faststeer_core::model::{
    BrowserName, EndReason, SessionKind, SessionSpec, cdp_ws_base, sanitize_traceparent,
};
use faststeer_core::playwright::sanitize_client;
use faststeer_core::policy::{self, TtlRequest};
use tokio_util::sync::CancellationToken;

use crate::audit::Actor;
use crate::cdp_proxy::{CdpTarget, JsonEndpoint, WsPath};
use crate::guard;
use crate::hooks::{Release, SessionMeta, TrackRefused, close_reason};
use crate::playwright::{
    LABEL_HEADER, MAX_SECONDS_HEADER, REF_HEADER, TEAM_HEADER, header_or_query, header_text,
    is_websocket_upgrade, query_pairs,
};
use crate::proxy::{self, Stop, UpgradeOutcome};
use crate::redact::{PathToken, TOKEN_PLACEHOLDER, template};
use crate::refusal;
use crate::scheduler::{Admission, EndGuard};
use crate::session_auth::{self, Family};
use crate::state::AppState;

/// Route of implicit sessions.
pub const ROUTE: &str = "/cdp";
/// Route of everything under one session.
pub const ROUTE_SESSION: &str = "/cdp/{id}/{*rest}";

/// What a `/cdp/{id}/...` request asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// A DevTools WebSocket.
    Ws(WsPath),
    /// A `/json/*` request.
    Json(JsonEndpoint),
}

/// Why a path under `/cdp/{id}` is not an endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointError {
    /// No such endpoint (404).
    Unknown,
    /// `/json/new` with GET (405).
    UsePut,
    /// A malformed target id (400).
    Target,
    /// `/json/new?<url>` longer than 8 KiB (400).
    UrlTooLong,
}

fn target(s: &str) -> Result<TargetId, EndpointError> {
    TargetId::parse(s).map_err(|_| EndpointError::Target)
}

/// Parses the path after `/cdp/{id}/` (and after `t/_/` for path tokens).
pub fn parse_endpoint(
    method: &Method,
    rest: &str,
    query: Option<&str>,
) -> Result<Endpoint, EndpointError> {
    let segs: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
    let get = method == Method::GET || method == Method::HEAD;
    let json = |e| Ok(Endpoint::Json(e));
    match (segs.as_slice(), get, method == Method::PUT) {
        (["json", "version"], true, _) => json(JsonEndpoint::Version),
        (["json"] | ["json", "list"], true, _) => json(JsonEndpoint::List),
        (["json", "protocol"], true, _) => json(JsonEndpoint::Protocol),
        (["json", "new"], _, true) => {
            let q = query.unwrap_or("");
            if q.len() as u64 > limits::JSON_NEW_URL.default {
                return Err(EndpointError::UrlTooLong);
            }
            json(JsonEndpoint::New(q.to_string()))
        }
        (["json", "new"], true, _) => Err(EndpointError::UsePut),
        (["json", "activate", t], true, _) => json(JsonEndpoint::Activate(target(t)?)),
        (["json", "close", t], true, _) => json(JsonEndpoint::Close(target(t)?)),
        (["devtools", "browser", ..], true, _) => Ok(Endpoint::Ws(WsPath::Browser)),
        (["devtools", "page", t], true, _) => Ok(Endpoint::Ws(WsPath::Page(target(t)?))),
        _ => Err(EndpointError::Unknown),
    }
}

impl EndpointError {
    fn reply(&self) -> ErrorReply {
        match self {
            EndpointError::Unknown => ErrorReply::new(
                ErrorCode::NotFound,
                "No such DevTools endpoint; use /json/version, /json/list, /json/protocol, /json/new, /json/activate/<target>, /json/close/<target>, /devtools/browser or /devtools/page/<target>.",
            ),
            EndpointError::UsePut => {
                ErrorReply::new(ErrorCode::BadRequest, "Use PUT for /json/new.")
            }
            EndpointError::Target => ErrorReply::bad_field(
                "target",
                "target id must be 32 uppercase hexadecimal characters or a 36-character UUID",
            ),
            EndpointError::UrlTooLong => ErrorReply::bad_field(
                "url",
                format!(
                    "the URL of /json/new is longer than the limit of {} bytes",
                    limits::JSON_NEW_URL.default
                ),
            ),
        }
    }
}

fn refuse(route: &str, r: ErrorReply) -> Response<Body> {
    tracing::info!(route = %route, code = r.code.as_str(), "CDP request refused");
    refusal::text(&r)
}

fn refuse_endpoint(route: &str, e: &EndpointError) -> Response<Body> {
    let mut resp = refuse(route, e.reply());
    if *e == EndpointError::UsePut {
        *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        resp.headers_mut()
            .insert(header::ALLOW, axum::http::HeaderValue::from_static("PUT"));
    }
    resp
}

fn draining() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::Unavailable,
        "This FastSteer replica is shutting down; connect again.",
    )
    .with_retry_after(1)
}

fn origin_refused(s: &AppState, route: &str, remote: IpAddr) -> Response<Body> {
    if s.anonymous_audit_allowed(remote) {
        s.hooks.audit(
            Actor {
                name: "anonymous".into(),
                kind: "none".into(),
                roles: String::new(),
            },
            AuditRecord::session_denied(None, None, route, DenyReason::Origin, remote),
        );
    }
    refuse(route, guard::foreign_origin())
}

/// The `Stop` deadline of a session: its `expiresAt`.
fn deadline(expires_at: chrono::DateTime<Utc>) -> tokio::time::Instant {
    let left = (expires_at - Utc::now()).to_std().unwrap_or_default();
    tokio::time::Instant::now() + left
}

/// `/cdp/{id}/{*rest}`.
pub async fn session_route(
    State(s): State<AppState>,
    Path((id, rest)): Path<(String, String)>,
    req: Request,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let route = template(parts.uri.path());
    let remote = session_auth::remote(&parts);
    if !guard::ws_origin_allowed(&parts.headers, &s.ws_origins) {
        return origin_refused(&s, &route, remote);
    }
    if s.draining() {
        return refuse(&route, draining());
    }
    let has_path_token = parts.extensions.get::<PathToken>().is_some();
    let rest = if has_path_token {
        rest.strip_prefix(&format!("t/{TOKEN_PLACEHOLDER}"))
            .map(|r| r.trim_start_matches('/').to_string())
            .unwrap_or_default()
    } else {
        rest
    };
    let endpoint = parse_endpoint(&parts.method, &rest, parts.uri.query());
    let access = match session_auth::authorize(
        &s,
        &parts,
        &id,
        SessionAction::Attach,
        Family::Cdp,
        &route,
        remote,
    )
    .await
    {
        Ok(a) => a,
        Err(r) => return refuse(&route, r),
    };
    let endpoint = match endpoint {
        Ok(e) => e,
        Err(e) => return refuse_endpoint(&route, &e),
    };
    let rec = &access.record;
    if rec.spec.kind != SessionKind::Cdp {
        return refuse(
            &route,
            ErrorReply::new(
                ErrorCode::BadRequest,
                "This is a Playwright session; the CDP routes serve CDP sessions.",
            ),
        );
    }
    if rec.spec.implicit {
        return refuse(
            &route,
            ErrorReply::new(
                ErrorCode::TooManyAttachments,
                "This session belongs to the one connection that opened it at /cdp and takes no other connections.",
            ),
        );
    }
    if let Err(r) = session_auth::check_attachable(rec) {
        return refuse(&route, r);
    }
    let Some(up) = rec.upstream() else {
        return refuse(
            &route,
            ErrorReply::new(
                ErrorCode::UpstreamUnavailable,
                "The browser session is ready but has no address.",
            ),
        );
    };
    let Some(team) = s.team(&rec.spec.team).cloned() else {
        return refuse(&route, ErrorReply::session_not_found());
    };
    let ws_base = cdp_ws_base(&s.public_url, &rec.spec.id, access.path_token.as_ref());
    let target = CdpTarget::new(up.cdp_addr.unwrap_or(up.addr), ws_base, &team, &s.cfg.cdp);
    let principal = match &access.principal {
        Some(p) => p.name.clone(),
        None => rec.spec.id.as_str().to_string(),
    };
    let hooks: Arc<dyn ProxyHooks> = s.hooks.clone();
    match endpoint {
        Endpoint::Json(e) => {
            let conn = ConnInfo {
                session: rec.spec.id.clone(),
                team: rec.spec.team.clone(),
                principal,
                auth: access.auth,
                kind: ConnKind::Json,
                remote,
            };
            s.cdp.proxy_json(e, &target, &conn, hooks).await
        }
        Endpoint::Ws(path) => {
            if !is_websocket_upgrade(&parts.headers) {
                return refuse(
                    &route,
                    ErrorReply::new(
                        ErrorCode::BadRequest,
                        "This endpoint accepts only WebSocket connections from a CDP client.",
                    ),
                );
            }
            if let Err(secs) = s.take_ws_open(&rec.spec.id) {
                return refuse(
                    &route,
                    ErrorReply::new(
                        ErrorCode::RateLimited,
                        format!("Too many connections opened to this session; try again in {secs} seconds."),
                    )
                    .with_retry_after(secs),
                );
            }
            let limit = s.cfg.cdp.max_control_connections;
            let others: u32 = rec
                .attachments
                .iter()
                .filter(|(replica, _)| **replica != s.replica.pod_name)
                .fold(0u32, |a, (_, n)| a.saturating_add(*n));
            let kind = match path {
                WsPath::Browser => ConnKind::CdpBrowser,
                WsPath::Page(_) => ConnKind::CdpPage,
            };
            let ticket = match s.hooks.track(
                &rec.spec.id,
                access.token_sha256.clone(),
                kind.is_control(),
                others,
                limit,
            ) {
                Ok(t) => t,
                Err(TrackRefused::TooManyAttachments(limit)) => {
                    return refuse(&route, ErrorReply::too_many_attachments(limit));
                }
            };
            let conn = ConnInfo {
                session: rec.spec.id.clone(),
                team: rec.spec.team.clone(),
                principal,
                auth: access.auth,
                kind,
                remote,
            };
            let stop = Stop {
                shutdown: s.shutdown.clone(),
                session_ended: ticket.cancel_token(),
                deadline: Some(deadline(rec.expires_at())),
            };
            let hooks: Arc<dyn ProxyHooks> = ticket;
            let req = Request::from_parts(parts, body);
            let resp = s.cdp.proxy_ws(req, target, path, conn, hooks, stop).await;
            tracing::info!(route = %route, session_id = %rec.spec.id, status = resp.status().as_u16(), "CDP connection");
            resp
        }
    }
}

struct Prepared {
    spec: SessionSpec,
    actor: Actor,
}

fn prepare_implicit(
    s: &AppState,
    auth: &franshub_auth::Auth,
    parts: &Parts,
    team_label: &mut Option<TeamName>,
) -> Result<Prepared, ErrorReply> {
    let h = &parts.headers;
    let q = query_pairs(parts);
    let teams: Vec<TeamName> = s
        .teams
        .iter()
        .filter(|t| {
            auth.principal
                .allowed(&s.perms.create, Some(t.name.as_str()))
        })
        .map(|t| t.name.clone())
        .collect();
    let requested = header_or_query(h, TEAM_HEADER, &q, "team")?;
    let team = policy::pick_team(&teams, requested.as_deref())?;
    *team_label = Some(team.clone());
    let tp = s
        .team(&team)
        .ok_or_else(|| ErrorReply::new(ErrorCode::Forbidden, format!("no team {team}")))?;
    policy::check_kind_and_browser(tp, SessionKind::Cdp, BrowserName::Chromium)?;
    let mut user_labels = BTreeMap::new();
    for v in h.get_all(LABEL_HEADER) {
        let v = v.to_str().map_err(|_| {
            ErrorReply::bad_field(LABEL_HEADER, "labels must be visible ASCII key=value")
        })?;
        let (k, val) = policy::parse_label_header(v)?;
        user_labels.insert(k, val);
    }
    policy::check_user_labels(tp, &user_labels)?;
    let client_ref = header_or_query(h, REF_HEADER, &q, "ref")?
        .map(|r| ClientRef::parse(&r))
        .transpose()?;
    let max_seconds = header_text(h, MAX_SECONDS_HEADER)?
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<u64>().map_err(|_| {
                ErrorReply::bad_field(
                    "ttl.maxSeconds",
                    "X-FastSteer-Max-Seconds must be a whole number of seconds",
                )
            })
        })
        .transpose()?;
    let ttl = policy::resolve_ttl(
        tp,
        SessionKind::Cdp,
        max_seconds.map(|s| TtlRequest {
            idle_seconds: None,
            max_seconds: Some(s),
        }),
    )?;
    let p = &auth.principal;
    let spec = SessionSpec {
        id: SessionId::generate(),
        kind: SessionKind::Cdp,
        browser: BrowserName::Chromium,
        team,
        owner: session_auth::owner_of(p),
        image: s.images.resolve_cdp(),
        ttl,
        token_sha256: None,
        client_ref,
        user_labels,
        traceparent: header_text(h, "traceparent")?
            .as_deref()
            .and_then(sanitize_traceparent),
        client: sanitize_client(h.get(header::USER_AGENT)),
        holder: s.replica.clone(),
        implicit: true,
    };
    Ok(Prepared {
        spec,
        actor: Actor::from_principal(p),
    })
}

fn refuse_implicit(team: Option<&TeamName>, r: ErrorReply) -> Response<Body> {
    if let (Some(team), Some(reason)) = (team, r.code.admission_reason()) {
        metrics::counter!(m::ADMISSION_REFUSED_TOTAL, "team" => team.as_str().to_string(), "reason" => reason)
            .increment(1);
    }
    refuse(ROUTE, r)
}

/// `GET /cdp`: an implicit CDP session that lives as long as this WebSocket.
pub async fn implicit(State(s): State<AppState>, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let remote = session_auth::remote(&parts);
    if !guard::ws_origin_allowed(&parts.headers, &s.ws_origins) {
        return origin_refused(&s, ROUTE, remote);
    }
    if s.draining() {
        return refuse(ROUTE, draining());
    }
    if !parts.headers.contains_key(header::AUTHORIZATION) {
        return refuse(ROUTE, ErrorReply::unauthorized());
    }
    let auth = match s.platform.authenticate(&parts.headers, &Method::GET).await {
        Ok(a) => a,
        Err(e) => return refuse(ROUTE, refusal::from_platform(&e)),
    };
    if !is_websocket_upgrade(&parts.headers) {
        return refuse(
            ROUTE,
            ErrorReply::new(
                ErrorCode::BadRequest,
                "This endpoint accepts only WebSocket connections from a CDP client (Puppeteer browserWSEndpoint, Playwright connectOverCDP).",
            ),
        );
    }
    let mut team_label = None;
    let p = match prepare_implicit(&s, &auth, &parts, &mut team_label) {
        Ok(p) => p,
        Err(r) => return refuse_implicit(team_label.as_ref(), r),
    };
    let spec = &p.spec;
    let Some(tp) = s.team(&spec.team).cloned() else {
        return refuse(ROUTE, ErrorReply::new(ErrorCode::Forbidden, "no such team"));
    };
    let mut guard = EndGuard::new(s.hooks.clone());
    let started = Instant::now();
    let rec = match s
        .scheduler
        .admit(
            Admission {
                spec,
                actor: &p.actor,
                dropped: &[],
                team: &tp,
                max_wait: None,
            },
            &mut guard,
        )
        .await
    {
        Ok(r) => r,
        Err(r) => return refuse_implicit(Some(&spec.team), r),
    };
    let Some(up) = rec.upstream() else {
        if let Some(mut e) = guard.disarm() {
            e.reason = EndReason::Unknown;
            s.hooks.end_session(e);
        }
        return refuse(
            ROUTE,
            ErrorReply::new(
                ErrorCode::UpstreamUnavailable,
                "The browser session is ready but has no address.",
            ),
        );
    };
    let session_ended = CancellationToken::new();
    s.hooks.register(
        spec.id.clone(),
        SessionMeta {
            actor: p.actor.clone(),
            team: spec.team.clone(),
            kind: SessionKind::Cdp,
            implicit: true,
            created: started,
            cancel: session_ended.clone(),
            end_reason: None,
            opened: false,
        },
    );
    guard.mark_registered();
    let conn = ConnInfo {
        session: spec.id.clone(),
        team: spec.team.clone(),
        principal: p.actor.name.clone(),
        auth: AttachAuth::Owner,
        kind: ConnKind::CdpBrowser,
        remote,
    };
    let target = CdpTarget::new(
        up.cdp_addr.unwrap_or(up.addr),
        cdp_ws_base(&s.public_url, &spec.id, None),
        &tp,
        &s.cfg.cdp,
    );
    let stop = Stop {
        shutdown: s.shutdown.clone(),
        session_ended,
        deadline: Some(deadline(rec.expires_at())),
    };
    let hooks: Arc<dyn ProxyHooks> = s.hooks.clone();
    let req = Request::from_parts(parts, body);
    let resp = s
        .cdp
        .proxy_ws(req, target, WsPath::Browser, conn, hooks, stop)
        .await;
    let outcome = proxy::outcome(&resp);
    if outcome == UpgradeOutcome::Upgraded {
        guard.disarm();
        tracing::info!(route = ROUTE, session_id = %spec.id, team = %spec.team, "CDP connection proxied");
        return resp;
    }
    let reason = match outcome {
        UpgradeOutcome::UpstreamRejected(_) => Some(EndReason::UpstreamRejected),
        UpgradeOutcome::InvalidRequest => Some(EndReason::ClientClosed),
        UpgradeOutcome::Stopped(cause) => close_reason(cause),
        UpgradeOutcome::UpstreamFailed | UpgradeOutcome::Internal | UpgradeOutcome::Upgraded => {
            Some(EndReason::Unknown)
        }
    };
    if let Some(mut e) = guard.disarm()
        && let Release::Released(recorded) = s.hooks.release(&spec.id)
        && let Some(reason) = recorded.or(reason)
    {
        e.reason = reason;
        s.hooks.end_session(e);
    }
    tracing::info!(route = ROUTE, session_id = %spec.id, status = resp.status().as_u16(), result = proxy::outcome_label(outcome), "CDP connection not proxied");
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "ABCDEF0123456789ABCDEF0123456789";

    #[test]
    fn endpoints() {
        let g = Method::GET;
        let ok = |m: &Method, p: &str, q: Option<&str>| parse_endpoint(m, p, q).unwrap();
        assert_eq!(
            ok(&g, "json/version", None),
            Endpoint::Json(JsonEndpoint::Version)
        );
        assert_eq!(ok(&g, "json", None), Endpoint::Json(JsonEndpoint::List));
        assert_eq!(
            ok(&g, "json/version/", None),
            Endpoint::Json(JsonEndpoint::Version)
        );
        assert_eq!(
            ok(&g, "json/list/", None),
            Endpoint::Json(JsonEndpoint::List)
        );
        assert_eq!(
            ok(&g, "json/protocol", None),
            Endpoint::Json(JsonEndpoint::Protocol)
        );
        assert_eq!(
            ok(&Method::PUT, "json/new", Some("https://example.com/")),
            Endpoint::Json(JsonEndpoint::New("https://example.com/".into()))
        );
        assert_eq!(
            ok(&g, &format!("json/activate/{T}"), None),
            Endpoint::Json(JsonEndpoint::Activate(TargetId::parse(T).unwrap()))
        );
        assert_eq!(
            ok(&g, "devtools/browser/0b5e1c2d-anything", None),
            Endpoint::Ws(WsPath::Browser)
        );
        assert_eq!(
            ok(&g, &format!("devtools/page/{T}"), None),
            Endpoint::Ws(WsPath::Page(TargetId::parse(T).unwrap()))
        );
        assert_eq!(
            parse_endpoint(&g, "json/new", None),
            Err(EndpointError::UsePut)
        );
        assert_eq!(
            parse_endpoint(&g, "devtools/page/../../x", None),
            Err(EndpointError::Unknown)
        );
        assert_eq!(
            parse_endpoint(&g, "devtools/page/not-a-target", None),
            Err(EndpointError::Target)
        );
        assert_eq!(
            parse_endpoint(&g, "metrics", None),
            Err(EndpointError::Unknown)
        );
        assert_eq!(
            parse_endpoint(&Method::POST, "json/version", None),
            Err(EndpointError::Unknown)
        );
        let long = "a".repeat(8 * 1024 + 1);
        assert_eq!(
            parse_endpoint(&Method::PUT, "json/new", Some(&long)),
            Err(EndpointError::UrlTooLong)
        );
    }
}
