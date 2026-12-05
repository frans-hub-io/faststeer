//! `GET /playwright` and `GET /playwright/{minor}` (`30-interfaces.md` §4.2): authenticate with
//! the `Authorization` header only, pick the team, route the client version to an image, apply
//! the team policy, start an implicit session and hand the connection to the proxy. Nothing
//! reaches the backend before authentication, permission, version and policy checks pass.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, Response, header};
use faststeer_core::audit::{AttachAuth, AuditRecord, DenyReason};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::hooks::{ConnInfo, ConnKind, ProxyHooks};
use faststeer_core::ids::{ClientRef, SessionId, TeamName};
use faststeer_core::metrics as m;
use faststeer_core::model::{
    BrowserName, EndReason, Owner, PlaywrightMinor, SessionKind, SessionSpec, truncate_utf8,
};
use faststeer_core::playwright::{
    ImageMap, UaVersion, parse_user_agent, request_version_label, sanitize_client,
};
use faststeer_core::policy::{self, TeamPolicy, TtlRequest};
use tokio_util::sync::CancellationToken;

use crate::audit::Actor;
use crate::hooks::{Release, SessionMeta, close_reason};
use crate::proxy::{self, PlaywrightTarget, Stop, UpgradeOutcome};
use crate::scheduler::{Admission, EndGuard};
use crate::state::AppState;
use crate::{guard, refusal};

/// Route template of the plain route (logs and metrics).
pub const ROUTE: &str = "/playwright";
/// Route template with the version.
pub const ROUTE_MINOR: &str = "/playwright/{minor}";

/// Team header.
pub const TEAM_HEADER: &str = "x-faststeer-team";
/// Ref header.
pub const REF_HEADER: &str = "x-faststeer-ref";
/// Label header (repeatable, `key=value`).
pub const LABEL_HEADER: &str = "x-faststeer-label";
/// Max TTL header (seconds).
pub const MAX_SECONDS_HEADER: &str = "x-faststeer-max-seconds";
/// Playwright's browser header.
pub const BROWSER_HEADER: &str = "x-playwright-browser";
/// Playwright's launch options header.
pub const LAUNCH_OPTIONS_HEADER: &str = "x-playwright-launch-options";
/// Playwright's exposeNetwork header.
pub const EXPOSE_NETWORK_HEADER: &str = "x-playwright-proxy";

/// `GET /playwright`.
pub async fn connect_latest(State(s): State<AppState>, req: Request) -> Response<Body> {
    connect(s, None, req).await
}

/// `GET /playwright/{minor}`.
pub async fn connect_minor(
    State(s): State<AppState>,
    Path(minor): Path<String>,
    req: Request,
) -> Response<Body> {
    connect(s, Some(minor), req).await
}

struct Labels {
    version: String,
    team: Option<TeamName>,
}

struct Prepared {
    spec: SessionSpec,
    actor: Actor,
    dropped: Vec<&'static str>,
    team: TeamPolicy,
    launch_options: Option<String>,
    expose_network: Option<String>,
}

fn record_refusal(l: &Labels, r: &ErrorReply) {
    metrics::counter!(m::PLAYWRIGHT_REQUESTS_TOTAL, "version" => l.version.clone(), "result" => r.code.as_str())
        .increment(1);
    if let (Some(team), Some(reason)) = (&l.team, r.code.admission_reason()) {
        metrics::counter!(m::ADMISSION_REFUSED_TOTAL, "team" => team.as_str().to_string(), "reason" => reason)
            .increment(1);
    }
}

fn refuse(l: &Labels, r: ErrorReply) -> Response<Body> {
    record_refusal(l, &r);
    tracing::info!(route = ROUTE, team = l.team.as_ref().map(TeamName::as_str), version = %l.version, code = r.code.as_str(), "Playwright connection refused");
    refusal::text(&r)
}

fn early_version_label(images: &ImageMap, ua: &UaVersion, path: Option<PlaywrightMinor>) -> String {
    let minor = path.or(match ua {
        UaVersion::Playwright { minor, .. } => Some(*minor),
        _ => None,
    });
    match minor {
        Some(m) if images.supported_minors().contains(&m) => m.to_string(),
        Some(_) => "unsupported".into(),
        None => "unknown".into(),
    }
}

pub(crate) fn query_pairs(req: &Parts) -> Vec<(String, String)> {
    req.uri
        .query()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default()
}

fn query_value<'a>(q: &'a [(String, String)], key: &str) -> Option<&'a str> {
    q.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

pub(crate) fn header_text(h: &HeaderMap, name: &str) -> Result<Option<String>, ErrorReply> {
    match h.get(name) {
        None => Ok(None),
        Some(v) => v.to_str().map(|s| Some(s.trim().to_string())).map_err(|_| {
            ErrorReply::bad_field(name, format!("the {name} header must be visible ASCII"))
        }),
    }
}

pub(crate) fn header_or_query(
    h: &HeaderMap,
    name: &str,
    q: &[(String, String)],
    key: &str,
) -> Result<Option<String>, ErrorReply> {
    let header = header_text(h, name)?.filter(|v| !v.is_empty());
    let query = query_value(q, key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    match (header, query) {
        (Some(a), Some(b)) if a != b => Err(ErrorReply::bad_field(
            key,
            format!("the {key} query parameter and the {name} header differ; send one of them"),
        )),
        (a, b) => Ok(a.or(b)),
    }
}

pub(crate) fn is_websocket_upgrade(h: &HeaderMap) -> bool {
    let upgrade = h
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let connection = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    upgrade && connection
}

/// The refusal of plain HTTP requests.
pub fn not_websocket() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::BadRequest,
        "This endpoint accepts only WebSocket connections from a Playwright client (browserType.connect).",
    )
}

async fn prepare(
    s: &AppState,
    ua: &UaVersion,
    path_minor: Option<&str>,
    req: &Parts,
    labels: &mut Labels,
) -> Result<Prepared, ErrorReply> {
    let h = &req.headers;
    if !h.contains_key(header::AUTHORIZATION) {
        return Err(ErrorReply::unauthorized());
    }
    let auth = s
        .platform
        .authenticate(h, &Method::GET)
        .await
        .map_err(|e| refusal::from_platform(&e))?;
    if !is_websocket_upgrade(h) {
        return Err(not_websocket());
    }
    let q = query_pairs(req);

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
    labels.team = Some(team.clone());
    let team_policy = s
        .team(&team)
        .ok_or_else(|| ErrorReply::new(ErrorCode::Forbidden, format!("no team {team}")))?;

    let path_minor = match path_minor {
        None => None,
        Some(p) => Some(p.parse::<PlaywrightMinor>().map_err(|_| {
            ErrorReply::bad_field(
                "version",
                "the path must name a Playwright version as /playwright/<major>.<minor>, such as /playwright/1.65",
            )
        })?),
    };
    labels.version = early_version_label(&s.images, ua, path_minor);
    let browser = match header_or_query(h, BROWSER_HEADER, &q, "browser")? {
        None => BrowserName::Chromium,
        Some(b) => b.parse::<BrowserName>().map_err(|_| {
            ErrorReply::bad_field(
                "browser",
                format!(
                    "unknown browser {}; use chromium, firefox or webkit",
                    truncate_utf8(&b, 32)
                ),
            )
        })?,
    };
    let resolved = s.images.resolve_playwright(ua, path_minor, browser);
    labels.version = request_version_label(&resolved);
    let image = resolved?;

    policy::check_kind_and_browser(team_policy, SessionKind::Playwright, browser)?;
    let launch = header_or_query(h, LAUNCH_OPTIONS_HEADER, &q, "launch-options")?;
    let filtered =
        policy::filter_launch_options(launch.as_deref().unwrap_or(""), team_policy, &image)?;
    let expose_network = header_or_query(h, EXPOSE_NETWORK_HEADER, &q, "proxy")?;
    if expose_network.is_some() {
        policy::check_expose_network(team_policy)?;
    }
    let mut user_labels = BTreeMap::new();
    for v in h.get_all(LABEL_HEADER) {
        let v = v.to_str().map_err(|_| {
            ErrorReply::bad_field(LABEL_HEADER, "labels must be visible ASCII key=value")
        })?;
        let (k, val) = policy::parse_label_header(v)?;
        user_labels.insert(k, val);
    }
    policy::check_user_labels(team_policy, &user_labels)?;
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
        team_policy,
        SessionKind::Playwright,
        max_seconds.map(|s| TtlRequest {
            idle_seconds: None,
            max_seconds: Some(s),
        }),
    )?;
    let traceparent =
        header_text(h, "traceparent")?.filter(|t| franshub_observe::parse_traceparent(t).is_some());

    let principal = &auth.principal;
    let spec = SessionSpec {
        id: SessionId::generate(),
        kind: SessionKind::Playwright,
        browser,
        team,
        owner: Owner {
            name: principal.name.clone(),
            kind: principal.kind.as_str().to_string(),
        },
        image,
        ttl,
        token_sha256: None,
        client_ref,
        user_labels,
        traceparent,
        client: sanitize_client(h.get(header::USER_AGENT)),
        holder: s.replica.clone(),
        implicit: true,
    };
    Ok(Prepared {
        spec,
        actor: Actor::from_principal(principal),
        dropped: filtered.dropped,
        team: team_policy.clone(),
        launch_options: filtered.header,
        expose_network,
    })
}

async fn connect(s: AppState, path_minor: Option<String>, req: Request) -> Response<Body> {
    let ua = parse_user_agent(req.headers().get(header::USER_AGENT));
    let mut labels = Labels {
        version: early_version_label(&s.images, &ua, None),
        team: None,
    };
    if s.draining() {
        return refuse(
            &labels,
            ErrorReply::new(
                ErrorCode::Unavailable,
                "This FastSteer replica is shutting down; connect again.",
            )
            .with_retry_after(1),
        );
    }
    let (parts, body) = req.into_parts();
    let remote = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if !guard::ws_origin_allowed(&parts.headers, &s.ws_origins) {
        s.hooks.audit(
            Actor {
                name: "anonymous".into(),
                kind: "none".into(),
                roles: String::new(),
            },
            AuditRecord::session_denied(None, None, ROUTE, DenyReason::Origin, remote),
        );
        return refuse(&labels, guard::foreign_origin());
    }
    let p = match prepare(&s, &ua, path_minor.as_deref(), &parts, &mut labels).await {
        Ok(p) => p,
        Err(r) => return refuse(&labels, r),
    };
    let spec = &p.spec;
    let mut guard = EndGuard::new(s.hooks.clone());
    let started = Instant::now();
    let rec = match s
        .scheduler
        .admit(
            Admission {
                spec,
                actor: &p.actor,
                dropped: &p.dropped,
                team: &p.team,
                max_wait: None,
            },
            &mut guard,
        )
        .await
    {
        Ok(r) => r,
        Err(r) => return refuse(&labels, r),
    };
    let Some(upstream) = rec.upstream() else {
        if let Some(mut e) = guard.disarm() {
            e.reason = EndReason::Unknown;
            s.hooks.end_session(e);
        }
        return refuse(
            &labels,
            ErrorReply::new(
                ErrorCode::UpstreamUnavailable,
                "The browser session is ready but has no address.",
            ),
        );
    };
    if let Some(value) = &p.expose_network {
        s.hooks
            .audit_now(
                &p.actor,
                AuditRecord::expose_network(&spec.team, &spec.id, value),
            )
            .await;
    }
    let session_ended = CancellationToken::new();
    s.hooks.register(
        spec.id.clone(),
        SessionMeta {
            actor: p.actor.clone(),
            team: spec.team.clone(),
            kind: SessionKind::Playwright,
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
        kind: ConnKind::Playwright,
        remote,
    };
    let target = PlaywrightTarget {
        addr: upstream.addr,
        launch_options: p.launch_options.clone(),
        expose_network: p.expose_network.clone(),
        browser: Some(spec.browser.as_str().to_string()),
        traceparent: spec.traceparent.clone(),
    };
    let stop = Stop {
        shutdown: s.shutdown.clone(),
        session_ended,
        deadline: Some(
            tokio::time::Instant::now() + spec.ttl.max.saturating_sub(started.elapsed()),
        ),
    };
    let hooks: Arc<dyn ProxyHooks> = s.hooks.clone();
    let req = Request::from_parts(parts, body);
    let resp = s.proxy.proxy_upgrade(req, target, conn, hooks, stop).await;
    let outcome = proxy::outcome(&resp);
    metrics::counter!(m::PLAYWRIGHT_REQUESTS_TOTAL, "version" => labels.version.clone(), "result" => proxy::outcome_label(outcome))
        .increment(1);
    if outcome == UpgradeOutcome::Upgraded {
        guard.disarm();
        tracing::info!(route = ROUTE, session_id = %spec.id, team = %spec.team, version = %labels.version, "Playwright connection proxied");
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
    tracing::info!(route = ROUTE, session_id = %spec.id, status = resp.status().as_u16(), result = proxy::outcome_label(outcome), "Playwright connection not proxied");
    resp
}
