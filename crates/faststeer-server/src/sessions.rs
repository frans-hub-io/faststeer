//! REST: `/api/v1/sessions*` and `/api/v1/teams` (`30-interfaces.md` §4.1).
//!
//! `POST /api/v1/sessions` creates an explicit CDP session and returns its session token once;
//! `GET`, `DELETE` and `POST .../token` follow the table of §3.2 through
//! [`session_auth::authorize`]. Errors are the JSON body of §2.6.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use faststeer_core::access::SessionAction;
use faststeer_core::audit::AuditRecord;
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::ids::{ClientRef, SessionId, SessionToken, TeamName};
use faststeer_core::limits;
use faststeer_core::metrics as m;
use faststeer_core::model::{
    BrowserName, EndReason, LIST_MAX, Owner, SessionFilter, SessionKind, SessionRecord,
    SessionSpec, SessionState, SessionUrls, SessionView, sanitize_traceparent,
};
use faststeer_core::playwright::sanitize_client;
use faststeer_core::policy::{self, TtlRequest};
use franshub_access::Principal;
use franshub_auth::Auth;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit::Actor;
use crate::hooks::SessionEnd;
use crate::refusal;
use crate::scheduler::{Admission, EndGuard};
use crate::session_auth::{self, Family, SessionAccess};
use crate::state::AppState;

/// Route of the collection.
pub const ROUTE: &str = "/api/v1/sessions";
/// Route of one session.
pub const ROUTE_ONE: &str = "/api/v1/sessions/{id}";
/// Route of the token rotation.
pub const ROUTE_TOKEN: &str = "/api/v1/sessions/{id}/token";
/// Route of the teams.
pub const ROUTE_TEAMS: &str = "/api/v1/teams";
/// Route of the session links by client ref (`X-FastSteer-Ref`).
pub const ROUTE_REF: &str = "/r/{ref}";
/// Route of the audit query.
pub const ROUTE_AUDIT: &str = "/api/v1/audit";

/// Longest `waitSeconds`.
pub const MAX_WAIT_SECONDS: u64 = 600;

/// `CreateSession`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSession {
    /// `cdp` (the only kind the API creates in 0.1).
    pub kind: Option<String>,
    /// Team; required when the caller may create in several.
    pub team: Option<String>,
    /// `chromium` (CDP sessions are Chromium only).
    pub browser: Option<String>,
    /// TTLs, at most the team's maximums.
    pub ttl: Option<TtlRequest>,
    /// Client ref.
    #[serde(rename = "ref")]
    pub client_ref: Option<String>,
    /// Labels; keys from the team's `userLabels`.
    pub labels: Option<BTreeMap<String, String>>,
    /// Wait until the session is Ready (default `true`); `false` answers `202` at once.
    pub wait: Option<bool>,
    /// Longest wait for a free slot, at most the team's `queue.maxWaitSeconds`.
    pub wait_seconds: Option<u64>,
}

fn json_response(status: StatusCode, v: Value) -> Response {
    let mut r = (status, axum::Json(v)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn principal(s: &AppState, parts: &Parts) -> Result<Auth, ErrorReply> {
    session_auth::authenticate(s, parts)
        .await
        .map_err(|e| e.reply())
}

fn draining() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::Unavailable,
        "This FastSteer replica is shutting down; try again.",
    )
    .with_retry_after(1)
}

fn serde_field(msg: &str) -> Option<String> {
    let rest = msg.split_once("unknown field `")?.1;
    Some(rest.split('`').next()?.to_string())
}

/// Reads the JSON body: at most [`limits::CREATE_BODY`] bytes (413 naming the limit), nesting
/// at most [`limits::JSON_DEPTH`], unknown fields refused naming the field. An empty body is `{}`.
pub async fn read_create(body: Body) -> Result<CreateSession, ErrorReply> {
    let limit = limits::CREATE_BODY.default;
    let bytes = axum::body::to_bytes(body, limit as usize)
        .await
        .map_err(|_| ErrorReply::payload_too_large(limit))?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(CreateSession::default());
    }
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|_| ErrorReply::bad_field("body", "the body is not valid JSON"))?;
    let depth = limits::json_depth(&v);
    if depth as u64 > limits::JSON_DEPTH.default {
        return Err(ErrorReply::bad_field(
            "body",
            format!(
                "the JSON nesting depth of {depth} levels is above the limit of {} levels",
                limits::JSON_DEPTH.default
            ),
        ));
    }
    serde_json::from_value::<CreateSession>(v).map_err(|e| {
        let msg = e.to_string();
        match serde_field(&msg) {
            Some(f) => ErrorReply::bad_field(
                &f,
                format!("unknown field {f}; see the API reference for CreateSession"),
            ),
            None => ErrorReply::bad_field("body", format!("invalid request: {msg}")),
        }
    })
}

fn creatable_teams(s: &AppState, auth: &Auth) -> Vec<TeamName> {
    s.teams
        .iter()
        .filter(|t| {
            auth.principal
                .allowed(&s.perms.create, Some(t.name.as_str()))
        })
        .map(|t| t.name.clone())
        .collect()
}

struct Prepared {
    spec: SessionSpec,
    token: SessionToken,
    actor: Actor,
    wait: bool,
    max_wait: Option<Duration>,
}

fn prepare(
    s: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    req: CreateSession,
    team_label: &mut Option<TeamName>,
) -> Result<Prepared, ErrorReply> {
    match req.kind.as_deref().map(str::trim) {
        None | Some("cdp") => {}
        Some("playwright") => {
            return Err(ErrorReply::bad_field(
                "kind",
                "Playwright sessions start when a Playwright client connects to /playwright; the API creates cdp sessions",
            ));
        }
        Some(_) => return Err(ErrorReply::bad_field("kind", "kind must be cdp")),
    }
    let teams = creatable_teams(s, auth);
    let team = policy::pick_team(&teams, req.team.as_deref())?;
    *team_label = Some(team.clone());
    let tp = s
        .team(&team)
        .ok_or_else(|| ErrorReply::new(ErrorCode::Forbidden, format!("no team {team}")))?;
    let browser = match req.browser.as_deref() {
        None => BrowserName::Chromium,
        Some(b) => b.trim().parse::<BrowserName>().map_err(|_| {
            ErrorReply::bad_field("browser", "browser must be chromium for cdp sessions")
        })?,
    };
    policy::check_kind_and_browser(tp, SessionKind::Cdp, browser)?;
    let labels = req.labels.unwrap_or_default();
    policy::check_user_labels(tp, &labels)?;
    let client_ref = req
        .client_ref
        .as_deref()
        .map(ClientRef::parse)
        .transpose()?;
    let ttl = policy::resolve_ttl(tp, SessionKind::Cdp, req.ttl)?;
    let max_wait = match req.wait_seconds {
        None => None,
        Some(w) if (1..=MAX_WAIT_SECONDS).contains(&w) => Some(Duration::from_secs(w)),
        Some(_) => {
            return Err(ErrorReply::bad_field(
                "waitSeconds",
                format!("waitSeconds must be 1 to {MAX_WAIT_SECONDS}"),
            ));
        }
    };
    let traceparent = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_traceparent);
    let token = SessionToken::generate();
    let p = &auth.principal;
    let spec = SessionSpec {
        id: SessionId::generate(),
        kind: SessionKind::Cdp,
        browser,
        team,
        owner: session_auth::owner_of(p),
        image: s.images.resolve_cdp(),
        ttl,
        token_sha256: Some(token.sha256_hex()),
        client_ref,
        user_labels: labels,
        traceparent,
        client: sanitize_client(headers.get(header::USER_AGENT)),
        holder: s.replica.clone(),
        implicit: false,
    };
    Ok(Prepared {
        spec,
        token,
        actor: Actor::from_principal(p),
        wait: req.wait.unwrap_or(true),
        max_wait,
    })
}

fn refused(team: Option<&TeamName>, r: &ErrorReply) {
    if let (Some(team), Some(reason)) = (team, r.code.admission_reason()) {
        metrics::counter!(m::ADMISSION_REFUSED_TOTAL, "team" => team.as_str().to_string(), "reason" => reason)
            .increment(1);
    }
}

fn created_body(s: &AppState, rec: &SessionRecord, token: &SessionToken) -> Value {
    json!({
        "session": SessionView::from_record(rec, &s.public_url),
        "token": token.expose(),
        "urls": SessionUrls::for_cdp(&s.public_url, &rec.spec.id, token),
    })
}

/// `POST /api/v1/sessions`.
pub async fn create(State(s): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let mut team = None;
    match create_inner(&s, &parts, body, &mut team).await {
        Ok(r) => r,
        Err(r) => {
            refused(team.as_ref(), &r);
            tracing::info!(
                code = r.code.as_str(),
                team = team.as_ref().map(TeamName::as_str),
                "session request refused"
            );
            refusal::json(&r)
        }
    }
}

async fn create_inner(
    s: &AppState,
    parts: &Parts,
    body: Body,
    team: &mut Option<TeamName>,
) -> Result<Response, ErrorReply> {
    if s.draining() {
        return Err(draining());
    }
    let auth = principal(s, parts).await?;
    let req = read_create(body).await?;
    let p = prepare(s, &auth, &parts.headers, req, team)?;
    let tp = s
        .team(&p.spec.team)
        .cloned()
        .ok_or_else(|| ErrorReply::new(ErrorCode::Forbidden, "no such team"))?;
    if p.wait {
        let mut guard = EndGuard::new(s.hooks.clone());
        let rec = s
            .scheduler
            .admit(
                Admission {
                    spec: &p.spec,
                    actor: &p.actor,
                    dropped: &[],
                    team: &tp,
                    max_wait: p.max_wait,
                },
                &mut guard,
            )
            .await?;
        guard.disarm();
        session_auth::remember_token(s, session_auth::remote(parts), &rec.spec.id, &p.token);
        return Ok(json_response(
            StatusCode::CREATED,
            created_body(s, &rec, &p.token),
        ));
    }
    let rec = s.scheduler.insert_pending(&p.spec);
    session_auth::remember_token(s, session_auth::remote(parts), &rec.spec.id, &p.token);
    let body = created_body(s, &rec, &p.token);
    let st = s.clone();
    let Prepared {
        spec,
        actor,
        max_wait,
        ..
    } = p;
    s.hooks.spawn(async move {
        let mut guard = EndGuard::new(st.hooks.clone());
        let r = st
            .scheduler
            .admit(
                Admission {
                    spec: &spec,
                    actor: &actor,
                    dropped: &[],
                    team: &tp,
                    max_wait,
                },
                &mut guard,
            )
            .await;
        guard.disarm();
        if let Err(e) = r {
            refused(Some(&spec.team), &e);
            tracing::info!(session_id = %spec.id, code = e.code.as_str(), "session request without wait failed");
        }
    });
    Ok(json_response(StatusCode::ACCEPTED, body))
}

/// Creates an explicit CDP session for an authenticated caller and waits until it is Ready (MCP
/// `create_session`): the same checks, queue and audit as `POST /api/v1/sessions`.
pub async fn create_and_wait(
    s: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    req: CreateSession,
) -> Result<(SessionRecord, SessionToken), ErrorReply> {
    let mut team = None;
    let r = async {
        if s.draining() {
            return Err(draining());
        }
        let p = prepare(s, auth, headers, req, &mut team)?;
        let tp = s
            .team(&p.spec.team)
            .cloned()
            .ok_or_else(|| ErrorReply::new(ErrorCode::Forbidden, "no such team"))?;
        let mut guard = EndGuard::new(s.hooks.clone());
        let rec = s
            .scheduler
            .admit(
                Admission {
                    spec: &p.spec,
                    actor: &p.actor,
                    dropped: &[],
                    team: &tp,
                    max_wait: p.max_wait,
                },
                &mut guard,
            )
            .await?;
        guard.disarm();
        Ok((rec, p.token))
    }
    .await;
    if let Err(e) = &r {
        refused(team.as_ref(), e);
    }
    r
}

fn query(parts: &Parts) -> Vec<(String, String)> {
    parts
        .uri
        .query()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default()
}

fn one<'a>(q: &'a [(String, String)], k: &str) -> Option<&'a str> {
    q.iter()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty())
}

/// `GET /api/v1/sessions`: sessions of the teams where the caller has `sessions:read`, newest
/// first; `team`, `owner=me`, `state`, `kind`, `limit` (clamped to 1..`limits.listMax`),
/// `after` (the previous page's `next`), `ended=true` for recently ended sessions.
pub async fn list(State(s): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    match list_inner(&s, &parts).await {
        Ok(v) => json_response(StatusCode::OK, v),
        Err(r) => refusal::json(&r),
    }
}

async fn list_inner(s: &AppState, parts: &Parts) -> Result<Value, ErrorReply> {
    let auth = principal(s, parts).await?;
    list_for(s, &auth.principal, &query(parts))
}

/// The session list of `GET /api/v1/sessions` for a principal and its query pairs.
pub fn list_for(s: &AppState, p: &Principal, q: &[(String, String)]) -> Result<Value, ErrorReply> {
    let readable: Vec<TeamName> = s
        .teams
        .iter()
        .filter(|t| p.allowed(&s.perms.read, Some(t.name.as_str())))
        .map(|t| t.name.clone())
        .collect();
    let teams = match one(q, "team") {
        None if readable.is_empty() => {
            return Err(ErrorReply::new(
                ErrorCode::Forbidden,
                "You may not list sessions in any team (sessions:read).",
            )
            .with_details(json!({"required": "sessions:read"})));
        }
        None => readable,
        Some(t) => {
            let t = TeamName::parse(t).map_err(ErrorReply::from)?;
            if !readable.contains(&t) {
                return Err(ErrorReply::new(
                    ErrorCode::Forbidden,
                    format!("You may not list sessions in team {t} (sessions:read)."),
                )
                .with_details(json!({"required": "sessions:read", "scope": t})));
            }
            vec![t]
        }
    };
    let owner = match one(q, "owner") {
        None => None,
        Some("me") => Some(p.name.clone()),
        Some(_) => return Err(ErrorReply::bad_field("owner", "owner must be me")),
    };
    let state = one(q, "state")
        .map(|v| v.parse::<SessionState>())
        .transpose()
        .map_err(|_| {
            ErrorReply::bad_field(
                "state",
                "state must be queued, starting, ready, ending or ended",
            )
        })?;
    let kind = one(q, "kind")
        .map(|v| v.parse::<SessionKind>())
        .transpose()
        .map_err(|_| ErrorReply::bad_field("kind", "kind must be playwright or cdp"))?;
    let max = (s.cfg.limits.list_max as usize).clamp(1, LIST_MAX);
    let limit = match one(q, "limit") {
        None => faststeer_core::model::LIST_DEFAULT.min(max),
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| ErrorReply::bad_field("limit", "limit must be a whole number"))?
            .clamp(1, max),
    };
    let after = one(q, "after")
        .map(SessionId::parse)
        .transpose()
        .map_err(|_| {
            ErrorReply::bad_field("after", "after must be the next value of the previous page")
        })?;
    let ended = match one(q, "ended") {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(ErrorReply::bad_field(
                "ended",
                "ended must be true or false",
            ));
        }
    };
    let client_ref = one(q, "ref")
        .map(ClientRef::parse)
        .transpose()
        .map_err(|_| {
            ErrorReply::bad_field(
                "ref",
                "ref must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' and '-'",
            )
        })?;
    let filter = SessionFilter {
        teams: Some(teams),
        owner,
        state,
        kind,
        limit,
        after,
    };
    let fetch = |f: &SessionFilter| {
        if ended {
            s.backend.recently_ended(f)
        } else {
            s.backend.list(f)
        }
    };
    let (page, next) = match &client_ref {
        None => {
            let page = fetch(&filter);
            let next = filter.next_cursor(&page);
            (page, next)
        }
        Some(r) => with_ref(&filter, r, fetch),
    };
    let items: Vec<SessionView> = page
        .iter()
        .map(|r| SessionView::from_record(r, &s.public_url))
        .collect();
    Ok(json!({"items": items, "next": next}))
}

/// A page of the sessions whose client ref is `r`: the backend pages are read from
/// `filter.after` on until `filter.limit` matches are found; `next` is the last match when the
/// scan stopped early.
fn with_ref(
    filter: &SessionFilter,
    r: &ClientRef,
    fetch: impl Fn(&SessionFilter) -> Vec<std::sync::Arc<SessionRecord>>,
) -> (Vec<std::sync::Arc<SessionRecord>>, Option<SessionId>) {
    let want = filter.limit.max(1);
    let mut f = SessionFilter {
        limit: LIST_MAX,
        ..filter.clone()
    };
    let mut out = Vec::new();
    loop {
        let page = fetch(&f);
        for rec in &page {
            if rec.spec.client_ref.as_ref() == Some(r) {
                if out.len() == want {
                    let next = out
                        .last()
                        .map(|x: &std::sync::Arc<SessionRecord>| x.spec.id.clone());
                    return (out, next);
                }
                out.push(rec.clone());
            }
        }
        match f.next_cursor(&page) {
            Some(c) => f.after = Some(c),
            None => return (out, None),
        }
    }
}

async fn access(
    s: &AppState,
    parts: &Parts,
    id: &str,
    action: SessionAction,
) -> Result<SessionAccess, ErrorReply> {
    let route = crate::redact::template(parts.uri.path());
    session_auth::authorize(
        s,
        parts,
        id,
        action,
        Family::Api,
        &route,
        session_auth::remote(parts),
    )
    .await
}

/// `GET /api/v1/sessions/{id}`.
pub async fn get_one(State(s): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    match access(&s, &parts, &id, SessionAction::Read).await {
        Ok(a) => json_response(
            StatusCode::OK,
            json!(SessionView::from_record(&a.record, &s.public_url)),
        ),
        Err(r) => refusal::json(&r),
    }
}

/// `DELETE /api/v1/sessions/{id}`: `202` while it ends, `204` when it has already ended.
pub async fn delete_one(
    State(s): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    match delete_inner(&s, &parts, &id).await {
        Ok(status) => {
            let mut r = status.into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Err(r) => refusal::json(&r),
    }
}

async fn delete_inner(s: &AppState, parts: &Parts, id: &str) -> Result<StatusCode, ErrorReply> {
    let a = access(s, parts, id, SessionAction::End).await?;
    Ok(end_with(s, &a).await)
}

/// Ends the session of an authorised `End` access: `204` when it has already ended, `202`
/// otherwise. Returns once the backend has recorded the end, so the session reads `ending` (or
/// `ended`) from then on.
pub async fn end_with(s: &AppState, a: &SessionAccess) -> StatusCode {
    let r = &a.record;
    match r.state {
        SessionState::Ended => return StatusCode::NO_CONTENT,
        SessionState::Queued => {
            s.scheduler.cancel_pending(&r.spec.id);
            return StatusCode::ACCEPTED;
        }
        SessionState::Ending => return StatusCode::ACCEPTED,
        SessionState::Starting | SessionState::Ready => {}
    }
    let (reason, by) = match &a.principal {
        Some(p) => {
            let reason = if session_auth::is_owner(s, p, r) {
                EndReason::EndedByUser
            } else {
                EndReason::EndedByAdmin
            };
            (reason, Owner::named(p.name.clone(), p.kind.as_str()))
        }
        None => (
            EndReason::EndedByUser,
            Owner::named("session token", "sessionToken"),
        ),
    };
    let age = (Utc::now() - r.created_at).to_std().unwrap_or_default();
    s.hooks
        .end_session_now(SessionEnd {
            id: r.spec.id.clone(),
            team: r.spec.team.clone(),
            kind: r.spec.kind,
            actor: a.actor.clone(),
            created: Instant::now().checked_sub(age).unwrap_or_else(Instant::now),
            reason,
            by: Some(by),
            message: None,
            already_ended: false,
        })
        .await;
    StatusCode::ACCEPTED
}

/// `POST /api/v1/sessions/{id}/token`: a new session token, for the owner only (S1-01). The old
/// token stops working at once on this replica and within the cache delay on the others, and
/// every connection opened with it is closed on every replica (S1-04).
pub async fn rotate_token(
    State(s): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    match rotate_inner(&s, &parts, &id).await {
        Ok(v) => json_response(StatusCode::OK, v),
        Err(r) => refusal::json(&r),
    }
}

async fn rotate_inner(s: &AppState, parts: &Parts, id: &str) -> Result<Value, ErrorReply> {
    let a = access(s, parts, id, SessionAction::RotateToken).await?;
    let r = &a.record;
    if r.token_sha256.is_none() || r.spec.implicit {
        return Err(ErrorReply::new(
            ErrorCode::BadRequest,
            "This session has no session token: it lives on the one connection that created it.",
        ));
    }
    session_auth::check_attachable(r).or_else(|e| match r.state {
        SessionState::Starting => Ok(()),
        _ => Err(e),
    })?;
    let token = SessionToken::generate();
    let hash = token.sha256_hex();
    s.backend
        .set_token_hash(&r.spec.id, &hash)
        .await
        .map_err(ErrorReply::from)?;
    s.hooks.token_rotated(&r.spec.id, &hash);
    session_auth::remember_token(s, session_auth::remote(parts), &r.spec.id, &token);
    s.hooks
        .audit_now(
            &a.actor,
            AuditRecord::token_rotate(&r.spec.team, &r.spec.id),
        )
        .await;
    tracing::info!(session_id = %r.spec.id, "session token rotated");
    Ok(json!({
        "token": token.expose(),
        "urls": SessionUrls::for_cdp(&s.public_url, &r.spec.id, &token),
    }))
}

/// `GET /api/v1/teams`: usage and policy of the teams where the caller may read or create
/// sessions.
pub async fn teams(State(s): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let auth = match principal(&s, &parts).await {
        Ok(a) => a,
        Err(r) => return refusal::json(&r),
    };
    let p = &auth.principal;
    let items: Vec<Value> = s
        .teams
        .iter()
        .filter(|t| {
            let scope = Some(t.name.as_str());
            p.allowed(&s.perms.read, scope) || p.allowed(&s.perms.create, scope)
        })
        .map(|t| {
            let u = s.backend.usage(&t.name);
            json!({
                "name": t.name,
                "active": u.active,
                "starting": u.starting,
                "limit": t.max_sessions,
                "queued": s.scheduler.queued(&t.name),
                "maxSessionsPerUser": t.max_sessions_per_user,
                "queue": {"maxLength": t.queue.max_length, "maxWaitSeconds": t.queue.max_wait.as_secs()},
                "kinds": t.kinds,
                "browsers": t.browsers,
                "ttl": {
                    "idleDefaultSeconds": t.ttl.idle_default.as_secs(),
                    "idleMaxSeconds": t.ttl.idle_max.as_secs(),
                    "maxDefaultSeconds": t.ttl.max_default.as_secs(),
                    "maxMaxSeconds": t.ttl.max_max.as_secs(),
                },
                "egress": t.egress,
            })
        })
        .collect();
    json_response(StatusCode::OK, json!({"items": items}))
}

fn found(location: &str) -> Response {
    let mut r = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(location) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The newest session (live or recently ended on this replica) with this client ref in the
/// given teams.
pub fn newest_by_ref(
    s: &AppState,
    teams: Vec<TeamName>,
    r: &ClientRef,
) -> Option<std::sync::Arc<SessionRecord>> {
    let mut best: Option<std::sync::Arc<SessionRecord>> = None;
    for ended in [false, true] {
        let mut f = SessionFilter {
            teams: Some(teams.clone()),
            limit: LIST_MAX,
            ..SessionFilter::default()
        };
        loop {
            let page = if ended {
                s.backend.recently_ended(&f)
            } else {
                s.backend.list(&f)
            };
            for rec in &page {
                if rec.spec.client_ref.as_ref() == Some(r)
                    && best.as_ref().is_none_or(|b| rec.created_at > b.created_at)
                {
                    best = Some(rec.clone());
                }
            }
            match f.next_cursor(&page) {
                Some(c) => f.after = Some(c),
                None => break,
            }
        }
    }
    best
}

/// `GET /r/{ref}`: `302` to the newest session with this client ref in the caller's teams
/// (`sessions:read`), else to the session list filtered by the ref. A caller that is not signed
/// in goes to the list page, which asks for a sign-in; nothing is looked up for it.
pub async fn by_ref(State(s): State<AppState>, Path(raw): Path<String>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let Ok(r) = ClientRef::parse(&raw) else {
        return refusal::json(&ErrorReply::bad_field(
            "ref",
            "ref must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' and '-'",
        ));
    };
    let base = s.public_url.as_str().trim_end_matches('/').to_string();
    let list = format!("{base}/sessions?ref={}", r.as_str());
    let Ok(auth) = principal(&s, &parts).await else {
        return found(&list);
    };
    let p = &auth.principal;
    let teams: Vec<TeamName> = s
        .teams
        .iter()
        .filter(|t| p.allowed(&s.perms.read, Some(t.name.as_str())))
        .map(|t| t.name.clone())
        .collect();
    if teams.is_empty() {
        return found(&list);
    }
    match newest_by_ref(&s, teams, &r) {
        Some(rec) => found(&format!("{base}/sessions/{}", rec.spec.id)),
        None => found(&list),
    }
}

/// `GET /api/v1/audit`: the audit query needs the PostgreSQL platform store, which this build
/// does not offer: `404 not_found` for every authenticated caller.
pub async fn audit_query(State(s): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    if let Err(r) = principal(&s, &parts).await {
        return refusal::json(&r);
    }
    refusal::json(&ErrorReply::new(
        ErrorCode::NotFound,
        "The audit log can be queried only with the PostgreSQL store (platform.store: postgres); this installation writes audit events to its log output.",
    ))
}
