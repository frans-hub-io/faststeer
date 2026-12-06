//! Who may do what on one session (`30-interfaces.md` §3.2, §3.3): the session token (header
//! `X-FastSteer-Session-Token`, `Authorization: Bearer fss_...`, or the `/t/{token}/` path
//! segment) or a principal (`Authorization`; on the REST API also the sign-in cookie).
//!
//! Every session-token failure is the same `401` whatever went wrong (no such session, another
//! session's token, a rotated or malformed token, an ended session), after the same work (a
//! constant-time comparison against a stand-in hash when the session is unknown). Failures are
//! counted per client address ([`crate::edge::ClientAddr`]) and per presented session id. Over a
//! limit the request answers `429 rate_limited` before any credential is evaluated (S1-05), so a
//! correct guess is refused like a wrong one until the bucket refills: a session token over
//! either bucket, a principal credential on `/cdp/{id}/...` over the client address's bucket (the
//! session id's bucket does not lock the owner out; the REST API's own authentication is the
//! platform's).
//!
//! The owner is matched by its stable subject ([`faststeer_core::model::Owner::subject`]), not by
//! its name, and must still hold `sessions:read` or `sessions:create` in the session's team
//! (S1-02).

use std::net::IpAddr;
use std::sync::Arc;

use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use faststeer_core::access::{Decision, SessionAction, SessionRelation};
use faststeer_core::audit::{AttachAuth, AuditRecord, DenyReason};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::ids::{SESSION_TOKEN_PREFIX, SessionId, SessionToken, token_matches};
use faststeer_core::metrics as m;
use faststeer_core::model::{LIST_MAX, Owner, SessionFilter, SessionRecord, SessionState};
use franshub_access::Principal;
use franshub_auth::Auth;

use crate::audit::Actor;
use crate::redact::PathToken;
use crate::refusal;
use crate::state::AppState;

/// The session-token header.
pub const SESSION_TOKEN_HEADER: &str = "x-faststeer-session-token";

/// A SHA-256 no token hashes to, compared when the session is unknown so every failure costs
/// the same.
const STAND_IN_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Which route family asks (the `route` label of `faststeer_session_token_failures_total`, and
/// whether the sign-in cookie counts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// `/cdp/{id}/...`: `Authorization` header only, never a cookie.
    Cdp,
    /// `/api/v1/sessions/{id}...`: platform authentication, cookie included.
    Api,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Family::Cdp => "cdp",
            Family::Api => "api",
        }
    }
}

/// What the caller presented.
enum Presented {
    Token { value: String, via: AttachAuth },
    Principal,
    Nothing,
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
}

fn presented(parts: &Parts, family: Family) -> Presented {
    if let Some(t) = parts.extensions.get::<PathToken>() {
        return Presented::Token {
            value: t.0.clone(),
            via: AttachAuth::PathToken,
        };
    }
    if let Some(v) = parts.headers.get(SESSION_TOKEN_HEADER) {
        return Presented::Token {
            value: v.to_str().unwrap_or_default().trim().to_string(),
            via: AttachAuth::SessionToken,
        };
    }
    if let Some(b) = bearer(&parts.headers)
        && b.starts_with(SESSION_TOKEN_PREFIX)
    {
        return Presented::Token {
            value: b.to_string(),
            via: AttachAuth::SessionToken,
        };
    }
    if parts.headers.contains_key(header::AUTHORIZATION)
        || (family == Family::Api && parts.headers.contains_key(header::COOKIE))
    {
        return Presented::Principal;
    }
    Presented::Nothing
}

/// What the caller may do on the session, as established by [`authorize`].
#[derive(Clone, Debug)]
pub struct SessionAccess {
    /// The session (live, queued on this replica, or recently ended for principals).
    pub record: Arc<SessionRecord>,
    /// How the caller authenticated.
    pub auth: AttachAuth,
    /// Who audit records name: the principal, or the session id for token holders.
    pub actor: Actor,
    /// The principal, for principal auth.
    pub principal: Option<Principal>,
    /// The token, when it came in the path (`/json/*` answers keep it in their URLs).
    pub path_token: Option<SessionToken>,
    /// SHA-256 of the session token that authorised the request; `None` for principal auth.
    pub token_sha256: Option<String>,
}

/// The client address of a request ([`crate::edge::ClientAddr`], else the TCP peer, else
/// `0.0.0.0` when the listener did not record it).
pub fn remote(parts: &Parts) -> IpAddr {
    crate::edge::remote_of(&parts.extensions)
}

/// The owner record of a principal: name and kind for display, and the stable subject that
/// ownership checks compare (S1-02).
pub fn owner_of(p: &Principal) -> Owner {
    let id = p.token_id.map(|u| u.to_string());
    Owner {
        name: p.name.clone(),
        kind: p.kind.as_str().to_string(),
        subject: Some(Owner::subject_for(p.kind.as_str(), &p.name, id.as_deref())),
    }
}

/// Whether `p` is the owner of `rec` (stable subject) and still holds `sessions:read` or
/// `sessions:create` in its team.
pub fn is_owner(s: &AppState, p: &Principal, rec: &SessionRecord) -> bool {
    let me = owner_of(p);
    let team = Some(rec.spec.team.as_str());
    rec.spec.owner.is(
        &me.kind,
        &me.name,
        me.subject.as_deref().unwrap_or_default(),
    ) && (p.allowed(&s.perms.read, team) || p.allowed(&s.perms.create, team))
}

fn anonymous() -> Actor {
    Actor {
        name: "anonymous".into(),
        kind: "none".into(),
        roles: String::new(),
    }
}

fn denied(
    s: &AppState,
    actor: Actor,
    rec: Option<&SessionRecord>,
    route: &str,
    reason: DenyReason,
    remote: IpAddr,
) {
    if actor.kind == "none" && !s.anonymous_audit_allowed(remote) {
        return;
    }
    let r = AuditRecord::session_denied(
        rec.map(|r| &r.spec.team),
        rec.map(|r| &r.spec.id),
        route,
        reason,
        remote,
    );
    s.hooks.audit(actor, r);
}

/// The 429 of a failing request over the failure limit.
pub fn too_many_failures(seconds: u64) -> ErrorReply {
    ErrorReply::new(
        ErrorCode::RateLimited,
        format!("Too many failed authentication attempts; try again in {seconds} seconds."),
    )
    .with_retry_after(seconds)
}

fn addr_key(remote: IpAddr) -> String {
    format!("a:{}", crate::edge::client_key(remote))
}

fn id_key(raw_id: &str) -> String {
    match SessionId::parse(raw_id) {
        Ok(id) => format!("s:{id}"),
        Err(_) => "s:invalid".to_string(),
    }
}

/// The 429 of a request over the failure limit, before any credential is evaluated: the client
/// address's bucket, and for session tokens also the session id's.
fn over_failure_limit(
    s: &AppState,
    family: Family,
    raw_id: &str,
    route: &str,
    remote: IpAddr,
    token: bool,
) -> Option<ErrorReply> {
    let mut over = s.token_failures.exhausted(&addr_key(remote));
    if token {
        over = over.max(s.token_failures.exhausted(&id_key(raw_id)));
    }
    let secs = over?;
    metrics::counter!(m::SESSION_TOKEN_FAILURES_TOTAL, "route" => family.label()).increment(1);
    denied(s, anonymous(), None, route, DenyReason::BadToken, remote);
    Some(too_many_failures(secs))
}

/// Records a failed check and answers the uniform 401 (or 429 over the limit).
fn token_failure(
    s: &AppState,
    family: Family,
    raw_id: &str,
    rec: Option<&SessionRecord>,
    route: &str,
    remote: IpAddr,
) -> ErrorReply {
    metrics::counter!(m::SESSION_TOKEN_FAILURES_TOTAL, "route" => family.label()).increment(1);
    denied(s, anonymous(), rec, route, DenyReason::BadToken, remote);
    let addr_key = addr_key(remote);
    let id_key = id_key(raw_id);
    let over = s
        .token_failures
        .exhausted(&addr_key)
        .max(s.token_failures.exhausted(&id_key));
    s.token_failures.spend(&addr_key);
    s.token_failures.spend(&id_key);
    match over {
        Some(secs) => too_many_failures(secs),
        None => ErrorReply::unauthorized(),
    }
}

/// A session this replica knows: live, queued here, or (for principals) recently ended.
fn live_or_pending(s: &AppState, id: &SessionId) -> Option<Arc<SessionRecord>> {
    s.backend.get(id).or_else(|| s.scheduler.pending(id))
}

/// A recently ended session by id (the replica's ring of ended sessions).
pub fn find_ended(s: &AppState, id: &SessionId) -> Option<Arc<SessionRecord>> {
    let mut f = SessionFilter {
        limit: LIST_MAX,
        ..SessionFilter::default()
    };
    loop {
        let page = s.backend.recently_ended(&f);
        if let Some(r) = page.iter().find(|r| &r.spec.id == id) {
            return Some(r.clone());
        }
        f.after = Some(f.next_cursor(&page)?);
    }
}

fn token_session(
    s: &AppState,
    raw_id: &str,
    value: &str,
) -> (Option<Arc<SessionRecord>>, Option<SessionToken>, bool) {
    let rec = SessionId::parse(raw_id)
        .ok()
        .and_then(|id| live_or_pending(s, &id));
    let token = SessionToken::parse(value).ok();
    let stored = rec
        .as_ref()
        .and_then(|r| r.token_sha256.clone())
        .unwrap_or_else(|| STAND_IN_HASH.to_string());
    let matched = match &token {
        Some(t) => token_matches(&stored, t),
        None => token_matches(&stored, &SessionToken::generate()),
    };
    let live = rec
        .as_ref()
        .is_some_and(|r| r.token_sha256.is_some() && !r.state.is_terminal());
    (rec, token, matched && live)
}

/// Checks the caller's right to `action` on session `raw_id`. Token failures are the uniform
/// 401; principals get 404 for sessions they may not see and 403 for visible sessions they may
/// not act on (§3.2).
#[allow(clippy::too_many_arguments)]
pub async fn authorize(
    s: &AppState,
    parts: &Parts,
    raw_id: &str,
    action: SessionAction,
    family: Family,
    route: &str,
    remote: IpAddr,
) -> Result<SessionAccess, ErrorReply> {
    match presented(parts, family) {
        Presented::Nothing => Err(token_failure(s, family, raw_id, None, route, remote)),
        Presented::Token { value, via } => {
            if let Some(r) = over_failure_limit(s, family, raw_id, route, remote, true) {
                return Err(r);
            }
            let (rec, token, ok) = token_session(s, raw_id, &value);
            let (Some(rec), Some(token), true) = (rec.clone(), token, ok) else {
                return Err(token_failure(
                    s,
                    family,
                    raw_id,
                    rec.as_deref(),
                    route,
                    remote,
                ));
            };
            let relation = SessionRelation {
                owner: false,
                token_holder: true,
                team_permission: false,
                can_read: false,
            };
            let actor = Actor {
                name: rec.spec.id.as_str().to_string(),
                kind: "sessionToken".into(),
                roles: String::new(),
            };
            match action.decide(relation) {
                Decision::Allow => Ok(SessionAccess {
                    path_token: (via == AttachAuth::PathToken).then_some(token),
                    token_sha256: rec.token_sha256.clone(),
                    record: rec,
                    auth: via,
                    actor,
                    principal: None,
                }),
                _ => {
                    denied(s, actor, Some(&rec), route, DenyReason::NotOwner, remote);
                    Err(ErrorReply::new(
                        ErrorCode::Forbidden,
                        "The session token does not allow this; sign in as the session's owner.",
                    ))
                }
            }
        }
        Presented::Principal => {
            if family == Family::Cdp && !parts.headers.contains_key(header::AUTHORIZATION) {
                return Err(token_failure(s, family, raw_id, None, route, remote));
            }
            if family == Family::Cdp
                && let Some(r) = over_failure_limit(s, family, raw_id, route, remote, false)
            {
                return Err(r);
            }
            let auth: Auth = match s.platform.authenticate(&parts.headers, &parts.method).await {
                Ok(a) => a,
                Err(e) => {
                    let r = refusal::from_platform(&e);
                    if r.code == ErrorCode::Unauthorized {
                        return Err(token_failure(s, family, raw_id, None, route, remote));
                    }
                    return Err(r);
                }
            };
            authorize_principal(s, auth.principal, raw_id, action, route, remote)
        }
    }
}

/// [`authorize`] for an authenticated principal (MCP): 404 for sessions it may not see, 403 for
/// visible sessions it may not act on (§3.2). Denials are audited with `route`.
pub fn authorize_principal(
    s: &AppState,
    p: Principal,
    raw_id: &str,
    action: SessionAction,
    route: &str,
    remote: IpAddr,
) -> Result<SessionAccess, ErrorReply> {
    let actor = Actor::from_principal(&p);
    let Ok(id) = SessionId::parse(raw_id) else {
        return Err(ErrorReply::session_not_found());
    };
    let rec = match live_or_pending(s, &id) {
        Some(r) => Some(r),
        None if matches!(
            action,
            SessionAction::Read | SessionAction::End | SessionAction::Attach
        ) =>
        {
            find_ended(s, &id)
        }
        None => None,
    };
    let Some(rec) = rec else {
        return Err(ErrorReply::session_not_found());
    };
    let team = rec.spec.team.as_str();
    let owner = is_owner(s, &p, &rec);
    let perm = match action.team_permission() {
        Some(n) if n == faststeer_core::access::SESSIONS_READ => Some(&s.perms.read),
        Some(n) if n == faststeer_core::access::SESSIONS_WATCH => Some(&s.perms.watch),
        Some(_) => Some(&s.perms.end),
        None => None,
    };
    let relation = SessionRelation {
        owner,
        token_holder: false,
        team_permission: perm.is_some_and(|perm| p.allowed(perm, Some(team))),
        can_read: p.allowed(&s.perms.read, Some(team)),
    };
    match action.decide(relation) {
        Decision::Allow => Ok(SessionAccess {
            record: rec,
            auth: AttachAuth::Owner,
            actor,
            principal: Some(p),
            path_token: None,
            token_sha256: None,
        }),
        Decision::Forbidden => {
            denied(s, actor, Some(&rec), route, DenyReason::NotOwner, remote);
            let what = match action {
                SessionAction::Attach => {
                    "Only the session's owner or a holder of its session token may attach to it."
                }
                SessionAction::Watch => "You may not watch this session.",
                SessionAction::End => "You may not end this session.",
                SessionAction::RotateToken => "You may not rotate this session's token.",
                SessionAction::Read => "You may not read this session.",
            };
            Err(ErrorReply::new(ErrorCode::Forbidden, what))
        }
        Decision::NotFound => {
            denied(s, actor, Some(&rec), route, DenyReason::Team, remote);
            Err(ErrorReply::session_not_found())
        }
    }
}

/// Whether a record is usable for an attach: Ready (409 `session_not_ready` while queued or
/// starting, 410 `session_ended` after the end).
pub fn check_attachable(r: &SessionRecord) -> Result<(), ErrorReply> {
    match r.state {
        SessionState::Ready => Ok(()),
        SessionState::Queued | SessionState::Starting => Err(ErrorReply::new(
            ErrorCode::SessionNotReady,
            "The session is not ready yet; try again in a moment.",
        )),
        SessionState::Ending | SessionState::Ended => Err(ErrorReply::session_ended(r.end_reason)),
    }
}
