//! Who may do what on one session (`30-interfaces.md` §3.2, §3.3): the session token (header
//! `X-FastSteer-Session-Token`, `Authorization: Bearer fss_...`, or the `/t/{token}/` path
//! segment) or a principal (`Authorization`; on the REST API also the sign-in cookie).
//!
//! Every session-token failure is the same `401` whatever went wrong (no such session, another
//! session's token, a rotated or malformed token, an ended session), after the same work (a
//! constant-time comparison against a stand-in hash when the session is unknown). Failures are
//! counted per client address ([`crate::edge::ClientAddr`]), session tokens and principal
//! credentials apart. Over the limit the request answers `429 rate_limited` before its credential
//! is evaluated (S1-05), so a correct guess is refused like a wrong one until the budget refills.
//! Only a credential that this address used with success or was given in the last day is
//! evaluated anyway ([`crate::credentials`]). There is no limit per session id: anybody who knows
//! the id could use it up, and a token has 256 random bits.
//!
//! The owner is matched by its stable subject ([`faststeer_core::model::Owner::subject`]), not by
//! its name, and must still hold `sessions:read` or `sessions:create` in the session's team
//! (S1-02).

use std::net::IpAddr;
use std::sync::Arc;

use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use faststeer_core::access::{Decision, SessionAction, SessionRelation};
use faststeer_core::audit::{AttachAuth, AuditRecord, DenyReason};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::ids::{SESSION_TOKEN_PREFIX, SessionId, SessionToken, token_matches};
use faststeer_core::metrics as m;
use faststeer_core::model::{LIST_MAX, Owner, SessionFilter, SessionRecord, SessionState};
use franshub_access::Principal;
use franshub_auth::Auth;
use franshub_http::ApiError;
use franshub_oidc::session::looks_like_secret;

use crate::audit::Actor;
use crate::credentials::Credential;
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

/// Why [`authenticate`] found no principal.
#[derive(Debug)]
pub enum AuthFailure {
    /// The client address is over the failure limit; nothing was looked up. Seconds to wait.
    Limited(u64),
    /// The platform's answer.
    Refused(ApiError),
}

impl AuthFailure {
    /// The refusal of FastSteer's own routes.
    pub fn reply(&self) -> ErrorReply {
        match self {
            AuthFailure::Limited(seconds) => too_many_failures(*seconds),
            AuthFailure::Refused(e) => refusal::from_platform(e),
        }
    }
}

/// The credential the platform would look up: the bearer token, which decides alone, or the
/// sign-in cookie. `None` when no lookup follows: nothing presented, a session token, a cookie that
/// is not the sign-in cookie or does not have its shape.
fn platform_credential(s: &AppState, h: &HeaderMap) -> Option<Credential> {
    if h.contains_key(header::AUTHORIZATION) {
        return bearer(h)
            .filter(|b| !b.is_empty() && !b.starts_with(SESSION_TOKEN_PREFIX))
            .map(|b| Credential::new("bearer", b));
    }
    sign_in_cookie(s, h)
}

/// The sign-in cookie of a request, when it has the shape of one.
pub fn sign_in_cookie(s: &AppState, h: &HeaderMap) -> Option<Credential> {
    s.platform
        .oidc()?
        .oidc
        .session_id(h)
        .filter(|v| looks_like_secret(v))
        .map(|v| Credential::new("cookie", v))
}

/// Authenticates the principal of a request. Every route does it here, so the failure limit of
/// the client address holds before the store is read, whatever the route answers (S2-09).
pub async fn authenticate(s: &AppState, parts: &Parts) -> Result<Auth, AuthFailure> {
    let check = s.platform.authenticate(&parts.headers, &parts.method);
    let Some(credential) = platform_credential(s, &parts.headers) else {
        return check.await.map_err(AuthFailure::Refused);
    };
    let lookup = s
        .credential_failures
        .enter(remote(parts), &credential)
        .await
        .map_err(|seconds| {
            tracing::info!(
                "request refused: too many failed credential checks from one client address"
            );
            AuthFailure::Limited(seconds)
        })?;
    match check.await {
        Ok(a) => {
            lookup.accepted();
            Ok(a)
        }
        Err(e) => {
            if e.status() == StatusCode::UNAUTHORIZED {
                lookup.failed();
            } else {
                lookup.undecided();
            }
            Err(AuthFailure::Refused(e))
        }
    }
}

/// Remembers a session token that `remote` was just given, so that it can attach although others
/// behind its address used up the failure limit.
pub fn remember_token(s: &AppState, remote: IpAddr, id: &SessionId, token: &SessionToken) {
    s.token_failures
        .accepted(remote, &session_credential(id.as_str(), token.expose()));
}

/// Remembers the sign-in cookie that an answer to `remote` sets, like [`remember_token`].
pub fn remember_sign_in(s: &AppState, remote: IpAddr, answer: &HeaderMap) {
    for v in answer.get_all(header::SET_COOKIE) {
        let Some(pair) = v.as_bytes().split(|b| *b == b';').next() else {
            continue;
        };
        let mut h = HeaderMap::new();
        if let Ok(v) = header::HeaderValue::from_bytes(pair) {
            h.insert(header::COOKIE, v);
        }
        if let Some(c) = sign_in_cookie(s, &h) {
            s.credential_failures.accepted(remote, &c);
        }
    }
}

/// Remembers a new managed token that `remote` was just given, like [`remember_token`].
pub fn remember_managed_token(s: &AppState, remote: IpAddr, value: &str) {
    s.credential_failures
        .accepted(remote, &Credential::new("bearer", value));
}

fn session_credential(raw_id: &str, value: &str) -> Credential {
    Credential::new("session", &format!("{raw_id}:{value}"))
}

/// The 429 of a failing request over the failure limit.
pub fn too_many_failures(seconds: u64) -> ErrorReply {
    ErrorReply::new(
        ErrorCode::RateLimited,
        format!("Too many failed authentication attempts; try again in {seconds} seconds."),
    )
    .with_retry_after(seconds)
}

/// The 429 of a request over the failure limit of its client address, before a credential is
/// evaluated.
fn over_limit(
    s: &AppState,
    family: Family,
    route: &str,
    remote: IpAddr,
    seconds: u64,
) -> ErrorReply {
    metrics::counter!(m::SESSION_TOKEN_FAILURES_TOTAL, "route" => family.label()).increment(1);
    denied(s, anonymous(), None, route, DenyReason::BadToken, remote);
    too_many_failures(seconds)
}

/// Records a failed check in metrics and audit and answers the uniform 401.
fn unauthorized(
    s: &AppState,
    family: Family,
    rec: Option<&SessionRecord>,
    route: &str,
    remote: IpAddr,
) -> ErrorReply {
    metrics::counter!(m::SESSION_TOKEN_FAILURES_TOTAL, "route" => family.label()).increment(1);
    denied(s, anonymous(), rec, route, DenyReason::BadToken, remote);
    ErrorReply::unauthorized()
}

/// [`unauthorized`] for a wrong session token or none, counted for the client address: 429 over
/// the limit.
fn token_failure(
    s: &AppState,
    family: Family,
    credential: Option<&Credential>,
    rec: Option<&SessionRecord>,
    route: &str,
    remote: IpAddr,
) -> ErrorReply {
    let r = unauthorized(s, family, rec, route, remote);
    match s.token_failures.failed(remote, credential) {
        Some(seconds) => too_many_failures(seconds),
        None => r,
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
        Presented::Nothing => Err(token_failure(s, family, None, None, route, remote)),
        Presented::Token { value, via } => {
            let credential = session_credential(raw_id, &value);
            if let Some(seconds) = s.token_failures.refused(remote, &credential) {
                return Err(over_limit(s, family, route, remote, seconds));
            }
            let (rec, token, ok) = token_session(s, raw_id, &value);
            let (Some(rec), Some(token), true) = (rec.clone(), token, ok) else {
                return Err(token_failure(
                    s,
                    family,
                    Some(&credential),
                    rec.as_deref(),
                    route,
                    remote,
                ));
            };
            s.token_failures.accepted(remote, &credential);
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
            let auth = match authenticate(s, parts).await {
                Ok(a) => a,
                Err(AuthFailure::Limited(seconds)) => {
                    return Err(over_limit(s, family, route, remote, seconds));
                }
                Err(e) => {
                    let r = e.reply();
                    if r.code == ErrorCode::Unauthorized {
                        return Err(unauthorized(s, family, None, route, remote));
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
