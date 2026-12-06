//! The live-view socket `GET /api/v1/sessions/{id}/screencast` (`30-interfaces.md` §4.4,
//! FS-R36, FS-R37).
//!
//! Before the upgrade, as JSON refusals: a foreign `Origin` (403; a sign-in cookie also needs an
//! `Origin`), no valid credentials (401), shutting down (503). The `Host` allow-list runs before
//! routing (421). The rest is answered after the upgrade, because a browser cannot read the
//! status of a refused handshake: the §3.2 "watch" decision (owner or `sessions:watch` in the
//! team; session tokens: close 4403; sessions the caller may not see: 4404) and the viewer caps
//! of this replica (`liveView.maxViewersPerSession`, `liveView.maxViewersPerUser`: 4429, reason
//! `viewer_limit`).
//!
//! After the upgrade the broker opens its own read-only CDP connection
//! ([`faststeer_proxy::screencast`]) and relays, as text frames:
//! `{"type": "targets", "items": [{"id", "url", "title", "type"}]}`,
//! `{"type": "frame", "target", "width", "height", "at"}` followed by one binary frame with the
//! JPEG, `{"type": "ended", "reason"}` when the session ends, and
//! `{"type": "error", "code", "message"}` before closing when the live view cannot run (4409
//! with reason `live view not available for this session` when the session has no DevTools
//! port, 4409 `session_not_ready`, 1011 when the browser is unreachable). Viewers may send only
//! `{"type": "select", "target": "<id>"}` of at most 1 KiB; anything else closes the socket with
//! 1008 (1009 when oversized) and nothing of it reaches the browser.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use chrono::{SecondsFormat, Utc};
use faststeer_core::access::SessionAction;
use faststeer_core::audit::{AttachAuth, AuditRecord, DenyReason};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::hooks::{CloseCause, ConnInfo, ConnKind, ConnStats, ProxyHooks};
use faststeer_core::ids::{SessionId, TargetId};
use faststeer_core::limits;
use faststeer_core::metrics as m;
use faststeer_core::model::{BrowserName, SessionKind, SessionRecord, SessionState};
pub use faststeer_proxy::screencast::{
    Frame, LiveViewOptions, Screencast, ScreencastControl, TargetInfo,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit::Actor;
use crate::events::origin_only;
use crate::refusal;
use crate::session_auth::{self, Family};
use crate::state::AppState;

/// Route of the live-view socket.
pub const ROUTE: &str = "/api/v1/sessions/{id}/screencast";

/// Largest viewer message accepted (`20-requirements.md` §9, fixed).
pub const MAX_CLIENT_MESSAGE: usize = limits::LIVE_VIEW_CLIENT_MESSAGE.default as usize;
/// Largest WebSocket message read at all; between this and [`MAX_CLIENT_MESSAGE`] the socket
/// closes with 1009.
const READ_LIMIT: usize = 64 * 1024;
/// Viewer messages per second (sustained); faster viewers are closed with 1008.
const MESSAGES_PER_SECOND: f64 = 5.0;
/// Burst of viewer messages.
const MESSAGES_BURST: f64 = 10.0;
/// Longest wait for one write to the viewer before the socket is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// `Retry-After` of the per-session viewer cap.
const VIEWERS_RETRY_AFTER: u64 = 10;

/// The message shown when a session has no live view.
pub const NOT_AVAILABLE: &str = "live view not available for this session";

/// Opens the broker's own screencast connection to a browser. [`RealLiveView`] uses
/// [`faststeer_proxy::screencast::start`]; tests put a redirect in its place.
#[async_trait]
pub trait LiveViewConnector: Send + Sync + 'static {
    /// Connects to the DevTools address of a session and starts the screencast.
    async fn start(
        &self,
        addr: SocketAddr,
        opts: LiveViewOptions,
    ) -> Result<(Screencast, ScreencastControl), String>;
}

/// The real screencast client.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealLiveView;

#[async_trait]
impl LiveViewConnector for RealLiveView {
    async fn start(
        &self,
        addr: SocketAddr,
        opts: LiveViewOptions,
    ) -> Result<(Screencast, ScreencastControl), String> {
        faststeer_proxy::screencast::start(addr, opts)
            .await
            .map_err(|e| e.to_string())
    }
}

#[derive(Default)]
struct Counts {
    per_session: HashMap<SessionId, u32>,
    per_user: HashMap<String, u32>,
}

/// Open live views on this replica, per session and per user (`liveView.maxViewersPerSession`,
/// `liveView.maxViewersPerUser`).
#[derive(Default)]
pub struct Viewers {
    counts: Arc<Mutex<Counts>>,
}

/// One admitted viewer; dropping it frees the place.
pub struct ViewerTicket {
    counts: Arc<Mutex<Counts>>,
    session: SessionId,
    user: String,
}

impl Drop for ViewerTicket {
    fn drop(&mut self) {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = c.per_session.get_mut(&self.session) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.per_session.remove(&self.session);
            }
        }
        if let Some(n) = c.per_user.get_mut(&self.user) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.per_user.remove(&self.user);
            }
        }
        metrics::gauge!(m::LIVE_VIEW_VIEWERS).decrement(1.0);
    }
}

impl Viewers {
    /// Takes a place for `user` on `session`, or the 429 of the cap that is full.
    pub fn admit(
        &self,
        session: &SessionId,
        user: &str,
        per_session: u32,
        per_user: u32,
    ) -> Result<ViewerTicket, ErrorReply> {
        let mut c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let on_session = c.per_session.get(session).copied().unwrap_or(0);
        if on_session >= per_session {
            return Err(ErrorReply::new(
                ErrorCode::RateLimited,
                format!(
                    "This session already has {per_session} live viewers, the limit; try again later."
                ),
            )
            .with_details(json!({"limit": per_session, "per": "session"}))
            .with_retry_after(VIEWERS_RETRY_AFTER));
        }
        let of_user = c.per_user.get(user).copied().unwrap_or(0);
        if of_user >= per_user {
            return Err(ErrorReply::new(
                ErrorCode::UserLimit,
                format!("You already have {per_user} live views open, the limit; close one first."),
            )
            .with_details(json!({"limit": per_user, "per": "user"})));
        }
        *c.per_session.entry(session.clone()).or_default() += 1;
        *c.per_user.entry(user.to_string()).or_default() += 1;
        metrics::gauge!(m::LIVE_VIEW_VIEWERS).increment(1.0);
        Ok(ViewerTicket {
            counts: self.counts.clone(),
            session: session.clone(),
            user: user.to_string(),
        })
    }

    /// Open views of a session on this replica.
    pub fn on_session(&self, session: &SessionId) -> u32 {
        let c = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        c.per_session.get(session).copied().unwrap_or(0)
    }
}

/// What a viewer may send.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Select {
    #[serde(rename = "type")]
    kind: String,
    target: String,
}

/// Why a viewer message closes the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// Not a select message (close 1008).
    Policy,
    /// Over [`MAX_CLIENT_MESSAGE`] (close 1009).
    TooLarge,
}

impl Violation {
    /// The close code.
    pub fn code(self) -> u16 {
        match self {
            Violation::Policy => 1008,
            Violation::TooLarge => 1009,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Violation::Policy => "FastSteer: the live view accepts only select messages",
            Violation::TooLarge => "FastSteer: live view messages are limited to 1024 bytes",
        }
    }

    fn cause(self) -> CloseCause {
        match self {
            Violation::Policy => CloseCause::PolicyViolation,
            Violation::TooLarge => CloseCause::MessageTooLarge,
        }
    }
}

/// Parses one viewer text message: `{"type": "select", "target": "<target id>"}` and nothing
/// else (no other keys, no duplicates, at most [`MAX_CLIENT_MESSAGE`] bytes).
pub fn parse_client_message(text: &str) -> Result<TargetId, Violation> {
    if text.len() > MAX_CLIENT_MESSAGE {
        return Err(Violation::TooLarge);
    }
    let s: Select = serde_json::from_str(text).map_err(|_| Violation::Policy)?;
    if s.kind != "select" {
        return Err(Violation::Policy);
    }
    TargetId::parse(&s.target).map_err(|_| Violation::Policy)
}

/// The `targets` message; non-owners see URLs reduced to their origin.
pub fn targets_message(items: &[TargetInfo], owner: bool) -> Value {
    let items: Vec<Value> = items
        .iter()
        .map(|t| {
            json!({
                "id": t.id.as_str(),
                "url": if owner { t.url.clone() } else { origin_only(&t.url) },
                "title": t.title,
                "type": t.kind,
            })
        })
        .collect();
    json!({"type": "targets", "items": items})
}

fn frame_message(f: &Frame) -> Value {
    let at: chrono::DateTime<Utc> = f.at.into();
    json!({
        "type": "frame",
        "target": f.target.as_str(),
        "width": f.width,
        "height": f.height,
        "at": at.to_rfc3339_opts(SecondsFormat::Millis, true),
    })
}

fn refuse(route: &str, r: ErrorReply) -> Response {
    tracing::info!(route = %route, code = r.code.as_str(), "live view refused");
    refusal::json(&r)
}

/// Where the live view of a record connects, or the error message the viewer gets.
pub fn devtools_addr(s: &AppState, rec: &SessionRecord) -> Result<SocketAddr, ErrorReply> {
    let unavailable = || ErrorReply::new(ErrorCode::BadRequest, NOT_AVAILABLE);
    match rec.state {
        SessionState::Ready => {}
        SessionState::Queued | SessionState::Starting => {
            return Err(ErrorReply::new(
                ErrorCode::SessionNotReady,
                "The session is not ready yet; the live view starts once it is.",
            ));
        }
        SessionState::Ending | SessionState::Ended => {
            return Err(ErrorReply::session_ended(rec.end_reason));
        }
    }
    if rec.spec.browser != BrowserName::Chromium {
        return Err(unavailable());
    }
    if rec.spec.kind == SessionKind::Playwright && !s.cfg.playwright.live_view {
        return Err(unavailable());
    }
    let up = rec.upstream().ok_or_else(unavailable)?;
    match (rec.spec.kind, up.cdp_addr) {
        (_, Some(a)) => Ok(a),
        (SessionKind::Cdp, None) => Ok(up.addr),
        (SessionKind::Playwright, None) => Err(unavailable()),
    }
}

fn origin_refused(s: &AppState, route: &str, remote: IpAddr) -> Response {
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
    refuse(route, crate::guard::foreign_origin())
}

/// The close code of a refusal that happens after the upgrade (a browser cannot read the HTTP
/// status of a refused handshake): 4403 not allowed to watch, 4404 no such session visible,
/// 4429 a viewer cap, 4409 no live view for this session.
pub fn close_code(r: &ErrorReply) -> u16 {
    match r.code {
        ErrorCode::NotFound => 4404,
        ErrorCode::RateLimited | ErrorCode::UserLimit => 4429,
        ErrorCode::BadRequest | ErrorCode::SessionNotReady => 4409,
        _ => 4403,
    }
}

fn close_reason_of(r: &ErrorReply) -> &'static str {
    match r.code {
        ErrorCode::NotFound => "not_found",
        ErrorCode::RateLimited | ErrorCode::UserLimit => "viewer_limit",
        ErrorCode::BadRequest => NOT_AVAILABLE,
        ErrorCode::SessionNotReady => "session_not_ready",
        _ => "forbidden",
    }
}

/// Answers a refusal: over the WebSocket when the request can be upgraded (an `error` message,
/// then the close code of [`close_code`]), as JSON otherwise.
fn refuse_ws(route: &str, upgrade: Option<WebSocketUpgrade>, r: ErrorReply) -> Response {
    let Some(u) = upgrade else {
        return refuse(route, r);
    };
    tracing::info!(route = %route, code = r.code.as_str(), "live view refused after the upgrade");
    u.max_message_size(READ_LIMIT)
        .max_frame_size(READ_LIMIT)
        .on_upgrade(move |mut ws| async move {
            let mut sent = 0;
            fail(&mut ws, &r, close_code(&r), &mut sent).await;
        })
        .into_response()
}

/// `GET /api/v1/sessions/{id}/screencast`.
///
/// Refused before the upgrade (HTTP): a foreign `Origin` (403), a cookie without `Origin` (403),
/// no valid credentials (401), too many failed session-token checks (429), shutting down (503);
/// the `Host` allow-list (421) runs before routing. Refused after the upgrade with an `error`
/// message and a close code, so the UI can show why: not allowed to watch (4403), no such
/// session visible (4404), a viewer cap (4429, reason `viewer_limit`), no live view for the
/// session (4409). A request that is not a WebSocket upgrade gets these as JSON (403, 404, 429,
/// 400).
pub async fn screencast(
    State(s): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let (mut parts, _) = req.into_parts();
    let route = crate::redact::template(parts.uri.path());
    let remote = session_auth::remote(&parts);
    if !crate::guard::ws_origin_allowed(&parts.headers, &s.ws_origins) {
        return origin_refused(&s, &route, remote);
    }
    let h = &parts.headers;
    if !h.contains_key(header::AUTHORIZATION)
        && h.contains_key(header::COOKIE)
        && !h.contains_key(header::ORIGIN)
    {
        return refuse(
            &route,
            ErrorReply::new(
                ErrorCode::Forbidden,
                "A live view opened with a sign-in cookie must come from a browser page (Origin header).",
            ),
        );
    }
    if s.draining() {
        return refuse(
            &route,
            ErrorReply::new(
                ErrorCode::Unavailable,
                "This FastSteer replica is shutting down; open the live view again.",
            )
            .with_retry_after(1),
        );
    }
    let access = session_auth::authorize(
        &s,
        &parts,
        &id,
        SessionAction::Watch,
        Family::Api,
        &route,
        remote,
    )
    .await;
    let upgrade = WebSocketUpgrade::from_request_parts(&mut parts, &())
        .await
        .ok();
    let access = match access {
        Ok(a) => a,
        Err(r) if matches!(r.code, ErrorCode::NotFound | ErrorCode::Forbidden) => {
            return refuse_ws(&route, upgrade, r);
        }
        Err(r) => return refuse(&route, r),
    };
    let Some(p) = access.principal.clone() else {
        return refuse_ws(
            &route,
            upgrade,
            ErrorReply::new(ErrorCode::Forbidden, "You may not watch this session."),
        );
    };
    let rec = access.record.clone();
    let owner = session_auth::is_owner(&s, &p, &rec);
    let user = session_auth::owner_of(&p)
        .subject
        .unwrap_or_else(|| p.name.clone());
    let lv = &s.cfg.live_view;
    let ticket = match s.viewers.admit(
        &rec.spec.id,
        &user,
        limits::VIEWERS_PER_SESSION.clamp(lv.max_viewers_per_session.into()) as u32,
        limits::VIEWERS_PER_USER.clamp(lv.max_viewers_per_user.into()) as u32,
    ) {
        Ok(t) => t,
        Err(r) => return refuse_ws(&route, upgrade, r),
    };
    let Some(upgrade) = upgrade else {
        return refuse(
            &route,
            ErrorReply::new(
                ErrorCode::BadRequest,
                "This endpoint accepts only WebSocket connections (the FastSteer live view).",
            ),
        );
    };
    let conn = ConnInfo {
        session: rec.spec.id.clone(),
        team: rec.spec.team.clone(),
        principal: p.name.clone(),
        auth: AttachAuth::Owner,
        kind: ConnKind::LiveView,
        remote,
    };
    tracing::info!(route = %route, session_id = %rec.spec.id, "live view opening");
    let st = s.clone();
    upgrade
        .max_message_size(READ_LIMIT)
        .max_frame_size(READ_LIMIT)
        .on_upgrade(move |ws| async move {
            let _ticket = ticket;
            run(st, ws, rec, conn, owner).await;
        })
        .into_response()
}

async fn send(ws: &mut WebSocket, m: Message, sent: &mut u64) -> bool {
    let n = match &m {
        Message::Text(t) => t.len(),
        Message::Binary(b) => b.len(),
        _ => 0,
    } as u64;
    match tokio::time::timeout(WRITE_TIMEOUT, ws.send(m)).await {
        Ok(Ok(())) => {
            *sent += n;
            true
        }
        _ => false,
    }
}

async fn close(ws: &mut WebSocket, code: u16, reason: &str) {
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    let _ =
        tokio::time::timeout(Duration::from_secs(2), ws.send(Message::Close(Some(frame)))).await;
}

async fn fail(ws: &mut WebSocket, r: &ErrorReply, code: u16, sent: &mut u64) {
    let m = json!({"type": "error", "code": r.code.as_str(), "message": r.message});
    send(ws, Message::Text(m.to_string().into()), sent).await;
    let reason = if code < 4000 {
        r.code.as_str()
    } else {
        close_reason_of(r)
    };
    close(ws, code, reason).await;
}

fn end_reason(s: &AppState, id: &SessionId) -> String {
    s.backend
        .get(id)
        .or_else(|| session_auth::find_ended(s, id))
        .and_then(|r| r.end_reason)
        .map(|r| r.as_str().to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// A token bucket for viewer messages.
struct Rate {
    tokens: f64,
    at: Instant,
}

impl Rate {
    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens
            + now.duration_since(self.at).as_secs_f64() * MESSAGES_PER_SECOND)
            .min(MESSAGES_BURST);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

async fn run(s: AppState, mut ws: WebSocket, rec: Arc<SessionRecord>, conn: ConnInfo, owner: bool) {
    let mut sent = 0u64;
    let addr = match devtools_addr(&s, &rec) {
        Ok(a) => a,
        Err(r) if r.code == ErrorCode::SessionEnded => {
            let m = json!({"type": "ended", "reason": end_reason(&s, &rec.spec.id)});
            send(&mut ws, Message::Text(m.to_string().into()), &mut sent).await;
            close(&mut ws, 1000, "session ended").await;
            return;
        }
        Err(r) => {
            fail(&mut ws, &r, close_code(&r), &mut sent).await;
            return;
        }
    };
    let ended = s.hooks.watch_session(&rec.spec.id);
    let opts = LiveViewOptions::from(&s.cfg.live_view);
    let started = tokio::select! {
        r = s.live_view.start(addr, opts) => r,
        _ = ended.cancelled() => Err("the session ended".into()),
    };
    let (mut sc, ctl) = match started {
        Ok(x) => x,
        Err(e) => {
            tracing::info!(session_id = %rec.spec.id, error = %e, "live view: the browser connection failed");
            if ended.is_cancelled() {
                let m = json!({"type": "ended", "reason": end_reason(&s, &rec.spec.id)});
                send(&mut ws, Message::Text(m.to_string().into()), &mut sent).await;
                close(&mut ws, 1000, "session ended").await;
            } else {
                let r = ErrorReply::new(
                    ErrorCode::UpstreamUnavailable,
                    "The live view could not connect to the browser.",
                );
                fail(&mut ws, &r, 1011, &mut sent).await;
            }
            return;
        }
    };
    s.hooks.on_open(&conn);
    let opened = Instant::now();
    let mut rate = Rate {
        tokens: MESSAGES_BURST,
        at: Instant::now(),
    };
    let initial = targets_message(&sc.targets.borrow_and_update(), owner);
    let mut cause = CloseCause::ClientClosed;
    if send(
        &mut ws,
        Message::Text(initial.to_string().into()),
        &mut sent,
    )
    .await
    {
        cause = loop {
            tokio::select! {
                biased;
                _ = ended.cancelled() => {
                    let m = json!({"type": "ended", "reason": end_reason(&s, &rec.spec.id)});
                    send(&mut ws, Message::Text(m.to_string().into()), &mut sent).await;
                    close(&mut ws, 1000, "session ended").await;
                    break CloseCause::SessionEnded;
                }
                _ = s.drain.cancelled() => {
                    close(&mut ws, 1001, "FastSteer: this replica is shutting down").await;
                    break CloseCause::Shutdown;
                }
                m = ws.recv() => match m {
                    Some(Ok(Message::Text(t))) => match parse_client_message(t.as_str()) {
                        Ok(target) if rate.take() => ctl.select(target).await,
                        Ok(_) => {
                            close(&mut ws, Violation::Policy.code(), "FastSteer: too many live view messages").await;
                            break CloseCause::PolicyViolation;
                        }
                        Err(v) => {
                            close(&mut ws, v.code(), v.reason()).await;
                            break v.cause();
                        }
                    },
                    Some(Ok(Message::Binary(b))) => {
                        let v = if b.len() > MAX_CLIENT_MESSAGE { Violation::TooLarge } else { Violation::Policy };
                        close(&mut ws, v.code(), v.reason()).await;
                        break v.cause();
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break CloseCause::ClientClosed,
                    Some(Err(_)) => {
                        close(&mut ws, Violation::TooLarge.code(), Violation::TooLarge.reason()).await;
                        break CloseCause::MessageTooLarge;
                    }
                },
                changed = sc.targets.changed() => {
                    if changed.is_err() {
                        continue;
                    }
                    let m = targets_message(&sc.targets.borrow_and_update(), owner);
                    if !send(&mut ws, Message::Text(m.to_string().into()), &mut sent).await {
                        break CloseCause::ClientClosed;
                    }
                }
                f = sc.frames.recv() => match f {
                    Some(f) => {
                        let head = frame_message(&f);
                        if !send(&mut ws, Message::Text(head.to_string().into()), &mut sent).await
                            || !send(&mut ws, Message::Binary(f.jpeg), &mut sent).await
                        {
                            break CloseCause::ClientClosed;
                        }
                    }
                    None => {
                        let gone = s.backend.get(&rec.spec.id).is_none_or(|r| r.state.is_terminal() || r.state == SessionState::Ending);
                        if gone || ended.is_cancelled() {
                            let m = json!({"type": "ended", "reason": end_reason(&s, &rec.spec.id)});
                            send(&mut ws, Message::Text(m.to_string().into()), &mut sent).await;
                            close(&mut ws, 1000, "session ended").await;
                            break CloseCause::SessionEnded;
                        }
                        let r = ErrorReply::new(ErrorCode::UpstreamUnavailable, "The browser closed the live view connection.");
                        fail(&mut ws, &r, 1011, &mut sent).await;
                        break CloseCause::UpstreamClosed;
                    }
                },
            }
        };
    }
    ctl.stop().await;
    let stats = ConnStats {
        bytes_to_browser: 0,
        bytes_to_client: sent,
        duration: opened.elapsed(),
    };
    tracing::info!(session_id = %rec.spec.id, cause = cause.as_str(), "live view closed");
    s.hooks.on_close(&conn, stats, cause);
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "ABCDEF0123456789ABCDEF0123456789";

    #[test]
    fn only_select_messages_pass() {
        let ok = format!(r#"{{"type":"select","target":"{T}"}}"#);
        assert_eq!(parse_client_message(&ok).unwrap().as_str(), T);
        for bad in [
            r#"{"id":1,"method":"Runtime.evaluate","params":{"expression":"1"}}"#.to_string(),
            format!(r#"{{"type":"select","target":"{T}","extra":1}}"#),
            format!(r#"{{"type":"select","target":"{T}","target":"{T}"}}"#),
            format!(r#"{{"type":"navigate","target":"{T}"}}"#),
            r#"{"type":"select","target":"../../x"}"#.to_string(),
            r#"{"type":"select"}"#.to_string(),
            "select".to_string(),
            String::new(),
        ] {
            assert_eq!(parse_client_message(&bad), Err(Violation::Policy), "{bad}");
        }
        let big = format!(
            r#"{{"type":"select","target":"{T}","pad":"{}"}}"#,
            "x".repeat(1100)
        );
        assert_eq!(parse_client_message(&big), Err(Violation::TooLarge));
        assert_eq!(Violation::Policy.code(), 1008);
        assert_eq!(Violation::TooLarge.code(), 1009);
    }

    #[test]
    fn target_urls_are_origins_unless_owner() {
        let t = TargetInfo {
            id: TargetId::parse(T).unwrap(),
            url: "https://example.com/account/42?token=x".into(),
            title: "Account".into(),
            kind: "page".into(),
        };
        let v = targets_message(std::slice::from_ref(&t), false);
        assert_eq!(v["type"], "targets");
        assert_eq!(v["items"][0]["url"], "https://example.com");
        assert_eq!(v["items"][0]["type"], "page");
        let v = targets_message(&[t], true);
        assert_eq!(
            v["items"][0]["url"],
            "https://example.com/account/42?token=x"
        );
    }

    #[test]
    fn viewer_caps() {
        let v = Viewers::default();
        let a = SessionId::generate();
        let b = SessionId::generate();
        let t1 = v.admit(&a, "user:alice", 2, 3).unwrap();
        let _t2 = v.admit(&a, "user:bob", 2, 3).unwrap();
        let e = v.admit(&a, "user:carol", 2, 3).err().unwrap();
        assert_eq!((e.status(), e.code), (429, ErrorCode::RateLimited));
        assert!(e.retry_after_seconds.is_some());
        let _t3 = v.admit(&b, "user:alice", 2, 3).unwrap();
        let _t4 = v.admit(&b, "user:alice", 5, 3).unwrap();
        let e = v.admit(&b, "user:alice", 5, 3).err().unwrap();
        assert_eq!((e.status(), e.code), (429, ErrorCode::UserLimit));
        drop(t1);
        assert_eq!(v.on_session(&a), 1);
        assert!(v.admit(&a, "user:carol", 2, 3).is_ok());
    }
}
