//! The live-view socket `GET /api/v1/sessions/{id}/screencast` (`30-interfaces.md` §4.4,
//! FS-R36, FS-R37).
//!
//! Before the upgrade, as JSON refusals: a foreign `Origin` (403; a sign-in cookie also needs an
//! `Origin`), no valid credentials (401), shutting down (503). The `Host` allow-list runs before
//! routing (421). The rest is answered after the upgrade, because a browser cannot read the
//! status of a refused handshake: the §3.2 "watch" decision (owner or `sessions:watch` in the
//! team; session tokens: close 4403; sessions the caller may not see: 4404) and the viewer caps
//! (`liveView.maxViewersPerSession`, `liveView.maxViewersPerUser`: 4429, reason `viewer_limit`).
//! The caps are counted by each replica on its own: with R replicas a session can have R times
//! as many viewers.
//!
//! After the upgrade the viewer joins a screencast of the session's browser: the broker's own
//! read-only CDP connection ([`faststeer_proxy::screencast`]). Viewers of the same page of a
//! session on this replica share one screencast ([`Screencasts`]): it starts with the first
//! viewer, a joining viewer gets its newest frame at once, each viewer gets the newest frames (at
//! most 2 waiting, older ones dropped, so a slow viewer never slows the others), and it stops
//! when the last viewer leaves. A viewer starts on
//! the page the connection picks (the first one) and moves to the screencast of the page it
//! selects; when that page closes it moves back. The broker relays, as text frames:
//! `{"type": "targets", "items": [{"id", "url", "title", "type"}]}` (for viewers other than
//! the owner `url` is the origin and `title` is empty),
//! `{"type": "frame", "target", "width", "height", "at"}` followed by one binary frame with the
//! JPEG, `{"type": "ended", "reason"}` when the session ends, and
//! `{"type": "error", "code", "message"}` before closing when the live view cannot run (4409
//! with reason `live view not available for this session` when the session has no DevTools
//! port, 4409 `session_not_ready`, 1011 when the browser is unreachable). Viewers may send only
//! `{"type": "select", "target": "<id>"}` of at most 1 KiB; anything else closes the socket with
//! 1008 (1009 when oversized) and nothing of it reaches the browser.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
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
use faststeer_core::ids::{SessionId, TargetId, TeamName};
use faststeer_core::limits;
use faststeer_core::metrics as m;
use faststeer_core::model::{BrowserName, SessionKind, SessionRecord, SessionState};
pub use faststeer_proxy::screencast::{
    Frame, LiveViewOptions, Screencast, ScreencastControl, TargetInfo,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use crate::audit::Actor;
use crate::cdp_proxy::{BudgetKey, MessageBudget};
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
    /// Connects to the DevTools address of a session and starts the screencast; its messages
    /// count against the budget for `key`.
    async fn start(
        &self,
        key: BudgetKey,
        addr: SocketAddr,
        opts: LiveViewOptions,
    ) -> Result<(Screencast, ScreencastControl), String>;
}

/// The real screencast client.
#[derive(Clone, Debug, Default)]
pub struct RealLiveView {
    /// Memory for messages, shared with the CDP proxy.
    pub budget: MessageBudget,
}

#[async_trait]
impl LiveViewConnector for RealLiveView {
    async fn start(
        &self,
        key: BudgetKey,
        addr: SocketAddr,
        opts: LiveViewOptions,
    ) -> Result<(Screencast, ScreencastControl), String> {
        faststeer_proxy::screencast::start(addr, opts, &self.budget, key)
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
/// `liveView.maxViewersPerUser`), and the screencasts they share.
#[derive(Default)]
pub struct Viewers {
    counts: Arc<Mutex<Counts>>,
    screencasts: Arc<Screencasts>,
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

    /// Screencasts of a session running on this replica (one per page that viewers watch).
    pub fn screencasts_of(&self, session: &SessionId) -> usize {
        lock(&self.screencasts.map)
            .keys()
            .filter(|(s, _)| s == session)
            .count()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A shared screencast: the session and the page its viewers chose (`None`: the page the browser
/// connection picks).
type StreamKey = (SessionId, Option<TargetId>);

#[derive(Clone, Debug, PartialEq, Eq)]
enum StreamState {
    Starting,
    Running,
    Failed(String),
    Ended,
}

/// The newest frames for one viewer: at most [`limits::LIVE_VIEW_BUFFER`], older ones dropped.
#[derive(Default)]
struct FrameSlot {
    frames: Mutex<VecDeque<Frame>>,
    ready: Notify,
}

impl FrameSlot {
    fn push(&self, f: Frame) {
        {
            let mut q = lock(&self.frames);
            while q.len() >= limits::LIVE_VIEW_BUFFER.default as usize {
                q.pop_front();
            }
            q.push_back(f);
        }
        self.ready.notify_one();
    }

    async fn next(&self) -> Frame {
        loop {
            if let Some(f) = lock(&self.frames).pop_front() {
                return f;
            }
            self.ready.notified().await;
        }
    }
}

/// One screencast and its viewers.
struct Shared {
    state: watch::Sender<StreamState>,
    targets: watch::Sender<Vec<TargetInfo>>,
    /// The chosen page was in the target list once (always true without a chosen page).
    seen: AtomicBool,
    viewers: Mutex<Vec<(u64, Arc<FrameSlot>)>>,
    /// The newest frame, for viewers that join (a page that does not repaint sends no frame).
    last: Mutex<Option<Frame>>,
    stop: CancellationToken,
}

/// The screencasts of this replica, one per (session, page), shared by the viewers of that page.
#[derive(Default)]
pub struct Screencasts {
    map: Mutex<HashMap<StreamKey, Arc<Shared>>>,
    next: AtomicU64,
}

/// One viewer's place in a shared screencast; dropping it leaves (the last viewer stops it).
struct Subscription {
    streams: Arc<Screencasts>,
    key: StreamKey,
    shared: Arc<Shared>,
    id: u64,
    slot: Arc<FrameSlot>,
    state: watch::Receiver<StreamState>,
    targets: watch::Receiver<Vec<TargetInfo>>,
}

impl Subscription {
    /// Waits until the screencast runs; the reason when it could not start or already ended.
    async fn ready(&mut self) -> Result<(), String> {
        let st = self
            .state
            .wait_for(|s| *s != StreamState::Starting)
            .await
            .map(|s| s.clone())
            .unwrap_or(StreamState::Ended);
        match st {
            StreamState::Running => Ok(()),
            StreamState::Failed(e) => Err(e),
            StreamState::Starting | StreamState::Ended => {
                Err("the browser connection closed".into())
            }
        }
    }

    fn seen(&self) -> bool {
        self.shared.seen.load(Ordering::Acquire)
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut map = lock(&self.streams.map);
        let mut viewers = lock(&self.shared.viewers);
        viewers.retain(|(i, _)| *i != self.id);
        if viewers.is_empty() {
            self.shared.stop.cancel();
            if map
                .get(&self.key)
                .is_some_and(|s| Arc::ptr_eq(s, &self.shared))
            {
                map.remove(&self.key);
            }
        }
    }
}

impl Screencasts {
    /// Joins the screencast of `key`, starting it when none runs.
    fn subscribe(
        self: &Arc<Self>,
        key: StreamKey,
        team: &TeamName,
        connector: Arc<dyn LiveViewConnector>,
        addr: SocketAddr,
        opts: LiveViewOptions,
    ) -> Subscription {
        let slot = Arc::new(FrameSlot::default());
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut map = lock(&self.map);
        let shared = match map.get(&key) {
            Some(sh)
                if matches!(
                    *sh.state.borrow(),
                    StreamState::Starting | StreamState::Running
                ) =>
            {
                sh.clone()
            }
            _ => {
                let sh = Arc::new(Shared {
                    state: watch::Sender::new(StreamState::Starting),
                    targets: watch::Sender::new(Vec::new()),
                    seen: AtomicBool::new(key.1.is_none()),
                    viewers: Mutex::new(Vec::new()),
                    last: Mutex::new(None),
                    stop: CancellationToken::new(),
                });
                map.insert(key.clone(), sh.clone());
                tokio::spawn(pump(
                    self.clone(),
                    key.clone(),
                    BudgetKey {
                        session: key.0.clone(),
                        team: team.clone(),
                    },
                    sh.clone(),
                    connector,
                    addr,
                    opts,
                ));
                sh
            }
        };
        {
            let mut viewers = lock(&shared.viewers);
            if let Some(f) = lock(&shared.last).clone() {
                slot.push(f);
            }
            viewers.push((id, slot.clone()));
        }
        drop(map);
        Subscription {
            streams: self.clone(),
            key,
            state: shared.state.subscribe(),
            targets: shared.targets.subscribe(),
            shared,
            id,
            slot,
        }
    }

    fn forget(&self, key: &StreamKey, sh: &Arc<Shared>) {
        let mut map = lock(&self.map);
        if map.get(key).is_some_and(|s| Arc::ptr_eq(s, sh)) {
            map.remove(key);
        }
    }
}

/// Runs one shared screencast: connects, selects the chosen page once the browser lists it,
/// republishes the target list and hands every frame of that page to each viewer's slot.
async fn pump(
    streams: Arc<Screencasts>,
    key: StreamKey,
    budget: BudgetKey,
    sh: Arc<Shared>,
    connector: Arc<dyn LiveViewConnector>,
    addr: SocketAddr,
    opts: LiveViewOptions,
) {
    let started = tokio::select! {
        r = connector.start(budget, addr, opts) => r,
        _ = sh.stop.cancelled() => Err("stopped".into()),
    };
    let (mut sc, ctl) = match started {
        Ok(x) => x,
        Err(e) => {
            sh.state.send_replace(StreamState::Failed(e));
            streams.forget(&key, &sh);
            return;
        }
    };
    let chosen = key.1.clone();
    let mut selected = chosen.is_none();
    let mut targets_open = true;
    let mut list = sc.targets.borrow_and_update().clone();
    loop {
        if !selected
            && let Some(t) = &chosen
            && list.iter().any(|x| x.id == *t)
        {
            ctl.select(t.clone()).await;
            selected = true;
            sh.seen.store(true, Ordering::Release);
        }
        sh.targets.send_replace(list.clone());
        if *sh.state.borrow() == StreamState::Starting {
            sh.state.send_replace(StreamState::Running);
        }
        let more = loop {
            tokio::select! {
                biased;
                _ = sh.stop.cancelled() => break false,
                changed = sc.targets.changed(), if targets_open => match changed {
                    Ok(()) => {
                        list = sc.targets.borrow_and_update().clone();
                        break true;
                    }
                    Err(_) => targets_open = false,
                },
                f = sc.frames.recv() => match f {
                    Some(f) => {
                        if chosen.as_ref().is_none_or(|t| *t == f.target) {
                            let viewers = lock(&sh.viewers);
                            *lock(&sh.last) = Some(f.clone());
                            for (_, slot) in viewers.iter() {
                                slot.push(f.clone());
                            }
                        }
                    }
                    None => break false,
                },
            }
        };
        if !more {
            break;
        }
    }
    ctl.stop().await;
    sh.state.send_replace(StreamState::Ended);
    streams.forget(&key, &sh);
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

/// The `targets` message; non-owners see URLs reduced to their origin and empty titles (a
/// title often carries what the path carries: subjects, record and user names).
pub fn targets_message(items: &[TargetInfo], owner: bool) -> Value {
    let items: Vec<Value> = items
        .iter()
        .map(|t| {
            json!({
                "id": t.id.as_str(),
                "url": if owner { t.url.clone() } else { origin_only(&t.url) },
                "title": if owner { t.title.as_str() } else { "" },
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

/// Sends the `ended` message and closes with 1000.
async fn send_ended(s: &AppState, ws: &mut WebSocket, id: &SessionId, sent: &mut u64) {
    let m = json!({"type": "ended", "reason": end_reason(s, id)});
    send(ws, Message::Text(m.to_string().into()), sent).await;
    close(ws, 1000, "session ended").await;
}

/// The viewer's side of a screencast that stopped: `ended` when the session is over, an error
/// (1011) otherwise.
async fn on_stream_gone(
    s: &AppState,
    ws: &mut WebSocket,
    rec: &SessionRecord,
    ended: &CancellationToken,
    sent: &mut u64,
) -> CloseCause {
    let gone = s
        .backend
        .get(&rec.spec.id)
        .is_none_or(|r| r.state.is_terminal() || r.state == SessionState::Ending);
    if gone || ended.is_cancelled() {
        send_ended(s, ws, &rec.spec.id, sent).await;
        return CloseCause::SessionEnded;
    }
    let r = ErrorReply::new(
        ErrorCode::UpstreamUnavailable,
        "The browser closed the live view connection.",
    );
    fail(ws, &r, 1011, sent).await;
    CloseCause::UpstreamClosed
}

async fn run(s: AppState, mut ws: WebSocket, rec: Arc<SessionRecord>, conn: ConnInfo, owner: bool) {
    let mut sent = 0u64;
    let addr = match devtools_addr(&s, &rec) {
        Ok(a) => a,
        Err(r) if r.code == ErrorCode::SessionEnded => {
            send_ended(&s, &mut ws, &rec.spec.id, &mut sent).await;
            return;
        }
        Err(r) => {
            fail(&mut ws, &r, close_code(&r), &mut sent).await;
            return;
        }
    };
    let ended = s.hooks.watch_session(&rec.spec.id);
    let opts = LiveViewOptions::from(&s.cfg.live_view);
    let streams = s.viewers.screencasts.clone();
    let join = |page: Option<TargetId>| {
        streams.subscribe(
            (rec.spec.id.clone(), page),
            &rec.spec.team,
            s.live_view.clone(),
            addr,
            opts,
        )
    };
    let mut sub = join(None);
    let started = tokio::select! {
        r = sub.ready() => r,
        _ = ended.cancelled() => Err("the session ended".into()),
    };
    if let Err(e) = started {
        tracing::info!(session_id = %rec.spec.id, error = %e, "live view: the browser connection failed");
        drop(sub);
        if ended.is_cancelled() {
            send_ended(&s, &mut ws, &rec.spec.id, &mut sent).await;
        } else {
            let r = ErrorReply::new(
                ErrorCode::UpstreamUnavailable,
                "The live view could not connect to the browser.",
            );
            fail(&mut ws, &r, 1011, &mut sent).await;
        }
        return;
    }
    s.hooks.on_open(&conn);
    let opened = Instant::now();
    let mut rate = Rate {
        tokens: MESSAGES_BURST,
        at: Instant::now(),
    };
    // The page this viewer chose (`None`: the one the connection picks).
    let mut page: Option<TargetId> = None;
    let initial = targets_message(&sub.targets.borrow_and_update(), owner);
    let mut last_targets = initial.clone();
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
                    send_ended(&s, &mut ws, &rec.spec.id, &mut sent).await;
                    break CloseCause::SessionEnded;
                }
                _ = s.drain.cancelled() => {
                    close(&mut ws, 1001, "FastSteer: this replica is shutting down").await;
                    break CloseCause::Shutdown;
                }
                m = ws.recv() => match m {
                    Some(Ok(Message::Text(t))) => match parse_client_message(t.as_str()) {
                        Ok(target) if rate.take() => {
                            let known = sub.targets.borrow().iter().any(|x| x.id == target);
                            if known && page.as_ref() != Some(&target) {
                                page = Some(target.clone());
                                sub = join(Some(target));
                                sub.targets.mark_changed();
                            }
                        }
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
                changed = sub.state.changed() => {
                    let st = sub.state.borrow_and_update().clone();
                    if changed.is_err() || matches!(st, StreamState::Failed(_) | StreamState::Ended) {
                        break on_stream_gone(&s, &mut ws, &rec, &ended, &mut sent).await;
                    }
                }
                _ = sub.targets.changed() => {
                    let list = sub.targets.borrow_and_update().clone();
                    if !sub.seen() {
                        // A page's own screencast lists targets once the page is attached.
                        continue;
                    }
                    if let Some(p) = &page
                        && !list.iter().any(|x| x.id == *p)
                    {
                        // The chosen page closed: back to the page the connection picks.
                        page = None;
                        sub = join(None);
                        sub.targets.mark_changed();
                        continue;
                    }
                    let m = targets_message(&list, owner);
                    if m != last_targets {
                        last_targets = m.clone();
                        if !send(&mut ws, Message::Text(m.to_string().into()), &mut sent).await {
                            break CloseCause::ClientClosed;
                        }
                    }
                }
                f = sub.slot.next() => {
                    let head = frame_message(&f);
                    if !send(&mut ws, Message::Text(head.to_string().into()), &mut sent).await
                        || !send(&mut ws, Message::Binary(f.jpeg), &mut sent).await
                    {
                        break CloseCause::ClientClosed;
                    }
                }
            }
        };
    }
    drop(sub);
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
        assert_eq!(v["items"][0]["title"], "");
        assert_eq!(v["items"][0]["type"], "page");
        let v = targets_message(&[t], true);
        assert_eq!(v["items"][0]["title"], "Account");
        assert_eq!(
            v["items"][0]["url"],
            "https://example.com/account/42?token=x"
        );
    }

    /// Each viewer of a shared screencast keeps only the newest frames, so a slow viewer neither
    /// grows memory nor holds back the others.
    #[tokio::test]
    async fn a_viewer_slot_keeps_the_newest_frames() {
        let slot = FrameSlot::default();
        for n in 0..5u32 {
            slot.push(Frame {
                target: TargetId::parse(T).unwrap(),
                width: n,
                height: 1,
                at: std::time::SystemTime::now(),
                jpeg: bytes::Bytes::from_static(b"x"),
            });
        }
        assert_eq!(slot.next().await.width, 3);
        assert_eq!(slot.next().await.width, 4);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), slot.next())
                .await
                .is_err()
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
