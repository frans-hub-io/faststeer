//! [`ServerHooks`]: what the proxies report (open, close, blocked commands, navigations) turned
//! into metrics, audit records, attach and detach calls, and the end of implicit sessions.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Instant;

use faststeer_core::audit::{AuditRecord, NavigationVia};
use faststeer_core::backend::SessionBackend;
use faststeer_core::config::NavigationAudit;
use faststeer_core::hooks::{CloseCause, ConnInfo, ConnKind, ConnStats, ProxyHooks};
use faststeer_core::ids::{SessionId, TeamName};
use faststeer_core::metrics::{self as m, direction};
use faststeer_core::model::{EndReason, Owner, SessionEvent, SessionKind, SessionState};
use franshub_auth::Platform;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::audit::{self, Actor};
use crate::events::SessionEvents;

/// What the server keeps about a session it holds a connection for.
#[derive(Debug)]
pub struct SessionMeta {
    /// Owner, for audit records.
    pub actor: Actor,
    /// Team.
    pub team: TeamName,
    /// Kind.
    pub kind: SessionKind,
    /// Lives as long as one connection.
    pub implicit: bool,
    /// When the session was created (for the duration metric).
    pub created: Instant,
    /// Cancelled to close the session's proxied connections.
    pub cancel: CancellationToken,
    /// Set when the broker closes the connection on purpose (max TTL, shutdown).
    pub end_reason: Option<EndReason>,
    /// The proxy reported the connection open.
    pub opened: bool,
}

/// One session end the server performs.
#[derive(Clone, Debug)]
pub struct SessionEnd {
    /// Session.
    pub id: SessionId,
    /// Team.
    pub team: TeamName,
    /// Kind.
    pub kind: SessionKind,
    /// Who the `session.end` record is attributed to.
    pub actor: Actor,
    /// When the session was created.
    pub created: Instant,
    /// Reason.
    pub reason: EndReason,
    /// Who ended it, when a person did.
    pub by: Option<Owner>,
    /// Why, when the cluster said (start failures).
    pub message: Option<String>,
    /// The backend has already ended it; only metrics and audit remain.
    pub already_ended: bool,
}

/// Result of [`ServerHooks::release`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// Removed; the caller ends the session, with this reason when the broker asked for the
    /// end (shutdown).
    Released(Option<EndReason>),
    /// A connection is open; its close ends the session.
    Opened,
    /// Not registered (already closed and ended).
    Missing,
}

/// One connection to an explicit session that this replica proxies ([`ServerHooks::track`]).
#[derive(Debug)]
struct Tracked {
    id: u64,
    /// SHA-256 of the session token that authorised it; `None` for principal auth.
    token_sha256: Option<String>,
    /// A control connection (counts against `cdp.maxControlConnections`).
    control: bool,
    /// Closes this connection only.
    cancel: CancellationToken,
}

/// Why [`ServerHooks::track`] refused a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackRefused {
    /// The session already has this many control connections.
    TooManyAttachments(u32),
}

/// The server's [`ProxyHooks`].
pub struct ServerHooks {
    backend: Arc<dyn SessionBackend>,
    platform: Arc<Platform>,
    replica: String,
    navigation_audit: NavigationAudit,
    sessions: Mutex<HashMap<SessionId, SessionMeta>>,
    watched: Mutex<HashMap<SessionId, CancellationToken>>,
    conns: Mutex<HashMap<SessionId, Vec<Tracked>>>,
    next_conn: AtomicU64,
    tasks: TaskTracker,
    open: AtomicUsize,
    events: Arc<SessionEvents>,
    me: Weak<ServerHooks>,
}

/// The hooks of one tracked connection: they delegate to [`ServerHooks`], and dropping them (the
/// proxy is done with the connection, or never upgraded it) forgets the connection.
pub struct ConnTicket {
    hooks: Arc<ServerHooks>,
    session: SessionId,
    id: u64,
    cancel: CancellationToken,
}

impl ConnTicket {
    /// The connection's `session_ended` signal: the session ends, or the token that authorised
    /// it is rotated.
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

impl Drop for ConnTicket {
    fn drop(&mut self) {
        self.hooks.forget(&self.session, self.id);
    }
}

impl ProxyHooks for ConnTicket {
    fn on_open(&self, c: &ConnInfo) {
        self.hooks.on_open(c);
    }
    fn on_close(&self, c: &ConnInfo, stats: ConnStats, cause: CloseCause) {
        self.hooks.on_close(c, stats, cause);
        self.hooks.forget(&self.session, self.id);
    }
    fn on_blocked(&self, c: &ConnInfo, method: &str, reason: &str) {
        self.hooks.on_blocked(c, method, reason);
    }
    fn on_navigation(&self, c: &ConnInfo, url: &url::Url, via: &'static str) {
        self.hooks.on_navigation(c, url, via);
    }
    fn on_upstream_rejected(&self, c: &ConnInfo, status: u16) {
        self.hooks.on_upstream_rejected(c, status);
    }
}

/// The end reason of an implicit session whose connection closed; `None` when the session has
/// already ended elsewhere.
pub fn close_reason(cause: CloseCause) -> Option<EndReason> {
    match cause {
        CloseCause::ClientClosed
        | CloseCause::UpstreamClosed
        | CloseCause::PolicyViolation
        | CloseCause::MessageTooLarge
        | CloseCause::Busy => Some(EndReason::ClientClosed),
        CloseCause::UpstreamError => Some(EndReason::Unknown),
        CloseCause::MaxTtl => Some(EndReason::MaxTtl),
        CloseCause::Shutdown => Some(EndReason::Shutdown),
        CloseCause::SessionEnded => None,
    }
}

fn navigation_via(via: &str) -> Option<NavigationVia> {
    NavigationVia::from_hook(via)
}

impl ServerHooks {
    /// Hooks over a backend; `replica` is this broker's pod name.
    pub fn new(
        backend: Arc<dyn SessionBackend>,
        platform: Arc<Platform>,
        replica: String,
        navigation_audit: NavigationAudit,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            backend,
            platform,
            replica,
            navigation_audit,
            sessions: Mutex::new(HashMap::new()),
            watched: Mutex::new(HashMap::new()),
            conns: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
            tasks: TaskTracker::new(),
            open: AtomicUsize::new(0),
            events: Arc::new(SessionEvents::default()),
            me: me.clone(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<SessionId, SessionMeta>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes over a Ready session whose connection is about to be proxied. `meta.cancel` is the
    /// proxy's `session_ended` signal.
    pub fn register(&self, id: SessionId, meta: SessionMeta) {
        self.lock().insert(id, meta);
    }

    /// Closes the connections of sessions that end elsewhere (API, reaper, pod failure) until
    /// `stop`; their end is already recorded, so no end call follows.
    pub fn follow_ends(
        &self,
        mut events: broadcast::Receiver<SessionEvent>,
        stop: CancellationToken,
    ) {
        let me = self.me.clone();
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    _ = stop.cancelled() => return,
                    ev = events.recv() => ev,
                };
                match ev {
                    Ok(SessionEvent::Ended(r)) => {
                        let Some(h) = me.upgrade() else { return };
                        h.session_gone(&r.spec.id, true);
                    }
                    Ok(SessionEvent::Upserted(r)) if r.state == SessionState::Ending => {
                        let Some(h) = me.upgrade() else { return };
                        h.session_gone(&r.spec.id, false);
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let Some(h) = me.upgrade() else { return };
                        h.sweep_watched();
                        h.sweep_rotated();
                    }
                    Ok(SessionEvent::Upserted(r)) => {
                        let Some(h) = me.upgrade() else { return };
                        if let Some(hash) = &r.token_sha256 {
                            h.token_rotated(&r.spec.id, hash);
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
        });
    }

    fn session_gone(&self, id: &SessionId, ended: bool) {
        if let Some(m) = self.lock().get(id) {
            m.cancel.cancel();
        }
        let mut w = self.watched.lock().unwrap_or_else(|e| e.into_inner());
        let t = if ended {
            w.remove(id)
        } else {
            w.get(id).cloned()
        };
        if let Some(t) = t {
            t.cancel();
        }
    }

    /// After missed events: cancels and forgets the watches of sessions the backend no longer
    /// knows as live.
    fn sweep_watched(&self) {
        let mut w = self.watched.lock().unwrap_or_else(|e| e.into_inner());
        w.retain(|id, t| {
            let live = self
                .backend
                .get(id)
                .is_some_and(|r| r.state != SessionState::Ending && r.state != SessionState::Ended);
            if !live {
                t.cancel();
            }
            live
        });
    }

    /// A token cancelled when the session starts ending (API, reaper, pod failure): the
    /// `session_ended` signal of connections to explicit sessions. Already cancelled when the
    /// backend no longer knows the session.
    pub fn watch_session(&self, id: &SessionId) -> CancellationToken {
        let t = {
            let mut w = self.watched.lock().unwrap_or_else(|e| e.into_inner());
            w.entry(id.clone()).or_default().clone()
        };
        let live = self
            .backend
            .get(id)
            .is_some_and(|r| r.state != SessionState::Ending && r.state != SessionState::Ended);
        if !live {
            self.watched
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
            t.cancel();
        }
        t
    }

    fn conns(&self) -> MutexGuard<'_, HashMap<SessionId, Vec<Tracked>>> {
        self.conns.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Tracks a connection to an explicit session before it is proxied: `token_sha256` is the
    /// hash of the session token that authorised it (`None` for principal auth). A control
    /// connection is refused when the connections open elsewhere (`others`, from the session's
    /// attachments without this replica) plus those this replica holds or is opening reach
    /// `limit`, so concurrent opens cannot exceed the cap before the attach patches land
    /// (S1-10). The ticket's cancel token closes the connection when the session ends or the
    /// token is rotated (S1-04).
    pub fn track(
        &self,
        session: &SessionId,
        token_sha256: Option<String>,
        control: bool,
        others: u32,
        limit: u32,
    ) -> Result<Arc<ConnTicket>, TrackRefused> {
        let Some(me) = self.me.upgrade() else {
            return Err(TrackRefused::TooManyAttachments(limit));
        };
        let watch = self.watch_session(session);
        let cancel = watch.child_token();
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        {
            let mut map = self.conns();
            let list = map.entry(session.clone()).or_default();
            if control {
                let here = list.iter().filter(|t| t.control).count() as u32;
                if others.saturating_add(here) >= limit {
                    if list.is_empty() {
                        map.remove(session);
                    }
                    return Err(TrackRefused::TooManyAttachments(limit));
                }
            }
            list.push(Tracked {
                id,
                token_sha256: token_sha256.clone(),
                control,
                cancel: cancel.clone(),
            });
        }
        if let (Some(mine), Some(rec)) = (&token_sha256, self.backend.get(session))
            && rec.token_sha256.as_deref() != Some(mine.as_str())
        {
            cancel.cancel();
        }
        Ok(Arc::new(ConnTicket {
            hooks: me,
            session: session.clone(),
            id,
            cancel,
        }))
    }

    fn forget(&self, session: &SessionId, id: u64) {
        let mut map = self.conns();
        if let Some(list) = map.get_mut(session) {
            list.retain(|t| t.id != id);
            if list.is_empty() {
                map.remove(session);
            }
        }
    }

    /// Connections this replica holds or is opening to a session (tests and the cap).
    pub fn tracked(&self, session: &SessionId) -> usize {
        self.conns().get(session).map_or(0, Vec::len)
    }

    /// Closes the connections to `session` that were authorised by a session token other than
    /// the one hashed `current` (S1-04). Called after a rotation on this replica and for every
    /// session event, so the other replicas close theirs when their cache sees the new hash.
    pub fn token_rotated(&self, session: &SessionId, current: &str) {
        let map = self.conns();
        let Some(list) = map.get(session) else { return };
        let mut closed = 0;
        for t in list {
            if let Some(h) = &t.token_sha256
                && h != current
                && !t.cancel.is_cancelled()
            {
                t.cancel.cancel();
                closed += 1;
            }
        }
        if closed > 0 {
            tracing::info!(session_id = %session, closed, "closing connections opened with a rotated session token");
        }
    }

    /// After missed events: checks every tracked token connection against the current hash.
    fn sweep_rotated(&self) {
        let ids: Vec<SessionId> = self.conns().keys().cloned().collect();
        for id in ids {
            match self.backend.get(&id).and_then(|r| r.token_sha256.clone()) {
                Some(h) => self.token_rotated(&id, &h),
                None => self.token_rotated(&id, ""),
            }
        }
    }

    /// Gives up a registered session unless the proxy reported its connection open (then
    /// [`ProxyHooks::on_close`] ends it).
    pub fn release(&self, id: &SessionId) -> Release {
        let mut map = self.lock();
        match map.get(id) {
            None => Release::Missing,
            Some(m) if m.opened => Release::Opened,
            Some(_) => {
                let m = map.remove(id);
                if let Some(m) = &m {
                    m.cancel.cancel();
                }
                Release::Released(m.and_then(|m| m.end_reason))
            }
        }
    }

    /// Closes a session's connections, recording why.
    pub fn request_end(&self, id: &SessionId, reason: EndReason) {
        if let Some(m) = self.lock().get_mut(id) {
            m.end_reason.get_or_insert(reason);
            m.cancel.cancel();
        }
    }

    /// Closes every registered session's connections (shutdown).
    pub fn request_end_all(&self, reason: EndReason) {
        for m in self.lock().values_mut() {
            m.end_reason.get_or_insert(reason);
            m.cancel.cancel();
        }
    }

    /// Proxied control and `/json` connections open on this replica (live views are not counted:
    /// they close when the replica starts draining).
    pub fn open_connections(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }

    /// Runs a background task the server waits for at shutdown.
    pub fn spawn<F>(&self, f: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(f);
    }

    /// Waits until every spawned task (ends, attach, detach, audit) has finished.
    pub async fn idle(&self) {
        self.tasks.close();
        self.tasks.wait().await;
        self.tasks.reopen();
    }

    /// The audit events of each session seen by this replica (`/api/v1/sessions/{id}/events`).
    pub fn events(&self) -> &SessionEvents {
        &self.events
    }

    /// Records an audit event in the background.
    pub fn audit(&self, actor: Actor, rec: AuditRecord) {
        let platform = self.platform.clone();
        let events = self.events.clone();
        self.spawn(async move { record(&platform, &events, &actor, rec).await });
    }

    /// Records an audit event now (keeps the order of a request's events).
    pub async fn audit_now(&self, actor: &Actor, rec: AuditRecord) {
        record(&self.platform, &self.events, actor, rec).await;
    }

    /// Ends a session in the background: backend call, metrics, `session.end`.
    pub fn end_session(&self, e: SessionEnd) {
        self.end_after(None, e);
    }

    /// Ends a session and returns once the backend has recorded the end, so that the session
    /// reads `ending` (or `ended`) right after: `DELETE /api/v1/sessions/{id}` and the MCP tool
    /// `end_session`. Metrics and `session.end` follow as with [`Self::end_session`].
    pub async fn end_session_now(&self, e: SessionEnd) {
        let backend = self.backend.clone();
        let platform = self.platform.clone();
        let events = self.events.clone();
        let task = self
            .tasks
            .spawn(finish_end(backend, platform, events, None, e));
        let _ = task.await;
    }

    /// Records `first` (the detach of the closing connection), then ends the session, in one
    /// task so the audit lines keep their order.
    fn end_after(&self, first: Option<(Actor, AuditRecord)>, e: SessionEnd) {
        let backend = self.backend.clone();
        let platform = self.platform.clone();
        let events = self.events.clone();
        self.spawn(finish_end(backend, platform, events, first, e));
    }

    fn actor_of(&self, c: &ConnInfo) -> Actor {
        self.lock()
            .get(&c.session)
            .map(|m| m.actor.clone())
            .unwrap_or_else(|| Actor {
                name: c.principal.clone(),
                kind: c.auth.as_str().to_string(),
                roles: String::new(),
            })
    }
}

/// The end of a session: `first` (the detach of the closing connection), the backend call, the
/// metrics and `session.end`, in this order.
async fn finish_end(
    backend: Arc<dyn SessionBackend>,
    platform: Arc<Platform>,
    events: Arc<SessionEvents>,
    first: Option<(Actor, AuditRecord)>,
    e: SessionEnd,
) {
    if let Some((actor, rec)) = first {
        record(&platform, &events, &actor, rec).await;
    }
    if !e.already_ended
        && let Err(err) = backend.end(&e.id, e.reason, e.by.as_ref()).await
    {
        tracing::warn!(session_id = %e.id, reason = %e.reason, error = %err, "ending the session failed");
    }
    let seconds = e.created.elapsed().as_secs_f64();
    metrics::counter!(m::SESSIONS_ENDED_TOTAL, "team" => e.team.as_str().to_string(), "kind" => e.kind.as_str(), "reason" => e.reason.as_str())
        .increment(1);
    metrics::histogram!(m::SESSION_DURATION_SECONDS, "team" => e.team.as_str().to_string(), "kind" => e.kind.as_str())
        .record(seconds);
    tracing::info!(session_id = %e.id, team = %e.team, reason = %e.reason, "session ended");
    let rec = AuditRecord::session_end(
        &e.team,
        &e.id,
        e.reason,
        e.message.as_deref(),
        e.by.as_ref().map(|o| o.name.as_str()),
        seconds,
    );
    record(&platform, &events, &e.actor, rec).await;
}

/// Records an audit event through the platform and keeps it in the session's event ring.
async fn record(platform: &Platform, events: &SessionEvents, actor: &Actor, rec: AuditRecord) {
    let e = audit::event(actor, &rec);
    events.push(&e);
    platform.audit(e).await;
}

impl ProxyHooks for ServerHooks {
    fn on_open(&self, c: &ConnInfo) {
        if c.kind != ConnKind::LiveView {
            self.open.fetch_add(1, Ordering::Relaxed);
        }
        metrics::gauge!(m::PROXY_CONNECTIONS_ACTIVE, "kind" => c.kind.metric_label())
            .increment(1.0);
        // Only a control connection hands the session's end to `on_close`: a live view opened
        // while an implicit session's handshake is in flight must not keep it alive (S2-05).
        if c.kind.is_control()
            && let Some(meta) = self.lock().get_mut(&c.session)
        {
            meta.opened = true;
        }
        let actor = self.actor_of(c);
        let rec = match c.kind.attach_via() {
            Some(via) => {
                AuditRecord::session_attach(&c.team, &c.session, via, c.auth, &self.replica)
            }
            None => AuditRecord::view_start(&c.team, &c.session, &c.principal),
        };
        self.audit(actor, rec);
        if c.kind.is_control() {
            let backend = self.backend.clone();
            let id = c.session.clone();
            self.spawn(async move {
                if let Err(e) = backend.attach(&id).await {
                    tracing::debug!(session_id = %id, error = %e, "recording the attachment failed");
                }
            });
        }
    }

    fn on_close(&self, c: &ConnInfo, stats: ConnStats, cause: CloseCause) {
        if c.kind != ConnKind::LiveView {
            self.open.fetch_sub(1, Ordering::Relaxed);
        }
        let kind = c.kind.metric_label();
        metrics::gauge!(m::PROXY_CONNECTIONS_ACTIVE, "kind" => kind).decrement(1.0);
        metrics::counter!(m::PROXY_BYTES_TOTAL, "kind" => kind, "direction" => direction::TO_BROWSER)
            .increment(stats.bytes_to_browser);
        metrics::counter!(m::PROXY_BYTES_TOTAL, "kind" => kind, "direction" => direction::TO_CLIENT)
            .increment(stats.bytes_to_client);
        let actor = self.actor_of(c);
        let seconds = stats.duration.as_secs_f64();
        let rec = match c.kind.attach_via() {
            Some(via) => AuditRecord::session_detach(
                &c.team,
                &c.session,
                via,
                c.auth,
                &self.replica,
                stats.bytes_to_browser,
                stats.bytes_to_client,
                seconds,
            ),
            None => AuditRecord::view_end(&c.team, &c.session, &c.principal, seconds),
        };
        let mut detach = Some((actor, rec));
        let implicit = {
            let mut map = self.lock();
            match map.get(&c.session) {
                Some(meta) if meta.implicit && meta.opened && c.kind.is_control() => {
                    map.remove(&c.session)
                }
                _ => None,
            }
        };
        match implicit {
            Some(meta) => {
                meta.cancel.cancel();
                tracing::info!(session_id = %c.session, cause = cause.as_str(), "connection closed");
                if let Some(reason) = meta.end_reason.or_else(|| close_reason(cause)) {
                    self.end_after(
                        detach.take(),
                        SessionEnd {
                            id: c.session.clone(),
                            team: meta.team,
                            kind: meta.kind,
                            actor: meta.actor,
                            created: meta.created,
                            reason,
                            by: None,
                            message: None,
                            already_ended: false,
                        },
                    );
                }
            }
            None if c.kind.is_control() => {
                let backend = self.backend.clone();
                let id = c.session.clone();
                self.spawn(async move {
                    if let Err(e) = backend.detach(&id).await {
                        tracing::debug!(session_id = %id, error = %e, "recording the detachment failed");
                    }
                });
            }
            None => {}
        }
        if let Some((actor, rec)) = detach {
            self.audit(actor, rec);
        }
    }

    fn on_blocked(&self, c: &ConnInfo, method: &str, reason: &str) {
        let label = faststeer_core::model::truncate_utf8(method, 64).to_string();
        metrics::counter!(m::CDP_BLOCKED_TOTAL, "method" => label).increment(1);
        let rec = AuditRecord::cdp_blocked(&c.team, &c.session, method, reason);
        self.audit(self.actor_of(c), rec);
    }

    fn on_navigation(&self, c: &ConnInfo, url: &url::Url, via: &'static str) {
        let Some(via) = navigation_via(via) else {
            return;
        };
        if let Some(rec) =
            AuditRecord::navigation(&c.team, &c.session, url, via, self.navigation_audit)
        {
            self.audit(self.actor_of(c), rec);
        }
    }

    fn on_upstream_rejected(&self, c: &ConnInfo, status: u16) {
        if c.kind == ConnKind::Playwright {
            tracing::info!(session_id = %c.session, status, "the browser pod refused the Playwright handshake");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_reasons() {
        assert_eq!(
            close_reason(CloseCause::ClientClosed),
            Some(EndReason::ClientClosed)
        );
        assert_eq!(
            close_reason(CloseCause::UpstreamClosed),
            Some(EndReason::ClientClosed)
        );
        assert_eq!(
            close_reason(CloseCause::Shutdown),
            Some(EndReason::Shutdown)
        );
        assert_eq!(close_reason(CloseCause::MaxTtl), Some(EndReason::MaxTtl));
        assert_eq!(close_reason(CloseCause::SessionEnded), None);
        assert_eq!(navigation_via("json/new"), Some(NavigationVia::JsonNew));
        assert_eq!(navigation_via("/json/new"), Some(NavigationVia::JsonNew));
        assert_eq!(navigation_via("other"), None);
    }
}
