//! [`ServerHooks`]: what the proxies report (open, close, blocked commands, navigations) turned
//! into metrics, audit records, attach and detach calls, and the end of implicit sessions.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// The server's [`ProxyHooks`].
pub struct ServerHooks {
    backend: Arc<dyn SessionBackend>,
    platform: Arc<Platform>,
    replica: String,
    navigation_audit: NavigationAudit,
    sessions: Mutex<HashMap<SessionId, SessionMeta>>,
    watched: Mutex<HashMap<SessionId, CancellationToken>>,
    tasks: TaskTracker,
    open: AtomicUsize,
    me: Weak<ServerHooks>,
}

/// The end reason of an implicit session whose connection closed; `None` when the session has
/// already ended elsewhere.
pub fn close_reason(cause: CloseCause) -> Option<EndReason> {
    match cause {
        CloseCause::ClientClosed
        | CloseCause::UpstreamClosed
        | CloseCause::PolicyViolation
        | CloseCause::MessageTooLarge => Some(EndReason::ClientClosed),
        CloseCause::UpstreamError => Some(EndReason::Unknown),
        CloseCause::MaxTtl => Some(EndReason::MaxTtl),
        CloseCause::Shutdown => Some(EndReason::Shutdown),
        CloseCause::SessionEnded => None,
    }
}

fn navigation_via(via: &str) -> Option<NavigationVia> {
    match via {
        "Page.navigate" => Some(NavigationVia::PageNavigate),
        "Target.createTarget" => Some(NavigationVia::CreateTarget),
        "json/new" => Some(NavigationVia::JsonNew),
        _ => None,
    }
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
            tasks: TaskTracker::new(),
            open: AtomicUsize::new(0),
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
                    }
                    Ok(SessionEvent::Upserted(_)) => {}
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

    /// Proxied connections open on this replica.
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

    /// Records an audit event in the background.
    pub fn audit(&self, actor: Actor, rec: AuditRecord) {
        let platform = self.platform.clone();
        self.spawn(async move { audit::record(&platform, &actor, rec).await });
    }

    /// Records an audit event now (keeps the order of a request's events).
    pub async fn audit_now(&self, actor: &Actor, rec: AuditRecord) {
        audit::record(&self.platform, actor, rec).await;
    }

    /// Ends a session in the background: backend call, metrics, `session.end`.
    pub fn end_session(&self, e: SessionEnd) {
        self.end_after(None, e);
    }

    /// Records `first` (the detach of the closing connection), then ends the session, in one
    /// task so the audit lines keep their order.
    fn end_after(&self, first: Option<(Actor, AuditRecord)>, e: SessionEnd) {
        let backend = self.backend.clone();
        let platform = self.platform.clone();
        self.spawn(async move {
            if let Some((actor, rec)) = first {
                audit::record(&platform, &actor, rec).await;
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
            audit::record(&platform, &e.actor, rec).await;
        });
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

impl ProxyHooks for ServerHooks {
    fn on_open(&self, c: &ConnInfo) {
        self.open.fetch_add(1, Ordering::Relaxed);
        metrics::gauge!(m::PROXY_CONNECTIONS_ACTIVE, "kind" => c.kind.metric_label())
            .increment(1.0);
        if let Some(meta) = self.lock().get_mut(&c.session) {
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
        self.open.fetch_sub(1, Ordering::Relaxed);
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
        assert_eq!(navigation_via("other"), None);
    }
}
