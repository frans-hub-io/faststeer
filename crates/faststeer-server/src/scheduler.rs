//! Admission of new sessions (`30-interfaces.md` §5.1, §12; FS-R3, FS-R4).
//!
//! In order: the per-principal create rate (`429 rate_limited`), the egress gate
//! (`503 egress_not_enforced`), the per-user soft limit (`429 user_limit`), then the team's FIFO
//! queue on this replica. Only the head of a team's queue calls `backend.create`; `NoSlot` keeps
//! it at the head until a session of the team ends (or every 2 s), `NoCapacity` backs off from
//! 1 s to 10 s at the head. A request waits at most the team's `queue.maxWait`
//! (`503 queue_timeout`); a full queue answers `429 queue_full`. A request that goes away leaves
//! the queue at once and wakes the next. Then the session is awaited until Ready (and, for CDP,
//! until the browser answers).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::Utc;
use faststeer_core::audit::AuditRecord;
use faststeer_core::backend::{CreateOutcome, EgressStatus, SessionBackend, StartFailure};
use faststeer_core::config::{EgressVerify, LimitsConfig};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::ids::{SessionId, TeamName};
use faststeer_core::metrics::{self as m, queue_result};
use faststeer_core::model::{
    EndReason, LIST_MAX, SessionFilter, SessionKind, SessionRecord, SessionSpec, SessionSpecView,
    SessionState,
};
use faststeer_core::policy::TeamPolicy;
use serde_json::json;
use tokio::sync::{Notify, broadcast};
use tokio_util::sync::CancellationToken;

use crate::audit::Actor;
use crate::cdp_proxy::CdpProxy;
use crate::hooks::{Release, ServerHooks, SessionEnd};
use crate::ratelimit::Buckets;

/// Seconds clients are told to wait after `queue_full`, `queue_timeout` and `user_limit`.
pub const QUEUE_FULL_RETRY_AFTER: u64 = 5;
/// Seconds clients are told to wait when the cluster has no capacity.
pub const NO_CAPACITY_RETRY_AFTER: u64 = 10;
/// How often the head of a queue retries without an end event.
pub const RETRY_EVERY: Duration = Duration::from_secs(2);
/// First `NoCapacity` back-off.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Longest `NoCapacity` back-off.
pub const BACKOFF_MAX: Duration = Duration::from_secs(10);

/// Ends the session it holds when dropped: a request that goes away while its session starts
/// leaves no pod behind.
pub struct EndGuard {
    hooks: Arc<ServerHooks>,
    end: Option<SessionEnd>,
    registered: bool,
}

impl EndGuard {
    /// A guard holding nothing yet.
    pub fn new(hooks: Arc<ServerHooks>) -> Self {
        Self {
            hooks,
            end: None,
            registered: false,
        }
    }

    /// The session is now registered with the hooks: on drop the guard ends it only when no
    /// connection was reported open.
    pub fn mark_registered(&mut self) {
        self.registered = true;
    }

    /// From now on, dropping the guard ends this session.
    pub fn arm(&mut self, end: SessionEnd) {
        self.end = Some(end);
    }

    /// Hands the session over; the guard no longer ends it.
    pub fn disarm(&mut self) -> Option<SessionEnd> {
        self.end.take()
    }
}

impl Drop for EndGuard {
    fn drop(&mut self) {
        let Some(e) = self.end.take() else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if !self.registered || matches!(self.hooks.release(&e.id), Release::Released(_)) {
            self.hooks.end_session(e);
        }
    }
}

/// A request for a new session.
pub struct Admission<'a> {
    /// What to start.
    pub spec: &'a SessionSpec,
    /// The caller.
    pub actor: &'a Actor,
    /// Launch options the filter dropped (for `session.create`).
    pub dropped: &'a [&'static str],
    /// The team's policy (limits, queue).
    pub team: &'a TeamPolicy,
    /// Longest wait in the queue when shorter than the team's `queue.maxWait`
    /// (`CreateSession.waitSeconds`).
    pub max_wait: Option<Duration>,
}

struct Waiter {
    ticket: u64,
    owner: String,
    wake: Arc<Notify>,
}

struct Pending {
    record: Arc<SessionRecord>,
    cancel: CancellationToken,
}

/// Creates sessions and waits for them.
pub struct Scheduler {
    backend: Arc<dyn SessionBackend>,
    hooks: Arc<ServerHooks>,
    cdp: Arc<dyn CdpProxy>,
    startup_timeout: Duration,
    egress: EgressVerify,
    max_total: u32,
    limits: LimitsConfig,
    creates: Buckets,
    queues: Mutex<HashMap<TeamName, VecDeque<Waiter>>>,
    next_ticket: AtomicU64,
    pending: Mutex<HashMap<SessionId, Pending>>,
    draining: CancellationToken,
}

/// The refusal of queued requests when the replica starts shutting down.
pub fn shutting_down() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::Unavailable,
        "This FastSteer replica is shutting down; try again.",
    )
    .with_retry_after(1)
}

/// The refusal when the egress probe of `team`'s policy found reachable targets.
pub fn egress_refusal(team: &TeamName) -> ErrorReply {
    ErrorReply::new(
        ErrorCode::EgressNotEnforced,
        format!(
            "New sessions are refused because the egress check found that session pods of team {team} can reach addresses they must not reach. Ask your FastSteer admin to check the network policies."
        ),
    )
}

/// `429 queue_full`.
pub fn queue_full(team: &TeamPolicy, waiting: usize) -> ErrorReply {
    let msg = if team.queue.max_length == 0 {
        format!(
            "Team {} is at its limit of {} sessions; try again when one of them ends.",
            team.name, team.max_sessions
        )
    } else {
        format!(
            "Team {} is at its limit of {} sessions and {waiting} requests are already waiting, the most its queue holds; try again later.",
            team.name, team.max_sessions
        )
    };
    ErrorReply::new(ErrorCode::QueueFull, msg)
        .with_details(json!({"team": team.name, "limit": team.max_sessions, "queueLength": team.queue.max_length}))
        .with_retry_after(QUEUE_FULL_RETRY_AFTER)
}

/// `503 queue_timeout`.
pub fn queue_timeout(team: &TeamPolicy, waited: Duration) -> ErrorReply {
    let secs = waited.as_secs();
    ErrorReply::new(
        ErrorCode::QueueTimeout,
        format!(
            "No session of team {} became free within {secs} seconds (the team's limit is {} sessions); try again later.",
            team.name, team.max_sessions
        ),
    )
    .with_details(json!({"team": team.name, "limit": team.max_sessions, "waitedSeconds": secs}))
    .with_retry_after(QUEUE_FULL_RETRY_AFTER)
}

/// `429 user_limit`.
pub fn user_limit(team: &TeamPolicy, have: usize) -> ErrorReply {
    ErrorReply::new(
        ErrorCode::UserLimit,
        format!(
            "You already have {have} sessions in team {}, the per-user limit of {}; end one or wait until one ends.",
            team.name, team.max_sessions_per_user
        ),
    )
    .with_details(json!({"team": team.name, "limit": team.max_sessions_per_user}))
    .with_retry_after(QUEUE_FULL_RETRY_AFTER)
}

/// `429 rate_limited`.
pub fn rate_limited(l: &LimitsConfig, seconds: u64) -> ErrorReply {
    ErrorReply::new(
        ErrorCode::RateLimited,
        format!(
            "Too many new sessions in a short time (at most {} a second, bursts of {}); try again in {seconds} seconds.",
            l.creates_per_second, l.creates_burst
        ),
    )
    .with_details(json!({"limit": l.creates_per_second, "burst": l.creates_burst}))
    .with_retry_after(seconds)
}

/// `503 unavailable` when the cluster refuses the pod and the team does not queue.
pub fn no_capacity() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::Unavailable,
        "The cluster has no room for a new browser session right now; try again later.",
    )
    .with_retry_after(NO_CAPACITY_RETRY_AFTER)
}

/// The record shown for a session waiting in this replica's queue (state `queued`).
pub fn queued_record(spec: &SessionSpec) -> SessionRecord {
    let now = Utc::now();
    SessionRecord {
        spec: SessionSpecView::from(spec),
        token_sha256: spec.token_sha256.clone(),
        state: SessionState::Queued,
        pod_name: spec.id.pod_name(),
        pod_uid: String::new(),
        pod_ip: None,
        node: None,
        created_at: now,
        ready_at: None,
        ended_at: None,
        attachments: Default::default(),
        idle_since: None,
        end_reason: None,
        end_message: None,
        warm: false,
    }
}

/// A place in a team's queue; leaving (drop) wakes the next request.
struct Ticket<'a> {
    s: &'a Scheduler,
    team: TeamName,
    ticket: u64,
    wake: Arc<Notify>,
    since: tokio::time::Instant,
    queued: bool,
    result: Option<&'static str>,
    end: Option<SessionEnd>,
}

impl Ticket<'_> {
    fn is_head(&self) -> bool {
        self.s
            .queues()
            .get(&self.team)
            .and_then(|q| q.front())
            .is_some_and(|w| w.ticket == self.ticket)
    }

    fn finish(&mut self, result: &'static str) {
        self.result = Some(result);
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.s.leave(&self.team, self.ticket);
        let result = self.result.unwrap_or(queue_result::CANCELLED);
        if self.queued {
            metrics::histogram!(m::QUEUE_WAIT_SECONDS, "team" => self.team.as_str().to_string(), "result" => result)
                .record(self.since.elapsed().as_secs_f64());
        }
        if self.result.is_none()
            && self.queued
            && let Some(e) = self.end.take()
            && tokio::runtime::Handle::try_current().is_ok()
        {
            self.s.hooks.end_session(e);
        }
    }
}

/// Removes a pending (queued) record when admission leaves the queue.
struct PendingGuard<'a> {
    s: &'a Scheduler,
    id: SessionId,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.s.pending_map().remove(&self.id);
    }
}

impl Scheduler {
    /// A scheduler over a backend.
    pub fn new(
        backend: Arc<dyn SessionBackend>,
        hooks: Arc<ServerHooks>,
        cdp: Arc<dyn CdpProxy>,
        cfg: &faststeer_core::config::Config,
    ) -> Self {
        let l = cfg.limits.clone();
        Self {
            backend,
            hooks,
            cdp,
            startup_timeout: cfg.sessions.startup_timeout(),
            egress: cfg.egress.verify,
            max_total: cfg.sessions.max_total,
            creates: Buckets::new(f64::from(l.creates_per_second), l.creates_burst),
            limits: l,
            queues: Mutex::new(HashMap::new()),
            next_ticket: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            draining: CancellationToken::new(),
        }
    }

    /// Refuses everything still queued and every new admission (shutdown).
    pub fn drain(&self) {
        self.draining.cancel();
    }

    fn queues(&self) -> MutexGuard<'_, HashMap<TeamName, VecDeque<Waiter>>> {
        self.queues.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pending_map(&self) -> MutexGuard<'_, HashMap<SessionId, Pending>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wakes the head of a team's queue whenever a session of the team ends, until `stop`.
    pub fn follow_ends(
        self: &Arc<Self>,
        mut events: broadcast::Receiver<faststeer_core::model::SessionEvent>,
        stop: CancellationToken,
    ) {
        use faststeer_core::model::SessionEvent;
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    _ = stop.cancelled() => return,
                    ev = events.recv() => ev,
                };
                let team = match ev {
                    Ok(SessionEvent::Ended(r)) => r.spec.team.clone(),
                    Ok(SessionEvent::Upserted(r)) if r.state == SessionState::Ending => {
                        r.spec.team.clone()
                    }
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let Some(s) = me.upgrade() else { return };
                        s.wake_all();
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                let Some(s) = me.upgrade() else { return };
                s.wake_head(&team);
            }
        });
    }

    fn wake_head(&self, team: &TeamName) {
        if let Some(w) = self.queues().get(team).and_then(|q| q.front()) {
            w.wake.notify_one();
        }
    }

    fn wake_all(&self) {
        for q in self.queues().values() {
            if let Some(w) = q.front() {
                w.wake.notify_one();
            }
        }
    }

    /// Requests waiting for a slot of `team` on this replica.
    pub fn queued(&self, team: &TeamName) -> usize {
        self.queues().get(team).map_or(0, VecDeque::len)
    }

    /// The record of a session waiting in this replica's queue.
    pub fn pending(&self, id: &SessionId) -> Option<Arc<SessionRecord>> {
        self.pending_map().get(id).map(|p| p.record.clone())
    }

    /// Ends the wait of a queued session (DELETE); `false` when it is not queued here.
    pub fn cancel_pending(&self, id: &SessionId) -> bool {
        match self.pending_map().get(id) {
            Some(p) => {
                p.cancel.cancel();
                true
            }
            None => false,
        }
    }

    /// Shows a session as queued before its admission runs (`wait: false`), so the 202 answer
    /// and a following `GET` agree.
    pub fn insert_pending(&self, spec: &SessionSpec) -> Arc<SessionRecord> {
        let rec = Arc::new(queued_record(spec));
        self.pending_map()
            .entry(spec.id.clone())
            .or_insert_with(|| Pending {
                record: rec.clone(),
                cancel: CancellationToken::new(),
            })
            .record
            .clone()
    }

    fn pending_guard(&self, spec: &SessionSpec) -> (PendingGuard<'_>, CancellationToken) {
        self.insert_pending(spec);
        let cancel = self
            .pending_map()
            .get(&spec.id)
            .map(|p| p.cancel.clone())
            .unwrap_or_default();
        (
            PendingGuard {
                s: self,
                id: spec.id.clone(),
            },
            cancel,
        )
    }

    fn set_queue_gauge(team: &TeamName, len: usize) {
        metrics::gauge!(m::QUEUE_LENGTH, "team" => team.as_str().to_string()).set(len as f64);
    }

    fn leave(&self, team: &TeamName, ticket: u64) {
        let mut qs = self.queues();
        let Some(q) = qs.get_mut(team) else { return };
        let was_head = q.front().is_some_and(|w| w.ticket == ticket);
        q.retain(|w| w.ticket != ticket);
        Self::set_queue_gauge(team, q.len());
        if was_head && let Some(w) = q.front() {
            w.wake.notify_one();
        }
        if q.is_empty() {
            qs.remove(team);
        }
    }

    /// Joins the team's queue: `429 queue_full` when it is full, `429 user_limit` when the owner
    /// already has `maxSessionsPerUser` sessions live or waiting. Both are checked under the
    /// queue lock, so parallel requests of one owner cannot all pass the per-user check before
    /// any of them is counted (a created session is live before its waiter leaves the queue).
    fn enqueue(
        &self,
        team: &TeamPolicy,
        owner: &str,
        end: SessionEnd,
    ) -> Result<(Ticket<'_>, usize, usize), ErrorReply> {
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        let wake = Arc::new(Notify::new());
        let mut qs = self.queues();
        let q = qs.entry(team.name.clone()).or_default();
        if !q.is_empty() && q.len() >= team.queue.max_length as usize {
            return Err(queue_full(team, q.len()));
        }
        let per_user = team.max_sessions_per_user;
        if per_user > 0 {
            let waiting = q.iter().filter(|w| w.owner == owner).count();
            let have = waiting
                + self.count(SessionFilter {
                    teams: Some(vec![team.name.clone()]),
                    owner: Some(owner.to_string()),
                    ..SessionFilter::default()
                });
            if have >= per_user as usize {
                return Err(user_limit(team, have));
            }
        }
        q.push_back(Waiter {
            ticket,
            owner: owner.to_string(),
            wake: wake.clone(),
        });
        let (pos, len) = (q.len(), q.len());
        Self::set_queue_gauge(&team.name, len);
        Ok((
            Ticket {
                s: self,
                team: team.name.clone(),
                ticket,
                wake,
                since: tokio::time::Instant::now(),
                queued: false,
                result: None,
                end: Some(end),
            },
            pos,
            len,
        ))
    }

    fn count(&self, filter: SessionFilter) -> usize {
        let mut f = SessionFilter {
            limit: LIST_MAX,
            ..filter
        };
        let mut n = 0;
        loop {
            let page = self.backend.list(&f);
            n += page.len();
            match f.next_cursor(&page) {
                Some(next) => f.after = Some(next),
                None => return n,
            }
        }
    }

    fn user_sessions(&self, team: &TeamName, owner: &str) -> usize {
        let live = self.count(SessionFilter {
            teams: Some(vec![team.clone()]),
            owner: Some(owner.to_string()),
            ..SessionFilter::default()
        });
        let waiting = self
            .queues()
            .get(team)
            .map_or(0, |q| q.iter().filter(|w| w.owner == owner).count());
        live + waiting
    }

    fn over_global_limit(&self) -> bool {
        self.max_total > 0 && self.count(SessionFilter::default()) >= self.max_total as usize
    }

    async fn note_queued(&self, a: &Admission<'_>, t: &mut Ticket<'_>, pos: usize, len: usize) {
        if t.queued {
            return;
        }
        t.queued = true;
        t.since = tokio::time::Instant::now();
        tracing::info!(session_id = %a.spec.id, team = %a.spec.team, position = pos, "session request queued");
        self.hooks
            .audit_now(
                a.actor,
                AuditRecord::session_queue(&a.spec.team, &a.spec.id, pos, len),
            )
            .await;
    }

    fn queue_end(&self, a: &Admission<'_>, reason: EndReason) -> SessionEnd {
        SessionEnd {
            id: a.spec.id.clone(),
            team: a.spec.team.clone(),
            kind: a.spec.kind,
            actor: a.actor.clone(),
            created: Instant::now(),
            reason,
            by: None,
            message: None,
            already_ended: true,
        }
    }

    /// Ends a queued request that leaves without a pod (timeout, DELETE).
    fn end_queued(&self, t: &mut Ticket<'_>, reason: EndReason, result: &'static str) {
        t.finish(result);
        if let Some(mut e) = t.end.take()
            && t.queued
        {
            e.reason = reason;
            e.created = Instant::now()
                .checked_sub(t.since.elapsed())
                .unwrap_or_else(Instant::now);
            self.hooks.end_session(e);
        }
    }

    /// Waits for a slot in the team's queue and creates the pod.
    async fn create_in_turn(&self, a: &Admission<'_>) -> Result<SessionRecord, ErrorReply> {
        let spec = a.spec;
        let team = a.team;
        let max_wait = a
            .max_wait
            .map_or(team.queue.max_wait, |w| w.min(team.queue.max_wait));
        let deadline = tokio::time::Instant::now() + max_wait;
        let (_pending, cancel) = self.pending_guard(spec);
        let (mut t, pos, len) = self.enqueue(
            team,
            &spec.owner.name,
            self.queue_end(a, EndReason::ClientClosed),
        )?;
        if pos > 1 {
            self.note_queued(a, &mut t, pos, len).await;
        }
        let mut backoff = BACKOFF_MIN;
        loop {
            if self.draining.is_cancelled() {
                self.end_queued(&mut t, EndReason::Shutdown, queue_result::CANCELLED);
                return Err(shutting_down());
            }
            if !t.is_head() {
                tokio::select! {
                    _ = t.wake.notified() => continue,
                    _ = self.draining.cancelled() => continue,
                    _ = tokio::time::sleep_until(deadline) => {
                        self.end_queued(&mut t, EndReason::QueueTimeout, queue_result::TIMEOUT);
                        return Err(queue_timeout(team, t.since.elapsed()));
                    }
                    _ = cancel.cancelled() => {
                        self.end_queued(&mut t, EndReason::EndedByUser, queue_result::CANCELLED);
                        return Err(ErrorReply::session_ended(Some(EndReason::EndedByUser)));
                    }
                }
            }
            let outcome = if self.over_global_limit() {
                CreateOutcome::NoSlot
            } else {
                match self.backend.create(spec).await {
                    Ok(o) => o,
                    Err(e) => {
                        self.end_queued(&mut t, EndReason::Unknown, queue_result::CANCELLED);
                        if self.egress_refused(&spec.team) {
                            return Err(egress_refusal(&spec.team));
                        }
                        return Err(ErrorReply::from(e));
                    }
                }
            };
            let pause = match outcome {
                CreateOutcome::Created(rec) => {
                    t.finish(queue_result::ADMITTED);
                    return Ok(rec);
                }
                CreateOutcome::NoSlot => {
                    if team.queue.max_length == 0 {
                        t.finish(queue_result::CANCELLED);
                        return Err(queue_full(team, 0));
                    }
                    let len = self.queued(&team.name);
                    self.note_queued(a, &mut t, 1, len).await;
                    RETRY_EVERY
                }
                CreateOutcome::NoCapacity { message } => {
                    tracing::warn!(team = %spec.team, cluster_message = %message, "the cluster refused a session pod");
                    if team.queue.max_length == 0 {
                        t.finish(queue_result::CANCELLED);
                        return Err(no_capacity());
                    }
                    let len = self.queued(&team.name);
                    self.note_queued(a, &mut t, 1, len).await;
                    let p = backoff;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                    p
                }
            };
            let wake = tokio::time::Instant::now() + pause;
            tokio::select! {
                _ = t.wake.notified(), if pause == RETRY_EVERY => {}
                _ = self.draining.cancelled() => {}
                _ = tokio::time::sleep_until(wake.min(deadline)) => {}
                _ = cancel.cancelled() => {
                    self.end_queued(&mut t, EndReason::EndedByUser, queue_result::CANCELLED);
                    return Err(ErrorReply::session_ended(Some(EndReason::EndedByUser)));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                self.end_queued(&mut t, EndReason::QueueTimeout, queue_result::TIMEOUT);
                return Err(queue_timeout(team, t.since.elapsed()));
            }
        }
    }

    /// `egress.verify: required` and the last probe of `team`'s policy found reachable targets
    /// (K-01: another team's failing probe does not refuse this team).
    fn egress_refused(&self, team: &TeamName) -> bool {
        self.egress == EgressVerify::Required
            && matches!(
                self.backend.egress_for_team(team),
                EgressStatus::NotEnforced { .. }
            )
    }

    /// Checks the limits, waits for a slot, creates the session and waits until it is Ready.
    /// Once the pod exists, `guard` ends it if the caller goes away.
    pub async fn admit(
        &self,
        a: Admission<'_>,
        guard: &mut EndGuard,
    ) -> Result<SessionRecord, ErrorReply> {
        let spec = a.spec;
        if let Err(secs) = self
            .creates
            .take(&format!("{}:{}", a.actor.kind, a.actor.name))
        {
            return Err(rate_limited(&self.limits, secs));
        }
        if self.egress_refused(&spec.team) {
            return Err(egress_refusal(&spec.team));
        }
        let per_user = a.team.max_sessions_per_user;
        if per_user > 0 {
            let have = self.user_sessions(&spec.team, &spec.owner.name);
            if have >= per_user as usize {
                return Err(user_limit(a.team, have));
            }
        }
        let created_at = Instant::now();
        self.create_in_turn(&a).await?;
        let end = SessionEnd {
            id: spec.id.clone(),
            team: spec.team.clone(),
            kind: spec.kind,
            actor: a.actor.clone(),
            created: created_at,
            reason: EndReason::ClientClosed,
            by: None,
            message: None,
            already_ended: false,
        };
        guard.arm(end);
        tracing::info!(session_id = %spec.id, team = %spec.team, version = %spec.image.version, "session created");
        self.hooks
            .audit_now(a.actor, AuditRecord::session_create(spec, a.dropped))
            .await;
        let started = Instant::now();
        let ready = match self
            .backend
            .wait_ready(&spec.id, self.startup_timeout)
            .await
        {
            Ok(r) => r,
            Err(f) => return Err(self.start_failed(spec, guard, f, true)),
        };
        if spec.kind == SessionKind::Cdp
            && let Some(up) = ready.upstream()
        {
            let left = self
                .startup_timeout
                .saturating_sub(started.elapsed())
                .max(Duration::from_secs(1));
            if let Err(message) = self
                .cdp
                .browser_ready(up.cdp_addr.unwrap_or(up.addr), left)
                .await
            {
                let f = StartFailure {
                    reason: EndReason::StartupFailed,
                    message,
                };
                return Err(self.start_failed(spec, guard, f, false));
            }
        }
        let secs = started.elapsed().as_secs_f64();
        let version = spec.image.version.clone();
        metrics::counter!(m::SESSIONS_STARTED_TOTAL, "team" => spec.team.as_str().to_string(), "kind" => spec.kind.as_str(), "browser" => spec.browser.as_str(), "version" => version.clone())
            .increment(1);
        metrics::histogram!(m::SESSION_START_SECONDS, "kind" => spec.kind.as_str(), "version" => version, "warm" => if ready.warm { "true" } else { "false" })
            .record(secs);
        self.hooks
            .audit_now(
                a.actor,
                AuditRecord::session_start(
                    &spec.team,
                    &spec.id,
                    &ready.pod_name,
                    ready.node.as_deref(),
                    ready.warm,
                    secs,
                ),
            )
            .await;
        Ok(ready)
    }

    fn start_failed(
        &self,
        spec: &SessionSpec,
        guard: &mut EndGuard,
        f: StartFailure,
        already_ended: bool,
    ) -> ErrorReply {
        if let Some(mut end) = guard.disarm() {
            end.reason = f.reason;
            end.message = Some(f.message.clone());
            end.already_ended = already_ended;
            self.hooks.end_session(end);
        }
        tracing::warn!(session_id = %spec.id, reason = %f.reason, "session failed to start");
        ErrorReply::from(f)
    }
}
