//! Admission of new sessions. Night 1 is the minimal scheduler of `22-build-plan.md`: a team at
//! its limit answers `429 queue_full` at once (the per-team queue comes later), the egress probe
//! gates creation, and the session is awaited until Ready.

use std::sync::Arc;
use std::time::{Duration, Instant};

use faststeer_core::audit::AuditRecord;
use faststeer_core::backend::{CreateOutcome, EgressStatus, SessionBackend};
use faststeer_core::config::EgressVerify;
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::metrics as m;
use faststeer_core::model::{EndReason, SessionRecord, SessionSpec};
use serde_json::json;

use crate::audit::Actor;
use crate::hooks::{Release, ServerHooks, SessionEnd};

/// Seconds clients are told to wait after `queue_full`.
pub const QUEUE_FULL_RETRY_AFTER: u64 = 5;
/// Seconds clients are told to wait when the cluster has no capacity.
pub const NO_CAPACITY_RETRY_AFTER: u64 = 10;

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
    /// The team's session limit (for the refusal message).
    pub limit: u32,
}

/// Creates sessions and waits for them.
pub struct Scheduler {
    backend: Arc<dyn SessionBackend>,
    hooks: Arc<ServerHooks>,
    startup_timeout: Duration,
    egress: EgressVerify,
}

/// The refusal when the egress probe found reachable targets.
pub fn egress_refusal() -> ErrorReply {
    ErrorReply::new(
        ErrorCode::EgressNotEnforced,
        "New sessions are refused because the egress check found that session pods can reach addresses they must not reach. Ask your FastSteer admin to check the network policies.",
    )
}

impl Scheduler {
    /// A scheduler over a backend.
    pub fn new(
        backend: Arc<dyn SessionBackend>,
        hooks: Arc<ServerHooks>,
        startup_timeout: Duration,
        egress: EgressVerify,
    ) -> Self {
        Self {
            backend,
            hooks,
            startup_timeout,
            egress,
        }
    }

    /// Creates the session and waits until it is Ready. Once the pod exists, `guard` ends it if
    /// the caller goes away.
    pub async fn admit(
        &self,
        a: Admission<'_>,
        guard: &mut EndGuard,
    ) -> Result<SessionRecord, ErrorReply> {
        let spec = a.spec;
        if self.egress == EgressVerify::Required
            && matches!(
                self.backend.status().egress,
                EgressStatus::NotEnforced { .. }
            )
        {
            return Err(egress_refusal());
        }
        let created_at = Instant::now();
        match self.backend.create(spec).await.map_err(ErrorReply::from)? {
            CreateOutcome::Created(_) => {}
            CreateOutcome::NoSlot => {
                return Err(ErrorReply::new(
                    ErrorCode::QueueFull,
                    format!(
                        "Team {} is at its limit of {} sessions; try again when one of them ends.",
                        spec.team, a.limit
                    ),
                )
                .with_details(json!({"team": spec.team, "limit": a.limit}))
                .with_retry_after(QUEUE_FULL_RETRY_AFTER));
            }
            CreateOutcome::NoCapacity { message } => {
                tracing::warn!(team = %spec.team, cluster_message = %message, "the cluster refused a session pod");
                return Err(ErrorReply::new(
                    ErrorCode::Unavailable,
                    "The cluster has no room for a new browser session right now; try again later.",
                )
                .with_retry_after(NO_CAPACITY_RETRY_AFTER));
            }
        };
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
        match self
            .backend
            .wait_ready(&spec.id, self.startup_timeout)
            .await
        {
            Ok(ready) => {
                let secs = created_at.elapsed().as_secs_f64();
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
            Err(f) => {
                if let Some(mut end) = guard.disarm() {
                    end.reason = f.reason;
                    end.message = Some(f.message.clone());
                    end.already_ended = true;
                    self.hooks.end_session(end);
                }
                tracing::warn!(session_id = %spec.id, reason = %f.reason, "session failed to start");
                Err(ErrorReply::from(f))
            }
        }
    }
}
