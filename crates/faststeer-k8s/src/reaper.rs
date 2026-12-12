//! Reaper decisions (`30-interfaces.md` §5.1, FS-R8): pure, so every rule is tested as a table.
//! The backend runs them on every replica every 10 s ± 3 s and acts with UID preconditions, so
//! concurrent reapers and the creating replica never clobber each other.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use faststeer_core::labels::{annotation, encode_end_message};
use faststeer_core::{EndReason, SessionRecord, SessionState};
use k8s_openapi::api::core::v1::Pod;

use crate::pod::has_ephemeral_containers;
use crate::record::{pod_failure, timeout_failure, to_chrono};

/// Base interval of the reaper.
pub const REAPER_INTERVAL: Duration = Duration::from_secs(10);
/// Random spread added to or removed from [`REAPER_INTERVAL`].
pub const REAPER_JITTER: Duration = Duration::from_secs(3);
/// How long an implicit session may stay without a live connection before it is `orphaned`.
pub const ORPHAN_GRACE: Duration = Duration::from_secs(30);
/// How long a session may stay without a live creator while starting.
pub const STARTUP_SLACK: Duration = Duration::from_secs(30);
/// How long a pod may carry an end reason without being deleted before a reaper finishes the end.
pub const FINISH_END_AFTER: Duration = Duration::from_secs(15);
/// How long a slot Lease may exist without a pod of its holder.
pub const SLOT_LEAK_AFTER: Duration = Duration::from_secs(60);
/// How long a pod may keep a pending seal (created, not yet bound to its UID) before a reaper
/// deletes it: its creating replica binds it within one API call or deletes it.
pub const PENDING_SEAL_GRACE: Duration = Duration::from_secs(60);
/// How long a node may be not ready before its sessions are `node_lost`.
pub const NODE_NOT_READY_AFTER: Duration = Duration::from_secs(40);

/// Liveness of a broker replica, from its Lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    /// The Lease is current.
    Alive,
    /// The Lease expired at `since` (or was first seen missing then).
    Dead {
        /// When the replica stopped counting.
        since: DateTime<Utc>,
    },
}

/// What the reaper knows about the node of a pod.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum NodeHealth {
    /// Not checked or healthy.
    #[default]
    Unknown,
    /// The Node object no longer exists.
    Gone,
    /// The node's `Ready` condition has not been `True` since `since`.
    NotReady {
        /// Last transition of the `Ready` condition.
        since: DateTime<Utc>,
    },
}

/// Everything a decision needs besides the pod.
#[derive(Clone, Debug)]
pub struct ReapContext {
    /// Now.
    pub now: DateTime<Utc>,
    /// `sessions.startupTimeoutSeconds`.
    pub startup_timeout: Duration,
    /// Liveness of every replica named in `attachments` and `created-by`.
    pub replicas: BTreeMap<String, Liveness>,
    /// Health of the pod's node.
    pub node: NodeHealth,
    /// The session was Ready at some point as far as this replica knows: its watch cache saw
    /// the pod Ready (any event, not only reaper passes). [`decide`] adds the evidence on the
    /// pod itself ([`was_attached`]), which survives replica restarts.
    pub ready_seen: bool,
    /// Since when this replica sees an end reason on the pod without a deletion.
    pub ending_seen_since: Option<DateTime<Utc>>,
}

/// What to do with one session pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing.
    Keep,
    /// End with this reason and message (write the reason, delete with UID precondition,
    /// release the slot).
    End(EndReason, String),
    /// Like `End`, with grace period 0: the pod's node is gone, so no kubelet will confirm.
    ForceEnd(EndReason, String),
    /// Another replica wrote the end reason but did not delete the pod: delete it and release
    /// the slot.
    FinishEnd,
}

fn secs(d: chrono::Duration) -> Duration {
    d.to_std().unwrap_or_default()
}

fn liveness(ctx: &ReapContext, replica: &str) -> Liveness {
    ctx.replicas
        .get(replica)
        .copied()
        .unwrap_or(Liveness::Dead { since: ctx.now })
}

/// Control connections held by live replicas, and since when the session has had none counting
/// only dead replicas (the latest death among them), if any were attached.
pub fn live_attachments(
    attachments: &BTreeMap<String, u32>,
    replicas: &BTreeMap<String, Liveness>,
    now: DateTime<Utc>,
) -> (u32, Option<DateTime<Utc>>) {
    let mut live = 0u32;
    let mut dead_since: Option<DateTime<Utc>> = None;
    for (r, n) in attachments {
        match replicas
            .get(r)
            .copied()
            .unwrap_or(Liveness::Dead { since: now })
        {
            Liveness::Alive => live = live.saturating_add(*n),
            Liveness::Dead { since } => {
                dead_since = Some(dead_since.map_or(since, |d| d.max(since)))
            }
        }
    }
    (live, dead_since)
}

fn created_by(pod: &Pod) -> Option<&str> {
    pod.metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(annotation::CREATED_BY))
        .map(String::as_str)
}

fn deadline_exceeded(pod: &Pod) -> bool {
    pod.status.as_ref().is_some_and(|s| {
        s.phase.as_deref() == Some("Failed") && s.reason.as_deref() == Some("DeadlineExceeded")
    })
}

/// How far `idle-since` must lie after the session's creation to show a detach: covers the
/// clock difference between the broker (which writes `idle-since` at creation) and the API
/// server (`creationTimestamp`).
pub const ATTACH_EVIDENCE_SLACK: chrono::Duration = chrono::Duration::seconds(5);

/// Evidence on the pod that the session was Ready: a control connection was attached (attach
/// is refused before Ready), shown by a non-empty `attachments`, a removed `idle-since` (set
/// at creation, removed while attached) or an `idle-since` written by a detach. Read from the
/// pod, so a replica that starts after the pod failed still sees it.
pub fn was_attached(record: &SessionRecord) -> bool {
    !record.attachments.is_empty()
        || record
            .idle_since
            .is_none_or(|t| t > record.created_at + ATTACH_EVIDENCE_SLACK)
}

/// How a session that was Ready ended when its pod failed: `max_ttl` for the active deadline,
/// else the failure of [`pod_failure`] (`crashed`, `oom_killed`, `evicted`, ...). `None` while
/// the pod has not failed.
pub fn ready_failure(record: &SessionRecord, pod: &Pod) -> Option<(EndReason, String)> {
    if deadline_exceeded(pod) {
        return Some((EndReason::MaxTtl, max_ttl_message(record)));
    }
    pod_failure(pod)
}

/// The reaper's verdict on one session pod.
pub fn decide(record: &SessionRecord, pod: &Pod, ctx: &ReapContext) -> Verdict {
    let now = ctx.now;
    let node = record.node.as_deref().unwrap_or("unknown");
    let ending = record.end_reason.is_some() || pod.metadata.deletion_timestamp.is_some();
    if ctx.node == NodeHealth::Gone {
        return Verdict::ForceEnd(
            record.end_reason.unwrap_or(EndReason::NodeLost),
            format!("the node {node} no longer exists"),
        );
    }
    if ending {
        if pod.metadata.deletion_timestamp.is_none()
            && ctx
                .ending_seen_since
                .is_some_and(|t| secs(now - t) >= FINISH_END_AFTER)
        {
            return Verdict::FinishEnd;
        }
        return Verdict::Keep;
    }
    if has_ephemeral_containers(pod) {
        // S2-12: `kubectl debug` reaches the browser past the forwarder; the session is not
        // trusted any more, whatever its state.
        return Verdict::End(EndReason::Unknown, TAMPERED_MESSAGE.into());
    }
    if let NodeHealth::NotReady { since } = ctx.node
        && secs(now - since) >= NODE_NOT_READY_AFTER
    {
        return Verdict::End(
            EndReason::NodeLost,
            format!(
                "the node {node} has not been ready since {}",
                since.format("%Y-%m-%dT%H:%M:%SZ")
            ),
        );
    }
    let age = secs(now - record.created_at);
    let creator = created_by(pod).map(|r| liveness(ctx, r));
    let creator_dead_for = match creator {
        Some(Liveness::Dead { since }) => Some(secs(now - since)),
        _ => None,
    };
    if deadline_exceeded(pod) {
        return Verdict::End(EndReason::MaxTtl, max_ttl_message(record));
    }
    if let Some((reason, message)) = pod_failure(pod) {
        let starting = !(ctx.ready_seen || was_attached(record));
        if starting && creator_dead_for.is_none() && age < ctx.startup_timeout + STARTUP_SLACK {
            // The creating replica's wait_ready reports and ends start failures.
            return Verdict::Keep;
        }
        let reason = if starting && reason == EndReason::Crashed {
            EndReason::StartupFailed
        } else {
            reason
        };
        return Verdict::End(reason, message);
    }
    if !record.spec.ttl.max.is_zero() && age >= record.spec.ttl.max {
        return Verdict::End(EndReason::MaxTtl, max_ttl_message(record));
    }
    match record.state {
        SessionState::Starting => {
            if creator_dead_for.is_some_and(|d| d >= ORPHAN_GRACE) {
                return Verdict::End(
                    EndReason::Orphaned,
                    "the broker replica that started the session is gone".into(),
                );
            }
            // A session seen Ready that is no longer ready is left to its probes, the node
            // checks and its TTLs.
            if !ctx.ready_seen && age >= ctx.startup_timeout + STARTUP_SLACK {
                let (reason, message) = timeout_failure(Some(pod), ctx.startup_timeout.as_secs());
                return Verdict::End(reason, message);
            }
            Verdict::Keep
        }
        SessionState::Ready => {
            let (live, dead_since) = live_attachments(&record.attachments, &ctx.replicas, now);
            if live > 0 {
                return Verdict::Keep;
            }
            let idle_from = [record.idle_since, record.ready_at, dead_since]
                .into_iter()
                .flatten()
                .max()
                .unwrap_or(record.created_at);
            let idle = secs(now - idle_from);
            if record.spec.implicit {
                if idle >= ORPHAN_GRACE {
                    return Verdict::End(
                        EndReason::Orphaned,
                        "no broker replica holds a connection to the session".into(),
                    );
                }
            } else if idle >= record.spec.ttl.idle {
                return Verdict::End(
                    EndReason::IdleTimeout,
                    encode_end_message(&format!(
                        "no client was attached for {} seconds (idle TTL)",
                        record.spec.ttl.idle.as_secs()
                    )),
                );
            }
            Verdict::Keep
        }
        _ => Verdict::Keep,
    }
}

fn max_ttl_message(record: &SessionRecord) -> String {
    format!(
        "the session reached its maximum lifetime of {} seconds",
        record.spec.ttl.max.as_secs()
    )
}

/// Whether a slot Lease is leaked: its holder has no live pod, and the Lease is older than
/// [`SLOT_LEAK_AFTER`] (create claims the slot shortly before the pod exists) or the holder's
/// pod is known to be gone.
pub fn slot_leaked(
    holder_live: bool,
    holder_ended: bool,
    lease_created: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    if holder_live {
        return false;
    }
    holder_ended || lease_created.is_some_and(|c| secs(now - c) >= SLOT_LEAK_AFTER)
}

/// Whether a reaper deletes a pod of this installation whose seal verifies but is still pending
/// (S2-03; the cache's `unbound` pods): once it is older than [`PENDING_SEAL_GRACE`] (its
/// creator never bound it). Such a pod is never a session or a claimable warm pod; deleting it
/// frees its name and its node resources.
pub fn unbound_expired(pod: &Pod, now: DateTime<Utc>) -> bool {
    if pod.metadata.deletion_timestamp.is_some() {
        return false;
    }
    let created = pod.metadata.creation_timestamp.as_ref().map(to_chrono);
    created.is_some_and(|c| secs(now - c) >= PENDING_SEAL_GRACE)
}

/// The end message of a session whose pod gained ephemeral containers (S2-12).
pub const TAMPERED_MESSAGE: &str =
    "the session pod was changed after its start (ephemeral containers were added)";

#[cfg(test)]
mod tests;
