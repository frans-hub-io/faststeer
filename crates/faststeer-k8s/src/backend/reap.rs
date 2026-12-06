//! The reaper loop: runs [`crate::reaper::decide`] on every live session pod and
//! [`crate::reaper::slot_leaked`] on every slot Lease, then ends, finishes or force-ends sessions
//! and deletes leaked slots, all with UID preconditions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use faststeer_core::labels::annotation;
use faststeer_core::metrics as m;
use faststeer_core::{EndReason, SessionId, SessionState};
use k8s_openapi::api::core::v1::{Node, Pod};
use rand::Rng;
use tokio_util::sync::CancellationToken;

use super::{CallError, KubeBackend};
use crate::reaper::{
    Liveness, NodeHealth, REAPER_INTERVAL, REAPER_JITTER, ReapContext, Verdict, decide,
    slot_leaked, unbound_expired,
};
use crate::record::{to_chrono, try_record_from_pod};

/// Pods not ready (or terminating) for this long get their node checked.
const NODE_CHECK_AFTER: chrono::Duration = chrono::Duration::seconds(30);

/// State the reaper keeps between ticks.
#[derive(Debug, Default)]
pub(crate) struct ReaperState {
    /// Pod UID -> first tick that saw an end reason without a deletion.
    pub ending_seen: BTreeMap<String, DateTime<Utc>>,
    /// Node reads were refused (no RBAC); node checks are off.
    pub nodes_forbidden: bool,
}

/// One reaper action, for logs and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    End(SessionId, EndReason),
    Finish(SessionId),
    SlotReleased(String),
    UnboundDeleted(String),
}

fn condition<'a>(pod: &'a Pod, kind: &str) -> Option<&'a k8s_openapi::api::core::v1::PodCondition> {
    pod.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .and_then(|cs| cs.iter().find(|c| c.type_ == kind))
}

/// Whether the node of a pod deserves a look: the pod has been not ready, or terminating, for
/// a while.
fn suspicious(pod: &Pod, now: DateTime<Utc>) -> bool {
    if pod
        .spec
        .as_ref()
        .and_then(|s| s.node_name.as_ref())
        .is_none()
    {
        return false;
    }
    if let Some(d) = &pod.metadata.deletion_timestamp {
        return now - to_chrono(d) >= NODE_CHECK_AFTER;
    }
    match condition(pod, "Ready") {
        Some(c) if c.status != "True" => c
            .last_transition_time
            .as_ref()
            .is_some_and(|t| now - to_chrono(t) >= NODE_CHECK_AFTER),
        _ => false,
    }
}

/// Health of a Node object.
pub(crate) fn node_health(node: Option<&Node>) -> NodeHealth {
    let Some(node) = node else {
        return NodeHealth::Gone;
    };
    let ready = node
        .status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .and_then(|cs| cs.iter().find(|c| c.type_ == "Ready"));
    match ready {
        Some(c) if c.status != "True" => NodeHealth::NotReady {
            since: c
                .last_transition_time
                .as_ref()
                .map(to_chrono)
                .unwrap_or(DateTime::UNIX_EPOCH),
        },
        _ => NodeHealth::Unknown,
    }
}

fn verdict_reason(v: &Verdict) -> Option<EndReason> {
    match v {
        Verdict::End(r, _) | Verdict::ForceEnd(r, _) => Some(*r),
        _ => None,
    }
}

impl KubeBackend {
    pub(super) async fn reaper_loop(self: Arc<Self>, shutdown: CancellationToken) {
        loop {
            let jitter = rand::rng().random_range(0..=2 * REAPER_JITTER.as_millis() as u64);
            let base = self.opts.reaper_interval.unwrap_or(REAPER_INTERVAL);
            let wait = (base + Duration::from_millis(jitter)).saturating_sub(REAPER_JITTER);
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            let actions = self.reap_once(Utc::now()).await;
            if !actions.is_empty() {
                tracing::debug!(?actions, "reaper pass");
            }
        }
    }

    async fn node_healths(&self, names: BTreeSet<String>) -> BTreeMap<String, NodeHealth> {
        let mut out = BTreeMap::new();
        if self.reaper().nodes_forbidden {
            return out;
        }
        for n in names {
            match self.call("get", "nodes", self.nodes.get_opt(&n)).await {
                Ok(node) => {
                    out.insert(n, node_health(node.as_ref()));
                }
                Err(CallError::Api(s)) if s.code == 403 => {
                    tracing::warn!(
                        "node reads are forbidden; sessions on lost nodes end only when their pods fail (grant get on nodes to enable node checks)"
                    );
                    self.reaper().nodes_forbidden = true;
                    return out;
                }
                Err(_) => {}
            }
        }
        out
    }

    /// One reaper pass at `now`. Returns what it did.
    pub(crate) async fn reap_once(&self, now: DateTime<Utc>) -> Vec<Action> {
        if !self.lock().synced() {
            return Vec::new();
        }
        let listed = self.refresh_replicas().await;
        let (entries, ever_ready): (Vec<_>, BTreeSet<SessionId>) = {
            let c = self.lock();
            (c.live.values().cloned().collect(), c.ever_ready.clone())
        };
        let node_names: BTreeSet<String> = entries
            .iter()
            .filter(|e| suspicious(&e.pod, now))
            .filter_map(|e| e.pod.spec.as_ref().and_then(|s| s.node_name.clone()))
            .collect();
        let nodes = self.node_healths(node_names).await;
        let startup_timeout = self.cfg.sessions.startup_timeout();

        let mut plans = Vec::new();
        {
            let mut st = self.reaper();
            let live_uids: BTreeSet<&str> =
                entries.iter().map(|e| e.record.pod_uid.as_str()).collect();
            st.ending_seen
                .retain(|uid, _| live_uids.contains(uid.as_str()));
            for e in &entries {
                let r = &e.record;
                let ending = r.end_reason.is_some() && e.pod.metadata.deletion_timestamp.is_none();
                let ending_seen_since = if ending {
                    Some(*st.ending_seen.entry(r.pod_uid.clone()).or_insert(now))
                } else {
                    st.ending_seen.remove(&r.pod_uid);
                    None
                };
                let replicas = if listed {
                    self.liveness_context(&e.pod, &r.attachments, now)
                } else {
                    // Without a replica list every replica counts as alive: nothing is idle
                    // or orphaned through a replica's death this pass.
                    e.pod
                        .metadata
                        .annotations
                        .iter()
                        .flat_map(|a| a.get(annotation::CREATED_BY))
                        .chain(r.attachments.keys())
                        .map(|n| (n.clone(), Liveness::Alive))
                        .collect()
                };
                let ctx = ReapContext {
                    now,
                    startup_timeout,
                    replicas,
                    node: r
                        .node
                        .as_ref()
                        .and_then(|n| nodes.get(n).cloned())
                        .unwrap_or_default(),
                    ready_seen: r.state == SessionState::Ready || ever_ready.contains(&r.spec.id),
                    ending_seen_since,
                };
                let v = decide(r, &e.pod, &ctx);
                if v != Verdict::Keep {
                    plans.push((r.spec.id.clone(), v, ctx));
                }
            }
        }

        let mut actions = Vec::new();
        for (id, verdict, ctx) in plans {
            let result = match &verdict {
                Verdict::Keep => continue,
                Verdict::FinishEnd => {
                    let reason = self
                        .lock()
                        .live
                        .get(&id)
                        .and_then(|e| e.record.end_reason)
                        .unwrap_or(EndReason::Unknown);
                    self.end_with(&id, reason, None, None, false, None)
                        .await
                        .map(|ended| ended.then_some(Action::Finish(id.clone())))
                }
                Verdict::End(reason, message) | Verdict::ForceEnd(reason, message) => {
                    let force = matches!(verdict, Verdict::ForceEnd(..));
                    let expected = verdict.clone();
                    let recheck = move |p: &Pod| -> bool {
                        let Ok(rec) = try_record_from_pod(p) else {
                            return false;
                        };
                        if force {
                            return true;
                        }
                        let mut ctx = ctx.clone();
                        ctx.now = Utc::now().max(ctx.now);
                        // A replica that attached since the decision is alive.
                        for r in rec.attachments.keys() {
                            ctx.replicas.entry(r.clone()).or_insert(Liveness::Alive);
                        }
                        verdict_reason(&decide(&rec, p, &ctx)) == verdict_reason(&expected)
                    };
                    self.end_with(
                        &id,
                        *reason,
                        Some(message.clone()),
                        None,
                        force,
                        Some(&recheck),
                    )
                    .await
                    .map(|ended| ended.then_some(Action::End(id.clone(), *reason)))
                }
            };
            match result {
                Ok(Some(a)) => {
                    if let Action::End(_, reason) = &a {
                        metrics::counter!(m::REAPER_ACTIONS_TOTAL, m::label::REASON => reason.as_str())
                            .increment(1);
                        tracing::info!(session_id = %id, reason = reason.as_str(), "reaper ended a session");
                    }
                    actions.push(a);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(session_id = %id, error = %e, "reaper could not end a session")
                }
            }
        }
        actions.extend(self.reap_slots(now).await);
        actions.extend(self.reap_unbound(now, listed).await);
        actions
    }

    /// Deletes the pods whose seal verifies but is not accepted once [`unbound_expired`] says so
    /// (UID precondition; a pod re-sealed meanwhile has left the set).
    async fn reap_unbound(&self, now: DateTime<Utc>, listed: bool) -> Vec<Action> {
        let pods: Vec<Arc<Pod>> = self.lock().unbound.values().cloned().collect();
        let mut out = Vec::new();
        for p in pods {
            let creator = p
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(annotation::CREATED_BY))
                .map(|c| {
                    if listed {
                        self.replicas()
                            .liveness(c, self.replica.pod_name.as_str(), now)
                    } else {
                        Liveness::Alive
                    }
                });
            if !unbound_expired(&p, crate::seal::is_pending(&p), creator, now) {
                continue;
            }
            let name = p.metadata.name.clone().unwrap_or_default();
            match self.delete_pod(&name, p.metadata.uid.as_deref()).await {
                Ok(()) => {
                    metrics::counter!(m::REAPER_ACTIONS_TOTAL, m::label::REASON => "unbound_seal")
                        .increment(1);
                    tracing::info!(pod = %name, "reaper deleted a pod whose seal is not bound to it");
                    out.push(Action::UnboundDeleted(name));
                }
                Err(e) => tracing::warn!(pod = %name, error = %e, "reaper could not delete a pod"),
            }
        }
        out
    }

    /// Liveness of the creator and of every attached replica.
    fn liveness_context(
        &self,
        pod: &Pod,
        attachments: &BTreeMap<String, u32>,
        now: DateTime<Utc>,
    ) -> BTreeMap<String, Liveness> {
        let mut view = self.replicas();
        let me = self.replica.pod_name.as_str();
        pod.metadata
            .annotations
            .iter()
            .flat_map(|a| a.get(annotation::CREATED_BY))
            .chain(attachments.keys())
            .map(|n| (n.clone(), view.liveness(n, me, now)))
            .collect()
    }

    async fn reap_slots(&self, now: DateTime<Utc>) -> Vec<Action> {
        let leaked: Vec<(String, String)> = {
            let c = self.lock();
            c.slots
                .iter()
                .filter(|(_, s)| {
                    let holder = s.holder.as_deref().and_then(|h| SessionId::parse(h).ok());
                    let live = holder.as_ref().is_some_and(|h| c.live.contains_key(h));
                    let ended = holder
                        .as_ref()
                        .is_some_and(|h| c.ended.iter().any(|r| &r.spec.id == h));
                    slot_leaked(live, ended, s.created, now)
                })
                .map(|(n, s)| (n.clone(), s.uid.clone()))
                .collect()
        };
        let mut out = Vec::new();
        for (name, uid) in leaked {
            match self.release_slot(&name, &uid).await {
                Ok(()) => {
                    metrics::counter!(m::REAPER_ACTIONS_TOTAL, m::label::REASON => "leaked_slot")
                        .increment(1);
                    tracing::info!(slot = %name, "reaper released a leaked slot");
                    out.push(Action::SlotReleased(name));
                }
                Err(e) => {
                    tracing::warn!(slot = %name, error = %e, "reaper could not release a slot")
                }
            }
        }
        out
    }
}
