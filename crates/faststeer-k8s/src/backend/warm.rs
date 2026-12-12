//! The warm pool on the cluster (FS-R11): the replenish loop and the compare-and-swap claim. The
//! decisions are the pure functions of [`crate::warm`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use faststeer_core::labels::label;
use faststeer_core::metrics as m;
use faststeer_core::{BackendError, SessionEvent, SessionRecord, SessionSpec, WarmPoolStatus};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{DeleteParams, Patch, PatchParams, PostParams, Preconditions};
use rand::seq::SliceRandom;
use tokio_util::sync::CancellationToken;

use super::{CallError, KubeBackend};
use crate::pod::{build_session_pod_with, build_warm_pod_from_with, warm_template};
use crate::reaper::{Liveness, STARTUP_SLACK};
use crate::record::try_record_from_pod;
use crate::seal::{is_bound, seal_pod};
use crate::warm::{
    MAX_CLAIM_ATTEMPTS, PlanInput, WARM_SHAPE_ANNOTATION, WarmDelete, WarmPod, claim_check,
    claim_patch, free_ordinal, plan, runs_as_created, shape_digest, spec_for_log, warm_pod_name,
};

/// Interval of the replenish loop when nothing wakes it.
pub const WARM_INTERVAL: Duration = Duration::from_secs(10);
/// Shortest pause between two replenish rounds.
const WARM_MIN_SPACING: Duration = Duration::from_secs(1);
/// First and longest pause after warm pods of a key failed or could not be created.
const BACKOFF_MIN: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// How long after a claim a session counts as ready (see [`super::StartOptions`]).
pub const WARM_CLAIM_SETTLE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug)]
struct Backoff {
    failures: u32,
    until: DateTime<Utc>,
}

/// State the replenish loop keeps between rounds.
#[derive(Debug, Default)]
pub(crate) struct WarmState {
    backoff: BTreeMap<String, Backoff>,
    /// Pool state per configured key, for `status()`.
    pub view: Vec<WarmPoolStatus>,
}

impl WarmState {
    fn failed(&mut self, key: &str, now: DateTime<Utc>) {
        let b = self.backoff.entry(key.to_string()).or_insert(Backoff {
            failures: 0,
            until: now,
        });
        b.failures = b.failures.saturating_add(1);
        let pause = BACKOFF_MIN
            .saturating_mul(1 << (b.failures - 1).min(10))
            .min(BACKOFF_MAX);
        b.until = now + chrono::Duration::from_std(pause).unwrap_or_default();
    }

    fn waiting(&self, key: &str, now: DateTime<Utc>) -> bool {
        self.backoff.get(key).is_some_and(|b| b.until > now)
    }
}

/// One replenish action, for logs and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WarmAction {
    Deleted(String, WarmDelete),
    Created(String),
}

impl KubeBackend {
    pub(super) fn warm_state(&self) -> MutexGuard<'_, WarmState> {
        self.warm.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The warm pod `name` of `key` as this replica would create it now (image gate, pod hook and
    /// shape annotation applied; not sealed).
    fn warm_pod(&self, key: &str, name: &str) -> Option<Pod> {
        let t = warm_template(&self.cfg, key)?;
        let t = self.gate_image(&t).unwrap_or(t);
        let mut pod = match build_warm_pod_from_with(
            &t,
            &self.cfg,
            name,
            &self.replica.pod_name,
            self.forwarder_spec(self.forwarder_image()),
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(image = key, error = %e, "cannot build warm pods of this image");
                return None;
            }
        };
        pod.metadata.namespace = Some(self.namespace.clone());
        if let Some(hook) = &self.opts.pod_hook {
            hook(&mut pod);
        }
        let shape = shape_digest(&pod);
        pod.metadata
            .annotations
            .get_or_insert_with(Default::default)
            .insert(WARM_SHAPE_ANNOTATION.into(), shape);
        Some(pod)
    }

    pub(super) async fn warm_loop(self: Arc<Self>, shutdown: CancellationToken) {
        let every = self.opts.warm_interval.unwrap_or(WARM_INTERVAL);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = self.warm_wake.notified() => {}
                _ = tokio::time::sleep(every) => {}
            }
            let actions = self.warm_round(Utc::now()).await;
            if !actions.is_empty() {
                tracing::debug!(?actions, "warm pool round");
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(WARM_MIN_SPACING) => {}
            }
        }
    }

    /// One replenish round at `now`: deletes what [`plan`] says, then creates the missing warm
    /// pods (lowest free number first; another replica holding the name ends the round for that
    /// key), with a per-key backoff after failures.
    pub(crate) async fn warm_round(&self, now: DateTime<Utc>) -> Vec<WarmAction> {
        let (pods, used) = {
            let c = self.lock();
            if !c.synced() {
                return Vec::new();
            }
            // With a key the cache holds only warm pods with a bound seal; one without would get
            // no shape here, so it would never be claimed and would be deleted as stale.
            let sealed = self.opts.seal_key.is_some();
            let pods: Vec<WarmPod> = c
                .warm
                .values()
                .filter_map(|p| {
                    let mut w = WarmPod::from_pod(p)?;
                    if sealed && !is_bound(p) {
                        w.shape = None;
                    }
                    Some(w)
                })
                .collect();
            let used: BTreeSet<String> = c
                .warm
                .keys()
                .chain(c.unbound.keys())
                .cloned()
                .chain(c.live.values().map(|e| e.record.pod_name.clone()))
                .collect();
            (pods, used)
        };
        let desired: BTreeMap<String, u32> = self
            .cfg
            .warm_pool()
            .into_iter()
            .filter(|(_, n)| *n > 0)
            .collect();
        if desired.is_empty() && pods.is_empty() {
            self.warm_state().view.clear();
            return Vec::new();
        }
        let shapes: BTreeMap<String, String> = desired
            .keys()
            .filter_map(|k| {
                let p = self.warm_pod(k, "fs-warm-template")?;
                let s = p.metadata.annotations?.remove(WARM_SHAPE_ANNOTATION)?;
                Some((k.clone(), s))
            })
            .collect();
        let me = self.replica.pod_name.clone();
        let alive: BTreeMap<String, bool> = {
            let mut view = self.replicas();
            let listed = view.listed;
            pods.iter()
                .filter_map(|p| p.created_by.clone())
                .map(|c| {
                    let a = !listed || view.liveness(&c, &me, now) == Liveness::Alive;
                    (c, a)
                })
                .collect()
        };
        let alive_fn = |r: &str| alive.get(r).copied().unwrap_or(true);
        let p = plan(
            &pods,
            &PlanInput {
                desired: &desired,
                shapes: &shapes,
                now,
                startup_grace: self.cfg.sessions.startup_timeout() + STARTUP_SLACK,
                me: &me,
                alive: &alive_fn,
            },
        );
        for s in &p.status {
            metrics::gauge!(m::WARM_PODS, m::label::IMAGE => s.key.clone(), m::label::STATE => "ready")
                .set(f64::from(s.ready));
            let starting = p.starting.get(&s.key).copied().unwrap_or(0);
            metrics::gauge!(m::WARM_PODS, m::label::IMAGE => s.key.clone(), m::label::STATE => "starting")
                .set(f64::from(starting));
        }
        {
            let mut st = self.warm_state();
            st.view = p.status.clone();
            for s in &p.status {
                if s.ready >= s.desired {
                    st.backoff.remove(&s.key);
                }
            }
        }

        let mut actions = Vec::new();
        for (wp, why) in &p.deletes {
            if *why == WarmDelete::Failed {
                self.warm_state().failed(&wp.key, now);
            }
            let dp = DeleteParams {
                grace_period_seconds: Some(faststeer_core::backend::DELETE_GRACE_SECONDS),
                preconditions: Some(Preconditions {
                    uid: Some(wp.uid.clone()).filter(|u| !u.is_empty()),
                    resource_version: Some(wp.resource_version.clone()).filter(|v| !v.is_empty()),
                }),
                ..Default::default()
            };
            match self
                .call("delete", "pods", self.pods.delete(&wp.name, &dp))
                .await
            {
                Ok(_) => {
                    metrics::counter!(m::REAPER_ACTIONS_TOTAL, m::label::REASON => why.as_str())
                        .increment(1);
                    tracing::info!(pod = %wp.name, image = %wp.key, reason = why.as_str(), "deleted a warm pod");
                    actions.push(WarmAction::Deleted(wp.name.clone(), *why));
                }
                // Claimed or changed meanwhile (resourceVersion precondition), or gone.
                Err(e) if matches!(e.code(), Some(404 | 409)) => {}
                Err(e) => {
                    tracing::warn!(pod = %wp.name, error = ?e, "could not delete a warm pod")
                }
            }
        }

        let mut used = used;
        for (key, n) in &p.create {
            if self.warm_state().waiting(key, now) {
                continue;
            }
            for _ in 0..*n {
                let ord = free_ordinal(&self.cfg.sessions.instance, key, &used);
                let name = warm_pod_name(&self.cfg.sessions.instance, key, ord);
                let Some(mut pod) = self.warm_pod(key, &name) else {
                    break;
                };
                if let Some(k) = &self.opts.seal_key {
                    seal_pod(k, &mut pod, Utc::now());
                }
                used.insert(name.clone());
                match self
                    .call(
                        "create",
                        "pods",
                        self.pods.create(&PostParams::default(), &pod),
                    )
                    .await
                {
                    Ok(created) => {
                        let sealed = match self.seal_created_warm(&pod, created).await {
                            Ok(p) => p,
                            Err(e) => {
                                tracing::warn!(image = %key, pod = %name, error = %e, "deleted a warm pod this replica could not seal");
                                self.warm_state().failed(key, now);
                                break;
                            }
                        };
                        self.lock().insert_warm(sealed);
                        actions.push(WarmAction::Created(name));
                    }
                    // Another replica replenishes this key right now; look again next round.
                    Err(CallError::Api(s)) if s.is_already_exists() => break,
                    Err(e) => {
                        tracing::warn!(image = %key, error = ?e, "could not create a warm pod");
                        if matches!(e, CallError::Unreachable) {
                            let _ = self.delete_pod(&name, None).await;
                        }
                        self.warm_state().failed(key, now);
                        break;
                    }
                }
            }
        }
        if actions.iter().any(|a| matches!(a, WarmAction::Created(_))) {
            self.changed.notify_waiters();
        }
        actions
    }

    /// The warm pod this replica's create of `sent` returned, checked and sealed: it must run as
    /// sent with no node chosen at create ([`runs_as_created`]: a mutating admission that
    /// changed it makes the pod useless), and with a seal key its seal is bound to its UID
    /// ([`KubeBackend::bind_seal`]). On an error the pod is deleted (UID precondition).
    async fn seal_created_warm(&self, sent: &Pod, created: Pod) -> Result<Pod, String> {
        let checked = runs_as_created(&created, sent)
            .map_err(|d| format!("the cluster changed the pod at create: {d}"));
        let sealed = match (checked, &self.opts.seal_key) {
            (Err(e), _) => Err(e),
            (Ok(()), Some(k)) => self.bind_seal(k, &created).await.map_err(|e| e.to_string()),
            (Ok(()), None) => return Ok(created),
        };
        if sealed.is_err() {
            let name = created.metadata.name.as_deref().unwrap_or_default();
            tracing::debug!(
                pod = %name,
                sent = %spec_for_log(sent),
                created = %spec_for_log(&created),
                "the warm pod as sent and as the API server returned it"
            );
            if let Err(e) = self.delete_pod(name, created.metadata.uid.as_deref()).await {
                tracing::warn!(pod = %name, error = %e, "could not delete a warm pod; the reaper deletes it");
            }
        }
        sealed
    }

    /// Why the cached warm pod `p` cannot serve a request for `key` whose pod would be `want`,
    /// or `Ok`: [`claim_check`], and with a seal key a seal bound to the pod's UID.
    fn warm_claim_check(
        &self,
        p: &Pod,
        key: &str,
        shape: &str,
        want: &Pod,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        if self.opts.seal_key.is_some() && !is_bound(p) {
            return Err("the seal is not bound to the pod".into());
        }
        claim_check(p, key, shape, want, now)
    }

    /// Claims a Ready warm pod for `spec`, whose own pod would be `want` (built, hooked; the
    /// caller already holds the team slot). Candidates are the warm pods of the image whose
    /// shape equals `want`'s and that run as built, tried in random order (so replicas rarely
    /// collide); each claim is a merge patch conditioned on the pod's `resourceVersion`. A
    /// conflict or a vanished pod moves on to the next candidate; a refusal (admission policy,
    /// RBAC) gives up so the request starts its own pod. `Ok(None)`: start a pod. `Err`: the
    /// outcome of a claim is unknown (API unreachable twice); the slot is kept for the reaper,
    /// since the claim may have landed.
    pub(super) async fn claim_warm(
        &self,
        spec: &SessionSpec,
        want: &Pod,
    ) -> Result<Option<SessionRecord>, BackendError> {
        let shape = shape_digest(want);
        let now = Utc::now();
        let all: Vec<Arc<Pod>> = self.lock().warm.values().cloned().collect();
        let mut candidates = Vec::new();
        for p in all {
            match self.warm_claim_check(&p, &spec.image.key, &shape, want, now) {
                Ok(()) => candidates.push(p),
                Err(reason) => tracing::debug!(
                    pod = p.metadata.name.as_deref().unwrap_or_default(),
                    session_id = %spec.id,
                    reason = %reason,
                    "warm candidate skipped"
                ),
            }
        }
        if candidates.is_empty() {
            return Ok(None);
        }
        candidates.shuffle(&mut rand::rng());
        for pod in candidates.into_iter().take(MAX_CLAIM_ATTEMPTS) {
            let name = pod.metadata.name.clone().unwrap_or_default();
            let uid = pod.metadata.uid.clone();
            let Ok(claim) = claim_patch(
                &pod,
                spec,
                &self.cfg.sessions.instance,
                Utc::now(),
                self.opts.seal_key.as_ref(),
            ) else {
                return Ok(None);
            };
            let r = self
                .call(
                    "patch",
                    "pods",
                    self.pods
                        .patch(&name, &PatchParams::default(), &Patch::Merge(&claim.patch)),
                )
                .await;
            match r {
                Ok(p) => return self.claimed(spec, p).await.map(Some),
                Err(e) if matches!(e.code(), Some(404 | 409)) => {
                    tracing::debug!(pod = %name, session_id = %spec.id, "warm pod taken or changed meanwhile; trying the next");
                }
                Err(CallError::Unreachable) => {
                    match self.call("get", "pods", self.pods.get_opt(&name)).await {
                        Ok(Some(p))
                            if p.metadata.uid == uid
                                && p.metadata
                                    .labels
                                    .as_ref()
                                    .and_then(|l| l.get(label::SESSION_ID))
                                    .map(String::as_str)
                                    == Some(spec.id.as_str()) =>
                        {
                            return self.claimed(spec, p).await.map(Some);
                        }
                        Ok(_) => {}
                        Err(_) => {
                            return Err(BackendError::Unavailable(
                                "the Kubernetes API is unreachable while claiming a warm pod"
                                    .into(),
                            ));
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(pod = %name, error = ?e, "the cluster refused a warm pod claim; starting a new pod");
                    return Ok(None);
                }
            }
        }
        Ok(None)
    }

    /// Takes a pod this replica claimed into the cache and announces it.
    async fn claimed(&self, spec: &SessionSpec, p: Pod) -> Result<SessionRecord, BackendError> {
        let record = match try_record_from_pod(&p) {
            Ok(r) => r,
            Err(e) => {
                let _ = self
                    .delete_pod(
                        p.metadata.name.as_deref().unwrap_or_default(),
                        p.metadata.uid.as_deref(),
                    )
                    .await;
                return Err(BackendError::Unavailable(format!(
                    "the claimed warm pod could not be read back: {e}"
                )));
            }
        };
        let announced = self.lock().insert_claimed(p);
        self.publish(announced.map(SessionEvent::Upserted).into_iter().collect());
        self.warm_wake.notify_one();
        tracing::info!(session_id = %spec.id, pod = %record.pod_name, "claimed a warm pod");
        Ok(record)
    }

    /// Every warm pod in this replica's cache with why it could or could not serve `spec` now
    /// (`Ok` = claimable), as `create` would judge it. For diagnostics (cluster tests, debug
    /// endpoints); it changes nothing.
    pub fn warm_candidates(&self, spec: &SessionSpec) -> Vec<(String, Result<(), String>)> {
        let gated = self.gate_image(spec);
        let spec = gated.as_ref().unwrap_or(spec);
        let mut want = match build_session_pod_with(
            spec,
            &self.cfg,
            Utc::now(),
            self.forwarder_spec(self.forwarder_image()),
        ) {
            Ok(p) => p,
            Err(e) => return vec![(String::new(), Err(format!("the request's pod: {e}")))],
        };
        want.metadata.namespace = Some(self.namespace.clone());
        if let Some(hook) = &self.opts.pod_hook {
            hook(&mut want);
        }
        let shape = shape_digest(&want);
        let now = Utc::now();
        self.lock()
            .warm
            .values()
            .map(|p| {
                (
                    p.metadata.name.clone().unwrap_or_default(),
                    self.warm_claim_check(p, &spec.image.key, &shape, &want, now),
                )
            })
            .collect()
    }

    /// Pool state per configured key, from the last round.
    pub(super) fn warm_view(&self) -> Vec<WarmPoolStatus> {
        self.warm_state().view.clone()
    }
}
