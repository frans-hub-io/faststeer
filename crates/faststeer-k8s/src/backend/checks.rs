//! Background checks that feed [`faststeer_core::BackendStatus`]: the egress probe (FS-R29) and
//! the pre-pull status (FS-R12).

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use faststeer_core::config::EgressVerify;
use faststeer_core::labels::label;
use faststeer_core::metrics as m;
use faststeer_core::{EgressStatus, SessionSpec};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{DeleteParams, ListParams, PostParams, Preconditions};
use tokio_util::sync::CancellationToken;

use super::{CallError, KubeBackend};
use crate::egress::{
    PROBE_CONTAINER, PROBE_ENFORCED, PROBE_NOT_ENFORCED, build_probe_pod, probe_pod_name,
    reachable_targets,
};
use crate::prepull::{PREPULL_LABEL, PrepullView, pod_selector, prepull_view};

/// Retry interval after an inconclusive probe.
const PROBE_RETRY: Duration = Duration::from_secs(60);
/// Interval of the pre-pull status poll.
pub const PREPULL_INTERVAL: Duration = Duration::from_secs(30);

/// Outcome of one probe run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    Enforced,
    NotEnforced(Vec<String>),
    Inconclusive(String),
}

/// Pre-pull state and the keys already warned about.
#[derive(Debug, Default)]
pub(crate) struct PrepullState {
    pub view: PrepullView,
    pub warned: std::collections::BTreeSet<String>,
}

/// The status after a probe: definitive outcomes replace it, inconclusive ones keep a previous
/// definitive result.
pub(crate) fn next_egress_status(
    prev: &EgressStatus,
    outcome: &ProbeOutcome,
    now: chrono::DateTime<Utc>,
) -> EgressStatus {
    match outcome {
        ProbeOutcome::Enforced => EgressStatus::Enforced { checked_at: now },
        ProbeOutcome::NotEnforced(r) => EgressStatus::NotEnforced {
            checked_at: now,
            reachable: r.clone(),
        },
        ProbeOutcome::Inconclusive(_) => match prev {
            EgressStatus::Enforced { .. } | EgressStatus::NotEnforced { .. } => prev.clone(),
            _ => EgressStatus::Unknown,
        },
    }
}

impl KubeBackend {
    pub(super) fn set_egress(&self, s: EgressStatus) {
        metrics::gauge!(m::EGRESS_ENFORCED).set(s.gauge());
        *self.egress.lock().unwrap_or_else(|e| e.into_inner()) = s;
    }

    pub(super) fn egress_status(&self) -> EgressStatus {
        self.egress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) async fn egress_loop(self: Arc<Self>, shutdown: CancellationToken) {
        if self.cfg.egress.verify == EgressVerify::Off {
            self.set_egress(EgressStatus::Skipped);
            return;
        }
        let interval = Duration::from_secs(self.cfg.egress.probe_interval_seconds.max(60));
        loop {
            let outcome = tokio::select! {
                _ = shutdown.cancelled() => return,
                o = self.run_egress_probe() => o,
            };
            let next = next_egress_status(&self.egress_status(), &outcome, Utc::now());
            match &outcome {
                ProbeOutcome::Enforced => {
                    tracing::info!("egress probe: the session network policy is enforced")
                }
                ProbeOutcome::NotEnforced(r) => tracing::error!(
                    reachable = ?r,
                    verify = ?self.cfg.egress.verify,
                    "egress probe: session pods reached targets that must be blocked; the CNI does not enforce the session NetworkPolicy"
                ),
                ProbeOutcome::Inconclusive(why) => {
                    tracing::warn!(reason = %why, "egress probe was inconclusive; retrying in 60 seconds")
                }
            }
            self.set_egress(next);
            let wait = if matches!(outcome, ProbeOutcome::Inconclusive(_)) {
                PROBE_RETRY.min(interval)
            } else {
                interval
            };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// The image of the probe: [`super::StartOptions::broker_image`], else the image of this
    /// replica's own pod (container `faststeer`, or the first one).
    async fn broker_image(&self) -> Result<String, String> {
        if let Some(i) = &self.opts.broker_image {
            return Ok(i.clone());
        }
        let pods: kube::Api<Pod> =
            kube::Api::namespaced(self.client.clone(), &self.broker_namespace);
        let me = self
            .call("get", "pods", pods.get_opt(&self.replica.pod_name))
            .await
            .map_err(|e| format!("could not read the broker pod: {}", e.into_backend()))?
            .ok_or("the broker pod was not found")?;
        let cs = me.spec.map(|s| s.containers).unwrap_or_default();
        cs.iter()
            .find(|c| c.name == "faststeer")
            .or(cs.first())
            .and_then(|c| c.image.clone())
            .ok_or_else(|| "the broker pod has no image".to_string())
    }

    async fn delete_probe(&self, name: &str, uid: Option<String>) {
        let dp = DeleteParams {
            grace_period_seconds: Some(0),
            preconditions: uid.map(|u| Preconditions {
                uid: Some(u),
                resource_version: None,
            }),
            ..Default::default()
        };
        if let Err(e) = self
            .call("delete", "pods", self.pods.delete(name, &dp))
            .await
            && e.code() != Some(404)
        {
            tracing::warn!(error = ?e, "could not delete the egress probe pod");
        }
    }

    /// Creates the probe pod, waits for it to finish, reads the result and deletes it.
    pub(crate) async fn run_egress_probe(&self) -> ProbeOutcome {
        let image = match self.broker_image().await {
            Ok(i) => i,
            Err(e) => return ProbeOutcome::Inconclusive(e),
        };
        let name = probe_pod_name(&self.replica);
        let mut pod = build_probe_pod(&self.replica, &self.cfg, &image);
        pod.metadata.namespace = Some(self.namespace.clone());
        self.delete_probe(&name, None).await;
        let deadline = tokio::time::Instant::now() + self.opts.probe_timeout;
        let created = loop {
            match self
                .call(
                    "create",
                    "pods",
                    self.pods.create(&PostParams::default(), &pod),
                )
                .await
            {
                Ok(p) => break p,
                Err(CallError::Api(s))
                    if s.is_already_exists() && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(self.opts.probe_poll).await;
                }
                Err(e) => {
                    return ProbeOutcome::Inconclusive(format!(
                        "could not create the probe pod: {}",
                        e.into_backend()
                    ));
                }
            }
        };
        let uid = created.metadata.uid.clone();
        let outcome = loop {
            if tokio::time::Instant::now() >= deadline {
                break ProbeOutcome::Inconclusive(format!(
                    "the probe pod did not finish within {} seconds",
                    self.opts.probe_timeout.as_secs()
                ));
            }
            tokio::time::sleep(self.opts.probe_poll).await;
            let p = match self.call("get", "pods", self.pods.get_opt(&name)).await {
                Ok(Some(p)) if p.metadata.uid == uid => p,
                Ok(_) => break ProbeOutcome::Inconclusive("the probe pod disappeared".into()),
                Err(_) => continue,
            };
            if let Some(o) = probe_result(&p) {
                break o;
            }
        };
        self.delete_probe(&name, uid).await;
        outcome
    }

    pub(super) async fn prepull_loop(self: Arc<Self>, shutdown: CancellationToken) {
        loop {
            self.refresh_prepull().await;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(self.opts.prepull_interval) => {}
            }
        }
    }

    /// Reads the pre-pull DaemonSet and its pods into the pre-pull state.
    pub(crate) async fn refresh_prepull(&self) {
        let lp = ListParams::default().labels(&format!(
            "{}={},{PREPULL_LABEL}=true",
            label::INSTANCE,
            self.cfg.sessions.instance
        ));
        let ds = match self
            .call("list", "daemonsets", self.daemonsets.list(&lp))
            .await
        {
            Ok(l) => l.items.into_iter().next(),
            Err(e) => {
                tracing::debug!(error = ?e, "could not list the pre-pull DaemonSet");
                return;
            }
        };
        let pods = match ds.as_ref().and_then(pod_selector) {
            Some(sel) => match self
                .call(
                    "list",
                    "pods",
                    self.pods.list(&ListParams::default().labels(&sel)),
                )
                .await
            {
                Ok(l) => l.items,
                Err(_) => return,
            },
            None => Vec::new(),
        };
        let view = prepull_view(&self.cfg.image_map().prepull_images(), ds.as_ref(), &pods);
        for i in &view.images {
            metrics::gauge!(m::PREPULL_NODES_READY, m::label::IMAGE => i.key.clone())
                .set(f64::from(i.nodes_ready));
        }
        let mut st = self.prepull.lock().unwrap_or_else(|e| e.into_inner());
        st.warned
            .retain(|k| view.images.iter().any(|i| &i.key == k && !i.ready));
        st.view = view;
    }

    /// The image readiness gate (FS-R12): a spec whose image is not pre-pulled on every node
    /// uses an older image of the same key that is, if there is one; otherwise it starts cold
    /// (warned once per key until the image is ready).
    pub(super) fn gate_image(&self, spec: &SessionSpec) -> Option<SessionSpec> {
        let mut st = self.prepull.lock().unwrap_or_else(|e| e.into_inner());
        let key = spec.image.key.as_str();
        let entry = st.view.images.iter().find(|i| i.key == key)?;
        if entry.ready {
            return None;
        }
        let (ready, desired) = (entry.nodes_ready, entry.nodes_desired);
        if let Some(f) = st.view.fallback.get(key).cloned() {
            let mut s = spec.clone();
            s.image.image = f.image;
            if s.image.server_image.is_some() {
                s.image.server_image = f.server_image;
            }
            return Some(s);
        }
        if st.warned.insert(key.to_string()) {
            tracing::warn!(
                image = key,
                nodes_ready = ready,
                nodes_desired = desired,
                "the image is not pre-pulled on every session node yet; sessions start cold"
            );
        }
        None
    }
}

/// The probe outcome of a finished probe pod; `None` while it runs.
pub(crate) fn probe_result(p: &Pod) -> Option<ProbeOutcome> {
    let st = p.status.as_ref()?;
    if let Some((reason, message)) = crate::record::pod_failure(p)
        && reason == faststeer_core::EndReason::ImagePull
    {
        return Some(ProbeOutcome::Inconclusive(message));
    }
    let term = st
        .container_statuses
        .iter()
        .flatten()
        .find(|c| c.name == PROBE_CONTAINER)
        .and_then(|c| c.state.as_ref()?.terminated.as_ref());
    match term {
        Some(t) if t.exit_code == PROBE_ENFORCED => Some(ProbeOutcome::Enforced),
        Some(t) if t.exit_code == PROBE_NOT_ENFORCED => Some(ProbeOutcome::NotEnforced(
            reachable_targets(t.message.as_deref().unwrap_or_default()),
        )),
        Some(t) => Some(ProbeOutcome::Inconclusive(format!(
            "the probe exited with code {}: {}",
            t.exit_code,
            faststeer_core::labels::encode_end_message(t.message.as_deref().unwrap_or_default())
        ))),
        None if matches!(st.phase.as_deref(), Some("Failed" | "Succeeded")) => {
            Some(ProbeOutcome::Inconclusive(format!(
                "the probe pod {}",
                st.reason.as_deref().unwrap_or("ended without a result")
            )))
        }
        None => None,
    }
}
