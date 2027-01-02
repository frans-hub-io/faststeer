//! Background checks that feed [`faststeer_core::BackendStatus`]: the egress probe (FS-R29) and
//! the pre-pull status (FS-R12).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use faststeer_core::config::EgressVerify;
use faststeer_core::labels::label;
use faststeer_core::metrics as m;
use faststeer_core::{EgressStatus, SessionSpec, TeamName, TeamPolicy};
use futures::StreamExt;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{DeleteParams, ListParams, PostParams, Preconditions};
use tokio_util::sync::CancellationToken;

use super::{CallError, KubeBackend};
use crate::egress::{
    PROBE_CONTAINER, PROBE_ENFORCED, PROBE_NOT_ENFORCED, build_team_probe_pod, probe_pod_name,
    reachable_targets, team_probe_pod_name, watch_broker,
};
use crate::prepull::{PREPULL_LABEL, PrepullView, pod_selector, prepull_view};

/// Retry interval after an inconclusive probe.
const PROBE_RETRY: Duration = Duration::from_secs(60);
/// Probe pods of one round that run at the same time.
const PROBE_CONCURRENCY: usize = 4;
/// Reachable targets kept in the combined status.
const MAX_REACHABLE: usize = 16;

/// Egress status per policy (K-01): the base policy (no team label: teams without a team
/// NetworkPolicy, warm pods) and each configured team.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EgressState {
    pub base: EgressStatus,
    pub teams: BTreeMap<TeamName, EgressStatus>,
}

impl EgressState {
    pub fn new(s: EgressStatus) -> Self {
        Self {
            base: s,
            teams: BTreeMap::new(),
        }
    }

    /// The status sessions of `team` run under: the team's probe when the team has one, else the
    /// base probe.
    pub fn for_team(&self, team: &TeamName) -> EgressStatus {
        self.teams.get(team).unwrap_or(&self.base).clone()
    }

    /// One status for `/api/v1/info`, the gauge and callers without a team: not enforced when any
    /// policy is not (targets suffixed with the team), unknown when any is unknown, enforced
    /// (at the oldest check) when all are.
    pub fn combined(&self) -> EgressStatus {
        let all =
            std::iter::once((None, &self.base)).chain(self.teams.iter().map(|(t, s)| (Some(t), s)));
        let mut reachable = Vec::new();
        let mut not_at: Option<DateTime<Utc>> = None;
        let mut enforced_at: Option<DateTime<Utc>> = None;
        let (mut unknown, mut skipped, mut n) = (false, 0usize, 0usize);
        for (team, st) in all {
            n += 1;
            match st {
                EgressStatus::NotEnforced {
                    checked_at,
                    reachable: r,
                } => {
                    not_at = Some(not_at.map_or(*checked_at, |t| t.max(*checked_at)));
                    let tag = team.map_or("no team".to_string(), |t| format!("team {t}"));
                    reachable.extend(r.iter().map(|x| format!("{x} ({tag})")));
                }
                EgressStatus::Enforced { checked_at } => {
                    enforced_at = Some(enforced_at.map_or(*checked_at, |t| t.min(*checked_at)));
                }
                EgressStatus::Unknown => unknown = true,
                EgressStatus::Skipped => skipped += 1,
            }
        }
        if let Some(checked_at) = not_at {
            reachable.truncate(MAX_REACHABLE);
            return EgressStatus::NotEnforced {
                checked_at,
                reachable,
            };
        }
        if skipped == n {
            return EgressStatus::Skipped;
        }
        match (unknown, enforced_at) {
            (false, Some(checked_at)) => EgressStatus::Enforced { checked_at },
            _ => EgressStatus::Unknown,
        }
    }
}
/// Interval of the pre-pull status poll.
pub const PREPULL_INTERVAL: Duration = Duration::from_secs(30);

/// Outcome of one probe run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    /// Enforced, with the watched addresses that were reachable all the same.
    Enforced(Vec<String>),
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
        ProbeOutcome::Enforced(_) => EgressStatus::Enforced { checked_at: now },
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
    fn egress_state(&self) -> std::sync::MutexGuard<'_, EgressState> {
        self.egress.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sets the base status and that of every configured team.
    pub(super) fn set_egress(&self, s: EgressStatus) {
        let mut st = self.egress_state();
        st.teams = self
            .cfg
            .team_names()
            .into_iter()
            .map(|t| (t, s.clone()))
            .collect();
        st.base = s;
        metrics::gauge!(m::EGRESS_ENFORCED).set(st.combined().gauge());
    }

    /// Sets the status of one policy (`None`: the base policy).
    pub(super) fn set_policy_egress(&self, team: Option<&TeamName>, s: EgressStatus) {
        let mut st = self.egress_state();
        match team {
            Some(t) => {
                st.teams.insert(t.clone(), s);
            }
            None => st.base = s,
        }
        metrics::gauge!(m::EGRESS_ENFORCED).set(st.combined().gauge());
    }

    /// The combined status of every policy ([`EgressState::combined`]).
    pub(super) fn egress_status(&self) -> EgressStatus {
        self.egress_state().combined()
    }

    /// The egress status that sessions of `team` run under (K-01): the result of the probe with
    /// the team's label and placement, or of the base probe for a team without configuration.
    /// [`faststeer_core::SessionBackend::egress_for_team`] answers this.
    pub(super) fn team_egress(&self, team: &TeamName) -> EgressStatus {
        self.egress_state().for_team(team)
    }

    /// The egress status of each configured team (the base policy is
    /// [`faststeer_core::SessionBackend::egress_for_team`] of any other team).
    pub fn egress_per_team(&self) -> BTreeMap<TeamName, EgressStatus> {
        self.egress_state().teams.clone()
    }

    fn policy_status(&self, team: Option<&TeamName>) -> EgressStatus {
        let st = self.egress_state();
        match team {
            Some(t) => st.teams.get(t).cloned().unwrap_or(EgressStatus::Unknown),
            None => st.base.clone(),
        }
    }

    pub(super) async fn egress_loop(self: Arc<Self>, shutdown: CancellationToken) {
        if self.cfg.egress.verify == EgressVerify::Off {
            self.set_egress(EgressStatus::Skipped);
            return;
        }
        let interval = Duration::from_secs(self.cfg.egress.probe_interval_seconds.max(60));
        loop {
            let inconclusive = tokio::select! {
                _ = shutdown.cancelled() => return,
                i = self.egress_round() => i,
            };
            let wait = if inconclusive {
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
    pub(super) async fn broker_image(&self) -> Result<String, String> {
        if let Some(i) = &self.opts.broker_image {
            return Ok(i.clone());
        }
        let cs = self
            .broker_pod()
            .await?
            .spec
            .map(|s| s.containers)
            .unwrap_or_default();
        cs.iter()
            .find(|c| c.name == "faststeer")
            .or(cs.first())
            .and_then(|c| c.image.clone())
            .ok_or_else(|| "the broker pod has no image".to_string())
    }

    async fn broker_pod(&self) -> Result<Pod, String> {
        let pods: kube::Api<Pod> =
            kube::Api::namespaced(self.client.clone(), &self.broker_namespace);
        self.call("get", "pods", pods.get_opt(&self.replica.pod_name))
            .await
            .map_err(|e| format!("could not read the broker pod: {}", e.into_backend()))?
            .ok_or_else(|| "the broker pod was not found".to_string())
    }

    /// The API address of this replica's pod, when it runs in one.
    async fn broker_address(&self) -> Option<SocketAddr> {
        if self.opts.broker_image.is_some() {
            return None;
        }
        let ip = self.broker_pod().await.ok()?.status?.pod_ip?.parse().ok()?;
        Some(SocketAddr::new(ip, self.cfg.server.listen.port()))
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

    /// One probe round (K-01): the base probe and one per configured team, at most
    /// [`PROBE_CONCURRENCY`] at a time; each result updates its policy's status. `true` when a
    /// probe was inconclusive.
    pub(crate) async fn egress_round(&self) -> bool {
        let mut jobs: Vec<Option<TeamPolicy>> = vec![None];
        jobs.extend(self.cfg.team_policies().into_iter().map(Some));
        let outcomes: Vec<(Option<TeamName>, ProbeOutcome)> = futures::stream::iter(jobs)
            .map(|team| async move {
                let o = self.run_egress_probe_for(team.as_ref()).await;
                (team.map(|t| t.name), o)
            })
            .buffer_unordered(PROBE_CONCURRENCY)
            .collect()
            .await;
        let mut inconclusive = false;
        for (team, outcome) in outcomes {
            let policy = team
                .as_ref()
                .map_or("no team".to_string(), |t| format!("team {t}"));
            match &outcome {
                ProbeOutcome::Enforced(open) => {
                    tracing::info!(policy = %policy, "egress probe: the session network policy is enforced");
                    if !open.is_empty() {
                        tracing::warn!(
                            policy = %policy,
                            reachable = ?open,
                            "egress probe: session pods reach the kubelet of their node or the broker; list the address ranges of nodes and pods in networkPolicy.sessions.nodeCIDRs and clusterCIDRs, or check how the CNI treats traffic from a pod to its own node"
                        );
                    }
                }
                ProbeOutcome::NotEnforced(r) => tracing::error!(
                    policy = %policy,
                    reachable = ?r,
                    verify = ?self.cfg.egress.verify,
                    "egress probe: session pods reached targets that must be blocked; the CNI does not enforce the session NetworkPolicy, or the team's rules open them"
                ),
                ProbeOutcome::Inconclusive(why) => {
                    inconclusive = true;
                    tracing::warn!(policy = %policy, reason = %why, "egress probe was inconclusive; retrying in 60 seconds")
                }
            }
            let next = next_egress_status(&self.policy_status(team.as_ref()), &outcome, Utc::now());
            self.set_policy_egress(team.as_ref(), next);
        }
        inconclusive
    }

    /// The base probe ([`Self::run_egress_probe_for`] without a team).
    #[cfg(test)]
    pub(crate) async fn run_egress_probe(&self) -> ProbeOutcome {
        self.run_egress_probe_for(None).await
    }

    /// Creates the probe pod of the base policy or of `team`, waits for it to finish, reads the
    /// result and deletes it.
    pub(crate) async fn run_egress_probe_for(&self, team: Option<&TeamPolicy>) -> ProbeOutcome {
        let image = match self.broker_image().await {
            Ok(i) => i,
            Err(e) => return ProbeOutcome::Inconclusive(e),
        };
        let name = match team {
            Some(t) => team_probe_pod_name(&self.replica, &t.name),
            None => probe_pod_name(&self.replica),
        };
        let mut pod = build_team_probe_pod(
            &self.replica,
            &self.cfg,
            &image,
            team,
            &self.opts.probe_control,
        );
        if let Some(a) = self.broker_address().await {
            watch_broker(&mut pod, team, a);
        }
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
        Some(t) if t.exit_code == PROBE_ENFORCED => Some(ProbeOutcome::Enforced(
            reachable_targets(t.message.as_deref().unwrap_or_default()),
        )),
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
