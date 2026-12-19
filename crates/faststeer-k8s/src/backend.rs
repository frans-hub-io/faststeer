//! [`KubeBackend`]: [`SessionBackend`] on session pods and slot Leases, with a watch cache.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use faststeer_core::backend::DELETE_GRACE_SECONDS;
use faststeer_core::config::EgressVerify;
use faststeer_core::ids::is_sha256_hex;
use faststeer_core::labels::{self, annotation, encode_end_message, label};
use faststeer_core::metrics as m;
use faststeer_core::{
    BackendError, BackendStatus, ClientRef, Config, CreateOutcome, EgressStatus, EndReason, Owner,
    ReplicaId, SessionBackend, SessionEvent, SessionFilter, SessionId, SessionRecord, SessionSpec,
    SessionState, StartFailure, TeamName, TeamUsage,
};
use futures::StreamExt;
use k8s_openapi::api::apps::v1::DaemonSet;
use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::api::core::v1::{Node, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, DeleteParams, ListParams, Patch, PatchParams, PostParams, Preconditions};
use kube::core::Status;
use kube::runtime::{WatchStreamExt, watcher};
use kube::{Client, Resource};
use serde_json::{Map, Value, json};
use tokio::sync::{Notify, broadcast};
use tokio_util::sync::CancellationToken;

use crate::cache::{Cache, Slot, slot_from, slot_lease_name};
use crate::cdp::json_version_answers;
#[cfg(test)]
use crate::pod::build_session_pod;
use crate::pod::{CDP_VERSION_PATH, build_session_pod_with};
use crate::record::{pod_failure, timeout_failure, try_record_from_pod};
use crate::seal::{SEAL_ANNOTATION, SealKey, issued_at, seal_pod, seal_value, verify_pod};

mod attach;
mod checks;
mod devtools;
mod reap;
mod replica;
mod warm;

pub use checks::PREPULL_INTERVAL;
use checks::{EgressState, PrepullState};
use reap::ReaperState;
use replica::ReplicaView;
pub use replica::{REPLICA_LABEL, REPLICA_LEASE_SECONDS, REPLICA_RENEW};
use warm::WarmState;
pub use warm::{WARM_CLAIM_SETTLE, WARM_INTERVAL};

/// Slot Leases tried by one `create` before it answers `NoSlot`.
pub const MAX_SLOT_ATTEMPTS: usize = 16;
/// Compare-and-swap attempts of one annotation patch.
const CAS_ATTEMPTS: usize = 5;
/// Interval of the API reachability check that keeps `last_api_contact` fresh.
const HEARTBEAT: Duration = Duration::from_secs(10);
/// Capacity of the event broadcast channel.
const EVENT_CAPACITY: usize = 1024;

/// A change applied to every session pod before it is created (tests and stand-in images).
pub type PodHook = Arc<dyn Fn(&mut Pod) + Send + Sync>;

/// Options of [`KubeBackend::start_with`].
#[derive(Clone)]
pub struct StartOptions {
    /// Applied to every session pod after [`build_session_pod`].
    pub pod_hook: Option<PodHook>,
    /// Timeout of each non-watch API call.
    pub api_timeout: Duration,
    /// Namespace of the replica Leases (the broker's); `None` = the client's default namespace
    /// (in a pod: the pod's namespace).
    pub broker_namespace: Option<String>,
    /// Image of the egress probe pod; `None` = the image of this replica's own pod.
    pub broker_image: Option<String>,
    /// Check `/json/version` through the pod address before a CDP session counts as ready.
    pub verify_cdp: bool,
    /// Reaper interval (jittered by ±3 s); `None` = 10 s.
    pub reaper_interval: Option<Duration>,
    /// How long one egress probe may take, image pull included.
    pub probe_timeout: Duration,
    /// How often a running probe pod is polled.
    pub probe_poll: Duration,
    /// Interval of the pre-pull status poll.
    pub prepull_interval: Duration,
    /// Key of the session pod seals (K-04): pods are sealed at create, and only pods with a valid
    /// seal are sessions. `faststeer serve` passes the key of `sessions.sealKeyFile` or
    /// [`crate::seal::SEAL_KEY_ENV`]; `None` in [`KubeBackend::start_with`] = the key from
    /// [`crate::seal::SEAL_KEY_ENV`] or [`crate::seal::SEAL_KEY_FILE_ENV`]; without one, pods are
    /// recognised by name and labels only. The installation's DevTools signing key is derived
    /// from it (S2-11); without one it is random per process.
    pub seal_key: Option<SealKey>,
    /// `host:port` control targets of the egress probe that replace the DNS check (K-12):
    /// `egress.probeControl` in `faststeer serve`; empty in [`KubeBackend::start_with`] =
    /// [`crate::egress::PROBE_CONTROL_ENV`].
    pub probe_control: Vec<String>,
    /// Interval of the warm pool round when nothing wakes it; `None` = [`WARM_INTERVAL`].
    pub warm_interval: Option<Duration>,
    /// How long after a warm pod claim the session counts as ready: the claim adds the team
    /// label, and the team's egress rules apply once the network plugin has seen it. Until
    /// then the pod has only the base policy (DNS), so this is not a security boundary; it
    /// keeps the first navigations from failing.
    pub warm_claim_settle: Duration,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self {
            pod_hook: None,
            api_timeout: Duration::from_secs(10),
            broker_namespace: None,
            broker_image: None,
            verify_cdp: true,
            reaper_interval: None,
            probe_timeout: Duration::from_secs(180),
            probe_poll: Duration::from_secs(1),
            prepull_interval: PREPULL_INTERVAL,
            seal_key: None,
            probe_control: Vec::new(),
            warm_interval: None,
            warm_claim_settle: WARM_CLAIM_SETTLE,
        }
    }
}

impl std::fmt::Debug for StartOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartOptions")
            .field("pod_hook", &self.pod_hook.is_some())
            .field("api_timeout", &self.api_timeout)
            .field("broker_namespace", &self.broker_namespace)
            .field("broker_image", &self.broker_image)
            .field("verify_cdp", &self.verify_cdp)
            .field("reaper_interval", &self.reaper_interval)
            .field("probe_timeout", &self.probe_timeout)
            .field("seal_key", &self.seal_key.is_some())
            .field("warm_claim_settle", &self.warm_claim_settle)
            .finish_non_exhaustive()
    }
}

/// Timeout of one `/json/version` attempt while a CDP session starts.
const CDP_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// Pause between `/json/version` attempts.
const CDP_CHECK_PAUSE: Duration = Duration::from_millis(250);

/// A failed API call.
#[derive(Debug)]
enum CallError {
    /// The API server answered with an error status.
    Api(Box<Status>),
    /// No answer (transport error or timeout); details are logged.
    Unreachable,
}

impl CallError {
    fn code(&self) -> Option<u16> {
        match self {
            CallError::Api(s) => Some(s.code),
            CallError::Unreachable => None,
        }
    }

    fn into_backend(self) -> BackendError {
        match self {
            CallError::Api(s) if s.is_forbidden() => BackendError::Forbidden(s.message),
            CallError::Api(s) => BackendError::Unavailable(format!(
                "the Kubernetes API refused the request ({} {}): {}",
                s.code, s.reason, s.message
            )),
            CallError::Unreachable => {
                BackendError::Unavailable("the Kubernetes API is unreachable".into())
            }
        }
    }
}

/// The Kubernetes session backend (`30-interfaces.md` §10).
pub struct KubeBackend {
    cfg: Arc<Config>,
    replica: ReplicaId,
    namespace: String,
    broker_namespace: String,
    client: Client,
    pods: Api<Pod>,
    leases: Api<Lease>,
    replica_leases: Api<Lease>,
    nodes: Api<Node>,
    daemonsets: Api<DaemonSet>,
    cache: Mutex<Cache>,
    replicas: Mutex<ReplicaView>,
    reaper: Mutex<ReaperState>,
    egress: Mutex<EgressState>,
    prepull: Mutex<PrepullState>,
    warm: Mutex<WarmState>,
    warm_wake: Notify,
    /// Sessions being ended by [`KubeBackend::crashed_after_ready`].
    crash_ends: Mutex<std::collections::BTreeSet<SessionId>>,
    changed: Notify,
    events: broadcast::Sender<SessionEvent>,
    opts: StartOptions,
    /// The broker image read from this replica's pod, for the DevTools forwarder.
    forwarder_image: std::sync::OnceLock<String>,
    /// The installation's DevTools signer (S2-11): from the seal key, else this process's own.
    devtools_signer: Arc<faststeer_core::devtools::DevtoolsSigner>,
}

enum Check {
    Ready(Box<SessionRecord>),
    Pending(Arc<Pod>),
    /// A claimed warm pod that is Ready, but its claim may not have reached the network plugin.
    Settling(Arc<Pod>),
    Failed(EndReason, String),
    Over(StartFailure),
    Missing,
}

impl KubeBackend {
    /// Writes this replica's Lease, then starts the watches on session pods and slot Leases,
    /// the API heartbeat, the replica Lease renewal, the reaper, the egress probe and the
    /// pre-pull status poll, all stopped by `shutdown` (which also expires the replica Lease).
    /// Returns without waiting for the cache; [`KubeBackend::wait_synced`] does. Sessions live
    /// in `sessions.namespace`, or the client's default namespace when it is empty (in a pod:
    /// the broker's namespace).
    pub async fn start(
        client: Client,
        cfg: Arc<Config>,
        replica: ReplicaId,
        shutdown: CancellationToken,
    ) -> anyhow::Result<Arc<Self>> {
        Self::start_with(client, cfg, replica, shutdown, StartOptions::default()).await
    }

    /// [`KubeBackend::start`] with options.
    pub async fn start_with(
        client: Client,
        cfg: Arc<Config>,
        replica: ReplicaId,
        shutdown: CancellationToken,
        mut opts: StartOptions,
    ) -> anyhow::Result<Arc<Self>> {
        if replica.pod_name.is_empty() {
            anyhow::bail!("the replica pod name is empty (set POD_NAME through the downward API)");
        }
        if opts.seal_key.is_none() {
            opts.seal_key = SealKey::from_env().map_err(|e| anyhow::anyhow!(e))?;
        }
        if opts.probe_control.is_empty() {
            opts.probe_control = crate::egress::probe_control_from_env();
        }
        if opts.seal_key.is_none() {
            tracing::warn!(
                "no session seal key ({}): session pods are recognised by name and labels only; set a key to seal them",
                crate::seal::SEAL_KEY_ENV
            );
            tracing::warn!(
                "no session seal key: the DevTools signing key is random for this process, so only this replica can reach the DevTools port of the session pods it creates; CDP and live view with more than one replica need the seal key"
            );
        }
        let b = Arc::new(Self::new(client, cfg, replica, opts));
        if let Err(e) = b.resolve_forwarder_image().await {
            tracing::warn!(error = %e, "the broker image is not known: CDP sessions cannot start and Playwright sessions get no live view until it is");
        }
        if let Err(e) = b.renew_replica_lease(None).await {
            tracing::warn!(error = ?e, "could not write the replica lease; retrying in the background");
        }
        tokio::spawn(b.clone().watch_pods(shutdown.clone()));
        tokio::spawn(b.clone().watch_slots(shutdown.clone()));
        tokio::spawn(b.clone().heartbeat(shutdown.clone()));
        tokio::spawn(b.clone().replica_loop(shutdown.clone()));
        tokio::spawn(b.clone().reaper_loop(shutdown.clone()));
        tokio::spawn(b.clone().egress_loop(shutdown.clone()));
        tokio::spawn(b.clone().warm_loop(shutdown.clone()));
        tokio::spawn(b.clone().prepull_loop(shutdown));
        tracing::info!(namespace = %b.namespace, instance = %b.cfg.sessions.instance, "session backend started");
        Ok(b)
    }

    fn new(client: Client, cfg: Arc<Config>, replica: ReplicaId, opts: StartOptions) -> Self {
        let namespace = if cfg.sessions.namespace.is_empty() {
            client.default_namespace().to_string()
        } else {
            cfg.sessions.namespace.clone()
        };
        let broker_namespace = opts
            .broker_namespace
            .clone()
            .unwrap_or_else(|| client.default_namespace().to_string());
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let instance = cfg.sessions.instance.clone();
        let devtools_signer = opts
            .seal_key
            .as_ref()
            .map_or_else(crate::pod::process_devtools_signer, |k| {
                Arc::new(k.devtools_signer())
            });
        let egress = if cfg.egress.verify == EgressVerify::Off {
            EgressStatus::Skipped
        } else {
            EgressStatus::Unknown
        };
        Self {
            pods: Api::namespaced(client.clone(), &namespace),
            leases: Api::namespaced(client.clone(), &namespace),
            replica_leases: Api::namespaced(client.clone(), &broker_namespace),
            nodes: Api::all(client.clone()),
            daemonsets: Api::namespaced(client.clone(), &namespace),
            client,
            cfg,
            replica,
            namespace,
            broker_namespace,
            cache: Mutex::new(Cache::new(instance, opts.seal_key.clone())),
            replicas: Mutex::new(ReplicaView::default()),
            reaper: Mutex::new(ReaperState::default()),
            egress: Mutex::new(EgressState::new(egress)),
            prepull: Mutex::new(PrepullState::default()),
            warm: Mutex::new(WarmState::default()),
            warm_wake: Notify::new(),
            crash_ends: Mutex::default(),
            changed: Notify::new(),
            events,
            opts,
            forwarder_image: std::sync::OnceLock::new(),
            devtools_signer,
        }
    }

    /// The namespace of session pods and slot Leases.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The replica this backend runs in.
    pub fn replica(&self) -> &ReplicaId {
        &self.replica
    }

    /// Waits until both watches have listed their objects; `false` on timeout.
    pub async fn wait_synced(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.lock().synced() {
                return true;
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep_until(deadline) => return self.lock().synced(),
            }
        }
    }

    /// The namespace of the replica Leases.
    pub fn broker_namespace(&self) -> &str {
        &self.broker_namespace
    }

    fn lock(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn replicas(&self) -> MutexGuard<'_, ReplicaView> {
        self.replicas.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reaper(&self) -> MutexGuard<'_, ReaperState> {
        self.reaper.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self, events: Vec<SessionEvent>) {
        for e in events {
            let _ = self.events.send(e);
        }
        self.changed.notify_waiters();
    }

    async fn call<T>(
        &self,
        verb: &'static str,
        resource: &'static str,
        fut: impl Future<Output = kube::Result<T>>,
    ) -> Result<T, CallError> {
        let (out, result) = match tokio::time::timeout(self.opts.api_timeout, fut).await {
            Ok(Ok(v)) => (Ok(v), "ok"),
            Ok(Err(kube::Error::Api(s))) => {
                let r = match s.code {
                    404 => "not_found",
                    409 if s.is_already_exists() => "already_exists",
                    409 => "conflict",
                    403 => "forbidden",
                    422 => "invalid",
                    _ => "error",
                };
                (Err(CallError::Api(s)), r)
            }
            Ok(Err(e)) => {
                tracing::warn!(verb, resource, error = %e, "Kubernetes API call failed");
                (Err(CallError::Unreachable), "unreachable")
            }
            Err(_) => {
                tracing::warn!(verb, resource, timeout = ?self.opts.api_timeout, "Kubernetes API call timed out");
                (Err(CallError::Unreachable), "unreachable")
            }
        };
        if result != "unreachable" {
            self.lock().last_api_contact = Some(Utc::now());
        }
        metrics::counter!(m::KUBE_REQUESTS_TOTAL, m::label::VERB => verb, m::label::RESOURCE => resource, m::label::RESULT => result)
            .increment(1);
        out
    }

    async fn watch_pods(self: Arc<Self>, shutdown: CancellationToken) {
        let wc = watcher::Config::default()
            .labels(&labels::session_selector(&self.cfg.sessions.instance));
        let mut stream = watcher(self.pods.clone(), wc).default_backoff().boxed();
        loop {
            let ev = tokio::select! {
                _ = shutdown.cancelled() => return,
                ev = stream.next() => ev,
            };
            match ev {
                Some(Ok(ev)) => self.on_pod_event(ev),
                Some(Err(e)) => {
                    tracing::warn!(error = %e, "session pod watch failed; retrying");
                    self.lock().pods_watch_ok = false;
                    self.changed.notify_waiters();
                }
                None => return,
            }
        }
    }

    fn on_pod_event(self: &Arc<Self>, ev: watcher::Event<Pod>) {
        let now = Utc::now();
        let (change, leaked, crashed) = {
            let mut c = self.lock();
            if !matches!(ev, watcher::Event::Init) {
                c.last_api_contact = Some(now);
            }
            let ch = c.apply_pod_event(ev, now);
            let leaked: Vec<SessionId> = ch
                .gone
                .iter()
                .filter(|id| !c.slots_of(id).is_empty())
                .cloned()
                .collect();
            let crashed = self.crashed_after_ready(&c, &ch.events);
            (ch, leaked, crashed)
        };
        self.publish(change.events);
        for (id, reason, message) in crashed {
            if !self.crash_ends().insert(id.clone()) {
                continue;
            }
            let b = self.clone();
            tokio::spawn(async move {
                if let Err(e) = b.end_inner(&id, reason, Some(message), None).await {
                    tracing::warn!(session_id = %id, error = %e, "could not end a session whose pod failed");
                }
                b.crash_ends().remove(&id);
            });
        }
        if change.warm_changed {
            self.warm_wake.notify_one();
        }
        for id in leaked {
            let b = self.clone();
            tokio::spawn(async move {
                if let Err(e) = b.release_slots_of(&id, false).await {
                    tracing::warn!(session_id = %id, error = %e, "could not release the slot of a deleted pod");
                }
            });
        }
    }

    fn crash_ends(&self) -> MutexGuard<'_, std::collections::BTreeSet<SessionId>> {
        self.crash_ends.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sessions this replica created that were Ready and whose pod failed in `events`: they end
    /// at once (`crashed`, `oom_killed`, `evicted`, or `max_ttl` for the active deadline), not at
    /// the next reaper pass. Sessions that never were Ready are left to the creator's
    /// `wait_ready`; other replicas' sessions to their creator, or to the reaper of any replica
    /// within one pass.
    fn crashed_after_ready(
        &self,
        c: &Cache,
        events: &[SessionEvent],
    ) -> Vec<(SessionId, EndReason, String)> {
        events
            .iter()
            .filter_map(|ev| match ev {
                SessionEvent::Upserted(r) => Some(r),
                _ => None,
            })
            .filter_map(|r| {
                let e = c.live.get(&r.spec.id)?;
                let ours = e
                    .pod
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get(annotation::CREATED_BY))
                    .is_some_and(|by| *by == self.replica.pod_name);
                let started =
                    c.ever_ready.contains(&r.spec.id) || crate::reaper::was_attached(&e.record);
                if !ours
                    || !started
                    || e.record.end_reason.is_some()
                    || e.pod.metadata.deletion_timestamp.is_some()
                {
                    return None;
                }
                let (reason, message) = crate::reaper::ready_failure(&e.record, &e.pod)?;
                Some((r.spec.id.clone(), reason, message))
            })
            .collect()
    }

    async fn watch_slots(self: Arc<Self>, shutdown: CancellationToken) {
        let wc =
            watcher::Config::default().labels(&labels::slot_selector(&self.cfg.sessions.instance));
        let mut stream = watcher(self.leases.clone(), wc).default_backoff().boxed();
        loop {
            let ev = tokio::select! {
                _ = shutdown.cancelled() => return,
                ev = stream.next() => ev,
            };
            match ev {
                Some(Ok(ev)) => {
                    let counts = {
                        let mut c = self.lock();
                        if !matches!(ev, watcher::Event::Init) {
                            c.last_api_contact = Some(Utc::now());
                        }
                        c.apply_lease_event(ev);
                        c.slots_per_team()
                    };
                    for team in self.cfg.team_names() {
                        let n = counts.get(&team).copied().unwrap_or(0);
                        metrics::gauge!(m::SLOTS_IN_USE, m::label::TEAM => team.to_string())
                            .set(f64::from(n));
                    }
                    self.changed.notify_waiters();
                }
                Some(Err(e)) => {
                    tracing::warn!(error = %e, "slot lease watch failed; retrying");
                    self.lock().slots_watch_ok = false;
                    self.changed.notify_waiters();
                }
                None => return,
            }
        }
    }

    async fn heartbeat(self: Arc<Self>, shutdown: CancellationToken) {
        let mut tick = tokio::time::interval(HEARTBEAT);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tick.tick() => {
                    let _ = self.call("get", "version", self.client.apiserver_version()).await;
                }
            }
        }
    }

    fn slot_lease(&self, spec: &SessionSpec, n: u32) -> Lease {
        let labels = [
            (labels::MANAGED_BY, labels::MANAGED_BY_VALUE),
            (label::INSTANCE, self.cfg.sessions.instance.as_str()),
            (label::SLOT, "true"),
            (label::TEAM, spec.team.as_str()),
            (label::SESSION_ID, spec.id.as_str()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        Lease {
            metadata: ObjectMeta {
                name: Some(slot_lease_name(&self.cfg.sessions.instance, &spec.team, n)),
                namespace: Some(self.namespace.clone()),
                labels: Some(labels),
                ..Default::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some(spec.id.to_string()),
                ..Default::default()
            }),
        }
    }

    /// Claims a free slot Lease of the spec's team: atomic create, `AlreadyExists` moves on to
    /// the next free number. `None` when the team is full.
    async fn claim_slot(
        &self,
        spec: &SessionSpec,
        max: u32,
    ) -> Result<Option<(String, Slot)>, BackendError> {
        let taken = self.lock().taken_slots(&spec.team);
        for n in free_slots(&taken, max, MAX_SLOT_ATTEMPTS) {
            let lease = self.slot_lease(spec, n);
            match self
                .call(
                    "create",
                    "leases",
                    self.leases.create(&PostParams::default(), &lease),
                )
                .await
            {
                Ok(created) => {
                    let Some((name, slot)) = slot_from(&created, &self.cfg.sessions.instance)
                    else {
                        return Err(BackendError::Unavailable(
                            "the created slot lease could not be read back".into(),
                        ));
                    };
                    self.lock().slots.insert(name.clone(), slot.clone());
                    return Ok(Some((name, slot)));
                }
                Err(CallError::Api(s)) if s.is_already_exists() => continue,
                Err(e) => return Err(e.into_backend()),
            }
        }
        Ok(None)
    }

    async fn release_slot(&self, name: &str, uid: &str) -> Result<(), BackendError> {
        let dp = DeleteParams {
            preconditions: Some(Preconditions {
                uid: Some(uid.to_string()),
                resource_version: None,
            }),
            ..Default::default()
        };
        let r = self
            .call("delete", "leases", self.leases.delete(name, &dp))
            .await;
        {
            let mut c = self.lock();
            if c.slots.get(name).is_some_and(|s| s.uid == uid) {
                c.slots.remove(name);
            }
        }
        match r {
            Ok(_) => Ok(()),
            Err(e) if matches!(e.code(), Some(404 | 409)) => Ok(()),
            Err(e) => Err(e.into_backend()),
        }
    }

    /// Releases every slot Lease held by `id`: from the cache, or from the API when the cache
    /// has none and `ask_api` is set.
    async fn release_slots_of(&self, id: &SessionId, ask_api: bool) -> Result<(), BackendError> {
        let mut held: Vec<(String, String)> = self
            .lock()
            .slots_of(id)
            .into_iter()
            .map(|(n, s)| (n, s.uid))
            .collect();
        if held.is_empty() && ask_api {
            let lp = ListParams::default().labels(&format!(
                "{},{}={}",
                labels::slot_selector(&self.cfg.sessions.instance),
                label::SESSION_ID,
                id
            ));
            let list = self
                .call("list", "leases", self.leases.list(&lp))
                .await
                .map_err(CallError::into_backend)?;
            held = list
                .items
                .iter()
                .filter(|l| {
                    l.spec.as_ref().and_then(|s| s.holder_identity.as_deref()) == Some(id.as_str())
                })
                .filter_map(|l| Some((l.meta().name.clone()?, l.meta().uid.clone()?)))
                .collect();
        }
        let mut result = Ok(());
        for (name, uid) in held {
            if let Err(e) = self.release_slot(&name, &uid).await {
                result = Err(e);
            }
        }
        result
    }

    async fn delete_pod(&self, name: &str, uid: Option<&str>) -> Result<(), BackendError> {
        self.delete_pod_with(name, uid, DELETE_GRACE_SECONDS).await
    }

    async fn delete_pod_with(
        &self,
        name: &str,
        uid: Option<&str>,
        grace: u32,
    ) -> Result<(), BackendError> {
        let dp = DeleteParams {
            grace_period_seconds: Some(grace),
            preconditions: uid.map(|u| Preconditions {
                uid: Some(u.to_string()),
                resource_version: None,
            }),
            ..Default::default()
        };
        match self
            .call("delete", "pods", self.pods.delete(name, &dp))
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if matches!(e.code(), Some(404 | 409)) => Ok(()),
            Err(e) => Err(e.into_backend()),
        }
    }

    /// Binds the seal of a pod this replica just created to the pod (S2-03): one merge patch of
    /// the seal annotation, conditioned on the UID the create returned (`metadata.uid` in a patch
    /// is a precondition), issued at the pod's creation time. Returns the sealed pod. Only the
    /// object of this replica's own create is ever re-sealed, so a pod someone else created
    /// never gets a seal that verifies; on an error the caller deletes the pod.
    async fn bind_seal(&self, key: &SealKey, created: &Pod) -> Result<Pod, BackendError> {
        let (Some(name), Some(uid)) = (
            created.metadata.name.as_deref(),
            created.metadata.uid.as_deref().filter(|u| !u.is_empty()),
        ) else {
            return Err(BackendError::Unavailable(
                "the created pod came back without a name or UID".into(),
            ));
        };
        let issued = created
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|t| crate::record::to_chrono(t).timestamp())
            .unwrap_or_else(|| Utc::now().timestamp());
        let seal = seal_value(key, created, issued);
        let patch = json!({"metadata": {"uid": uid, "annotations": {SEAL_ANNOTATION: seal}}});
        let sealed = self
            .call(
                "patch",
                "pods",
                self.pods
                    .patch(name, &PatchParams::default(), &Patch::Merge(&patch)),
            )
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "the seal of the created pod could not be bound to it: {}",
                    e.into_backend()
                ))
            })?;
        if sealed.metadata.uid.as_deref() != Some(uid) || verify_pod(key, &sealed).is_err() {
            return Err(BackendError::Unavailable(
                "the pod changed while its seal was bound to it".into(),
            ));
        }
        Ok(sealed)
    }

    /// Applies a pod returned by this replica's own write, unless the watch already delivered
    /// a newer version.
    fn apply_own_write(&self, pod: Pod) {
        let Ok(mut rec) = try_record_from_pod(&pod) else {
            return;
        };
        let event = {
            let mut c = self.lock();
            let Some(e) = c.live.get_mut(&rec.spec.id) else {
                return;
            };
            if e.record.pod_uid != rec.pod_uid || !newer(&pod, &e.pod) {
                return;
            }
            if rec.ready_at.is_none() {
                rec.ready_at = e.record.ready_at;
            }
            if *e.record == rec {
                return;
            }
            let rec = Arc::new(rec);
            e.record = rec.clone();
            e.pod = Arc::new(pod);
            c.note_ready(&rec);
            SessionEvent::Upserted(rec)
        };
        self.publish(vec![event]);
    }

    fn is_ours(&self, pod: &Pod, id: &SessionId) -> bool {
        let l = pod.metadata.labels.as_ref();
        let get = |k: &str| l.and_then(|l| l.get(k)).map(String::as_str);
        get(label::INSTANCE) == Some(self.cfg.sessions.instance.as_str())
            && get(label::SESSION_ID) == Some(id.as_str())
    }

    /// The pod name of a session: from the cache (a claimed warm pod is not `fs-<id>`), else
    /// `fs-<id>`.
    fn pod_name_of(&self, id: &SessionId) -> String {
        self.lock()
            .live
            .get(id)
            .map(|e| e.record.pod_name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| id.pod_name())
    }

    /// A session pod that is not in the cache: `fs-<id>`, else a claimed warm pod found by its
    /// session id label.
    async fn find_pod(&self, id: &SessionId) -> Result<Option<Pod>, BackendError> {
        if let Some(p) = self
            .call("get", "pods", self.pods.get_opt(&id.pod_name()))
            .await
            .map_err(CallError::into_backend)?
            && self.is_ours(&p, id)
        {
            return Ok(Some(p));
        }
        let lp = ListParams::default().labels(&format!(
            "{},{}={}",
            labels::session_selector(&self.cfg.sessions.instance),
            label::SESSION_ID,
            id
        ));
        let list = match self.call("list", "pods", self.pods.list(&lp)).await {
            Ok(l) => l,
            Err(e) if e.code() == Some(404) => return Ok(None),
            Err(e) => return Err(e.into_backend()),
        };
        Ok(list.items.into_iter().find(|p| {
            self.is_ours(p, id) && try_record_from_pod(p).is_ok_and(|r| &r.spec.id == id)
        }))
    }

    async fn end_inner(
        &self,
        id: &SessionId,
        reason: EndReason,
        message: Option<String>,
        by: Option<String>,
    ) -> Result<(), BackendError> {
        self.end_with(id, reason, message, by, false, None)
            .await
            .map(|_| ())
    }

    /// Ends a session: writes the end reason (compare-and-swap; the first reason wins), deletes
    /// the pod with its UID as precondition (grace 0 with `force`), releases its slots. With
    /// `recheck`, a write conflict re-evaluates the fresh pod and gives up (`Ok(false)`) when the
    /// reason no longer applies (an attach won the race).
    async fn end_with(
        &self,
        id: &SessionId,
        reason: EndReason,
        message: Option<String>,
        by: Option<String>,
        force: bool,
        recheck: Option<&(dyn Fn(&Pod) -> bool + Sync)>,
    ) -> Result<bool, BackendError> {
        let cached = self.lock().live.get(id).map(|e| e.pod.clone());
        let pod = match cached {
            Some(p) => p,
            None => {
                if self.lock().ended.iter().any(|r| &r.spec.id == id) {
                    return Ok(true);
                }
                match self.find_pod(id).await? {
                    Some(p) => Arc::new(p),
                    None => return Err(BackendError::NotFound),
                }
            }
        };
        let name = pod.metadata.name.clone().unwrap_or_else(|| id.pod_name());
        let uid = pod.metadata.uid.clone().unwrap_or_default();
        let mut current = pod;
        let mut gone = false;
        for _ in 0..CAS_ATTEMPTS {
            if has_end_reason(&current) {
                break;
            }
            let patch = end_patch(&current, reason, message.as_deref(), by.as_deref());
            match self
                .call(
                    "patch",
                    "pods",
                    self.pods
                        .patch(&name, &PatchParams::default(), &Patch::Merge(&patch)),
                )
                .await
            {
                Ok(p) => {
                    self.apply_own_write(p);
                    break;
                }
                Err(e) if e.code() == Some(404) => {
                    gone = true;
                    break;
                }
                Err(e) if e.code() == Some(409) => {
                    match self
                        .call("get", "pods", self.pods.get_opt(&name))
                        .await
                        .map_err(CallError::into_backend)?
                    {
                        Some(p) if p.metadata.uid.as_deref() == Some(uid.as_str()) => {
                            if !has_end_reason(&p) && recheck.is_some_and(|f| !f(&p)) {
                                self.apply_own_write(p);
                                return Ok(false);
                            }
                            current = Arc::new(p);
                        }
                        _ => {
                            gone = true;
                            break;
                        }
                    }
                }
                Err(e) => return Err(e.into_backend()),
            }
        }
        if !gone {
            let grace = if force { 0 } else { DELETE_GRACE_SECONDS };
            self.delete_pod_with(&name, Some(&uid), grace).await?;
        }
        self.release_slots_of(id, true).await?;
        self.mark_ending(id, &uid, reason, message, gone);
        Ok(true)
    }

    /// Shows the end in the cache before the watch does. A pod that is already gone moves to
    /// the ended ring.
    fn mark_ending(
        &self,
        id: &SessionId,
        uid: &str,
        reason: EndReason,
        message: Option<String>,
        gone: bool,
    ) {
        let event = {
            let mut c = self.lock();
            let Some(e) = c.live.get(id).cloned() else {
                return;
            };
            if e.record.pod_uid != uid {
                return;
            }
            if gone {
                c.live.remove(id);
                let mut e = e;
                if e.record.end_reason.is_none() {
                    let mut r = (*e.record).clone();
                    r.end_reason = Some(reason);
                    r.end_message = message.map(|m| encode_end_message(&m));
                    e.record = Arc::new(r);
                }
                SessionEvent::Ended(c.push_ended(&e, Utc::now()))
            } else if e.record.end_reason.is_none() || e.record.state != SessionState::Ending {
                let mut r = (*e.record).clone();
                r.state = SessionState::Ending;
                r.end_reason.get_or_insert(reason);
                if r.end_message.is_none() {
                    r.end_message = message.map(|m| encode_end_message(&m));
                }
                let r = Arc::new(r);
                if let Some(entry) = c.live.get_mut(id) {
                    entry.record = r.clone();
                }
                SessionEvent::Upserted(r)
            } else {
                return;
            }
        };
        self.publish(vec![event]);
    }

    fn check(&self, id: &SessionId) -> Check {
        let c = self.lock();
        if let Some(e) = c.live.get(id) {
            let r = &e.record;
            if r.end_reason.is_some() || e.pod.metadata.deletion_timestamp.is_some() {
                return Check::Over(StartFailure {
                    reason: r.end_reason.unwrap_or(EndReason::Unknown),
                    message: r
                        .end_message
                        .clone()
                        .unwrap_or_else(|| "the session ended before it was ready".into()),
                });
            }
            if let Some((reason, message)) = pod_failure(&e.pod) {
                let reason = if reason == EndReason::Crashed {
                    EndReason::StartupFailed
                } else {
                    reason
                };
                return Check::Failed(reason, message);
            }
            if r.state == SessionState::Ready {
                if r.warm && !self.claim_settled(e, Utc::now()) {
                    return Check::Settling(e.pod.clone());
                }
                return Check::Ready(Box::new((**r).clone()));
            }
            return Check::Pending(e.pod.clone());
        }
        match c.ended.iter().rev().find(|r| &r.spec.id == id) {
            Some(r) => Check::Over(StartFailure {
                reason: r.end_reason.unwrap_or(EndReason::Unknown),
                message: r
                    .end_message
                    .clone()
                    .unwrap_or_else(|| "the session ended before it was ready".into()),
            }),
            None => Check::Missing,
        }
    }

    /// Whether a claimed warm pod's claim has settled: the watch delivered the claimed pod (so
    /// the label change went through the API server's watch fan-out that network plugins
    /// consume too) and [`StartOptions::warm_claim_settle`] passed since the claim.
    fn claim_settled(&self, e: &crate::cache::Entry, now: chrono::DateTime<Utc>) -> bool {
        let settle = chrono::Duration::from_std(self.opts.warm_claim_settle).unwrap_or_default();
        !e.local && now - e.record.created_at >= settle
    }

    fn needs_cdp_check(&self, r: &SessionRecord) -> bool {
        self.opts.verify_cdp && r.spec.kind == faststeer_core::SessionKind::Cdp
    }

    /// Whether the CDP endpoint of a Ready record answers `/json/version` before `deadline`.
    async fn cdp_answers(&self, r: &SessionRecord, deadline: tokio::time::Instant) -> bool {
        let Some(ip) = r.pod_ip else {
            return false;
        };
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let addr = std::net::SocketAddr::new(ip, r.spec.image.port);
        let uid = self.session_pod_uid(&r.spec.id);
        let auth = uid.as_deref().map(|u| (&*self.devtools_signer, u));
        json_version_answers(addr, auth, CDP_CHECK_TIMEOUT.min(left)).await
    }

    async fn fail_start(&self, id: &SessionId, reason: EndReason, message: String) -> StartFailure {
        if let Err(e) = self
            .end_inner(id, reason, Some(message.clone()), None)
            .await
        {
            tracing::warn!(session_id = %id, error = %e, "could not end a session that failed to start");
        }
        StartFailure {
            reason,
            message: encode_end_message(&message),
        }
    }
}

/// Slot numbers to try, lowest first: those below `max` not in `taken`, at most `attempts`.
pub fn free_slots(taken: &[u32], max: u32, attempts: usize) -> Vec<u32> {
    if taken.len() >= max as usize {
        return Vec::new();
    }
    (0..max)
        .filter(|n| !taken.contains(n))
        .take(attempts)
        .collect()
}

fn has_end_reason(p: &Pod) -> bool {
    p.metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(annotation::END_REASON))
}

/// Merge patch writing the end annotations, conditioned on the pod's `resourceVersion`.
fn end_patch(pod: &Pod, reason: EndReason, message: Option<&str>, by: Option<&str>) -> Value {
    let mut a = Map::new();
    a.insert(annotation::END_REASON.into(), reason.as_str().into());
    if let Some(m) = message {
        a.insert(annotation::END_MESSAGE.into(), encode_end_message(m).into());
    }
    if let Some(b) = by {
        a.insert(annotation::ENDED_BY.into(), b.into());
    }
    let mut meta = Map::new();
    if let Some(rv) = &pod.metadata.resource_version {
        meta.insert("resourceVersion".into(), rv.clone().into());
    }
    meta.insert("annotations".into(), Value::Object(a));
    json!({ "metadata": meta })
}

/// Whether `a` is a newer version of the same pod than `b`. Resource versions are compared as
/// numbers when both parse (etcd), otherwise `a` is taken as newer.
fn newer(a: &Pod, b: &Pod) -> bool {
    let rv = |p: &Pod| {
        p.metadata
            .resource_version
            .as_deref()
            .and_then(|v| v.parse::<u64>().ok())
    };
    match (rv(a), rv(b)) {
        (Some(x), Some(y)) => x > y,
        _ => true,
    }
}

#[async_trait]
impl SessionBackend for KubeBackend {
    async fn create(&self, spec: &SessionSpec) -> Result<CreateOutcome, BackendError> {
        {
            let c = self.lock();
            if !c.synced() {
                return Err(BackendError::Unavailable(
                    "the session cache is not synced with the cluster".into(),
                ));
            }
            if c.live.contains_key(&spec.id) {
                return Err(BackendError::Conflict);
            }
        }
        let policy = self
            .cfg
            .team_policy(&spec.team)
            .ok_or_else(|| BackendError::Invalid(format!("unknown team {}", spec.team)))?;
        if self.cfg.egress.verify == EgressVerify::Required {
            match self.team_egress(&spec.team) {
                EgressStatus::Enforced { .. } | EgressStatus::Skipped => {}
                EgressStatus::Unknown => {
                    return Err(BackendError::Unavailable(format!(
                        "egress enforcement for team {} has not been verified yet (egress.verify: required)",
                        spec.team
                    )));
                }
                EgressStatus::NotEnforced { reachable, .. } => {
                    return Err(BackendError::Unavailable(format!(
                        "the cluster does not enforce the egress policy of team {} (reachable: {}); its sessions are refused while egress.verify is required",
                        spec.team,
                        reachable.join(", ")
                    )));
                }
            }
        }
        let gated = self.gate_image(spec);
        let spec = gated.as_ref().unwrap_or(spec);
        let forwarder = self.forwarder_image_for(spec).await?;
        let mut pod = build_session_pod_with(
            spec,
            &self.cfg,
            Utc::now(),
            self.forwarder_spec(forwarder.as_deref()),
        )
        .map_err(|e| BackendError::Invalid(e.to_string()))?;
        pod.metadata.namespace = Some(self.namespace.clone());
        if let Some(hook) = &self.opts.pod_hook {
            hook(&mut pod);
        }
        let want = pod.clone();
        if let Some(key) = &self.opts.seal_key {
            seal_pod(key, &mut pod, Utc::now());
        }
        let max_total = self.cfg.sessions.max_total;
        if max_total > 0 && self.lock().live.len() >= max_total as usize {
            return Ok(CreateOutcome::NoCapacity {
                message: format!(
                    "the installation is at its limit of {max_total} sessions (sessions.maxTotal)"
                ),
            });
        }
        // The slot first, then a warm pod or a new one: a claimed pod holds the team slot like a
        // created one, and the slot is released when neither happens.
        let Some((slot_name, slot)) = self.claim_slot(spec, policy.max_sessions).await? else {
            return Ok(CreateOutcome::NoSlot);
        };
        match self.claim_warm(spec, &want).await {
            Ok(Some(record)) => {
                tracing::debug!(session_id = %spec.id, slot = %slot_name, "warm pod claimed");
                return Ok(CreateOutcome::Created(record));
            }
            Ok(None) => {}
            Err(e) => return Err(e),
        }
        let name = spec.id.pod_name();
        let created = self
            .call(
                "create",
                "pods",
                self.pods.create(&PostParams::default(), &pod),
            )
            .await;
        let created = match (created, &self.opts.seal_key) {
            (Ok(c), Some(key)) => match self.bind_seal(key, &c).await {
                Ok(sealed) => Ok(sealed),
                Err(e) => {
                    tracing::warn!(session_id = %spec.id, error = %e, "could not bind the seal of a created pod; deleting it");
                    if let Err(e) = self.delete_pod(&name, c.metadata.uid.as_deref()).await {
                        tracing::warn!(session_id = %spec.id, error = %e, "could not delete a pod whose seal is not bound; the reaper deletes it");
                    }
                    if let Err(e) = self.release_slot(&slot_name, &slot.uid).await {
                        tracing::warn!(session_id = %spec.id, slot = %slot_name, error = %e, "could not release a slot");
                    }
                    return Err(e);
                }
            },
            (r, _) => r,
        };
        let err = match created {
            Ok(created) => match try_record_from_pod(&created) {
                Ok(record) => {
                    let announced = self.lock().insert_created(created);
                    self.publish(announced.map(SessionEvent::Upserted).into_iter().collect());
                    tracing::debug!(session_id = %spec.id, slot = %slot_name, "session pod created");
                    return Ok(CreateOutcome::Created(record));
                }
                Err(e) => {
                    let _ = self
                        .delete_pod(&name, created.metadata.uid.as_deref())
                        .await;
                    BackendError::Unavailable(format!(
                        "the created pod could not be read back: {e}"
                    ))
                }
            },
            Err(CallError::Unreachable) => {
                if let Err(e) = self.delete_pod(&name, None).await {
                    tracing::warn!(session_id = %spec.id, error = %e, "could not delete a pod whose create timed out");
                }
                CallError::Unreachable.into_backend()
            }
            Err(CallError::Api(s)) if s.code == 403 && s.message.contains("exceeded quota") => {
                if let Err(e) = self.release_slot(&slot_name, &slot.uid).await {
                    tracing::warn!(session_id = %spec.id, slot = %slot_name, error = %e, "could not release a slot");
                }
                return Ok(CreateOutcome::NoCapacity { message: s.message });
            }
            Err(CallError::Api(s)) if s.is_already_exists() => BackendError::Conflict,
            Err(CallError::Api(s)) if s.code == 400 || s.code == 422 => {
                BackendError::Invalid(s.message)
            }
            Err(e) => e.into_backend(),
        };
        if let Err(e) = self.release_slot(&slot_name, &slot.uid).await {
            tracing::warn!(session_id = %spec.id, slot = %slot_name, error = %e, "could not release a slot");
        }
        Err(err)
    }

    async fn wait_ready(
        &self,
        id: &SessionId,
        timeout: Duration,
    ) -> Result<SessionRecord, StartFailure> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut cdp_pending = false;
        let mut settling = false;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.check(id) {
                Check::Ready(r) => {
                    if !self.needs_cdp_check(&r) || self.cdp_answers(&r, deadline).await {
                        return Ok(*r);
                    }
                    cdp_pending = true;
                }
                Check::Over(f) => return Err(f),
                Check::Missing => {
                    return Err(StartFailure {
                        reason: EndReason::Unknown,
                        message: "the session no longer exists".into(),
                    });
                }
                Check::Failed(reason, message) => {
                    return Err(self.fail_start(id, reason, message).await);
                }
                Check::Pending(_) => {}
                Check::Settling(_) => settling = true,
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(CDP_CHECK_PAUSE), if cdp_pending || settling => {}
                _ = tokio::time::sleep_until(deadline) => {
                    let latest = match self.check(id) {
                        Check::Pending(p) | Check::Settling(p) => p,
                        Check::Ready(_) if cdp_pending => {
                            let message = format!(
                                "the browser did not answer {CDP_VERSION_PATH} within {} seconds",
                                timeout.as_secs()
                            );
                            return Err(self.fail_start(id, EndReason::StartupTimeout, message).await);
                        }
                        _ => continue,
                    };
                    let (reason, message) = timeout_failure(Some(&latest), timeout.as_secs());
                    return Err(self.fail_start(id, reason, message).await);
                }
            }
        }
    }

    async fn end(
        &self,
        id: &SessionId,
        reason: EndReason,
        by: Option<&Owner>,
    ) -> Result<(), BackendError> {
        self.end_inner(id, reason, None, by.map(|o| o.name.clone()))
            .await
    }

    async fn attach(&self, id: &SessionId) -> Result<(), BackendError> {
        self.change_attachments(id, 1).await
    }

    async fn detach(&self, id: &SessionId) -> Result<(), BackendError> {
        self.change_attachments(id, -1).await
    }

    async fn set_token_hash(&self, id: &SessionId, sha256_hex: &str) -> Result<(), BackendError> {
        if !is_sha256_hex(sha256_hex) {
            return Err(BackendError::Invalid(
                "the token hash must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        let Some(cached) = self.lock().live.get(id).map(|e| e.pod.clone()) else {
            return Err(BackendError::NotFound);
        };
        let mut a = Map::new();
        a.insert(annotation::TOKEN_SHA256.into(), sha256_hex.into());
        if let Some(key) = &self.opts.seal_key {
            let mut p = (*cached).clone();
            p.metadata
                .annotations
                .get_or_insert_with(Default::default)
                .insert(annotation::TOKEN_SHA256.into(), sha256_hex.into());
            let issued = issued_at(&p).unwrap_or_else(|| Utc::now().timestamp());
            a.insert(SEAL_ANNOTATION.into(), seal_value(key, &p, issued).into());
        }
        let patch = json!({"metadata": {"annotations": a}});
        match self
            .call(
                "patch",
                "pods",
                self.pods.patch(
                    &self.pod_name_of(id),
                    &PatchParams::default(),
                    &Patch::Merge(&patch),
                ),
            )
            .await
        {
            Ok(p) => {
                self.apply_own_write(p);
                Ok(())
            }
            Err(e) if e.code() == Some(404) => Err(BackendError::NotFound),
            Err(e) => Err(e.into_backend()),
        }
    }

    fn get(&self, id: &SessionId) -> Option<Arc<SessionRecord>> {
        self.lock().live.get(id).map(|e| e.record.clone())
    }

    fn find_by_ref(&self, teams: &[TeamName], r: &ClientRef) -> Option<Arc<SessionRecord>> {
        let c = self.lock();
        let hit = |rec: &&Arc<SessionRecord>| {
            teams.contains(&rec.spec.team) && rec.spec.client_ref.as_ref() == Some(r)
        };
        let newest = |v: Vec<&Arc<SessionRecord>>| {
            v.into_iter()
                .max_by(|a, b| {
                    a.created_at
                        .cmp(&b.created_at)
                        .then_with(|| b.spec.id.cmp(&a.spec.id))
                })
                .cloned()
        };
        newest(c.live.values().map(|e| &e.record).filter(hit).collect())
            .or_else(|| newest(c.ended.iter().filter(hit).collect()))
    }

    fn list(&self, filter: &SessionFilter) -> Vec<Arc<SessionRecord>> {
        let records: Vec<_> = self
            .lock()
            .live
            .values()
            .map(|e| e.record.clone())
            .collect();
        filter.apply(records)
    }

    fn recently_ended(&self, filter: &SessionFilter) -> Vec<Arc<SessionRecord>> {
        let records: Vec<_> = self.lock().ended.iter().cloned().collect();
        filter.apply(records)
    }

    fn usage(&self, team: &TeamName) -> TeamUsage {
        let limit = self
            .cfg
            .team_policy(team)
            .map(|p| p.max_sessions)
            .unwrap_or(0);
        let c = self.lock();
        let states = c
            .live
            .values()
            .filter(|e| &e.record.spec.team == team)
            .map(|e| e.record.state);
        let (mut active, mut starting) = (0u32, 0u32);
        for s in states {
            match s {
                SessionState::Ready | SessionState::Ending => active += 1,
                SessionState::Starting => starting += 1,
                _ => {}
            }
        }
        TeamUsage {
            team: team.clone(),
            active,
            starting,
            limit,
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<SessionEvent> {
        self.events.subscribe()
    }

    fn status(&self) -> BackendStatus {
        let (cache_synced, last_api_contact) = {
            let c = self.lock();
            (c.synced(), c.last_api_contact)
        };
        let prepull = self
            .prepull
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .view
            .images
            .clone();
        BackendStatus {
            cache_synced,
            last_api_contact,
            egress: self.egress_status(),
            prepull,
            warm: self.warm_view(),
        }
    }

    fn egress_for_team(&self, team: &TeamName) -> EgressStatus {
        self.team_egress(team)
    }
}

#[cfg(test)]
mod tests;
