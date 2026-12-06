//! Warm pool (FS-R11, `30-interfaces.md` §5, §10): names, the shape digest that decides which
//! request a warm pod can serve, the compare-and-swap claim patch and the replenish plan. Pure;
//! the backend runs them (`backend/warm.rs`).
//!
//! A warm pod is the pod a session of its image gets under `defaults` placement, with the warm
//! labels (no session id, no team, `warm: "true"`) and only the `image-key`, `created-by`,
//! [`WARM_SHAPE_ANNOTATION`] and seal annotations: no token hash, no owner, so it is never a
//! session and nothing can attach to it. Its name is `fs-warm-<8 hex>-<n>` (the hex binds
//! instance and image key), so replicas that replenish at the same time collide on the name
//! instead of overshooting. A claim is one merge patch with the pod's `resourceVersion` as
//! precondition that writes the session labels and annotations, removes the warm label, re-seals
//! and lowers `activeDeadlineSeconds` to the session's: the API server accepts exactly one
//! claim per version, so two replicas never claim the same pod.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use faststeer_core::SessionSpec;
use faststeer_core::WarmPoolStatus;
use faststeer_core::labels::{self, MetadataError, annotation, format_time, label};
use k8s_openapi::api::core::v1::{Container, Pod};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::pod::{ACTIVE_DEADLINE_SLACK_SECONDS, WARM_MAX_AGE_SECONDS};
use crate::record::{pod_failure, to_chrono};
use crate::seal::{SEAL_ANNOTATION, SealKey, seal_value, verify_pod};

/// Name prefix of warm pods (and of the session pods claimed from them).
pub const WARM_POD_PREFIX: &str = "fs-warm-";
/// When the pod was claimed (RFC 3339). Present only on claimed warm pods; the session's
/// creation time, and covered by the seal. FS-CORE-REQUEST: `annotation::CLAIMED_AT`.
pub const CLAIMED_AT_ANNOTATION: &str = "faststeer.franshub.io/claimed-at";
/// SHA-256 of the pod spec a warm pod was built with (without `activeDeadlineSeconds`). A
/// request claims only a warm pod whose shape equals the pod it would get, so team placement,
/// resources, image fallbacks and live view always match. FS-CORE-REQUEST:
/// `annotation::WARM_SHAPE`.
pub const WARM_SHAPE_ANNOTATION: &str = "faststeer.franshub.io/warm-shape";
/// Warm pods tried by one claim before the request starts a pod of its own.
pub const MAX_CLAIM_ATTEMPTS: usize = 4;

fn key_hash(instance: &str, key: &str) -> String {
    let mut h = Sha256::new();
    h.update(instance.as_bytes());
    h.update([0u8]);
    h.update(key.as_bytes());
    h.finalize()
        .iter()
        .take(4)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Name of the warm pod number `n` of the image `key` in the installation `instance`.
pub fn warm_pod_name(instance: &str, key: &str, n: u32) -> String {
    format!("{WARM_POD_PREFIX}{}-{n}", key_hash(instance, key))
}

/// The number of a warm pod name of `instance` and `key`, if it is one.
pub fn warm_ordinal(instance: &str, key: &str, name: &str) -> Option<u32> {
    let rest = name
        .strip_prefix(WARM_POD_PREFIX)?
        .strip_prefix(key_hash(instance, key).as_str())?
        .strip_prefix('-')?;
    if rest.is_empty() || rest.len() > 6 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// The shape of a pod: SHA-256 hex of its spec without `activeDeadlineSeconds`.
pub fn shape_digest(pod: &Pod) -> String {
    let mut v = serde_json::to_value(&pod.spec).unwrap_or(Value::Null);
    if let Some(m) = v.as_object_mut() {
        m.remove("activeDeadlineSeconds");
    }
    Sha256::digest(v.to_string().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn get<'a>(m: Option<&'a BTreeMap<String, String>>, k: &str) -> Option<&'a str> {
    m.and_then(|m| m.get(k)).map(String::as_str)
}

/// Whether a pod carries the labels of an unclaimed warm pod: `warm: "true"`, no session id,
/// no team.
pub fn is_unclaimed(pod: &Pod) -> bool {
    let l = pod.metadata.labels.as_ref();
    get(l, label::WARM) == Some("true")
        && get(l, label::SESSION_ID).is_none()
        && get(l, label::TEAM).is_none()
}

/// The image key of a warm pod.
pub fn image_key(pod: &Pod) -> Option<&str> {
    get(pod.metadata.annotations.as_ref(), annotation::IMAGE_KEY)
}

/// Why an unclaimed pod is not accepted as a warm pod of `instance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WarmRefusal {
    /// Missing warm labels or image key.
    #[error("the pod lacks the warm pod labels or image key")]
    Labels,
    /// The name is not a warm pod name of this installation and image.
    #[error("the name is not a warm pod name of this installation")]
    Name,
    /// The seal does not verify.
    #[error("the seal does not verify: {0}")]
    Seal(crate::seal::SealError),
}

/// Checks an unclaimed warm pod of `instance`: warm labels, an image key, a warm pod name of
/// that key, and with `seal` a valid seal (K-04: a pod someone else created with warm labels
/// is never claimed).
pub fn accept_warm(pod: &Pod, instance: &str, seal: Option<&SealKey>) -> Result<(), WarmRefusal> {
    if !is_unclaimed(pod) || get(pod.metadata.labels.as_ref(), label::INSTANCE) != Some(instance) {
        return Err(WarmRefusal::Labels);
    }
    let key = image_key(pod).ok_or(WarmRefusal::Labels)?;
    let name = pod.metadata.name.as_deref().unwrap_or_default();
    warm_ordinal(instance, key, name).ok_or(WarmRefusal::Name)?;
    if let Some(k) = seal {
        verify_pod(k, pod).map_err(WarmRefusal::Seal)?;
    }
    Ok(())
}

fn image_matches(live: Option<&str>, want: Option<&str>) -> bool {
    match (live, want) {
        (Some(l), Some(w)) => {
            l == w
                || (!w.contains('@')
                    && l.strip_prefix(w)
                        .is_some_and(|rest| rest.starts_with("@sha256:")))
        }
        (None, None) => true,
        _ => false,
    }
}

fn same_container(live: &Container, want: &Container) -> bool {
    let ports = |c: &Container| -> Vec<(Option<String>, i32)> {
        c.ports
            .iter()
            .flatten()
            .map(|p| (p.name.clone(), p.container_port))
            .collect()
    };
    live.name == want.name
        && image_matches(live.image.as_deref(), want.image.as_deref())
        && live.command == want.command
        && live.args == want.args
        && live.env == want.env
        && live.env_from == want.env_from
        && live.volume_mounts == want.volume_mounts
        && live.security_context == want.security_context
        && ports(live) == ports(want)
}

fn same_containers(live: Option<&Vec<Container>>, want: Option<&Vec<Container>>) -> bool {
    let (l, w) = (live.map_or(&[][..], |v| v), want.map_or(&[][..], |v| v));
    l.len() == w.len() && l.iter().zip(w).all(|(a, b)| same_container(a, b))
}

/// Whether the stored warm pod runs what `want` (the pod the request would get) runs: the same
/// containers in order with the same images (a digest the cluster appended to a tag is
/// accepted), commands, arguments, environment, mounts, ports and security contexts; the same
/// pod security context and service account; only emptyDir volumes with the same names. The
/// shape annotation says what the pod was built from; this checks what it is, so a pod that
/// was replaced by a look-alike after its seal was copied is not claimed.
pub fn runs_as_built(live: &Pod, want: &Pod) -> bool {
    let (Some(l), Some(w)) = (live.spec.as_ref(), want.spec.as_ref()) else {
        return false;
    };
    let volumes = |v: Option<&Vec<k8s_openapi::api::core::v1::Volume>>| -> BTreeSet<String> {
        v.into_iter().flatten().map(|v| v.name.clone()).collect()
    };
    same_containers(Some(&l.containers), Some(&w.containers))
        && same_containers(l.init_containers.as_ref(), w.init_containers.as_ref())
        && l.security_context == w.security_context
        && l.service_account_name == w.service_account_name
        && l.automount_service_account_token == Some(false)
        && l.host_network != Some(true)
        && l.host_pid != Some(true)
        && l.host_ipc != Some(true)
        && l.volumes
            .iter()
            .flatten()
            .all(|v| v.empty_dir.is_some() && v.host_path.is_none())
        && volumes(l.volumes.as_ref()) == volumes(w.volumes.as_ref())
}

/// Whether the pod's Ready condition is true and it has an address.
pub fn pod_ready(pod: &Pod) -> bool {
    let s = pod.status.as_ref();
    s.and_then(|s| s.pod_ip.as_ref()).is_some()
        && s.and_then(|s| s.conditions.as_ref())
            .is_some_and(|cs| cs.iter().any(|c| c.type_ == "Ready" && c.status == "True"))
}

fn failed(pod: &Pod) -> bool {
    pod_failure(pod).is_some()
        || pod
            .status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .is_some_and(|p| p == "Failed" || p == "Succeeded")
}

fn created(pod: &Pod) -> DateTime<Utc> {
    pod.metadata
        .creation_timestamp
        .as_ref()
        .map(to_chrono)
        .unwrap_or(DateTime::UNIX_EPOCH)
}

/// Whether `pod` (from the cache, accepted by [`accept_warm`]) can serve a request for `key`
/// whose pod would be `want` with shape `shape`: unclaimed, Ready, not failing or deleted,
/// younger than [`WARM_MAX_AGE_SECONDS`], built with the same shape and running as built.
pub fn claimable(pod: &Pod, key: &str, shape: &str, want: &Pod, now: DateTime<Utc>) -> bool {
    is_unclaimed(pod)
        && image_key(pod) == Some(key)
        && get(pod.metadata.annotations.as_ref(), WARM_SHAPE_ANNOTATION) == Some(shape)
        && pod.metadata.deletion_timestamp.is_none()
        && pod_ready(pod)
        && !failed(pod)
        && (now - created(pod)).num_seconds() < WARM_MAX_AGE_SECONDS as i64
        && runs_as_built(pod, want)
}

/// The claim of one warm pod.
#[derive(Clone, Debug)]
pub struct Claim {
    /// The merge patch, conditioned on the warm pod's `resourceVersion`.
    pub patch: Value,
    /// The pod as the patch leaves it (labels, annotations and deadline).
    pub claimed: Pod,
}

/// `activeDeadlineSeconds` for a session of max TTL `ttl_max` in `pod` at `now`: counted from
/// the pod's start (the kubelet's clock origin for the deadline), never above the current value
/// (the API server refuses an increase).
pub fn claim_deadline(pod: &Pod, ttl_max: Duration, now: DateTime<Utc>) -> i64 {
    let start = pod
        .status
        .as_ref()
        .and_then(|s| s.start_time.as_ref())
        .map(to_chrono)
        .unwrap_or_else(|| created(pod));
    let age_ms = (now - start).num_milliseconds().max(0) as u64;
    let want = age_ms
        .div_ceil(1000)
        .saturating_add(ttl_max.as_secs())
        .saturating_add(ACTIVE_DEADLINE_SLACK_SECONDS);
    let want = i64::try_from(want).unwrap_or(i64::MAX);
    match pod.spec.as_ref().and_then(|s| s.active_deadline_seconds) {
        Some(cur) => want.min(cur),
        None => want,
    }
}

/// The claim patch that turns the warm pod `live` into the session `spec`: every label and
/// annotation a created session pod has (the warm label and anything else removed), the claim
/// time, a new seal issued at the pod's creation time (so the seal's age check still holds),
/// the lowered deadline, and `metadata.resourceVersion` as precondition.
pub fn claim_patch(
    live: &Pod,
    spec: &SessionSpec,
    instance: &str,
    now: DateTime<Utc>,
    seal: Option<&SealKey>,
) -> Result<Claim, MetadataError> {
    let meta = labels::encode_session(spec, instance, &spec.holder.pod_name, now)?;
    let labels_t = meta.labels;
    let mut ann_t = meta.annotations;
    ann_t.insert(CLAIMED_AT_ANNOTATION.into(), format_time(now));
    if let Some(s) = get(live.metadata.annotations.as_ref(), WARM_SHAPE_ANNOTATION) {
        ann_t.insert(WARM_SHAPE_ANNOTATION.into(), s.to_string());
    }
    let deadline = claim_deadline(live, spec.ttl.max, now);
    let mut claimed = live.clone();
    claimed.metadata.labels = Some(labels_t.clone());
    claimed.metadata.annotations = Some(ann_t.clone());
    if let Some(s) = claimed.spec.as_mut() {
        s.active_deadline_seconds = Some(deadline);
    }
    if let Some(k) = seal {
        let issued = live
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|t| to_chrono(t).timestamp())
            .unwrap_or_else(|| now.timestamp());
        let v = seal_value(k, &claimed, issued);
        ann_t.insert(SEAL_ANNOTATION.into(), v.clone());
        if let Some(a) = claimed.metadata.annotations.as_mut() {
            a.insert(SEAL_ANNOTATION.into(), v);
        }
    }
    let diff = |old: Option<&BTreeMap<String, String>>, new: &BTreeMap<String, String>| {
        let mut m = Map::new();
        for k in old.into_iter().flat_map(|o| o.keys()) {
            if !new.contains_key(k) {
                m.insert(k.clone(), Value::Null);
            }
        }
        for (k, v) in new {
            m.insert(k.clone(), Value::String(v.clone()));
        }
        Value::Object(m)
    };
    let mut metadata = json!({
        "labels": diff(live.metadata.labels.as_ref(), &labels_t),
        "annotations": diff(live.metadata.annotations.as_ref(), &ann_t),
    });
    if let Some(rv) = &live.metadata.resource_version {
        metadata["resourceVersion"] = json!(rv);
    }
    Ok(Claim {
        patch: json!({"metadata": metadata, "spec": {"activeDeadlineSeconds": deadline}}),
        claimed,
    })
}

/// One warm pod as the replenish plan sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmPod {
    /// Pod name.
    pub name: String,
    /// Pod UID.
    pub uid: String,
    /// `resourceVersion` (deletes are conditioned on it, so a pod claimed meanwhile survives).
    pub resource_version: String,
    /// Image key.
    pub key: String,
    /// Shape annotation.
    pub shape: Option<String>,
    /// Ready with an address.
    pub ready: bool,
    /// Failed (pull error, crash, phase Failed).
    pub failed: bool,
    /// Being deleted.
    pub deleting: bool,
    /// `creationTimestamp`.
    pub created: DateTime<Utc>,
    /// Replica that created it.
    pub created_by: Option<String>,
}

impl WarmPod {
    /// The plan's view of an unclaimed warm pod.
    pub fn from_pod(pod: &Pod) -> Option<Self> {
        if !is_unclaimed(pod) {
            return None;
        }
        Some(Self {
            name: pod.metadata.name.clone()?,
            uid: pod.metadata.uid.clone().unwrap_or_default(),
            resource_version: pod.metadata.resource_version.clone().unwrap_or_default(),
            key: image_key(pod)?.to_string(),
            shape: get(pod.metadata.annotations.as_ref(), WARM_SHAPE_ANNOTATION).map(String::from),
            ready: pod_ready(pod) && pod.metadata.deletion_timestamp.is_none(),
            failed: failed(pod),
            deleting: pod.metadata.deletion_timestamp.is_some(),
            created: created(pod),
            created_by: get(pod.metadata.annotations.as_ref(), annotation::CREATED_BY)
                .map(String::from),
        })
    }
}

/// Why the plan deletes a warm pod (the `reason` of `faststeer_reaper_actions_total`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarmDelete {
    /// Its image key is no longer in `defaults.warmPool`.
    Removed,
    /// It failed or did not become Ready within the startup timeout.
    Failed,
    /// It was built for another configuration (or image fallback).
    Stale,
    /// Older than [`WARM_MAX_AGE_SECONDS`].
    Expired,
    /// More warm pods than configured.
    Surplus,
}

impl WarmDelete {
    /// The metric reason.
    pub fn as_str(self) -> &'static str {
        match self {
            WarmDelete::Removed => "warm_removed",
            WarmDelete::Failed => "warm_failed",
            WarmDelete::Stale => "warm_stale",
            WarmDelete::Expired => "warm_expired",
            WarmDelete::Surplus => "warm_surplus",
        }
    }
}

/// What the plan needs besides the pods.
pub struct PlanInput<'a> {
    /// `defaults.warmPool` (keys with 0 are absent or ignored).
    pub desired: &'a BTreeMap<String, u32>,
    /// Current shape per desired key; a key without one gets no new pods.
    pub shapes: &'a BTreeMap<String, String>,
    /// Now.
    pub now: DateTime<Utc>,
    /// How long a warm pod may take to become Ready.
    pub startup_grace: Duration,
    /// This replica.
    pub me: &'a str,
    /// Whether a replica is alive (unknown replicas count as alive when no list is available).
    pub alive: &'a dyn Fn(&str) -> bool,
}

/// One replenish round.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WarmPlan {
    /// Pods to delete (UID and `resourceVersion` preconditions) and why.
    pub deletes: Vec<(WarmPod, WarmDelete)>,
    /// Pods to create per key.
    pub create: BTreeMap<String, u32>,
    /// Pool state per desired key (current shape only).
    pub status: Vec<WarmPoolStatus>,
    /// Starting warm pods per desired key (current shape only).
    pub starting: BTreeMap<String, u32>,
}

/// The replenish plan: delete warm pods of removed keys, failed or stuck ones, stale ones (built
/// by this replica or by a replica that is gone; a live replica of another configuration keeps
/// its own during a rolling update), expired ones and the surplus beyond the configured count
/// (not Ready ones first, then by name, so every replica picks the same victims); create the
/// deficit. Deletes carry the pod's `resourceVersion`, so a pod claimed meanwhile is never
/// deleted.
pub fn plan(pods: &[WarmPod], input: &PlanInput<'_>) -> WarmPlan {
    let mut out = WarmPlan::default();
    let mut keep: BTreeMap<&str, Vec<&WarmPod>> = BTreeMap::new();
    for p in pods {
        if p.deleting {
            continue;
        }
        let want = input.desired.get(&p.key).copied().unwrap_or(0);
        let age = (input.now - p.created).to_std().unwrap_or_default();
        let verdict = if want == 0 {
            Some(WarmDelete::Removed)
        } else if p.failed || (!p.ready && age >= input.startup_grace) {
            Some(WarmDelete::Failed)
        } else if p.shape.as_ref() != input.shapes.get(&p.key) {
            match p.created_by.as_deref() {
                Some(c) if c != input.me && (input.alive)(c) => {
                    continue;
                }
                _ => Some(WarmDelete::Stale),
            }
        } else if age >= Duration::from_secs(WARM_MAX_AGE_SECONDS) {
            Some(WarmDelete::Expired)
        } else {
            None
        };
        match verdict {
            Some(v) => out.deletes.push((p.clone(), v)),
            None => keep.entry(p.key.as_str()).or_default().push(p),
        }
    }
    for (key, &want) in input.desired {
        if want == 0 {
            continue;
        }
        let mut have = keep.remove(key.as_str()).unwrap_or_default();
        have.sort_by(|a, b| b.ready.cmp(&a.ready).then_with(|| a.name.cmp(&b.name)));
        for p in have.iter().skip(want as usize) {
            out.deletes.push(((*p).clone(), WarmDelete::Surplus));
        }
        have.truncate(want as usize);
        let ready = have.iter().filter(|p| p.ready).count() as u32;
        out.status.push(WarmPoolStatus {
            key: key.clone(),
            desired: want,
            ready,
        });
        out.starting.insert(key.clone(), have.len() as u32 - ready);
        let missing = want.saturating_sub(have.len() as u32);
        if missing > 0 && input.shapes.contains_key(key) {
            out.create.insert(key.clone(), missing);
        }
    }
    out
}

/// The lowest warm pod number of `key` whose name is not in `used`.
pub fn free_ordinal(instance: &str, key: &str, used: &BTreeSet<String>) -> u32 {
    (0..u32::MAX)
        .find(|n| !used.contains(&warm_pod_name(instance, key, *n)))
        .unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
