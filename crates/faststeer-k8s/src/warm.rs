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
use k8s_openapi::api::core::v1::Pod;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::pod::{ACTIVE_DEADLINE_SLACK_SECONDS, WARM_MAX_AGE_SECONDS};
use crate::record::{pod_failure, to_chrono};
use crate::seal::{SEAL_ANNOTATION, SealKey, seal_value, verify_pod};

/// Name prefix of warm pods (and of the session pods claimed from them).
pub const WARM_POD_PREFIX: &str = "fs-warm-";
/// When the pod was claimed (RFC 3339), covered by the seal.
pub const CLAIMED_AT_ANNOTATION: &str = faststeer_core::labels::annotation::CLAIMED_AT;
/// SHA-256 of the pod spec a warm pod was built with (without `activeDeadlineSeconds`). A
/// request claims only a warm pod whose shape equals the pod it would get, so team placement,
/// resources, image fallbacks and live view always match.
pub const WARM_SHAPE_ANNOTATION: &str = faststeer_core::labels::annotation::WARM_SHAPE;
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

/// The shape of a pod: SHA-256 hex of its spec without `activeDeadlineSeconds` and with the
/// per-pod DevTools key masked.
pub fn shape_digest(pod: &Pod) -> String {
    let mut v = serde_json::to_value(&pod.spec).unwrap_or(Value::Null);
    if let Some(m) = v.as_object_mut() {
        m.remove("activeDeadlineSeconds");
    }
    mask_devtools_key(&mut v);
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

/// Placeholder for the per-pod DevTools key in the comparison and the shape: every pod gets its
/// own random key, which is the one value of a pod's spec that differs by design.
const DEVTOOLS_KEY_MASK: &str = "<devtools-key>";

fn is_devtools_key(v: &str) -> bool {
    v.len() == faststeer_core::model::DEVTOOLS_KEY_HEX_LEN
        && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Replaces the literal value of every [`faststeer_core::model::DEVTOOLS_KEY_ENV`] env var that
/// is a well-formed key by a placeholder (in all containers of the spec value `spec`). Any other
/// form (a `valueFrom`, a malformed value) is left as it is, so it still has to match.
fn mask_devtools_key(spec: &mut Value) {
    for list in ["initContainers", "containers"] {
        let cs = spec.get_mut(list).and_then(Value::as_array_mut);
        for c in cs.into_iter().flatten() {
            let env = c.get_mut("env").and_then(Value::as_array_mut);
            for e in env.into_iter().flatten() {
                if e["name"] == faststeer_core::model::DEVTOOLS_KEY_ENV
                    && e["value"].as_str().is_some_and(is_devtools_key)
                {
                    e["value"] = json!(DEVTOOLS_KEY_MASK);
                }
            }
        }
    }
}

/// The spec of `pod` as JSON for diagnostics, with every DevTools key value replaced (well
/// formed or not), so a log line never carries one.
pub fn spec_for_log(pod: &Pod) -> String {
    let mut v = serde_json::to_value(&pod.spec).unwrap_or(Value::Null);
    for list in ["initContainers", "containers"] {
        let cs = v.get_mut(list).and_then(Value::as_array_mut);
        for c in cs.into_iter().flatten() {
            let env = c.get_mut("env").and_then(Value::as_array_mut);
            for e in env.into_iter().flatten() {
                if e["name"] == faststeer_core::model::DEVTOOLS_KEY_ENV
                    && let Some(m) = e.as_object_mut()
                {
                    m.insert("value".into(), json!(DEVTOOLS_KEY_MASK));
                    m.remove("valueFrom");
                }
            }
        }
    }
    v.to_string()
}

/// A Kubernetes quantity as an exact number of milli-units (rounded up below that), so `1000m`,
/// `1` and `1e3m` or `1Gi` and `1024Mi` compare equal; `None` when it does not parse.
fn quantity_millis(q: &str) -> Option<i128> {
    let split = q
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '+' || c == '-'))
        .unwrap_or(q.len());
    let (num, suffix) = q.split_at(split);
    let (num, negative) = match num.strip_prefix('-') {
        Some(n) => (n, true),
        None => (num.strip_prefix('+').unwrap_or(num), false),
    };
    let (int, frac) = num.split_once('.').unwrap_or((num, ""));
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
        || frac.len() > 18
    {
        return None;
    }
    let mantissa: i128 = format!("{int}{frac}").parse().ok()?;
    let scale = 10i128.checked_pow(frac.len() as u32)?;
    let mul: i128 = match suffix {
        "" => 1000,
        "m" => 1,
        "k" => 1_000_000,
        "M" => 1_000_000_000,
        "G" => 1_000_000_000_000,
        "T" => 1_000_000_000_000_000,
        "P" => 1_000_000_000_000_000_000,
        "E" => 1_000_000_000_000_000_000_000,
        "Ki" => 1000 << 10,
        "Mi" => 1000 << 20,
        "Gi" => 1000 << 30,
        "Ti" => 1000 << 40,
        "Pi" => 1000 << 50,
        "Ei" => 1000 << 60,
        s if s.starts_with(['e', 'E']) => {
            let exp: i32 = s[1..].parse().ok()?;
            if !(-3..=18).contains(&exp) {
                return None;
            }
            10i128.checked_pow((exp + 3) as u32)?
        }
        _ => return None,
    };
    let n = mantissa.checked_mul(mul)?;
    let v = (n + scale - 1) / scale;
    Some(if negative { -v } else { v })
}

fn canonical_quantity(v: &mut Value) {
    if let Some(q) = v.as_str()
        && let Some(m) = quantity_millis(q)
    {
        *v = json!(format!("{m}m"));
    }
}

fn set_default(v: &mut Value, key: &str, d: Value) {
    if v.is_object() && v.get(key).is_none_or(Value::is_null) {
        v[key] = d;
    }
}

/// Drops what Go's `omitempty` and unset pointers make indistinguishable from absent: `null`,
/// `""`, `[]`, and `{}` (except as the source of a volume, where `emptyDir: {}` is the choice).
fn drop_empty(v: &mut Value, keep_empty_objects: bool) {
    match v {
        Value::Object(m) => {
            for x in m.values_mut() {
                drop_empty(x, false);
            }
            m.retain(|_, x| match x {
                Value::Null => false,
                Value::String(s) => !s.is_empty(),
                Value::Array(a) => !a.is_empty(),
                Value::Object(o) => keep_empty_objects || !o.is_empty(),
                _ => true,
            });
        }
        Value::Array(a) => {
            for x in a.iter_mut() {
                drop_empty(x, false);
            }
        }
        _ => {}
    }
}

fn default_tolerations(t: &Value) -> bool {
    t["operator"] == "Exists"
        && t["effect"] == "NoExecute"
        && t["tolerationSeconds"] == 300
        && t.get("value").is_none_or(Value::is_null)
        && matches!(
            t["key"].as_str(),
            Some("node.kubernetes.io/not-ready" | "node.kubernetes.io/unreachable")
        )
}

/// Removes the `keys` of `v` whose value is the Go zero value `zero`: non-pointer fields with
/// `omitempty` that the API server never writes back (`readOnly: false`, `hostPort: 0`).
fn drop_zero(v: &mut Value, keys: &[&str], zero: &Value) {
    if let Some(m) = v.as_object_mut() {
        m.retain(|k, x| !(keys.contains(&k.as_str()) && x == zero));
    }
}

fn probe_defaults(p: &mut Value) {
    if !p.is_object() {
        return;
    }
    drop_zero(
        p,
        &[
            "initialDelaySeconds",
            "timeoutSeconds",
            "periodSeconds",
            "successThreshold",
            "failureThreshold",
        ],
        &json!(0),
    );
    set_default(p, "timeoutSeconds", json!(1));
    set_default(p, "periodSeconds", json!(10));
    set_default(p, "successThreshold", json!(1));
    set_default(p, "failureThreshold", json!(3));
    if p["httpGet"].is_object() {
        set_default(&mut p["httpGet"], "scheme", json!("HTTP"));
    }
}

/// What the API server's defaulting writes into a container (Kubernetes 1.36, default feature
/// gates), applied to the built and to the stored container alike: a field the server filled in
/// with its default equals one the broker left out, and any other value still differs.
fn container_defaults(c: &mut Value) {
    drop_zero(c, &["stdin", "stdinOnce", "tty"], &json!(false));
    for m in c["volumeMounts"].as_array_mut().into_iter().flatten() {
        drop_zero(m, &["readOnly"], &json!(false));
    }
    for p in c["ports"].as_array_mut().into_iter().flatten() {
        drop_zero(p, &["hostPort"], &json!(0));
    }
    for e in c["env"].as_array_mut().into_iter().flatten() {
        if let Some(f) = e.get_mut("valueFrom").and_then(|v| v.get_mut("fieldRef")) {
            set_default(f, "apiVersion", json!("v1"));
        }
    }
    let latest = c["image"].as_str().is_some_and(|i| {
        !i.contains('@')
            && (i.ends_with(":latest") || !i.rsplit('/').next().unwrap_or(i).contains(':'))
    });
    set_default(
        c,
        "imagePullPolicy",
        json!(if latest { "Always" } else { "IfNotPresent" }),
    );
    set_default(c, "terminationMessagePath", json!("/dev/termination-log"));
    set_default(c, "terminationMessagePolicy", json!("File"));
    for p in c["ports"].as_array_mut().into_iter().flatten() {
        set_default(p, "protocol", json!("TCP"));
    }
    for probe in ["startupProbe", "readinessProbe", "livenessProbe"] {
        probe_defaults(&mut c[probe]);
    }
    if c["securityContext"].is_object() {
        set_default(&mut c["securityContext"], "procMount", json!("Default"));
    }
    if c["resources"]["limits"].is_object() {
        let limits = c["resources"]["limits"].clone();
        if !c["resources"]["requests"].is_object() {
            c["resources"]["requests"] = json!({});
        }
        for (k, v) in limits.as_object().into_iter().flatten() {
            set_default(&mut c["resources"]["requests"], k, v.clone());
        }
    }
    for side in ["requests", "limits"] {
        if let Some(m) = c["resources"][side].as_object_mut() {
            m.values_mut().for_each(canonical_quantity);
        }
    }
    if let Some(r) = c["resizePolicy"].as_array_mut() {
        r.retain(|p| {
            !(p["restartPolicy"] == "NotRequired"
                && matches!(p["resourceName"].as_str(), Some("cpu" | "memory")))
        });
    }
}

/// The spec value of `spec` as the comparison sees it: the API server's defaults applied (see
/// [`container_defaults`]), fields it derives from others removed (`serviceAccount`, `priority`
/// and `preemptionPolicy`, which admission takes from the priority class), the
/// `DefaultTolerationSeconds` tolerations, the deadline (the claim lowers it), quantities exact,
/// DevTools keys masked and empty values dropped.
fn comparable(spec: &k8s_openapi::api::core::v1::PodSpec) -> Value {
    let mut v = serde_json::to_value(spec).unwrap_or(Value::Null);
    drop_empty_spec(&mut v);
    let m = v.as_object_mut().expect("a pod spec is an object");
    m.remove("activeDeadlineSeconds");
    m.retain(|k, x| {
        !(matches!(k.as_str(), "hostNetwork" | "hostPID" | "hostIPC") && *x == json!(false))
    });
    m.remove("priority");
    m.remove("preemptionPolicy");
    if m.get("serviceAccount") == m.get("serviceAccountName") {
        m.remove("serviceAccount");
    }
    set_default(&mut v, "restartPolicy", json!("Always"));
    set_default(&mut v, "terminationGracePeriodSeconds", json!(30));
    set_default(&mut v, "dnsPolicy", json!("ClusterFirst"));
    set_default(&mut v, "schedulerName", json!("default-scheduler"));
    set_default(&mut v, "enableServiceLinks", json!(true));
    set_default(&mut v, "securityContext", json!({}));
    set_default(
        &mut v["securityContext"],
        "supplementalGroupsPolicy",
        json!("Merge"),
    );
    if let Some(t) = v["tolerations"].as_array_mut() {
        t.retain(|t| !default_tolerations(t));
    }
    for list in ["initContainers", "containers"] {
        for c in v[list].as_array_mut().into_iter().flatten() {
            container_defaults(c);
        }
    }
    for vol in v["volumes"].as_array_mut().into_iter().flatten() {
        if let Some(q) = vol.get_mut("emptyDir").and_then(|e| e.get_mut("sizeLimit")) {
            canonical_quantity(q);
        }
    }
    mask_devtools_key(&mut v);
    drop_empty_spec(&mut v);
    v
}

/// [`drop_empty`] on a spec value, keeping the volume sources (`emptyDir: {}`).
fn drop_empty_spec(v: &mut Value) {
    if let Some(vols) = v.get_mut("volumes").and_then(Value::as_array_mut) {
        for vol in vols.iter_mut() {
            drop_empty(vol, true);
        }
    }
    let vols = v.as_object_mut().and_then(|m| m.remove("volumes"));
    drop_empty(v, false);
    if let (Some(vols), Some(m)) = (vols, v.as_object_mut())
        && vols.as_array().is_some_and(|a| !a.is_empty())
    {
        m.insert("volumes".into(), vols);
    }
}

/// The first place where `a` and `b` differ, as a path (`containers[0].livenessProbe`).
fn first_difference(path: &str, a: &Value, b: &Value) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            keys.into_iter().find_map(|k| {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match (x.get(k), y.get(k)) {
                    (Some(l), Some(r)) => first_difference(&p, l, r),
                    _ => Some(p),
                }
            })
        }
        (Value::Array(x), Value::Array(y)) => {
            if x.len() != y.len() {
                return Some(format!("{path} ({} where {} were built)", x.len(), y.len()));
            }
            x.iter()
                .zip(y)
                .enumerate()
                .find_map(|(i, (l, r))| first_difference(&format!("{path}[{i}]"), l, r))
        }
        _ => (a != b).then(|| path.to_string()),
    }
}

/// `live` with the digest the cluster (an image policy) appended to a tag the broker built
/// removed, so the comparison sees the tag; any other image stays as it is.
fn strip_appended_digests(live: &mut Value, want: &Value) {
    for list in ["initContainers", "containers"] {
        // `get_mut`, not `live[list]`: indexing would add `null` for a list the pod lacks.
        let (Some(l), Some(w)) = (
            live.get_mut(list).and_then(Value::as_array_mut),
            want.get(list).and_then(Value::as_array),
        ) else {
            continue;
        };
        for (lc, wc) in l.iter_mut().zip(w) {
            let (Some(li), Some(wi)) = (lc["image"].as_str(), wc["image"].as_str()) else {
                continue;
            };
            if !wi.contains('@')
                && li.strip_prefix(wi).is_some_and(|rest| {
                    rest.strip_prefix("@sha256:").is_some_and(|d| {
                        d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    })
                })
            {
                lc["image"] = json!(wi);
            }
        }
    }
}

fn condition_true(pod: &Pod, kind: &str) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|cs| cs.iter().any(|c| c.type_ == kind && c.status == "True"))
}

/// What no pod the broker builds has, whatever the build: refused before the comparison, with
/// a message that names it.
fn forbidden(live: &Pod) -> Option<String> {
    let s = live.spec.as_ref()?;
    let all = s
        .init_containers
        .iter()
        .flatten()
        .chain(s.containers.iter());
    for c in all {
        let n = &c.name;
        for (what, p) in [
            ("startupProbe", &c.startup_probe),
            ("readinessProbe", &c.readiness_probe),
            ("livenessProbe", &c.liveness_probe),
        ] {
            if p.as_ref().is_some_and(|p| p.exec.is_some()) {
                return Some(format!("container {n}: an exec {what}"));
            }
        }
        if let Some(l) = &c.lifecycle
            && (l.post_start.is_some() || l.pre_stop.is_some())
        {
            return Some(format!("container {n}: a lifecycle handler"));
        }
    }
    if s.ephemeral_containers
        .as_ref()
        .is_some_and(|e| !e.is_empty())
    {
        return Some("ephemeral containers".into());
    }
    if s.host_aliases.as_ref().is_some_and(|h| !h.is_empty()) {
        return Some("hostAliases".into());
    }
    if s.dns_policy.as_deref() == Some("None") {
        return Some("dnsPolicy None".into());
    }
    if s.host_network == Some(true) || s.host_pid == Some(true) || s.host_ipc == Some(true) {
        return Some("host namespaces".into());
    }
    if s.share_process_namespace == Some(true) {
        return Some("a shared process namespace".into());
    }
    if s.automount_service_account_token != Some(false) {
        return Some("the service account token is mounted".into());
    }
    if !s
        .volumes
        .iter()
        .flatten()
        .all(|v| v.empty_dir.is_some() && v.host_path.is_none())
    {
        return Some("a volume that is not an emptyDir".into());
    }
    None
}

/// Why the stored pod `live` does not run what `want` (the pod the request would get, as the
/// broker builds it) runs, or `Ok`. Deny by default: after the explicit refusals of
/// [`forbidden`] (exec probes, lifecycle handlers, ephemeral containers, `hostAliases`,
/// `dnsPolicy: None`, host namespaces, a shared process namespace, a mounted token, volumes other
/// than emptyDir), the whole spec of `live` (containers, init containers, volumes and every
/// pod-level field) must equal `want`'s once both are made [`comparable`]. Only what the cluster
/// legitimately adds may differ: the API server's defaults, a digest appended to a built tag,
/// the overhead the RuntimeClass admission adds for the built runtime class, the per-pod DevTools
/// key, the deadline, and `nodeName` once the pod was scheduled (a `PodScheduled` condition).
///
/// A `nodeName` set at create cannot be told from a scheduled one by the stored pod alone; the
/// broker checks the object its own create returned with [`runs_as_created`] before it binds the
/// seal to the pod's UID, and no other pod verifies (S2-03).
pub fn runs_as_built(live: &Pod, want: &Pod) -> Result<(), String> {
    let (Some(l), Some(w)) = (live.spec.as_ref(), want.spec.as_ref()) else {
        return Err("no pod spec".into());
    };
    if let Some(f) = forbidden(live) {
        return Err(f);
    }
    let mut lv = comparable(l);
    let wv = comparable(w);
    if w.node_name.is_none() && l.node_name.is_some() {
        if !condition_true(live, "PodScheduled") {
            return Err("nodeName set without scheduling".into());
        }
        if let Some(m) = lv.as_object_mut() {
            m.remove("nodeName");
        }
    }
    if w.overhead.is_none()
        && w.runtime_class_name.is_some()
        && let Some(m) = lv.as_object_mut()
    {
        m.remove("overhead");
    }
    strip_appended_digests(&mut lv, &wv);
    match first_difference("", &lv, &wv) {
        None => Ok(()),
        Some(path) => Err(format!("{path} differs from what was built")),
    }
}

/// [`runs_as_built`] for the object a create of `sent` returned: in addition, no `nodeName`
/// unless one was sent (the scheduler has not run yet). The broker binds a seal to the pod's UID
/// only after this passed.
pub fn runs_as_created(created: &Pod, sent: &Pod) -> Result<(), String> {
    let sent_node = sent.spec.as_ref().and_then(|s| s.node_name.as_ref());
    let node = created.spec.as_ref().and_then(|s| s.node_name.as_ref());
    if node.is_some() && node != sent_node {
        return Err("nodeName set at create".into());
    }
    runs_as_built(created, sent)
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

/// Why `pod` (from the cache, accepted by [`accept_warm`]) cannot serve a request for `key`
/// whose pod would be `want` with shape `shape`, or `Ok`: it must be unclaimed, of that image,
/// built with the same shape (the annotation: what the broker built), not deleted, Ready, not
/// failing, younger than [`WARM_MAX_AGE_SECONDS`], and running as built ([`runs_as_built`]).
pub fn claim_check(
    pod: &Pod,
    key: &str,
    shape: &str,
    want: &Pod,
    now: DateTime<Utc>,
) -> Result<(), String> {
    if !is_unclaimed(pod) {
        return Err("claimed".into());
    }
    if image_key(pod) != Some(key) {
        return Err(format!(
            "image key {} where {key} is asked",
            image_key(pod).unwrap_or_default()
        ));
    }
    if get(pod.metadata.annotations.as_ref(), WARM_SHAPE_ANNOTATION) != Some(shape) {
        return Err(
            "built with another shape (configuration, placement, image fallback or browser)".into(),
        );
    }
    if pod.metadata.deletion_timestamp.is_some() {
        return Err("being deleted".into());
    }
    if !pod_ready(pod) {
        return Err("not ready".into());
    }
    if failed(pod) {
        return Err("failed".into());
    }
    if (now - created(pod)).num_seconds() >= WARM_MAX_AGE_SECONDS as i64 {
        return Err("too old".into());
    }
    runs_as_built(pod, want)
}

/// [`claim_check`] as a yes or no.
pub fn claimable(pod: &Pod, key: &str, shape: &str, want: &Pod, now: DateTime<Utc>) -> bool {
    claim_check(pod, key, shape, want, now).is_ok()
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
