//! Session pod seals (K-04, S2-03): an HMAC-SHA256, under a key only the broker holds, over the
//! pod's UID and the metadata that makes a pod a session or a warm pod (name, instance, id, kind,
//! team, warm label, owner, token hash, creating replica, image key, warm shape, claim time), so a
//! pod that someone else created in the sessions namespace is not taken for one. Without a key,
//! pods are recognised by name and labels only (and the backend warns at start).
//!
//! The annotation is `<format>.<issued unix seconds>.<64 hex>`:
//! - `v2`: bound to `metadata.uid`. The only seal [`verify_pod`] accepts. A copy of a sealed pod
//!   (any metadata, any timing) has another UID, so it never verifies.
//! - `p2`: pending, written into the pod the broker sends to `create` (it has no UID yet). The
//!   creating replica re-seals the object its own create returned with one UID-conditioned patch
//!   before anything uses it; no cache ever accepts a pending seal, so a pod that is never
//!   re-sealed is never a session or a claimable warm pod (the reaper deletes it).
//!
//! The other fields of a session that decide about its owner, lifetime and identity
//! ([`session_digest`]) are covered through one digest in the
//! [`WARM_SHAPE_ANNOTATION`](crate::warm::WARM_SHAPE_ANNOTATION) of the session pod, which is
//! itself under the seal: the digest can be neither changed nor removed. Release 0.1.2 seals and
//! verifies that annotation without reading it on a session pod, so replicas of both releases
//! accept each other's pods. A session pod without the digest was sealed by 0.1.2.
//!
//! Any other format, the `v1` seals of pre-release builds (without the UID) included, is
//! malformed (I-05).
//!
//! `issued` is the broker's clock when it sealed; a pod whose `creationTimestamp` is further than
//! [`MAX_SKEW`] from it is refused.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use faststeer_core::labels::{annotation, label};
use k8s_openapi::api::core::v1::Pod;
use sha2::{Digest, Sha256};

/// Annotation that holds the seal.
pub const SEAL_ANNOTATION: &str = "faststeer.franshub.io/seal";
/// Environment variable with the key (at least [`MIN_KEY_BYTES`] bytes).
pub const SEAL_KEY_ENV: &str = faststeer_core::config::env::SESSION_SEAL_KEY;
/// Environment variable with the path of a file that holds the key.
pub const SEAL_KEY_FILE_ENV: &str = faststeer_core::config::env::SESSION_SEAL_KEY_FILE;
/// Shortest key accepted.
pub const MIN_KEY_BYTES: usize = 32;
/// Largest key file read.
pub const MAX_KEY_FILE_BYTES: u64 = 4096;
/// Largest difference between the seal's issue time and the pod's `creationTimestamp`.
pub const MAX_SKEW: chrono::Duration = chrono::Duration::minutes(10);

/// Format of seals bound to the pod UID.
const BOUND: &str = "v2";
/// Format of the seal a pod carries between its create and the re-seal with its UID.
const PENDING: &str = "p2";
const BLOCK: usize = 64;

/// The per-installation key of [`SEAL_ANNOTATION`]. Every replica needs the same key. It is also
/// the secret the installation's DevTools signing key is derived from
/// ([`SealKey::devtools_signer`]).
#[derive(Clone, PartialEq, Eq)]
pub struct SealKey(Vec<u8>);

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealKey(****)")
    }
}

/// Why a pod's seal is not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// No seal annotation.
    #[error("the pod has no seal")]
    Missing,
    /// The annotation is not `<format>.<issued>.<hex>` of a known format.
    #[error("the seal is malformed")]
    Malformed,
    /// The MAC does not match the pod's metadata.
    #[error("the seal does not match the pod")]
    Mismatch,
    /// The pod was created long before or after the seal was issued.
    #[error("the pod was not created when the seal was issued")]
    Stale,
    /// A valid pending seal: the pod was created by a broker and not yet bound to its UID.
    #[error("the seal is not bound to the pod yet")]
    Pending,
}

/// What a seal with a valid MAC and issue time is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealState {
    /// `v2`: bound to the pod UID.
    Bound,
    /// `p2`: written before the create, not yet bound.
    Pending,
}

impl SealKey {
    /// A key from secret bytes; at least [`MIN_KEY_BYTES`] of them (surrounding whitespace is
    /// ignored).
    pub fn new(secret: &[u8]) -> Result<Self, String> {
        let s = secret.trim_ascii();
        if s.len() < MIN_KEY_BYTES {
            return Err(format!(
                "the session seal key has {} bytes; at least {MIN_KEY_BYTES} are required",
                s.len()
            ));
        }
        Ok(Self(s.to_vec()))
    }

    /// The key from [`SEAL_KEY_ENV`] or the file named by [`SEAL_KEY_FILE_ENV`]; `Ok(None)` when
    /// neither is set.
    pub fn from_env() -> Result<Option<Self>, String> {
        if let Some(v) = std::env::var_os(SEAL_KEY_ENV).filter(|v| !v.is_empty()) {
            return Self::new(v.as_encoded_bytes())
                .map(Some)
                .map_err(|e| format!("{SEAL_KEY_ENV}: {e}"));
        }
        if let Some(p) = std::env::var_os(SEAL_KEY_FILE_ENV).filter(|v| !v.is_empty()) {
            return Self::from_file(std::path::Path::new(&p))
                .map(Some)
                .map_err(|e| format!("{SEAL_KEY_FILE_ENV}: {e}"));
        }
        Ok(None)
    }

    /// The key in the file at `path` (at most [`MAX_KEY_FILE_BYTES`]; surrounding whitespace is
    /// ignored).
    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        use std::io::Read;
        let f = std::fs::File::open(path)
            .map_err(|e| format!("cannot read the key file {}: {e}", path.display()))?;
        let mut bytes = Vec::new();
        f.take(MAX_KEY_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read the key file {}: {e}", path.display()))?;
        if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
            return Err(format!(
                "the key file {} is larger than {MAX_KEY_FILE_BYTES} bytes",
                path.display()
            ));
        }
        Self::new(&bytes)
    }

    /// The installation's DevTools signing key (S2-11): Ed25519 with a seed derived from this key
    /// by HKDF-SHA256 ([`faststeer_core::devtools::DevtoolsSigner::from_secret`]), so every
    /// replica with this key signs with the same key and session pods carry its public half.
    pub fn devtools_signer(&self) -> faststeer_core::devtools::DevtoolsSigner {
        faststeer_core::devtools::DevtoolsSigner::from_secret(&self.0)
    }

    fn mac(&self, msg: &[u8]) -> [u8; 32] {
        let mut k = [0u8; BLOCK];
        if self.0.len() > BLOCK {
            k[..32].copy_from_slice(&Sha256::digest(&self.0));
        } else {
            k[..self.0.len()].copy_from_slice(&self.0);
        }
        let pad = |b: u8| k.map(|x| x ^ b);
        let inner = Sha256::new()
            .chain_update(pad(0x36))
            .chain_update(msg)
            .finalize();
        Sha256::new()
            .chain_update(pad(0x5c))
            .chain_update(inner)
            .finalize()
            .into()
    }
}

fn length_prefixed<'a>(fields: impl Iterator<Item = &'a String>) -> Vec<u8> {
    // Lengths first, so no field can absorb its neighbour.
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u64).to_be_bytes());
        out.extend_from_slice(f.as_bytes());
    }
    out
}

/// The `v2` and `p2` message: the format, the issue time, the UID (empty for `p2`), the name
/// and every sealed label and annotation in a fixed order, each `-` when absent and `=<value>`
/// when present, so an absent and an empty value differ.
fn message(format: &str, pod: &Pod, issued: i64) -> Vec<u8> {
    let empty = BTreeMap::new();
    let l = pod.metadata.labels.as_ref().unwrap_or(&empty);
    let a = pod.metadata.annotations.as_ref().unwrap_or(&empty);
    let opt = |v: Option<&String>| v.map_or_else(|| "-".to_string(), |v| format!("={v}"));
    let uid = if format == PENDING {
        String::new()
    } else {
        pod.metadata.uid.clone().unwrap_or_default()
    };
    let mut fields = vec![
        format!("faststeer-session-seal-{format}"),
        issued.to_string(),
        uid,
        opt(pod.metadata.name.as_ref()),
    ];
    for k in [
        label::INSTANCE,
        label::SESSION_ID,
        label::KIND,
        label::TEAM,
        label::WARM,
    ] {
        fields.push(opt(l.get(k)));
    }
    for k in [
        annotation::OWNER_KIND,
        annotation::OWNER,
        annotation::TOKEN_SHA256,
        annotation::CREATED_BY,
        annotation::IMAGE_KEY,
        crate::warm::WARM_SHAPE_ANNOTATION,
        crate::warm::CLAIMED_AT_ANNOTATION,
    ] {
        fields.push(opt(a.get(k)));
    }
    length_prefixed(fields.iter())
}

/// Start of [`session_digest`]; a warm shape is bare hexadecimal.
const SESSION_DIGEST: &str = "session.";

/// The digest of the session fields [`message`] does not list one by one: `session.<64 hex>`.
/// What changes while a session runs (attachments, idle time, end) is not in it.
pub fn session_digest(
    labels: &BTreeMap<String, String>,
    annotations: &BTreeMap<String, String>,
) -> String {
    let opt = |v: Option<&String>| v.map_or_else(|| "-".to_string(), |v| format!("={v}"));
    let mut fields = vec!["faststeer-session-fields-1".to_string()];
    fields.extend([label::BROWSER, label::VERSION].map(|k| opt(labels.get(k))));
    fields.extend(
        [
            annotation::OWNER_SUBJECT,
            annotation::IDLE_TTL_SECONDS,
            annotation::MAX_TTL_SECONDS,
            annotation::IMPLICIT,
            annotation::REF,
            annotation::CLIENT,
            annotation::TRACEPARENT,
            annotation::USER_LABELS,
        ]
        .map(|k| opt(annotations.get(k))),
    );
    format!(
        "{SESSION_DIGEST}{}",
        hex(&Sha256::digest(length_prefixed(fields.iter())))
    )
}

/// Whether the session fields match the digest the pod carries, if it carries one.
fn session_fields_ok(pod: &Pod) -> bool {
    let empty = BTreeMap::new();
    let l = pod.metadata.labels.as_ref().unwrap_or(&empty);
    let a = pod.metadata.annotations.as_ref().unwrap_or(&empty);
    match a.get(crate::warm::WARM_SHAPE_ANNOTATION) {
        Some(v) if v.starts_with(SESSION_DIGEST) => *v == session_digest(l, a),
        _ => true,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn uid_of(pod: &Pod) -> Option<&str> {
    pod.metadata.uid.as_deref().filter(|u| !u.is_empty())
}

/// The seal of `pod` issued at `issued` (unix seconds): bound to its UID (`v2`) when it has one,
/// else pending (`p2`, the pod as sent to `create`).
pub fn seal_value(key: &SealKey, pod: &Pod, issued: i64) -> String {
    let format = if uid_of(pod).is_some() {
        BOUND
    } else {
        PENDING
    };
    format!(
        "{format}.{issued}.{}",
        hex(&key.mac(&message(format, pod, issued)))
    )
}

/// The issue time of the pod's seal, if it has a well-formed one.
pub fn issued_at(pod: &Pod) -> Option<i64> {
    parse(pod).ok().map(|(_, i, _)| i)
}

/// Whether the pod's seal annotation is in the UID-bound format (not whether it verifies).
pub fn is_bound(pod: &Pod) -> bool {
    matches!(parse(pod), Ok((BOUND, _, _)))
}

/// Whether the pod's seal annotation is in the pending format (not whether it verifies).
pub fn is_pending(pod: &Pod) -> bool {
    matches!(parse(pod), Ok((PENDING, _, _)))
}

fn parse(pod: &Pod) -> Result<(&'static str, i64, &str), SealError> {
    let v = pod
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(SEAL_ANNOTATION))
        .ok_or(SealError::Missing)?;
    let mut it = v.splitn(3, '.');
    let (Some(format), Some(issued), Some(mac)) = (it.next(), it.next(), it.next()) else {
        return Err(SealError::Malformed);
    };
    let format = [BOUND, PENDING]
        .into_iter()
        .find(|f| *f == format)
        .ok_or(SealError::Malformed)?;
    let issued: i64 = issued.parse().map_err(|_| SealError::Malformed)?;
    if mac.len() != 64 || !mac.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(SealError::Malformed);
    }
    Ok((format, issued, mac))
}

/// Seals `pod` as issued at `issued` (sets [`SEAL_ANNOTATION`]; see [`seal_value`]).
pub fn seal_pod(key: &SealKey, pod: &mut Pod, issued: DateTime<Utc>) {
    let v = seal_value(key, pod, issued.timestamp());
    pod.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(SEAL_ANNOTATION.into(), v);
}

/// What the pod's seal is, once its MAC matches the pod (UID included for `v2`) and it was
/// issued within [`MAX_SKEW`] of the pod's `creationTimestamp` (a pod without one, as built and
/// not yet created, is checked without the time).
pub fn inspect(key: &SealKey, pod: &Pod) -> Result<SealState, SealError> {
    let (format, issued, mac) = parse(pod)?;
    let (state, msg) = match format {
        BOUND => {
            if uid_of(pod).is_none() {
                return Err(SealError::Mismatch);
            }
            (SealState::Bound, message(BOUND, pod, issued))
        }
        _ => (SealState::Pending, message(PENDING, pod, issued)),
    };
    if !ct_eq(hex(&key.mac(&msg)).as_bytes(), mac.as_bytes()) {
        return Err(SealError::Mismatch);
    }
    if !session_fields_ok(pod) {
        return Err(SealError::Mismatch);
    }
    if let Some(created) = &pod.metadata.creation_timestamp {
        let created = crate::record::to_chrono(created);
        let issued = DateTime::<Utc>::from_timestamp(issued, 0).ok_or(SealError::Malformed)?;
        if (created - issued).abs() > MAX_SKEW {
            return Err(SealError::Stale);
        }
    }
    Ok(state)
}

/// Checks the seal of `pod`: a `v2` seal bound to the pod's UID, matching its metadata and
/// issued within [`MAX_SKEW`] of its `creationTimestamp`. A valid pending seal is refused as
/// [`SealError::Pending`].
pub fn verify_pod(key: &SealKey, pod: &Pod) -> Result<(), SealError> {
    match inspect(key, pod)? {
        SealState::Bound => Ok(()),
        SealState::Pending => Err(SealError::Pending),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::build_session_pod;
    use crate::test_support::{config, playwright_spec};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

    fn kt(t: DateTime<Utc>) -> Time {
        serde_json::from_value(serde_json::json!(t.to_rfc3339())).unwrap()
    }

    fn key() -> SealKey {
        SealKey::new(b"0123456789abcdef0123456789abcdef").unwrap()
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        // RFC 4231 test case 2 ("Jefe"), through the internal MAC (the key length check is
        // bypassed on purpose).
        let k = SealKey(b"Jefe".to_vec());
        assert_eq!(
            hex(&k.mac(b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block is hashed first.
        let k = SealKey(vec![0xaa; 131]);
        assert_eq!(
            hex(&k.mac(b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn keys() {
        assert!(SealKey::new(b"short").is_err());
        assert!(SealKey::new(&[b'a'; 31]).is_err());
        assert!(SealKey::new(&[b'a'; 32]).is_ok());
        assert_eq!(format!("{:?}", key()), "SealKey(****)");
    }

    /// The pod as the API server stores it: a UID and a creation time.
    fn stored(mut pod: Pod, uid: &str, at: DateTime<Utc>) -> Pod {
        pod.metadata.uid = Some(uid.into());
        pod.metadata.creation_timestamp = Some(kt(at));
        pod
    }

    #[test]
    fn seal_round_trip_and_tampering() {
        let now = Utc::now();
        let built = build_session_pod(&playwright_spec("web"), &config(), now).unwrap();
        let mut pod = stored(built, "uid-1", now);
        assert_eq!(verify_pod(&key(), &pod), Err(SealError::Missing));
        seal_pod(&key(), &mut pod, now);
        assert!(is_bound(&pod));
        assert_eq!(verify_pod(&key(), &pod), Ok(()));
        assert_eq!(issued_at(&pod), Some(now.timestamp()));
        let other = SealKey::new(&[b'z'; 40]).unwrap();
        assert_eq!(verify_pod(&other, &pod), Err(SealError::Mismatch));
        pod.metadata.creation_timestamp = Some(kt(now + chrono::Duration::seconds(3)));
        assert_eq!(verify_pod(&key(), &pod), Ok(()));
        let mut late = pod.clone();
        late.metadata.creation_timestamp = Some(kt(now + chrono::Duration::hours(2)));
        assert_eq!(verify_pod(&key(), &late), Err(SealError::Stale));
        for (k, v) in [
            (annotation::OWNER, "mallory@example.com"),
            (annotation::TOKEN_SHA256, &"0".repeat(64)),
            (annotation::CREATED_BY, "elsewhere"),
            (annotation::IMAGE_KEY, "cdp-chromium"),
            (crate::warm::WARM_SHAPE_ANNOTATION, &"1".repeat(64)),
            (crate::warm::CLAIMED_AT_ANNOTATION, "2030-01-01T00:00:00Z"),
        ] {
            let mut p = pod.clone();
            p.metadata
                .annotations
                .as_mut()
                .unwrap()
                .insert(k.into(), v.into());
            assert_eq!(verify_pod(&key(), &p), Err(SealError::Mismatch), "{k}");
        }
        for k in [
            label::TEAM,
            label::SESSION_ID,
            label::INSTANCE,
            label::KIND,
            label::WARM,
        ] {
            let mut p = pod.clone();
            p.metadata
                .labels
                .as_mut()
                .unwrap()
                .insert(k.into(), "x".into());
            assert_eq!(verify_pod(&key(), &p), Err(SealError::Mismatch), "{k}");
        }
        // An absent and an empty value differ.
        let mut p = pod.clone();
        p.metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(crate::warm::WARM_SHAPE_ANNOTATION.into(), String::new());
        assert_eq!(verify_pod(&key(), &p), Err(SealError::Mismatch));
        let mut p = pod.clone();
        p.metadata.name = Some("fs-other".into());
        assert_eq!(verify_pod(&key(), &p), Err(SealError::Mismatch));
        // Unsealed fields (attachments, idle-since, end annotations) may change.
        let mut p = pod.clone();
        let a = p.metadata.annotations.as_mut().unwrap();
        a.insert(annotation::ATTACHMENTS.into(), r#"{"r":1}"#.into());
        a.insert(annotation::END_REASON.into(), "client_closed".into());
        assert_eq!(verify_pod(&key(), &p), Ok(()));
        for bad in [
            "v1",
            "v2.1.00",
            "v3.1.0000000000000000000000000000000000000000000000000000000000000000",
            "v1.x.00",
            &format!("v2.1.{}", "G".repeat(64)),
        ] {
            let mut p = pod.clone();
            p.metadata
                .annotations
                .as_mut()
                .unwrap()
                .insert(SEAL_ANNOTATION.into(), bad.into());
            assert_eq!(verify_pod(&key(), &p), Err(SealError::Malformed), "{bad}");
        }
    }

    /// Every label and annotation of a session pod is under the seal, or is one that changes
    /// while the session runs or that nothing is decided by.
    #[test]
    fn every_session_field_is_sealed() {
        const OPEN: &[&str] = &[
            annotation::ATTACHMENTS,
            annotation::IDLE_SINCE,
            SEAL_ANNOTATION,
            // Recognition and selectors; the seal covers the instance and the session id.
            label::SESSION,
            label::SCHEMA,
            faststeer_core::labels::APP_NAME,
            faststeer_core::labels::MANAGED_BY,
        ];
        let now = Utc::now();
        let mut spec = playwright_spec("web");
        spec.owner.subject = Some("user:alice".into());
        spec.client_ref = Some(faststeer_core::ids::ClientRef::parse("run-1").unwrap());
        spec.client = Some("node".into());
        spec.traceparent = Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into());
        spec.user_labels = [("a".to_string(), "b".to_string())].into();
        spec.implicit = true;
        let built = build_session_pod(&spec, &config(), now).unwrap();
        let mut pod = stored(built, "uid-1", now);
        seal_pod(&key(), &mut pod, now);
        assert_eq!(verify_pod(&key(), &pod), Ok(()));
        let m = &pod.metadata;
        for (annotation, k) in (m.labels.iter().flatten().map(|(k, _)| (false, k)))
            .chain(m.annotations.iter().flatten().map(|(k, _)| (true, k)))
            .filter(|(_, k)| !OPEN.contains(&k.as_str()))
        {
            for value in [Some("x"), None] {
                let mut p = pod.clone();
                let map = if annotation {
                    p.metadata.annotations.as_mut()
                } else {
                    p.metadata.labels.as_mut()
                }
                .unwrap();
                match value {
                    Some(v) => map.insert(k.clone(), v.into()),
                    None => map.remove(k),
                };
                assert_eq!(
                    verify_pod(&key(), &p),
                    Err(SealError::Mismatch),
                    "{k} = {value:?}"
                );
            }
        }
    }

    /// A session pod sealed by 0.1.2 has no digest: it stays a session.
    #[test]
    fn session_pods_sealed_by_0_1_2_verify() {
        let now = Utc::now();
        let built = build_session_pod(&playwright_spec("web"), &config(), now).unwrap();
        for shape in [None, Some("1".repeat(64))] {
            let mut pod = stored(built.clone(), "uid-1", now);
            let a = pod.metadata.annotations.as_mut().unwrap();
            a.remove(crate::warm::WARM_SHAPE_ANNOTATION);
            if let Some(s) = shape {
                a.insert(crate::warm::WARM_SHAPE_ANNOTATION.into(), s);
            }
            seal_pod(&key(), &mut pod, now);
            assert_eq!(verify_pod(&key(), &pod), Ok(()));
        }
    }

    /// The `v2` message is the one of 0.1.2, so both releases accept a pod during a rollout.
    #[test]
    fn the_seal_message_is_the_one_of_0_1_2() {
        let mut pod = Pod::default();
        pod.metadata.uid = Some("u".into());
        pod.metadata.name = Some("fs-x".into());
        pod.metadata.labels = Some([(label::TEAM.to_string(), "web".to_string())].into());
        let m = message(BOUND, &pod, 7);
        let texts: Vec<String> = [
            "faststeer-session-seal-v2",
            "7",
            "u",
            "=fs-x",
            "-",
            "-",
            "-",
            "=web",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
            "-",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(m, length_prefixed(texts.iter()));
    }

    /// S2-03: the seal is bound to the pod UID. A pod re-created under the name of a sealed pod,
    /// with its labels and annotations (seal included) copied, has another UID and never
    /// verifies, however soon after the original it is created; the same holds for a `v2` seal
    /// moved onto a pod without a UID.
    #[test]
    fn s2_03_a_copied_seal_does_not_verify_on_a_pod_with_another_uid() {
        let now = Utc::now();
        let built = build_session_pod(&playwright_spec("web"), &config(), now).unwrap();
        let mut original = stored(built, "uid-original", now);
        seal_pod(&key(), &mut original, now);
        assert_eq!(verify_pod(&key(), &original), Ok(()));
        let mut copy = original.clone();
        copy.metadata.uid = Some("uid-attacker".into());
        copy.metadata.creation_timestamp = Some(kt(now + chrono::Duration::seconds(1)));
        assert_eq!(verify_pod(&key(), &copy), Err(SealError::Mismatch));
        let mut no_uid = original.clone();
        no_uid.metadata.uid = None;
        assert_eq!(verify_pod(&key(), &no_uid), Err(SealError::Mismatch));
    }

    /// A pod sealed before its create carries a pending seal: valid, but never accepted as a
    /// session or warm pod; the re-seal with the UID the create returned makes it bound. A
    /// pending seal copied onto another pod is still only pending.
    #[test]
    fn pending_seals_are_never_accepted() {
        let now = Utc::now();
        let mut built = build_session_pod(&playwright_spec("web"), &config(), now).unwrap();
        seal_pod(&key(), &mut built, now);
        assert!(!is_bound(&built));
        assert!(built.metadata.annotations.as_ref().unwrap()[SEAL_ANNOTATION].starts_with("p2."));
        assert_eq!(verify_pod(&key(), &built), Err(SealError::Pending));
        let mut created = stored(built, "uid-1", now);
        assert_eq!(inspect(&key(), &created), Ok(SealState::Pending));
        assert_eq!(verify_pod(&key(), &created), Err(SealError::Pending));
        let mut tampered = created.clone();
        tampered
            .metadata
            .labels
            .as_mut()
            .unwrap()
            .insert(label::TEAM.into(), "other".into());
        assert_eq!(verify_pod(&key(), &tampered), Err(SealError::Mismatch));
        let issued = DateTime::<Utc>::from_timestamp(issued_at(&created).unwrap(), 0).unwrap();
        seal_pod(&key(), &mut created, issued);
        assert_eq!(verify_pod(&key(), &created), Ok(()));
        assert!(is_bound(&created));
    }

    /// I-05: a `v1` seal of a pre-release build (no UID), even with a MAC that matches its old
    /// message, is malformed: only `v2` (and the pending `p2`) exist.
    #[test]
    fn i_05_v1_seals_are_malformed() {
        let now = Utc::now();
        let built = build_session_pod(&playwright_spec("web"), &config(), now).unwrap();
        let mut pod = stored(built, "uid-1", now);
        seal_pod(&key(), &mut pod, now);
        let v2 = pod.metadata.annotations.as_ref().unwrap()[SEAL_ANNOTATION].clone();
        let v1 = v2.replacen("v2.", "v1.", 1);
        pod.metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(SEAL_ANNOTATION.into(), v1);
        assert_eq!(inspect(&key(), &pod), Err(SealError::Malformed));
        assert_eq!(verify_pod(&key(), &pod), Err(SealError::Malformed));
        assert!(!is_bound(&pod) && !is_pending(&pod));
    }

    /// S2-11: the DevTools signer comes from the seal key alone.
    #[test]
    fn the_devtools_signer_is_derived_from_the_key() {
        let a = key().devtools_signer();
        let b = SealKey::new(b"  0123456789abcdef0123456789abcdef\n")
            .unwrap()
            .devtools_signer();
        assert_eq!(
            a.public_key(),
            b.public_key(),
            "surrounding whitespace is ignored"
        );
        let c = SealKey::new(&[b'z'; 40]).unwrap().devtools_signer();
        assert_ne!(a.public_key(), c.public_key());
    }
}
