//! Session pod seals (K-04): an HMAC-SHA256, under a key only the broker holds, over the
//! metadata that makes a pod a session (name, instance, id, kind, team, owner, token hash,
//! creating replica), so a pod that someone else created with session labels in the sessions
//! namespace is not taken for a session. Without a key, pods are recognised by name and labels
//! only (and the backend warns at start).
//!
//! The seal annotation is `v1.<issued unix seconds>.<64 hex>`. `issued` is the broker's clock
//! when it built the pod; a pod whose `creationTimestamp` is further than [`MAX_SKEW`] from it is
//! refused, so a copy of a sealed pod made after the session ended does not come back to life.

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

const VERSION: &str = "v1";
const BLOCK: usize = 64;

/// The per-installation key of [`SEAL_ANNOTATION`]. Every replica needs the same key.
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
    /// The annotation is not `v1.<issued>.<hex>`.
    #[error("the seal is malformed")]
    Malformed,
    /// The MAC does not match the pod's metadata.
    #[error("the seal does not match the pod")]
    Mismatch,
    /// The pod was created long before or after the seal was issued.
    #[error("the pod was not created when the seal was issued")]
    Stale,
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

/// The sealed fields of a pod, one per line, prefixed with the format and the issue time.
fn message(pod: &Pod, issued: i64) -> Vec<u8> {
    let empty = BTreeMap::new();
    let l = pod.metadata.labels.as_ref().unwrap_or(&empty);
    let a = pod.metadata.annotations.as_ref().unwrap_or(&empty);
    let get = |m: &BTreeMap<String, String>, k: &str| m.get(k).cloned().unwrap_or_default();
    let fields = [
        format!("faststeer-session-seal-{VERSION}"),
        issued.to_string(),
        pod.metadata.name.clone().unwrap_or_default(),
        get(l, label::INSTANCE),
        get(l, label::SESSION_ID),
        get(l, label::KIND),
        get(l, label::TEAM),
        get(a, annotation::OWNER_KIND),
        get(a, annotation::OWNER),
        get(a, annotation::TOKEN_SHA256),
        get(a, annotation::CREATED_BY),
    ];
    // Claimed warm pods also seal their claim time (the session's start); pods without one keep
    // the original message, so seals of earlier releases stay valid.
    let claimed = a
        .get(crate::warm::CLAIMED_AT_ANNOTATION)
        .map(|c| format!("claimed-at:{c}"));
    let fields = fields.iter().chain(claimed.as_ref());
    // Lengths first, so no field can absorb its neighbour.
    let mut out = Vec::new();
    for f in fields {
        out.extend_from_slice(&(f.len() as u64).to_be_bytes());
        out.extend_from_slice(f.as_bytes());
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The seal of `pod` issued at `issued` (unix seconds).
pub fn seal_value(key: &SealKey, pod: &Pod, issued: i64) -> String {
    format!(
        "{VERSION}.{issued}.{}",
        hex(&key.mac(&message(pod, issued)))
    )
}

/// The issue time of the pod's seal, if it has a well-formed one.
pub fn issued_at(pod: &Pod) -> Option<i64> {
    parse(pod).ok().map(|(i, _)| i)
}

fn parse(pod: &Pod) -> Result<(i64, String), SealError> {
    let v = pod
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(SEAL_ANNOTATION))
        .ok_or(SealError::Missing)?;
    let mut it = v.splitn(3, '.');
    let (Some(VERSION), Some(issued), Some(mac)) = (it.next(), it.next(), it.next()) else {
        return Err(SealError::Malformed);
    };
    let issued: i64 = issued.parse().map_err(|_| SealError::Malformed)?;
    if mac.len() != 64 || !mac.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(SealError::Malformed);
    }
    Ok((issued, mac.to_string()))
}

/// Seals `pod` as issued `now` (sets [`SEAL_ANNOTATION`]).
pub fn seal_pod(key: &SealKey, pod: &mut Pod, now: DateTime<Utc>) {
    let v = seal_value(key, pod, now.timestamp());
    pod.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(SEAL_ANNOTATION.into(), v);
}

/// Checks the seal of `pod`: well formed, matching its metadata, and issued within
/// [`MAX_SKEW`] of its `creationTimestamp` (a pod without one, as built and not yet created, is
/// checked without the time).
pub fn verify_pod(key: &SealKey, pod: &Pod) -> Result<(), SealError> {
    let (issued, mac) = parse(pod)?;
    let want = seal_value(key, pod, issued);
    if !ct_eq(want.as_bytes()[want.len() - 64..].as_ref(), mac.as_bytes()) {
        return Err(SealError::Mismatch);
    }
    if let Some(created) = &pod.metadata.creation_timestamp {
        let created = crate::record::to_chrono(created);
        let issued = DateTime::<Utc>::from_timestamp(issued, 0).ok_or(SealError::Malformed)?;
        if (created - issued).abs() > MAX_SKEW {
            return Err(SealError::Stale);
        }
    }
    Ok(())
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

    #[test]
    fn seal_round_trip_and_tampering() {
        let now = Utc::now();
        let mut pod = build_session_pod(&playwright_spec("web"), &config(), now).unwrap();
        assert_eq!(verify_pod(&key(), &pod), Err(SealError::Missing));
        seal_pod(&key(), &mut pod, now);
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
        ] {
            let mut p = pod.clone();
            p.metadata
                .annotations
                .as_mut()
                .unwrap()
                .insert(k.into(), v.into());
            assert_eq!(verify_pod(&key(), &p), Err(SealError::Mismatch), "{k}");
        }
        for k in [label::TEAM, label::SESSION_ID, label::INSTANCE, label::KIND] {
            let mut p = pod.clone();
            p.metadata
                .labels
                .as_mut()
                .unwrap()
                .insert(k.into(), "x".into());
            assert_eq!(verify_pod(&key(), &p), Err(SealError::Mismatch), "{k}");
        }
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
            "v1.x.00",
            &format!("v1.1.{}", "G".repeat(64)),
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
}
