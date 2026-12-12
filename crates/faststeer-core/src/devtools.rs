//! Authentication of broker connections to the DevTools forwarder of session pods (protocol
//! FSDT2, S2-11). Pure: the forwarder (`faststeer-proxy`) and the broker's dialers do the I/O.
//!
//! - The broker holds one Ed25519 signing key per installation ([`DevtoolsSigner`]), derived
//!   with HKDF-SHA256 from the session seal key, so every replica has the same key. Session pods
//!   carry only its public key ([`crate::model::DEVTOOLS_PUBKEY_ENV`]) and their own UID from the
//!   downward API ([`crate::model::DEVTOOLS_POD_UID_ENV`]): no secret is in the pod spec.
//! - On every connection the forwarder writes a challenge, [`CHALLENGE_LEN`] bytes:
//!   `FSDT2 <64 hex nonce>\n`, with a fresh 32-byte nonce from the operating system's RNG.
//! - The broker answers with [`RESPONSE_LEN`] bytes, `<128 hex signature>\n`: the Ed25519
//!   signature of [`signed_message`] (a fixed context, the pod UID and the nonce).
//! - The forwarder relays to Chrome only when the signature verifies with its public key and
//!   its own UID. A recorded answer is worthless on a later connection (another nonce) and for
//!   another pod (another UID).
//!
//! Neither the seed, nor nonces, nor signatures are ever formatted by `Debug`.

use std::fmt;

use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};

use crate::model::DEVTOOLS_CHALLENGE_PREFIX;

/// HKDF `info` of the signing seed derived from the installation secret (the seal key).
pub const SIGNING_KEY_INFO: &[u8] = b"faststeer devtools signing v2";
/// First bytes of every signed message, so a signature of this protocol is never valid for
/// anything else.
pub const SIGNED_CONTEXT: &[u8] = b"faststeer-devtools-v2\0";
/// Bytes of a nonce.
pub const NONCE_LEN: usize = 32;
/// Bytes of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Bytes of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// Bytes of a challenge line: the prefix, the nonce in hex and `\n`.
pub const CHALLENGE_LEN: usize = DEVTOOLS_CHALLENGE_PREFIX.len() + 2 * NONCE_LEN + 1;
/// Bytes of an answer line: the signature in hex and `\n`.
pub const RESPONSE_LEN: usize = 2 * SIGNATURE_LEN + 1;
/// Longest pod UID accepted (Kubernetes UIDs are 36-character UUIDs).
pub const MAX_POD_UID_LEN: usize = 128;

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_into(bytes: &[u8], out: &mut [u8]) {
    for (i, b) in bytes.iter().enumerate() {
        out[2 * i] = HEX[usize::from(b >> 4)];
        out[2 * i + 1] = HEX[usize::from(b & 0x0f)];
    }
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Lowercase hex `src` into `out` (exactly `2 * out.len()` characters), or `None`.
fn unhex_into(src: &[u8], out: &mut [u8]) -> Option<()> {
    if src.len() != 2 * out.len() {
        return None;
    }
    for (o, pair) in out.iter_mut().zip(src.as_chunks::<2>().0) {
        *o = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(())
}

/// Whether `uid` is a plausible pod UID: 1 to [`MAX_POD_UID_LEN`] ASCII letters, digits and
/// `-`.
pub fn is_pod_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= MAX_POD_UID_LEN
        && uid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A forwarder's challenge nonce. `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Nonce([u8; NONCE_LEN]);

impl fmt::Debug for Nonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Nonce(<redacted>)")
    }
}

/// The operating system's RNG failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the system random number generator failed")]
pub struct RandomError;

impl Nonce {
    /// A fresh nonce from the operating system's RNG.
    pub fn generate() -> Result<Self, RandomError> {
        let mut n = [0u8; NONCE_LEN];
        SystemRandom::new().fill(&mut n).map_err(|_| RandomError)?;
        Ok(Self(n))
    }

    /// The challenge line of this nonce: `FSDT2 <64 hex>\n`.
    pub fn challenge(&self) -> [u8; CHALLENGE_LEN] {
        let mut line = [0u8; CHALLENGE_LEN];
        let p = DEVTOOLS_CHALLENGE_PREFIX.len();
        line[..p].copy_from_slice(DEVTOOLS_CHALLENGE_PREFIX);
        hex_into(&self.0, &mut line[p..p + 2 * NONCE_LEN]);
        line[CHALLENGE_LEN - 1] = b'\n';
        line
    }

    /// The nonce of a challenge line, if `line` is exactly one ([`CHALLENGE_LEN`] bytes, the
    /// prefix, lowercase hex and `\n`).
    pub fn parse_challenge(line: &[u8]) -> Option<Self> {
        let p = DEVTOOLS_CHALLENGE_PREFIX.len();
        if line.len() != CHALLENGE_LEN
            || &line[..p] != DEVTOOLS_CHALLENGE_PREFIX
            || line[CHALLENGE_LEN - 1] != b'\n'
        {
            return None;
        }
        let mut n = [0u8; NONCE_LEN];
        unhex_into(&line[p..CHALLENGE_LEN - 1], &mut n)?;
        Some(Self(n))
    }
}

/// The message the broker signs for the pod `pod_uid` and a challenge's `nonce`:
/// [`SIGNED_CONTEXT`], the UID's bytes, `\0`, the nonce's 32 bytes.
pub fn signed_message(pod_uid: &str, nonce: &Nonce) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGNED_CONTEXT.len() + pod_uid.len() + 1 + NONCE_LEN);
    m.extend_from_slice(SIGNED_CONTEXT);
    m.extend_from_slice(pod_uid.as_bytes());
    m.push(0);
    m.extend_from_slice(&nonce.0);
    m
}

/// The installation's DevTools public key, as session pods carry it. Public, so `Debug` shows
/// it.
#[derive(Clone, PartialEq, Eq)]
pub struct DevtoolsPublicKey([u8; PUBLIC_KEY_LEN]);

impl fmt::Debug for DevtoolsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DevtoolsPublicKey({})", self.to_hex())
    }
}

impl DevtoolsPublicKey {
    /// The key, if `s` is exactly 64 lowercase hex characters.
    pub fn parse_hex(s: &str) -> Option<Self> {
        let mut k = [0u8; PUBLIC_KEY_LEN];
        unhex_into(s.as_bytes(), &mut k)?;
        Some(Self(k))
    }

    /// The key as 64 lowercase hex characters (the value of
    /// [`crate::model::DEVTOOLS_PUBKEY_ENV`]).
    pub fn to_hex(&self) -> String {
        let mut out = [0u8; 2 * PUBLIC_KEY_LEN];
        hex_into(&self.0, &mut out);
        out.iter().map(|&b| char::from(b)).collect()
    }

    /// Whether `response` is exactly an answer line (128 lowercase hex characters and `\n`)
    /// whose signature verifies for `pod_uid` and `nonce` under this key. An implausible UID
    /// never verifies.
    pub fn verify(&self, pod_uid: &str, nonce: &Nonce, response: &[u8]) -> bool {
        if response.len() != RESPONSE_LEN || response[RESPONSE_LEN - 1] != b'\n' {
            return false;
        }
        let mut sig = [0u8; SIGNATURE_LEN];
        if unhex_into(&response[..RESPONSE_LEN - 1], &mut sig).is_none() || !is_pod_uid(pod_uid) {
            return false;
        }
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(&signed_message(pod_uid, nonce), &sig)
            .is_ok()
    }
}

/// The broker's DevTools signing key: one per installation, derived from the session seal key
/// ([`DevtoolsSigner::from_secret`]). `Debug` shows only the public key.
pub struct DevtoolsSigner {
    pair: Ed25519KeyPair,
    public: DevtoolsPublicKey,
}

impl fmt::Debug for DevtoolsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevtoolsSigner")
            .field("public_key", &self.public)
            .field("seed", &"<redacted>")
            .finish()
    }
}

impl DevtoolsSigner {
    /// The key pair of a 32-byte Ed25519 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .expect("an Ed25519 seed of 32 bytes is always accepted");
        let mut public = [0u8; PUBLIC_KEY_LEN];
        public.copy_from_slice(pair.public_key().as_ref());
        Self {
            pair,
            public: DevtoolsPublicKey(public),
        }
    }

    /// The installation's key: the seed is HKDF-SHA256 of `secret` (the session seal key, which
    /// every replica shares) with the info [`SIGNING_KEY_INFO`] and no salt.
    pub fn from_secret(secret: &[u8]) -> Self {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(secret);
        let mut seed = [0u8; 32];
        prk.expand(&[SIGNING_KEY_INFO], hkdf::HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut seed))
            .expect("HKDF-SHA256 always yields 32 bytes");
        let signer = Self::from_seed(&seed);
        seed.fill(0);
        signer
    }

    /// A random key for this process only (no seal key): pods it builds are reachable only from
    /// this process.
    pub fn generate() -> Result<Self, RandomError> {
        let mut seed = [0u8; 32];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| RandomError)?;
        let signer = Self::from_seed(&seed);
        seed.fill(0);
        Ok(signer)
    }

    /// The public key session pods carry.
    pub fn public_key(&self) -> &DevtoolsPublicKey {
        &self.public
    }

    /// The answer line to `challenge` for the pod `pod_uid`; `None` when `challenge` is not
    /// exactly a challenge line or the UID is not plausible.
    pub fn answer(&self, pod_uid: &str, challenge: &[u8]) -> Option<[u8; RESPONSE_LEN]> {
        if !is_pod_uid(pod_uid) {
            return None;
        }
        let nonce = Nonce::parse_challenge(challenge)?;
        let sig = self.pair.sign(&signed_message(pod_uid, &nonce));
        let mut line = [0u8; RESPONSE_LEN];
        hex_into(sig.as_ref(), &mut line[..RESPONSE_LEN - 1]);
        line[RESPONSE_LEN - 1] = b'\n';
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: &str = "2b9c6f0e-5d41-4c8a-9e3b-7f1a2c3d4e5f";

    #[test]
    fn rfc_8032_test_vector_1() {
        // RFC 8032 section 7.1, test 1: the empty message.
        let mut seed = [0u8; 32];
        unhex_into(
            b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            &mut seed,
        )
        .unwrap();
        let s = DevtoolsSigner::from_seed(&seed);
        assert_eq!(
            s.public_key().to_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig = s.pair.sign(b"");
        let mut hex = [0u8; 128];
        hex_into(sig.as_ref(), &mut hex);
        assert_eq!(
            std::str::from_utf8(&hex).unwrap(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
    }

    #[test]
    fn the_installation_key_comes_from_the_secret() {
        let a = DevtoolsSigner::from_secret(&[7u8; 32]);
        let b = DevtoolsSigner::from_secret(&[7u8; 32]);
        let c = DevtoolsSigner::from_secret(&[8u8; 32]);
        assert_eq!(a.public_key(), b.public_key());
        assert_ne!(a.public_key(), c.public_key());
        let r = DevtoolsSigner::generate().unwrap();
        assert_ne!(r.public_key(), a.public_key());
        // The HKDF output is the seed (RFC 5869 with an empty salt), pinned so a change of the
        // derivation does not go unnoticed: every replica must derive the same key.
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(&[7u8; 32]);
        let mut seed = [0u8; 32];
        prk.expand(&[SIGNING_KEY_INFO], hkdf::HKDF_SHA256)
            .unwrap()
            .fill(&mut seed)
            .unwrap();
        assert_eq!(
            DevtoolsSigner::from_seed(&seed).public_key(),
            a.public_key()
        );
    }

    #[test]
    fn challenge_round_trip_and_strict_parsing() {
        let n = Nonce::generate().unwrap();
        let line = n.challenge();
        assert_eq!(line.len(), 71);
        assert_eq!(&line[..6], b"FSDT2 ");
        assert_eq!(line[70], b'\n');
        assert_eq!(Nonce::parse_challenge(&line), Some(n.clone()));
        assert_ne!(Nonce::generate().unwrap(), n, "nonces are fresh");
        let text = std::str::from_utf8(&line).unwrap().to_string();
        for bad in [
            text.replace("FSDT2", "FSDT1"),
            text.to_uppercase(),
            text.replace('\n', "\r"),
            text[..70].to_string(),
            format!("{text}x"),
            text.replacen(&text[6..7], "g", 1),
        ] {
            assert!(Nonce::parse_challenge(bad.as_bytes()).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn answers_verify_only_for_their_pod_nonce_and_key() {
        let s = DevtoolsSigner::from_secret(b"0123456789abcdef0123456789abcdef");
        let pk = DevtoolsPublicKey::parse_hex(&s.public_key().to_hex()).unwrap();
        let n = Nonce::generate().unwrap();
        let a = s.answer(UID, &n.challenge()).unwrap();
        assert_eq!(a[128], b'\n');
        assert!(pk.verify(UID, &n, &a));
        // Another nonce (a replay on a new connection), another pod, another key.
        assert!(!pk.verify(UID, &Nonce::generate().unwrap(), &a));
        assert!(!pk.verify("00000000-0000-4000-8000-000000000000", &n, &a));
        let other = DevtoolsSigner::from_secret(&[9u8; 40]);
        assert!(!other.public_key().verify(UID, &n, &a));
        // Malformed answers.
        let mut upper = a;
        upper[..128].make_ascii_uppercase();
        let mut flipped = a;
        flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
        let mut crlf = a.to_vec();
        crlf.insert(128, b'\r');
        for bad in [
            &upper[..],
            &flipped[..],
            &a[..128],
            &crlf[..],
            &[b'0'; RESPONSE_LEN][..],
        ] {
            assert!(!pk.verify(UID, &n, bad));
        }
        // Implausible UIDs are neither signed nor verified.
        assert!(s.answer("", &n.challenge()).is_none());
        assert!(s.answer("a b", &n.challenge()).is_none());
        assert!(!pk.verify("", &n, &a));
        assert!(s.answer(UID, b"FSDT2 \n").is_none());
    }

    #[test]
    fn nothing_secret_is_debug_printed() {
        let s = DevtoolsSigner::from_seed(&[0x42; 32]);
        let d = format!("{s:?}");
        assert!(d.contains("<redacted>") && d.contains(&s.public_key().to_hex()));
        assert!(!d.contains("4242"));
        let n = Nonce::generate().unwrap();
        let hex = std::str::from_utf8(&n.challenge()[6..70])
            .unwrap()
            .to_string();
        assert!(!format!("{n:?}").contains(&hex[..8]));
    }

    #[test]
    fn pod_uids() {
        assert!(is_pod_uid(UID));
        for bad in ["", "a/b", "a\0b", "ü", &"a".repeat(129)] {
            assert!(!is_pod_uid(bad), "{bad:?}");
        }
    }
}
