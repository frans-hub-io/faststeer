//! Identifiers and secrets: session ids, session tokens, team names, client refs, CDP target ids
//! and broker replica ids.

use std::fmt;
use std::str::FromStr;

use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD, HEXLOWER};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Length of a [`SessionId`] in characters.
pub const SESSION_ID_LEN: usize = 26;
/// Prefix of every [`SessionToken`].
pub const SESSION_TOKEN_PREFIX: &str = "fss_";
/// Length of a [`SessionToken`] after its prefix, in characters.
pub const SESSION_TOKEN_BODY_LEN: usize = 43;
/// Longest [`TeamName`] in characters.
pub const TEAM_NAME_MAX: usize = 30;
/// Longest [`ClientRef`] in characters.
pub const CLIENT_REF_MAX: usize = 64;
/// Prefix of every session pod name.
pub const POD_NAME_PREFIX: &str = "fs-";

/// Why a string is not a valid identifier. Messages never repeat the rejected value, so they are
/// safe to return for secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// Not a session id.
    #[error("session id must be 26 characters of a-z and 2-7")]
    SessionId,
    /// Not a session token.
    #[error("session token must be fss_ followed by 43 base64url characters")]
    SessionToken,
    /// Not a team name.
    #[error(
        "team name must be 1-30 characters of a-z, 0-9 and '-', starting and ending with a letter or digit"
    )]
    TeamName,
    /// Not a client ref.
    #[error("ref must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' and '-'")]
    ClientRef,
    /// Not a CDP target id.
    #[error("target id must be 32 uppercase hexadecimal characters or a 36-character UUID")]
    TargetId,
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng
        .try_fill_bytes(&mut buf)
        .expect("the operating system random number generator failed");
    buf
}

/// A session id: 128 random bits as 26 lowercase RFC 4648 base32 characters (`a-z`, `2-7`).
/// Never derived from a pod name, IP address or time.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionId(String);

impl SessionId {
    /// A new random id from the operating system's random number generator.
    pub fn generate() -> Self {
        let bytes: [u8; 16] = random_bytes();
        Self(BASE32_NOPAD.encode(&bytes).to_ascii_lowercase())
    }

    /// Parses an id: exactly 26 characters of `a-z` and `2-7`. Ids are compared as text, so the
    /// unused trailing bits are not checked.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        if s.len() == SESSION_ID_LEN
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        {
            Ok(Self(s.to_string()))
        } else {
            Err(IdError::SessionId)
        }
    }

    /// The id as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of the session's pod: `fs-` followed by the id.
    pub fn pod_name(&self) -> String {
        format!("{POD_NAME_PREFIX}{}", self.0)
    }

    /// The id from a pod name made by [`SessionId::pod_name`].
    pub fn from_pod_name(name: &str) -> Result<Self, IdError> {
        name.strip_prefix(POD_NAME_PREFIX)
            .ok_or(IdError::SessionId)
            .and_then(Self::parse)
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId({})", self.0)
    }
}

impl FromStr for SessionId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for SessionId {
    type Error = IdError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<SessionId> for String {
    fn from(v: SessionId) -> Self {
        v.0
    }
}

/// A per-session bearer secret: `fss_` followed by 32 random bytes as 43 base64url characters
/// without padding. `Debug` and `Display` print `fss_****`; only [`SessionToken::expose`] gives the
/// value. Only its SHA-256 is ever stored.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken(String);

impl SessionToken {
    /// A new random token from the operating system's random number generator.
    pub fn generate() -> Self {
        let bytes: [u8; 32] = random_bytes();
        Self(format!(
            "{SESSION_TOKEN_PREFIX}{}",
            BASE64URL_NOPAD.encode(&bytes)
        ))
    }

    /// Parses a token presented by a client: `fss_` and 43 characters of the base64url alphabet.
    /// Tokens are compared by hash, so the unused trailing bits are not checked.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        match s.strip_prefix(SESSION_TOKEN_PREFIX) {
            Some(body)
                if body.len() == SESSION_TOKEN_BODY_LEN
                    && body
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                Ok(Self(s.to_string()))
            }
            _ => Err(IdError::SessionToken),
        }
    }

    /// The secret itself, for the one response that hands it to the client.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Lowercase hexadecimal SHA-256 of the whole token (prefix included): the stored form.
    pub fn sha256_hex(&self) -> String {
        HEXLOWER.encode(&Sha256::digest(self.0.as_bytes()))
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SESSION_TOKEN_PREFIX}****")
    }
}

impl fmt::Display for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SESSION_TOKEN_PREFIX}****")
    }
}

/// Whether `presented` hashes to `stored_sha256_hex`, compared in constant time. A stored value
/// of the wrong length never matches.
pub fn token_matches(stored_sha256_hex: &str, presented: &SessionToken) -> bool {
    let actual = presented.sha256_hex();
    if stored_sha256_hex.len() != actual.len() {
        return false;
    }
    stored_sha256_hex
        .to_ascii_lowercase()
        .as_bytes()
        .ct_eq(actual.as_bytes())
        .into()
}

/// Whether `s` is a lowercase hexadecimal SHA-256 digest (64 characters).
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

macro_rules! string_newtype {
    ($name:ident, $err:expr) => {
        impl $name {
            /// The value as text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }
        impl FromStr for $name {
            type Err = IdError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }
        impl TryFrom<String> for $name {
            type Error = IdError;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                Self::parse(&s)
            }
        }
        impl From<$name> for String {
            fn from(v: $name) -> Self {
                v.0
            }
        }
        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
        const _: IdError = $err;
    };
}

/// A team name: a DNS label of 1-30 characters, `^[a-z0-9]([-a-z0-9]{0,28}[a-z0-9])?$`. It is
/// the access scope and part of slot Lease names.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TeamName(String);

impl TeamName {
    /// Parses a team name.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let b = s.as_bytes();
        let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        let ok = !b.is_empty()
            && b.len() <= TEAM_NAME_MAX
            && inner(&b[0])
            && inner(&b[b.len() - 1])
            && b.iter().all(|c| inner(c) || *c == b'-');
        if ok {
            Ok(Self(s.to_string()))
        } else {
            Err(IdError::TeamName)
        }
    }
}
string_newtype!(TeamName, IdError::TeamName);

/// A client-chosen reference (for example a CI job and worker) used to find a session again
/// through `/r/{ref}`: 1-64 characters of `[A-Za-z0-9._-]`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClientRef(String);

impl ClientRef {
    /// Parses a ref.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        if is_label_like(s, CLIENT_REF_MAX) {
            Ok(Self(s.to_string()))
        } else {
            Err(IdError::ClientRef)
        }
    }
}
string_newtype!(ClientRef, IdError::ClientRef);

/// Whether `s` is 1..=`max` characters of `[A-Za-z0-9._-]`.
pub(crate) fn is_label_like(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// A Chrome DevTools target id: 32 uppercase hexadecimal characters, or a 36-character UUID
/// (hexadecimal of either case with dashes at 8-4-4-4-12).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TargetId(String);

impl TargetId {
    /// Parses a target id.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let b = s.as_bytes();
        let hex32 = b.len() == 32
            && b.iter()
                .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c));
        let uuid = b.len() == 36
            && b.iter().enumerate().all(|(i, c)| match i {
                8 | 13 | 18 | 23 => *c == b'-',
                _ => c.is_ascii_hexdigit(),
            });
        if hex32 || uuid {
            Ok(Self(s.to_string()))
        } else {
            Err(IdError::TargetId)
        }
    }
}
string_newtype!(TargetId, IdError::TargetId);

/// A broker replica: its pod name and UID (from the downward API variables `POD_NAME` and
/// `POD_UID`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicaId {
    /// The broker pod's name.
    pub pod_name: String,
    /// The broker pod's UID.
    pub pod_uid: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn session_id_format_and_uniqueness() {
        let mut seen = HashSet::new();
        for _ in 0..2000 {
            let id = SessionId::generate();
            assert_eq!(id.as_str().len(), SESSION_ID_LEN);
            assert!(
                id.as_str()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            );
            assert_eq!(SessionId::parse(id.as_str()).unwrap(), id);
            assert!(seen.insert(id));
        }
    }

    #[test]
    fn session_id_rejects_bad_input() {
        let good = SessionId::generate();
        let s = good.as_str();
        for bad in [
            "",
            &s[..25],
            &format!("{s}a"),
            &s.to_ascii_uppercase(),
            "k3vq7m2h5xw4n6p8r2t5y7z3a1",
            "k3vq7m2h5xw4n6p8r2t5y7z3a8",
            "../../../../../etc/passwd!",
            "k3vq7m2h5xw4n6p8r2t5y7z3aé",
        ] {
            assert_eq!(SessionId::parse(bad), Err(IdError::SessionId), "{bad:?}");
        }
        assert!(SessionId::parse("k3vq7m2h5xw4n6p7r2t5y7z3ab").is_ok());
    }

    #[test]
    fn pod_name_round_trip() {
        let id = SessionId::generate();
        let pod = id.pod_name();
        assert!(pod.starts_with("fs-"));
        assert_eq!(pod.len(), 29);
        assert_eq!(SessionId::from_pod_name(&pod).unwrap(), id);
        assert!(SessionId::from_pod_name(id.as_str()).is_err());
    }

    #[test]
    fn token_format_debug_and_hash() {
        let t = SessionToken::generate();
        assert!(t.expose().starts_with("fss_"));
        assert_eq!(t.expose().len(), 4 + SESSION_TOKEN_BODY_LEN);
        assert_eq!(format!("{t:?}"), "fss_****");
        assert_eq!(format!("{t}"), "fss_****");
        assert_eq!(SessionToken::parse(t.expose()).unwrap(), t);
        let h = t.sha256_hex();
        assert!(is_sha256_hex(&h));
        assert!(token_matches(&h, &t));
        assert!(token_matches(&h.to_ascii_uppercase(), &t));
        let other = SessionToken::generate();
        assert!(!token_matches(&h, &other));
        assert!(!token_matches("", &t));
        assert!(!token_matches(&h[..63], &t));
    }

    #[test]
    fn token_hash_is_sha256_of_full_text() {
        let t = SessionToken::parse("fss_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let expected = HEXLOWER.encode(&Sha256::digest(t.expose().as_bytes()));
        assert_eq!(t.sha256_hex(), expected);
    }

    #[test]
    fn token_rejects_bad_input() {
        let t = SessionToken::generate();
        let body = &t.expose()[4..];
        for bad in [
            String::new(),
            body.to_string(),
            format!("fst_{body}"),
            format!("fss_{}", &body[..42]),
            format!("fss_{body}A"),
            format!("fss_{}+", &body[..42]),
            format!("fss_{}=", &body[..42]),
            format!("FSS_{body}"),
        ] {
            assert_eq!(
                SessionToken::parse(&bad),
                Err(IdError::SessionToken),
                "{bad}"
            );
            let msg = SessionToken::parse(&bad).unwrap_err().to_string();
            assert!(bad.is_empty() || !msg.contains(&bad));
        }
    }

    #[test]
    fn team_names() {
        for ok in ["a", "web", "team-1", "0", "a1234567890123456789012345678b"] {
            assert!(TeamName::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "a-",
            "Web",
            "a_b",
            "a.b",
            "a12345678901234567890123456789b",
            "wéb",
        ] {
            assert_eq!(TeamName::parse(bad), Err(IdError::TeamName), "{bad}");
        }
        let t: TeamName = serde_json::from_str("\"web\"").unwrap();
        assert_eq!(serde_json::to_string(&t).unwrap(), "\"web\"");
        assert!(serde_json::from_str::<TeamName>("\"Web\"").is_err());
    }

    #[test]
    fn client_refs() {
        assert!(ClientRef::parse("ci-4821-w3").is_ok());
        assert!(ClientRef::parse("A.b_c-9").is_ok());
        assert!(ClientRef::parse(&"x".repeat(64)).is_ok());
        for bad in ["", "a b", "a/b", "a\nb", &"x".repeat(65), "ü"] {
            assert_eq!(ClientRef::parse(bad), Err(IdError::ClientRef), "{bad:?}");
        }
    }

    #[test]
    fn target_ids() {
        assert!(TargetId::parse("0123456789ABCDEF0123456789ABCDEF").is_ok());
        assert!(TargetId::parse("6f1c1f3e-8a5b-4b6c-9d2e-0a1b2c3d4e5f").is_ok());
        assert!(TargetId::parse("6F1C1F3E-8A5B-4B6C-9D2E-0A1B2C3D4E5F").is_ok());
        for bad in [
            "",
            "0123456789abcdef0123456789abcdef",
            "0123456789ABCDEF0123456789ABCDE",
            "6f1c1f3e-8a5b-4b6c-9d2e_0a1b2c3d4e5f",
            "6f1c1f3e8a5b-4b6c-9d2e-0a1b2c3d4e5f0",
            "../json/version",
        ] {
            assert_eq!(TargetId::parse(bad), Err(IdError::TargetId), "{bad}");
        }
    }
}
