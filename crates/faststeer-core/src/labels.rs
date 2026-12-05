//! Names and encoding of session pod labels and annotations (`30-interfaces.md` §5.2), slot and
//! replica Lease names (§5.3), and the round trip between a [`SessionSpec`] and pod metadata.
//! Client input never becomes a label: user labels are stored as one JSON annotation.

use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};

use crate::ids::{ClientRef, SessionId, TeamName, is_sha256_hex};
use crate::limits;
use crate::model::{
    BrowserName, END_MESSAGE_MAX_BYTES, EndReason, OWNER_SUBJECT_MAX_BYTES, Owner, SessionKind,
    SessionSpec, Ttl, truncate_utf8,
};

/// Prefix of every FastSteer label and annotation.
pub const PREFIX: &str = "faststeer.franshub.io/";
/// Current label and annotation schema.
pub const SCHEMA_VERSION: &str = "1";

/// `app.kubernetes.io/name`.
pub const APP_NAME: &str = "app.kubernetes.io/name";
/// Value of [`APP_NAME`] on session pods.
pub const APP_NAME_SESSION: &str = "faststeer-session";
/// `app.kubernetes.io/managed-by`.
pub const MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// Value of [`MANAGED_BY`].
pub const MANAGED_BY_VALUE: &str = "faststeer";

/// Label keys.
pub mod label {
    /// `sessions.instance`.
    pub const INSTANCE: &str = "faststeer.franshub.io/instance";
    /// `"true"` on every session pod (NetworkPolicy selector).
    pub const SESSION: &str = "faststeer.franshub.io/session";
    /// Session id (absent on unclaimed warm pods).
    pub const SESSION_ID: &str = "faststeer.franshub.io/session-id";
    /// Team (absent on unclaimed warm pods).
    pub const TEAM: &str = "faststeer.franshub.io/team";
    /// `playwright` or `cdp`.
    pub const KIND: &str = "faststeer.franshub.io/kind";
    /// `chromium`, `firefox` or `webkit`.
    pub const BROWSER: &str = "faststeer.franshub.io/browser";
    /// Playwright minor or Chrome major.
    pub const VERSION: &str = "faststeer.franshub.io/version";
    /// `"true"` while a warm pod is unclaimed.
    pub const WARM: &str = "faststeer.franshub.io/warm";
    /// Schema version, `"1"`.
    pub const SCHEMA: &str = "faststeer.franshub.io/schema";
    /// `"true"` on slot Leases.
    pub const SLOT: &str = "faststeer.franshub.io/slot";
    /// `"true"` on the egress probe pod.
    pub const PROBE: &str = "faststeer.franshub.io/probe";
    /// Secret kind of `KubeSecretStore`: `token`, `session` or `login`.
    pub const STORE: &str = "faststeer.franshub.io/store";
    /// Managed token id on `KubeSecretStore` Secrets.
    pub const TOKEN_ID: &str = "faststeer.franshub.io/token-id";
}

/// Annotation keys.
pub mod annotation {
    /// Owner principal name.
    pub const OWNER: &str = "faststeer.franshub.io/owner";
    /// Owner principal kind.
    pub const OWNER_KIND: &str = "faststeer.franshub.io/owner-kind";
    /// The owner's stable subject ([`crate::model::Owner::subject`]).
    pub const OWNER_SUBJECT: &str = "faststeer.franshub.io/owner-subject";
    /// SHA-256 of the session token.
    pub const TOKEN_SHA256: &str = "faststeer.franshub.io/token-sha256";
    /// Replica pod name that created the session.
    pub const CREATED_BY: &str = "faststeer.franshub.io/created-by";
    /// Idle TTL in seconds.
    pub const IDLE_TTL_SECONDS: &str = "faststeer.franshub.io/idle-ttl-seconds";
    /// Max TTL in seconds.
    pub const MAX_TTL_SECONDS: &str = "faststeer.franshub.io/max-ttl-seconds";
    /// Client ref.
    pub const REF: &str = "faststeer.franshub.io/ref";
    /// Sanitized `User-Agent`.
    pub const CLIENT: &str = "faststeer.franshub.io/client";
    /// W3C `traceparent`.
    pub const TRACEPARENT: &str = "faststeer.franshub.io/traceparent";
    /// Client labels as a JSON object.
    pub const USER_LABELS: &str = "faststeer.franshub.io/user-labels";
    /// Control connections per replica as JSON `{"<replica pod>": n}`.
    pub const ATTACHMENTS: &str = "faststeer.franshub.io/attachments";
    /// RFC 3339 time since when nothing is attached.
    pub const IDLE_SINCE: &str = "faststeer.franshub.io/idle-since";
    /// End reason.
    pub const END_REASON: &str = "faststeer.franshub.io/end-reason";
    /// End message.
    pub const END_MESSAGE: &str = "faststeer.franshub.io/end-message";
    /// Principal name that ended the session.
    pub const ENDED_BY: &str = "faststeer.franshub.io/ended-by";
    /// Image map key.
    pub const IMAGE_KEY: &str = "faststeer.franshub.io/image-key";
    /// `"true"` for implicit sessions.
    pub const IMPLICIT: &str = "faststeer.franshub.io/implicit";
}

/// Whether `s` is a valid Kubernetes label value (empty, or up to 63 characters of
/// `[A-Za-z0-9._-]` starting and ending with a letter or digit).
pub fn is_label_value(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let b = s.as_bytes();
    b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Name of a team's slot Lease: `fs-slot-<team>-<n>`.
pub fn slot_lease_name(team: &TeamName, n: u32) -> String {
    format!("fs-slot-{team}-{n}")
}

/// The team and slot number of a slot Lease name made by [`slot_lease_name`].
pub fn parse_slot_lease_name(name: &str) -> Option<(TeamName, u32)> {
    let rest = name.strip_prefix("fs-slot-")?;
    let (team, n) = rest.rsplit_once('-')?;
    if n.len() > 1 && n.starts_with('0') {
        return None;
    }
    Some((TeamName::parse(team).ok()?, n.parse().ok()?))
}

/// Name of a replica Lease: `fs-replica-<broker pod name>`.
pub fn replica_lease_name(pod_name: &str) -> String {
    format!("fs-replica-{pod_name}")
}

/// Label selector of every session pod of an installation.
pub fn session_selector(instance: &str) -> String {
    format!("{}={instance},{}=true", label::INSTANCE, label::SESSION)
}

/// Label selector of every slot Lease of an installation.
pub fn slot_selector(instance: &str) -> String {
    format!("{}={instance},{}=true", label::INSTANCE, label::SLOT)
}

/// Labels and annotations of a session pod.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodMetadata {
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Annotations.
    pub annotations: BTreeMap<String, String>,
}

impl PodMetadata {
    /// Total size of the annotations (keys and values) in bytes.
    pub fn annotations_size(&self) -> usize {
        self.annotations
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum()
    }
}

/// Labels shared by every session pod, warm or claimed.
fn base_labels(
    instance: &str,
    kind: SessionKind,
    browser: BrowserName,
    version: &str,
) -> BTreeMap<String, String> {
    [
        (APP_NAME, APP_NAME_SESSION),
        (MANAGED_BY, MANAGED_BY_VALUE),
        (label::INSTANCE, instance),
        (label::SESSION, "true"),
        (label::KIND, kind.as_str()),
        (label::BROWSER, browser.as_str()),
        (label::VERSION, version),
        (label::SCHEMA, SCHEMA_VERSION),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// Labels of an unclaimed warm pod (no session id, no team, `warm: "true"`).
pub fn warm_pod_labels(
    instance: &str,
    kind: SessionKind,
    browser: BrowserName,
    version: &str,
) -> BTreeMap<String, String> {
    let mut l = base_labels(instance, kind, browser, version);
    l.insert(label::WARM.into(), "true".into());
    l
}

/// Encodes a session for its pod. `created_by` is the replica pod name; `created_at` sets the
/// initial `idle-since` (no connection is attached yet).
pub fn encode_session(
    spec: &SessionSpec,
    instance: &str,
    created_by: &str,
    created_at: DateTime<Utc>,
) -> Result<PodMetadata, MetadataError> {
    let mut labels = base_labels(instance, spec.kind, spec.browser, &spec.image.version);
    labels.insert(label::SESSION_ID.into(), spec.id.to_string());
    labels.insert(label::TEAM.into(), spec.team.to_string());
    let mut a = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        a.insert(k.to_string(), v);
    };
    put(annotation::OWNER, spec.owner.name.clone());
    put(annotation::OWNER_KIND, spec.owner.kind.clone());
    if let Some(sub) = &spec.owner.subject {
        put(annotation::OWNER_SUBJECT, sub.clone());
    }
    if let Some(h) = &spec.token_sha256 {
        put(annotation::TOKEN_SHA256, h.clone());
    }
    put(annotation::CREATED_BY, created_by.to_string());
    put(
        annotation::IDLE_TTL_SECONDS,
        spec.ttl.idle.as_secs().to_string(),
    );
    put(
        annotation::MAX_TTL_SECONDS,
        spec.ttl.max.as_secs().to_string(),
    );
    if let Some(r) = &spec.client_ref {
        put(annotation::REF, r.to_string());
    }
    if let Some(c) = &spec.client {
        put(annotation::CLIENT, c.clone());
    }
    if let Some(t) = &spec.traceparent {
        put(annotation::TRACEPARENT, t.clone());
    }
    if !spec.user_labels.is_empty() {
        put(
            annotation::USER_LABELS,
            serde_json::to_string(&spec.user_labels).unwrap_or_default(),
        );
    }
    put(
        annotation::ATTACHMENTS,
        encode_attachments(&BTreeMap::new()),
    );
    put(annotation::IDLE_SINCE, format_time(created_at));
    put(annotation::IMAGE_KEY, spec.image.key.clone());
    if spec.implicit {
        put(annotation::IMPLICIT, "true".into());
    }
    let meta = PodMetadata {
        labels,
        annotations: a,
    };
    let size = meta.annotations_size() as u64;
    limits::ANNOTATIONS_BYTES
        .check(size)
        .map_err(|e| MetadataError::TooLarge(e.to_string()))?;
    Ok(meta)
}

/// RFC 3339 UTC with seconds, as written to annotations.
pub fn format_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// The `attachments` annotation value.
pub fn encode_attachments(a: &BTreeMap<String, u32>) -> String {
    serde_json::to_string(a).unwrap_or_else(|_| "{}".into())
}

/// Parses an `attachments` annotation; entries with 0 are dropped.
pub fn decode_attachments(s: &str) -> Result<BTreeMap<String, u32>, MetadataError> {
    let m: BTreeMap<String, u32> =
        serde_json::from_str(s).map_err(|_| MetadataError::Invalid(annotation::ATTACHMENTS))?;
    Ok(m.into_iter().filter(|(_, n)| *n > 0).collect())
}

/// The `end-message` annotation value: at most 256 bytes, control characters removed.
pub fn encode_end_message(m: &str) -> String {
    let clean: String = m.chars().filter(|c| !c.is_control()).collect();
    truncate_utf8(&clean, END_MESSAGE_MAX_BYTES).to_string()
}

/// Pod metadata that cannot be read or written.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MetadataError {
    /// A required label or annotation is missing.
    #[error("missing {0}")]
    Missing(&'static str),
    /// A label or annotation has an invalid value.
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// The pod was written by a newer schema this release cannot read.
    #[error("unsupported schema {0}")]
    Schema(String),
    /// The annotations exceed their size budget.
    #[error("{0}")]
    TooLarge(String),
}

/// What the labels and annotations of a claimed session pod say. `faststeer-k8s` adds what only
/// the pod spec and status know (image reference, resources, IP, node, state).
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedSession {
    /// Session id.
    pub id: SessionId,
    /// Team.
    pub team: TeamName,
    /// Kind.
    pub kind: SessionKind,
    /// Browser.
    pub browser: BrowserName,
    /// Version label.
    pub version: String,
    /// Image map key.
    pub image_key: String,
    /// Owner.
    pub owner: Owner,
    /// Token hash.
    pub token_sha256: Option<String>,
    /// Creating replica.
    pub created_by: Option<String>,
    /// TTLs.
    pub ttl: Ttl,
    /// Client ref.
    pub client_ref: Option<ClientRef>,
    /// Sanitized `User-Agent`.
    pub client: Option<String>,
    /// `traceparent`.
    pub traceparent: Option<String>,
    /// Client labels.
    pub user_labels: BTreeMap<String, String>,
    /// Control connections per replica.
    pub attachments: BTreeMap<String, u32>,
    /// Idle since.
    pub idle_since: Option<DateTime<Utc>>,
    /// End reason (`Unknown` for a value this release does not know).
    pub end_reason: Option<EndReason>,
    /// End message.
    pub end_message: Option<String>,
    /// Who ended it.
    pub ended_by: Option<String>,
    /// Implicit session.
    pub implicit: bool,
    /// Claimed from the warm pool (`warm` label was removed on claim; this is `false` unless the
    /// `warm` label is still present).
    pub warm: bool,
}

/// Reads session metadata written by [`encode_session`] (schema `1`; a missing schema label is
/// read as `1`). Unknown extra labels and annotations are ignored so newer releases can add
/// fields.
pub fn decode_session(
    labels: &BTreeMap<String, String>,
    annotations: &BTreeMap<String, String>,
) -> Result<DecodedSession, MetadataError> {
    if let Some(s) = labels.get(label::SCHEMA)
        && s != SCHEMA_VERSION
    {
        return Err(MetadataError::Schema(truncate_utf8(s, 16).to_string()));
    }
    let l = |k: &'static str| labels.get(k).ok_or(MetadataError::Missing(k));
    let a = |k: &'static str| annotations.get(k);
    let secs = |k: &'static str| -> Result<std::time::Duration, MetadataError> {
        a(k).ok_or(MetadataError::Missing(k))?
            .parse::<u64>()
            .map(std::time::Duration::from_secs)
            .map_err(|_| MetadataError::Invalid(k))
    };
    let time = |k: &'static str| -> Result<Option<DateTime<Utc>>, MetadataError> {
        a(k).map(|v| {
            DateTime::parse_from_rfc3339(v)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| MetadataError::Invalid(k))
        })
        .transpose()
    };
    let token = a(annotation::TOKEN_SHA256).cloned();
    if token.as_deref().is_some_and(|t| !is_sha256_hex(t)) {
        return Err(MetadataError::Invalid(annotation::TOKEN_SHA256));
    }
    Ok(DecodedSession {
        id: SessionId::parse(l(label::SESSION_ID)?)
            .map_err(|_| MetadataError::Invalid(label::SESSION_ID))?,
        team: TeamName::parse(l(label::TEAM)?).map_err(|_| MetadataError::Invalid(label::TEAM))?,
        kind: l(label::KIND)?
            .parse()
            .map_err(|_| MetadataError::Invalid(label::KIND))?,
        browser: l(label::BROWSER)?
            .parse()
            .map_err(|_| MetadataError::Invalid(label::BROWSER))?,
        version: l(label::VERSION)?.clone(),
        image_key: a(annotation::IMAGE_KEY).cloned().unwrap_or_default(),
        owner: Owner {
            name: a(annotation::OWNER)
                .ok_or(MetadataError::Missing(annotation::OWNER))?
                .clone(),
            kind: a(annotation::OWNER_KIND).cloned().unwrap_or_default(),
            subject: match a(annotation::OWNER_SUBJECT) {
                Some(v) if v.is_empty() || v.len() > OWNER_SUBJECT_MAX_BYTES => {
                    return Err(MetadataError::Invalid(annotation::OWNER_SUBJECT));
                }
                v => v.cloned(),
            },
        },
        token_sha256: token,
        created_by: a(annotation::CREATED_BY).cloned(),
        ttl: Ttl {
            idle: secs(annotation::IDLE_TTL_SECONDS)?,
            max: secs(annotation::MAX_TTL_SECONDS)?,
        },
        client_ref: a(annotation::REF)
            .map(|r| ClientRef::parse(r).map_err(|_| MetadataError::Invalid(annotation::REF)))
            .transpose()?,
        client: a(annotation::CLIENT).cloned(),
        traceparent: a(annotation::TRACEPARENT).cloned(),
        user_labels: match a(annotation::USER_LABELS) {
            Some(v) => serde_json::from_str(v)
                .map_err(|_| MetadataError::Invalid(annotation::USER_LABELS))?,
            None => BTreeMap::new(),
        },
        attachments: match a(annotation::ATTACHMENTS) {
            Some(v) => decode_attachments(v)?,
            None => BTreeMap::new(),
        },
        idle_since: time(annotation::IDLE_SINCE)?,
        end_reason: a(annotation::END_REASON).map(|r| r.parse().unwrap_or(EndReason::Unknown)),
        end_message: a(annotation::END_MESSAGE).cloned(),
        ended_by: a(annotation::ENDED_BY).cloned(),
        implicit: a(annotation::IMPLICIT).is_some_and(|v| v == "true"),
        warm: labels.get(label::WARM).is_some_and(|v| v == "true"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{ReplicaId, SessionToken};
    use crate::model::{ResolvedImage, Resources};
    use std::time::Duration;

    fn spec() -> SessionSpec {
        SessionSpec {
            id: SessionId::generate(),
            kind: SessionKind::Cdp,
            browser: BrowserName::Chromium,
            team: TeamName::parse("web").unwrap(),
            owner: Owner {
                name: "alice@example.com".into(),
                kind: "user".into(),
                subject: Some("user:alice@example.com".into()),
            },
            image: ResolvedImage {
                key: "cdp-chromium".into(),
                image: "docker.io/chromedp/headless-shell:159.0.8154.59".into(),
                server_image: None,
                version: "159".into(),
                run_as_user: 65534,
                port: 9222,
                cdp_port: Some(9222),
                resources: Resources::default(),
                channels: vec![],
            },
            ttl: Ttl {
                idle: Duration::from_secs(120),
                max: Duration::from_secs(900),
            },
            token_sha256: Some(SessionToken::generate().sha256_hex()),
            client_ref: Some(ClientRef::parse("agent-run-77").unwrap()),
            user_labels: [("pipeline".to_string(), "nightly".to_string())].into(),
            traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into()),
            client: Some("Playwright/1.65.1 (x64; linux) node/22.12".into()),
            holder: ReplicaId {
                pod_name: "faststeer-0".into(),
                pod_uid: "u".into(),
            },
            implicit: false,
        }
    }

    #[test]
    fn round_trip() {
        let s = spec();
        let at = DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let m = encode_session(&s, "faststeer", "faststeer-0", at).unwrap();
        assert_eq!(m.labels[label::SESSION_ID], s.id.as_str());
        assert_eq!(m.labels[label::SESSION], "true");
        assert_eq!(m.labels[label::SCHEMA], "1");
        assert_eq!(m.labels[APP_NAME], "faststeer-session");
        assert!(!m.labels.contains_key(label::WARM));
        assert!(
            m.labels
                .keys()
                .all(|k| k.starts_with(PREFIX) || k.starts_with("app.kubernetes.io/"))
        );
        assert!(m.labels.values().all(|v| is_label_value(v)));
        assert!(m.annotations.keys().all(|k| k.starts_with(PREFIX)));
        assert_eq!(
            m.annotations[annotation::IDLE_SINCE],
            "2026-12-04T10:00:00Z"
        );
        assert_eq!(
            m.annotations[annotation::USER_LABELS],
            r#"{"pipeline":"nightly"}"#
        );
        let d = decode_session(&m.labels, &m.annotations).unwrap();
        assert_eq!(d.id, s.id);
        assert_eq!(d.team, s.team);
        assert_eq!(d.kind, s.kind);
        assert_eq!(d.browser, s.browser);
        assert_eq!(d.version, "159");
        assert_eq!(d.image_key, "cdp-chromium");
        assert_eq!(d.owner, s.owner);
        assert_eq!(d.token_sha256, s.token_sha256);
        assert_eq!(d.created_by.as_deref(), Some("faststeer-0"));
        assert_eq!(d.ttl, s.ttl);
        assert_eq!(d.client_ref, s.client_ref);
        assert_eq!(d.client, s.client);
        assert_eq!(d.traceparent, s.traceparent);
        assert_eq!(d.user_labels, s.user_labels);
        assert!(d.attachments.is_empty());
        assert_eq!(d.idle_since, Some(at));
        assert_eq!(d.end_reason, None);
        assert!(!d.implicit && !d.warm);
    }

    #[test]
    fn implicit_minimal_and_end_fields() {
        let mut s = spec();
        s.implicit = true;
        s.token_sha256 = None;
        s.client_ref = None;
        s.user_labels.clear();
        s.traceparent = None;
        s.client = None;
        let mut m = encode_session(&s, "faststeer", "faststeer-1", Utc::now()).unwrap();
        assert!(!m.annotations.contains_key(annotation::TOKEN_SHA256));
        m.annotations
            .insert(annotation::END_REASON.into(), "oom_killed".into());
        m.annotations.insert(
            annotation::END_MESSAGE.into(),
            encode_end_message("OOMKilled\n"),
        );
        m.annotations.insert(
            annotation::ATTACHMENTS.into(),
            r#"{"faststeer-0":2,"faststeer-1":0}"#.into(),
        );
        let d = decode_session(&m.labels, &m.annotations).unwrap();
        assert!(d.implicit);
        assert_eq!(d.token_sha256, None);
        assert_eq!(d.end_reason, Some(EndReason::OomKilled));
        assert_eq!(d.end_message.as_deref(), Some("OOMKilled"));
        assert_eq!(d.attachments, [("faststeer-0".to_string(), 2)].into());
        m.annotations
            .insert(annotation::END_REASON.into(), "future_reason".into());
        assert_eq!(
            decode_session(&m.labels, &m.annotations)
                .unwrap()
                .end_reason,
            Some(EndReason::Unknown)
        );
    }

    #[test]
    fn decode_refuses_bad_metadata() {
        let s = spec();
        let m = encode_session(&s, "faststeer", "faststeer-0", Utc::now()).unwrap();
        let cases: Vec<(bool, &str, &str, MetadataError)> = vec![
            (
                true,
                label::SESSION_ID,
                "not-an-id",
                MetadataError::Invalid(label::SESSION_ID),
            ),
            (
                true,
                label::KIND,
                "webdriver",
                MetadataError::Invalid(label::KIND),
            ),
            (true, label::SCHEMA, "2", MetadataError::Schema("2".into())),
            (
                false,
                annotation::TOKEN_SHA256,
                "abc",
                MetadataError::Invalid(annotation::TOKEN_SHA256),
            ),
            (
                false,
                annotation::MAX_TTL_SECONDS,
                "-1",
                MetadataError::Invalid(annotation::MAX_TTL_SECONDS),
            ),
            (
                false,
                annotation::OWNER_SUBJECT,
                "",
                MetadataError::Invalid(annotation::OWNER_SUBJECT),
            ),
            (
                false,
                annotation::ATTACHMENTS,
                "[]",
                MetadataError::Invalid(annotation::ATTACHMENTS),
            ),
            (
                false,
                annotation::IDLE_SINCE,
                "yesterday",
                MetadataError::Invalid(annotation::IDLE_SINCE),
            ),
            (
                false,
                annotation::REF,
                "a b",
                MetadataError::Invalid(annotation::REF),
            ),
        ];
        for (is_label, key, value, expected) in cases {
            let mut m2 = m.clone();
            let target = if is_label {
                &mut m2.labels
            } else {
                &mut m2.annotations
            };
            target.insert(key.into(), value.into());
            assert_eq!(
                decode_session(&m2.labels, &m2.annotations).unwrap_err(),
                expected,
                "{key}"
            );
        }
        let mut m3 = m.clone();
        m3.labels.remove(label::TEAM);
        assert_eq!(
            decode_session(&m3.labels, &m3.annotations).unwrap_err(),
            MetadataError::Missing(label::TEAM)
        );
        let mut m4 = m;
        m4.labels.remove(label::SCHEMA);
        assert!(decode_session(&m4.labels, &m4.annotations).is_ok());
    }

    #[test]
    fn annotation_budget() {
        let mut s = spec();
        s.client = Some("c".repeat(8200));
        let e = encode_session(&s, "faststeer", "faststeer-0", Utc::now()).unwrap_err();
        assert!(e.to_string().starts_with("annotations is "), "{e}");
        assert!(e.to_string().ends_with("the limit is 8192 bytes"));
    }

    #[test]
    fn names_and_selectors() {
        let web = TeamName::parse("web-ui").unwrap();
        assert_eq!(slot_lease_name(&web, 3), "fs-slot-web-ui-3");
        assert_eq!(
            parse_slot_lease_name("fs-slot-web-ui-3"),
            Some((web.clone(), 3))
        );
        assert_eq!(parse_slot_lease_name("fs-slot-web-ui-03"), None);
        assert_eq!(parse_slot_lease_name("fs-slot--3"), None);
        assert_eq!(parse_slot_lease_name("fs-replica-x"), None);
        assert_eq!(
            replica_lease_name("faststeer-7d9f-x2"),
            "fs-replica-faststeer-7d9f-x2"
        );
        assert_eq!(
            session_selector("faststeer"),
            "faststeer.franshub.io/instance=faststeer,faststeer.franshub.io/session=true"
        );
        assert_eq!(
            slot_selector("a"),
            "faststeer.franshub.io/instance=a,faststeer.franshub.io/slot=true"
        );
        let w = warm_pod_labels(
            "faststeer",
            SessionKind::Playwright,
            BrowserName::Chromium,
            "1.65",
        );
        assert_eq!(w[label::WARM], "true");
        assert!(!w.contains_key(label::SESSION_ID) && !w.contains_key(label::TEAM));
        assert!(
            is_label_value("")
                && is_label_value("1.65")
                && !is_label_value("-a")
                && !is_label_value(&"a".repeat(64))
        );
        assert_eq!(encode_end_message(&"é".repeat(200)).len(), 256);
    }
}
