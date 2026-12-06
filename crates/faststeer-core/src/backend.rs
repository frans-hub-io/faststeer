//! The session backend: what the scheduler, the proxies and the API need from the cluster.
//! `faststeer-k8s` implements it on pods and Leases; [`crate::testing::FakeBackend`] in memory.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::ids::{ClientRef, SessionId, TeamName};
use crate::model::{
    EndReason, Owner, SessionEvent, SessionFilter, SessionRecord, SessionSpec, TeamUsage,
};

/// Size of the per-replica ring of recently ended sessions.
pub const RECENTLY_ENDED_CAPACITY: usize = 1000;
/// Grace period of session pod deletes, in seconds.
pub const DELETE_GRACE_SECONDS: u32 = 3;

/// Session storage and lifecycle on the cluster.
#[async_trait]
pub trait SessionBackend: Send + Sync + 'static {
    /// Claims a team slot (lease), creates the pod or claims a warm pod. Never blocks on
    /// readiness.
    async fn create(&self, spec: &SessionSpec) -> Result<CreateOutcome, BackendError>;
    /// Waits until Ready. On failure the backend has already ended the session (pod deleted, slot
    /// released).
    async fn wait_ready(
        &self,
        id: &SessionId,
        timeout: Duration,
    ) -> Result<SessionRecord, StartFailure>;
    /// Idempotent. Writes the end reason, deletes the pod (grace 3 s, UID precondition), releases
    /// the slot.
    async fn end(
        &self,
        id: &SessionId,
        reason: EndReason,
        by: Option<&Owner>,
    ) -> Result<(), BackendError>;
    /// +1 control connection held by this replica (CAS patch of `attachments` and `idle-since`).
    async fn attach(&self, id: &SessionId) -> Result<(), BackendError>;
    /// -1 control connection held by this replica.
    async fn detach(&self, id: &SessionId) -> Result<(), BackendError>;
    /// Replaces the stored session token hash (token rotation).
    async fn set_token_hash(&self, id: &SessionId, sha256_hex: &str) -> Result<(), BackendError>;
    /// A live session from the cache.
    fn get(&self, id: &SessionId) -> Option<Arc<SessionRecord>>;
    /// The newest session with this ref in these teams: live sessions first, then ended ones.
    fn find_by_ref(&self, teams: &[TeamName], r: &ClientRef) -> Option<Arc<SessionRecord>>;
    /// Live sessions, through [`SessionFilter::apply`].
    fn list(&self, filter: &SessionFilter) -> Vec<Arc<SessionRecord>>;
    /// Sessions this replica saw end (ring of [`RECENTLY_ENDED_CAPACITY`]), through
    /// [`SessionFilter::apply`].
    fn recently_ended(&self, filter: &SessionFilter) -> Vec<Arc<SessionRecord>>;
    /// Usage of a team.
    fn usage(&self, team: &TeamName) -> TeamUsage;
    /// Every change of the cache.
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<SessionEvent>;
    /// Health of the backend for `/readyz` and `/api/v1/info`. Its `egress` combines every
    /// policy: not enforced when any team's is not.
    fn status(&self) -> BackendStatus;
    /// The egress status sessions of `team` run under (K-01): the probe result of the team's
    /// own policy, or of the base policy for a team without one. New sessions of a team are
    /// refused only on this status, so one team whose rules open a blocked range does not stop
    /// the others. A backend that probes only once may return [`BackendStatus::egress`].
    fn egress_for_team(&self, team: &TeamName) -> EgressStatus;
}

/// Result of [`SessionBackend::create`].
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum CreateOutcome {
    /// The pod exists (state `starting`).
    Created(SessionRecord),
    /// The team is at its limit; the scheduler waits for a slot.
    NoSlot,
    /// The cluster refused the pod (for example a ResourceQuota); the scheduler backs off.
    NoCapacity {
        /// What the cluster said.
        message: String,
    },
}

/// Why a session did not become Ready. The backend has already ended it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the session failed to start ({reason}): {message}")]
pub struct StartFailure {
    /// End reason.
    pub reason: EndReason,
    /// Message from the pod status, at most 256 bytes.
    pub message: String,
}

/// A backend call that failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// No live session with this id.
    #[error("no such session")]
    NotFound,
    /// The session is not in a state that allows the call (for example attach before Ready).
    /// Compare-and-swap conflicts are retried inside the backend and never surface.
    #[error("the session is not in a state that allows this request")]
    Conflict,
    /// The cluster refused the call for lack of rights.
    #[error("the cluster refused the request: {0}")]
    Forbidden(String),
    /// The cluster is unreachable or the cache is not synced.
    #[error("the session backend is unavailable: {0}")]
    Unavailable(String),
    /// The request is invalid (for example a malformed token hash).
    #[error("invalid request: {0}")]
    Invalid(String),
}

/// Result of the egress probe (FS-R29).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum EgressStatus {
    /// No probe has finished yet.
    Unknown,
    /// Every probe target was unreachable.
    #[serde(rename_all = "camelCase")]
    Enforced {
        /// When the probe ran.
        checked_at: DateTime<Utc>,
    },
    /// Some probe targets were reachable.
    #[serde(rename_all = "camelCase")]
    NotEnforced {
        /// When the probe ran.
        checked_at: DateTime<Utc>,
        /// The reachable `host:port` targets.
        reachable: Vec<String>,
    },
    /// `egress.verify: off`.
    Skipped,
}

impl EgressStatus {
    /// Value of the `faststeer_egress_enforced` gauge: 1, 0, or -1 when unknown or skipped.
    pub fn gauge(&self) -> f64 {
        match self {
            EgressStatus::Enforced { .. } => 1.0,
            EgressStatus::NotEnforced { .. } => 0.0,
            EgressStatus::Unknown | EgressStatus::Skipped => -1.0,
        }
    }
}

/// Pre-pull state of one image (FS-R12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageReadiness {
    /// Image map key.
    pub key: String,
    /// Image reference.
    pub image: String,
    /// Nodes where the pre-pull container is ready.
    pub nodes_ready: u32,
    /// Nodes the DaemonSet should run on.
    pub nodes_desired: u32,
    /// Ready on every desired node with the current DaemonSet generation.
    pub ready: bool,
}

/// Warm pool state of one image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WarmPoolStatus {
    /// Image map key.
    pub key: String,
    /// Configured pool size.
    pub desired: u32,
    /// Unclaimed Ready warm pods.
    pub ready: u32,
}

/// Health of the backend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendStatus {
    /// The watch cache has synced.
    pub cache_synced: bool,
    /// Last successful call to the Kubernetes API.
    pub last_api_contact: Option<DateTime<Utc>>,
    /// Egress probe result.
    pub egress: EgressStatus,
    /// Pre-pull state per image.
    pub prepull: Vec<ImageReadiness>,
    /// Warm pool state per image.
    pub warm: Vec<WarmPoolStatus>,
}

/// How long the Kubernetes API may be silent before `/readyz` fails (FS-R41).
pub const API_CONTACT_MAX_AGE: Duration = Duration::from_secs(30);

impl BackendStatus {
    /// Whether `/readyz` should answer ready at `now`: cache synced and the API reached within
    /// [`API_CONTACT_MAX_AGE`]. Egress does not affect readiness (FS-R29).
    pub fn ready_at(&self, now: DateTime<Utc>) -> bool {
        let max = chrono::Duration::from_std(API_CONTACT_MAX_AGE).unwrap_or_default();
        self.cache_synced && self.last_api_contact.is_some_and(|t| now - t <= max)
    }

    /// Readiness of one image key; `None` when the key is not pre-pulled.
    pub fn image_ready(&self, key: &str) -> Option<bool> {
        self.prepull.iter().find(|i| i.key == key).map(|i| i.ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn readiness() {
        let now = Utc::now();
        let mut s = BackendStatus {
            cache_synced: true,
            last_api_contact: Some(now - chrono::Duration::seconds(10)),
            egress: EgressStatus::Unknown,
            prepull: vec![ImageReadiness {
                key: "playwright-1.65".into(),
                image: "mcr.microsoft.com/playwright:v1.65.1-noble".into(),
                nodes_ready: 2,
                nodes_desired: 3,
                ready: false,
            }],
            warm: vec![],
        };
        assert!(s.ready_at(now));
        assert_eq!(s.image_ready("playwright-1.65"), Some(false));
        assert_eq!(s.image_ready("cdp-chromium"), None);
        s.last_api_contact = Some(now - chrono::Duration::seconds(31));
        assert!(!s.ready_at(now));
        s.last_api_contact = Some(now);
        s.cache_synced = false;
        assert!(!s.ready_at(now));
    }

    #[test]
    fn egress_status_shapes() {
        let at = DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            serde_json::to_value(EgressStatus::Enforced { checked_at: at }).unwrap(),
            json!({"status": "enforced", "checkedAt": "2026-12-04T10:00:00Z"})
        );
        assert_eq!(
            serde_json::to_value(EgressStatus::NotEnforced {
                checked_at: at,
                reachable: vec!["169.254.169.254:80".into()]
            })
            .unwrap(),
            json!({"status": "notEnforced", "checkedAt": "2026-12-04T10:00:00Z", "reachable": ["169.254.169.254:80"]})
        );
        assert_eq!(
            serde_json::to_value(EgressStatus::Unknown).unwrap(),
            json!({"status": "unknown"})
        );
        assert_eq!(EgressStatus::Skipped.gauge(), -1.0);
        assert_eq!(EgressStatus::Enforced { checked_at: at }.gauge(), 1.0);
    }
}
