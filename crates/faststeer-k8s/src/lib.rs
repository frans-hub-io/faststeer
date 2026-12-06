//! Kubernetes backend of FastSteer: implements [`faststeer_core::SessionBackend`] on session pods
//! and slot Leases (`30-interfaces.md` §5, §6, §10).
//!
//! This build covers the Playwright and CDP session pods, the watch cache, slot claims,
//! readiness (CDP: `/json/version` through the pod address), ending, `attach`/`detach`, the
//! replica Lease, the reaper, the egress probe, the pre-pull status with its image gate and
//! [`KubeSecretStore`]. Warm pods follow in a later build (`status().warm` is empty).

mod backend;
mod cache;
mod cdp;
pub mod egress;
mod pod;
pub mod prepull;
pub mod reaper;
mod record;
pub mod seal;
mod store;

pub use backend::{
    KubeBackend, MAX_SLOT_ATTEMPTS, PREPULL_INTERVAL, PodHook, REPLICA_LABEL,
    REPLICA_LEASE_SECONDS, REPLICA_RENEW, StartOptions, free_slots,
};
pub use cache::{parse_slot_lease_name, slot_lease_name};
pub use cdp::json_version_answers;
pub use egress::{build_probe_pod, probe_egress_main};
pub use faststeer_core::SessionBackend;
pub use pod::{
    ACTIVE_DEADLINE_SLACK_SECONDS, BROWSER_CONTAINER, CDP_PORT_NAME, CDP_VERSION_PATH,
    DEVTOOLS_PORT, FORBIDDEN_CDP_SWITCHES, KUBERNETES_SERVICE_ENV, PLAYWRIGHT_PORT_NAME,
    PodBuildError, SERVER_INIT_CONTAINER, build_session_pod, forbidden_cdp_switch,
};
pub use record::{pod_failure, record_from_pod, timeout_failure, try_record_from_pod};
pub use seal::SealKey;
pub use store::{DEFAULT_MAX_LOGINS, EXPIRES_AT, KubeSecretStore, MAX_RECORD_BYTES};

#[cfg(test)]
pub(crate) mod test_support {
    use faststeer_core::config::TeamSettings;
    use faststeer_core::{Config, SessionSpec};

    /// Default configuration with one team `web` of two sessions.
    pub fn config() -> Config {
        Config {
            teams: vec![TeamSettings {
                name: Some("web".into()),
                max_sessions: Some(2),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// An implicit Chromium Playwright 1.65 session of `team` with the server init image.
    pub fn playwright_spec(team: &str) -> SessionSpec {
        let mut s = faststeer_core::testing::fixtures::playwright_spec(team, "alice@example.com");
        s.image.server_image = Some("docker.io/franshub/faststeer-playwright-server:1.65.1".into());
        s
    }
}
