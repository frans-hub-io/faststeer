//! Kubernetes backend of FastSteer: implements [`faststeer_core::SessionBackend`] on session pods
//! and slot Leases (`30-interfaces.md` §5, §6, §10).
//!
//! This build covers the Playwright session pod, the watch cache, slot claims, readiness and
//! ending. `attach`/`detach`, the reaper, the replica Lease, warm pods, pre-pull status, the
//! egress probe and `KubeSecretStore` follow in later builds; their trait methods answer
//! `Unavailable` with a "not implemented in this build" message.

mod backend;
mod cache;
mod pod;
mod record;

pub use backend::{KubeBackend, MAX_SLOT_ATTEMPTS, PodHook, StartOptions, free_slots};
pub use faststeer_core::SessionBackend;
pub use pod::{
    ACTIVE_DEADLINE_SLACK_SECONDS, BROWSER_CONTAINER, CDP_PORT_NAME, PLAYWRIGHT_PORT_NAME,
    PodBuildError, SERVER_INIT_CONTAINER, build_session_pod,
};
pub use record::{pod_failure, record_from_pod, timeout_failure, try_record_from_pod};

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
