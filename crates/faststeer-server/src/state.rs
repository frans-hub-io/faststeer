//! The axum state shared by every handler.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use faststeer_core::access::{SESSIONS_CREATE, SETTINGS_READ};
use faststeer_core::backend::SessionBackend;
use faststeer_core::config::Config;
use faststeer_core::ids::{ReplicaId, TeamName};
use faststeer_core::playwright::ImageMap;
use faststeer_core::policy::TeamPolicy;
use franshub_access::Permission;
use franshub_auth::{Platform, PlatformState};
use tokio_util::sync::CancellationToken;

use crate::hooks::ServerHooks;
use crate::proxy::PlaywrightProxy;
use crate::scheduler::Scheduler;

/// Permissions the handlers check.
pub struct Perms {
    /// `sessions:create`.
    pub create: Permission,
    /// `settings:read`.
    pub settings_read: Permission,
}

/// Everything the handlers use.
pub struct Inner {
    /// Configuration.
    pub cfg: Arc<Config>,
    /// Platform: authentication, access policy, tokens, audit.
    pub platform: Arc<Platform>,
    /// Playwright and CDP images.
    pub images: ImageMap,
    /// Team policies in configuration order.
    pub teams: Vec<TeamPolicy>,
    /// Session backend.
    pub backend: Arc<dyn SessionBackend>,
    /// Playwright proxy.
    pub proxy: Arc<dyn PlaywrightProxy>,
    /// Proxy hooks.
    pub hooks: Arc<ServerHooks>,
    /// Admission.
    pub scheduler: Scheduler,
    /// This replica.
    pub replica: ReplicaId,
    /// Checked permissions.
    pub perms: Perms,
    /// Cancelled at shutdown; parent of every session's token.
    pub shutdown: CancellationToken,
    draining: AtomicBool,
}

/// The axum state.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl PlatformState for AppState {
    fn platform(&self) -> &Platform {
        &self.0.platform
    }
}

/// The backend, the proxy and this replica's identity: what `main` wires.
pub struct Wiring {
    /// Session backend.
    pub backend: Arc<dyn SessionBackend>,
    /// Playwright proxy.
    pub proxy: Arc<dyn PlaywrightProxy>,
    /// This replica.
    pub replica: ReplicaId,
}

impl AppState {
    /// Builds the state.
    pub fn new(cfg: Arc<Config>, platform: Arc<Platform>, wiring: Wiring) -> Self {
        let hooks = ServerHooks::new(
            wiring.backend.clone(),
            platform.clone(),
            wiring.replica.pod_name.clone(),
            cfg.cdp.navigation_audit,
        );
        let scheduler = Scheduler::new(
            wiring.backend.clone(),
            hooks.clone(),
            cfg.sessions.startup_timeout(),
            cfg.egress.verify,
        );
        let perms = Perms {
            create: platform.permission(SESSIONS_CREATE),
            settings_read: platform.permission(SETTINGS_READ),
        };
        Self(Arc::new(Inner {
            images: cfg.image_map(),
            teams: cfg.team_policies(),
            cfg,
            platform,
            backend: wiring.backend,
            proxy: wiring.proxy,
            hooks,
            scheduler,
            replica: wiring.replica,
            perms,
            shutdown: CancellationToken::new(),
            draining: AtomicBool::new(false),
        }))
    }

    /// The policy of a team.
    pub fn team(&self, name: &TeamName) -> Option<&TeamPolicy> {
        self.teams.iter().find(|t| &t.name == name)
    }

    /// Marks the replica as shutting down (`/readyz` fails).
    pub fn start_draining(&self) {
        self.draining.store(true, Ordering::Relaxed);
    }

    /// Whether the replica is shutting down.
    pub fn draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }
}
