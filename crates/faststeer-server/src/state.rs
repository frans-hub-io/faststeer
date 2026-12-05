//! The axum state shared by every handler.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use faststeer_core::access::{
    SESSIONS_CREATE, SESSIONS_END, SESSIONS_READ, SESSIONS_WATCH, SETTINGS_READ,
};
use faststeer_core::backend::SessionBackend;
use faststeer_core::config::Config;
use faststeer_core::ids::{ReplicaId, TeamName};
use faststeer_core::playwright::ImageMap;
use faststeer_core::policy::TeamPolicy;
use franshub_access::Permission;
use franshub_auth::{Platform, PlatformState};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::cdp_proxy::CdpProxy;
use crate::guard::HostAllowList;
use crate::hooks::ServerHooks;
use crate::proxy::PlaywrightProxy;
use crate::ratelimit::Buckets;
use crate::redact::SessionRedactor;
use crate::scheduler::Scheduler;

/// Permissions the handlers check.
pub struct Perms {
    /// `sessions:read`.
    pub read: Permission,
    /// `sessions:create`.
    pub create: Permission,
    /// `sessions:end`.
    pub end: Permission,
    /// `sessions:watch`.
    pub watch: Permission,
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
    /// CDP proxy.
    pub cdp: Arc<dyn CdpProxy>,
    /// Proxy hooks.
    pub hooks: Arc<ServerHooks>,
    /// Admission.
    pub scheduler: Arc<Scheduler>,
    /// This replica.
    pub replica: ReplicaId,
    /// Checked permissions.
    pub perms: Perms,
    /// Session tokens handed out, masked wherever they pass through.
    pub redactor: SessionRedactor,
    /// Failed session-token checks per client address and per session id.
    pub token_failures: Buckets,
    /// `Host` allow-list.
    pub hosts: Arc<HostAllowList>,
    /// Origins accepted on WebSocket routes: the public URL's and `server.allowedOrigins`.
    pub ws_origins: Vec<String>,
    /// `server.publicUrl` (every URL handed out starts with it).
    pub public_url: Url,
    /// Cancelled at shutdown (the proxies' `Stop::shutdown`).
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

/// The backend, the proxies and this replica's identity: what `main` wires.
pub struct Wiring {
    /// Session backend.
    pub backend: Arc<dyn SessionBackend>,
    /// Playwright proxy.
    pub proxy: Arc<dyn PlaywrightProxy>,
    /// CDP proxy.
    pub cdp: Arc<dyn CdpProxy>,
    /// This replica.
    pub replica: ReplicaId,
}

/// The URL used when `server.publicUrl` is missing (configuration validation requires it).
pub const FALLBACK_PUBLIC_URL: &str = "http://localhost";

impl AppState {
    /// Builds the state. Inside a Tokio runtime it also starts following the backend's events
    /// (closing connections of ended sessions, waking queues) until [`Inner::shutdown`].
    pub fn new(cfg: Arc<Config>, platform: Arc<Platform>, wiring: Wiring) -> Self {
        let hooks = ServerHooks::new(
            wiring.backend.clone(),
            platform.clone(),
            wiring.replica.pod_name.clone(),
            cfg.cdp.navigation_audit,
        );
        let scheduler = Arc::new(Scheduler::new(
            wiring.backend.clone(),
            hooks.clone(),
            wiring.cdp.clone(),
            &cfg,
        ));
        let perms = Perms {
            read: platform.permission(SESSIONS_READ),
            create: platform.permission(SESSIONS_CREATE),
            end: platform.permission(SESSIONS_END),
            watch: platform.permission(SESSIONS_WATCH),
            settings_read: platform.permission(SETTINGS_READ),
        };
        let shutdown = CancellationToken::new();
        if tokio::runtime::Handle::try_current().is_ok() {
            hooks.follow_ends(wiring.backend.subscribe(), shutdown.clone());
            scheduler.follow_ends(wiring.backend.subscribe(), shutdown.clone());
        }
        let public_url =
            cfg.server.public_url.clone().unwrap_or_else(|| {
                Url::parse(FALLBACK_PUBLIC_URL).unwrap_or_else(|_| unreachable!())
            });
        Self(Arc::new(Inner {
            images: cfg.image_map(),
            teams: cfg.team_policies(),
            token_failures: Buckets::per_minute(cfg.limits.token_failures_per_minute),
            hosts: Arc::new(HostAllowList::new(cfg.effective_allowed_hosts())),
            ws_origins: cfg.effective_allowed_origins(),
            public_url,
            cfg,
            platform,
            backend: wiring.backend,
            proxy: wiring.proxy,
            cdp: wiring.cdp,
            hooks,
            scheduler,
            replica: wiring.replica,
            perms,
            redactor: SessionRedactor::default(),
            shutdown,
            draining: AtomicBool::new(false),
        }))
    }

    /// The policy of a team.
    pub fn team(&self, name: &TeamName) -> Option<&TeamPolicy> {
        self.teams.iter().find(|t| &t.name == name)
    }

    /// Marks the replica as shutting down: `/readyz` fails, new sessions are refused and queued
    /// requests answer `503 unavailable`.
    pub fn start_draining(&self) {
        self.draining.store(true, Ordering::Relaxed);
        self.scheduler.drain();
    }

    /// Whether the replica is shutting down.
    pub fn draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }
}
