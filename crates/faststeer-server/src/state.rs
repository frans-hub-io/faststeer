//! The axum state shared by every handler.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::request::Parts;
use faststeer_core::access::{
    SESSIONS_CREATE, SESSIONS_END, SESSIONS_READ, SESSIONS_WATCH, SETTINGS_READ,
};
use faststeer_core::backend::SessionBackend;
use faststeer_core::config::Config;
use faststeer_core::ids::{ReplicaId, TeamName};
use faststeer_core::playwright::ImageMap;
use faststeer_core::policy::TeamPolicy;
use franshub_access::Permission;
use franshub_auth::{Auth, Platform, PlatformState};
use franshub_http::ApiError;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::cdp_proxy::CdpProxy;
use crate::credentials::Failures;
use crate::edge::TrustedProxies;
use crate::fastproof::Signals;
use crate::guard::HostAllowList;
use crate::hooks::ServerHooks;
use crate::live_view::{LiveViewConnector, Viewers};
use crate::proxy::PlaywrightProxy;
use crate::ratelimit::Buckets;
use crate::redact::SessionRedactor;
use crate::scheduler::Scheduler;
use crate::session_auth::AuthFailure;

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
    /// Failed session-token checks per client address.
    pub token_failures: Failures,
    /// `session.denied` records of anonymous callers per client address (S1-10).
    pub anonymous_audit: Buckets,
    /// `session.denied` records of anonymous callers on this replica (S1-10).
    pub anonymous_audit_all: Buckets,
    /// CDP WebSocket opens per session (S1-10).
    pub ws_opens: Buckets,
    /// CDP WebSocket opens on this replica (S1-10).
    pub ws_opens_replica: Buckets,
    /// Sign-in starts per client address (K-09).
    pub logins: Arc<Buckets>,
    /// Failed credential lookups (sign-in cookie, API token) per client address, checked before
    /// the credential is looked up in the store (S2-09).
    pub credential_failures: Failures,
    /// Managed tokens created per principal.
    pub token_creates: Buckets,
    /// `server.trustedProxies`.
    pub trusted_proxies: Arc<TrustedProxies>,
    /// `Host` allow-list.
    pub hosts: Arc<HostAllowList>,
    /// Origins accepted on WebSocket routes: the public URL's and `server.allowedOrigins`.
    pub ws_origins: Vec<String>,
    /// `server.publicUrl` (every URL handed out starts with it).
    pub public_url: Url,
    /// Cancelled at shutdown (the proxies' `Stop::shutdown`).
    pub shutdown: CancellationToken,
    /// Cancelled when the replica starts draining (closes live views).
    pub drain: CancellationToken,
    /// Opens the broker's screencast connections.
    pub live_view: Arc<dyn LiveViewConnector>,
    /// Open live views on this replica.
    pub viewers: Viewers,
    /// FastProof signals, when `fastproof.url` is set.
    pub fastproof: Option<Arc<Signals>>,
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

    /// The platform's authentication within the failure limit of the client address
    /// ([`crate::session_auth::authenticate`]).
    async fn authenticate(&self, parts: &Parts) -> Result<Auth, ApiError> {
        crate::session_auth::authenticate(self, parts)
            .await
            .map_err(|e| match e {
                AuthFailure::Limited(seconds) => {
                    crate::refusal::to_platform(&crate::session_auth::too_many_failures(seconds))
                }
                AuthFailure::Refused(e) => e,
            })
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
    /// Screencast client of the live view.
    pub live_view: Arc<dyn LiveViewConnector>,
    /// FastProof signals ([`Signals::from_config`]); `None` sends none.
    pub fastproof: Option<Arc<Signals>>,
}

/// `session.denied` records of anonymous callers kept per client address per minute; the rest
/// are dropped (the failure metric still counts every one).
pub const ANONYMOUS_AUDIT_PER_MINUTE: u32 = 30;
/// `session.denied` records of anonymous callers kept per replica per minute.
pub const ANONYMOUS_AUDIT_PER_MINUTE_ALL: u32 = 300;
/// Sustained CDP WebSocket opens per session per replica (each open and close patches the pod).
pub const WS_OPENS_PER_SECOND: f64 = 1.0;
/// Burst of CDP WebSocket opens per session.
pub const WS_OPENS_BURST: u32 = 10;
/// Sustained CDP WebSocket opens per replica.
pub const WS_OPENS_PER_SECOND_REPLICA: f64 = 50.0;
/// Burst of CDP WebSocket opens per replica.
pub const WS_OPENS_BURST_REPLICA: u32 = 200;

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
            if let Some(sig) = &wiring.fastproof {
                sig.follow(
                    wiring.backend.subscribe(),
                    cfg.team_policies(),
                    shutdown.clone(),
                );
            }
        }
        let public_url =
            cfg.server.public_url.clone().unwrap_or_else(|| {
                Url::parse(FALLBACK_PUBLIC_URL).unwrap_or_else(|_| unreachable!())
            });
        Self(Arc::new(Inner {
            images: cfg.image_map(),
            teams: cfg.team_policies(),
            token_failures: Failures::per_minute(cfg.limits.token_failures_per_minute),
            anonymous_audit: Buckets::per_minute(ANONYMOUS_AUDIT_PER_MINUTE),
            anonymous_audit_all: Buckets::per_minute(ANONYMOUS_AUDIT_PER_MINUTE_ALL),
            ws_opens: Buckets::new(WS_OPENS_PER_SECOND, WS_OPENS_BURST),
            ws_opens_replica: Buckets::new(WS_OPENS_PER_SECOND_REPLICA, WS_OPENS_BURST_REPLICA),
            logins: Arc::new(crate::edge::login_buckets()),
            credential_failures: Failures::per_minute(cfg.limits.token_failures_per_minute),
            token_creates: Buckets::new(
                f64::from(cfg.limits.creates_per_second),
                cfg.limits.creates_burst,
            ),
            trusted_proxies: Arc::new(TrustedProxies::new(&cfg.server.trusted_proxies)),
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
            redactor: SessionRedactor,
            shutdown,
            drain: CancellationToken::new(),
            live_view: wiring.live_view,
            viewers: Viewers::default(),
            fastproof: wiring.fastproof,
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
        self.drain.cancel();
        self.scheduler.drain();
    }

    /// Whether the replica is shutting down.
    pub fn draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    /// Whether a `session.denied` record of an anonymous caller from `remote` is written: a few
    /// per client address and per replica each minute, so unauthenticated floods cannot drive
    /// audit store writes (S1-10).
    pub fn anonymous_audit_allowed(&self, remote: std::net::IpAddr) -> bool {
        self.anonymous_audit
            .take(&crate::edge::client_key(remote))
            .is_ok()
            && self.anonymous_audit_all.take("all").is_ok()
    }

    /// Takes one CDP WebSocket open of a session; `Err(seconds)` over the limit (S1-10).
    pub fn take_ws_open(&self, id: &faststeer_core::ids::SessionId) -> Result<(), u64> {
        self.ws_opens.take(id.as_str())?;
        self.ws_opens_replica.take("all")
    }
}
