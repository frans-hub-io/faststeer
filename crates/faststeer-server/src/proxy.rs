//! The seam to `faststeer_proxy::playwright::proxy_upgrade`. The handler calls the proxy through
//! [`PlaywrightProxy`] so tests can put fakes in its place; [`Proxy`] is the real one.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use faststeer_core::hooks::{ConnInfo, ProxyHooks};
pub use faststeer_proxy::playwright::{PlaywrightTarget, UpgradeOutcome};
pub use faststeer_proxy::{ProxyLimits, Stop};

/// Upgrades a client request to a pass-through WebSocket to the pod. The response carries an
/// [`UpgradeOutcome`] extension; after [`UpgradeOutcome::Upgraded`], [`ProxyHooks::on_open`] has
/// been called and [`ProxyHooks::on_close`] follows exactly once.
#[async_trait]
pub trait PlaywrightProxy: Send + Sync + 'static {
    /// Proxies one connection until either side closes or `stop` fires.
    async fn proxy_upgrade(
        &self,
        req: Request<Body>,
        target: PlaywrightTarget,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body>;
}

/// The real proxy with its limits.
#[derive(Clone, Copy, Debug, Default)]
pub struct Proxy {
    /// Connect, handshake and close timeouts.
    pub limits: ProxyLimits,
}

#[async_trait]
impl PlaywrightProxy for Proxy {
    async fn proxy_upgrade(
        &self,
        req: Request<Body>,
        target: PlaywrightTarget,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body> {
        faststeer_proxy::playwright::proxy_upgrade(req, target, conn, hooks, self.limits, stop)
            .await
    }
}

/// The outcome a proxy reported; without the extension, `101` counts as upgraded and anything
/// else as a refusal by the pod.
pub fn outcome(resp: &Response<Body>) -> UpgradeOutcome {
    match resp.extensions().get::<UpgradeOutcome>() {
        Some(o) => *o,
        None if resp.status() == StatusCode::SWITCHING_PROTOCOLS => UpgradeOutcome::Upgraded,
        None => UpgradeOutcome::UpstreamRejected(resp.status().as_u16()),
    }
}

/// The `result` label of `faststeer_playwright_requests_total` for an outcome.
pub fn outcome_label(o: UpgradeOutcome) -> &'static str {
    match o {
        UpgradeOutcome::Upgraded => "proxied",
        UpgradeOutcome::InvalidRequest => "invalid_request",
        UpgradeOutcome::UpstreamRejected(_) => "upstream_rejected",
        UpgradeOutcome::UpstreamFailed => "upstream_failed",
        UpgradeOutcome::Stopped(_) => "stopped",
        UpgradeOutcome::Internal => "internal",
    }
}
