//! The seam to `faststeer_proxy::playwright::proxy_upgrade` (`30-interfaces.md` §11). The
//! server calls the proxy only through [`PlaywrightProxy`], so the real proxy is plugged in by an
//! adapter in `main` and tests use fakes.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use faststeer_core::hooks::{ConnInfo, ProxyHooks};
use tokio_util::sync::CancellationToken;

/// Where and how to open the upstream Playwright handshake; the same fields as
/// `faststeer_proxy::playwright::PlaywrightTarget`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaywrightTarget {
    /// Pod address and port 3000.
    pub addr: SocketAddr,
    /// Filtered `x-playwright-launch-options`.
    pub launch_options: Option<String>,
    /// `x-playwright-proxy` (exposeNetwork), when the team allows it.
    pub expose_network: Option<String>,
    /// `x-playwright-browser`.
    pub browser: Option<String>,
    /// Incoming `traceparent`.
    pub traceparent: Option<String>,
}

/// Upgrades a client request to a pass-through WebSocket to the pod.
///
/// The implementation answers the client with the upstream's handshake result: `101` after the
/// pod accepted (then [`ProxyHooks::on_open`] and, when the connection ends,
/// [`ProxyHooks::on_close`] are called exactly once each), or the pod's refusal status and body.
/// Cancelling `shutdown` closes both sides.
#[async_trait]
pub trait PlaywrightProxy: Send + Sync + 'static {
    /// `faststeer_proxy::playwright::proxy_upgrade` with the proxy limits bound by the adapter.
    async fn proxy_upgrade(
        &self,
        req: Request<Body>,
        target: PlaywrightTarget,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        shutdown: CancellationToken,
    ) -> Response<Body>;
}

/// Placeholder until the proxy crate is wired: refuses every upgrade with 502.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnwiredProxy;

/// Body of [`UnwiredProxy`] refusals.
pub const UNWIRED_TEXT: &str = "FastSteer: this build has no Playwright proxy.";

#[async_trait]
impl PlaywrightProxy for UnwiredProxy {
    async fn proxy_upgrade(
        &self,
        _req: Request<Body>,
        _target: PlaywrightTarget,
        _conn: ConnInfo,
        _hooks: Arc<dyn ProxyHooks>,
        _shutdown: CancellationToken,
    ) -> Response<Body> {
        Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from(UNWIRED_TEXT))
            .unwrap_or_default()
    }
}
