//! The seam to `faststeer_proxy::cdp` (agent P, `30-interfaces.md` §11): the CDP routes call the
//! proxy through [`CdpProxy`] so tests can put fakes in its place. The types mirror §11; at the
//! merge the main session implements [`CdpProxy`] over P's `proxy_ws`, `proxy_json` and
//! `browser_ready` (see the report of night 2), and [`Unwired`] goes away.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use faststeer_core::config::NavigationAudit;
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::hooks::{ConnInfo, ProxyHooks};
use faststeer_core::ids::TargetId;
use faststeer_core::policy::TeamPolicy;

use crate::proxy::Stop;
use crate::refusal;

/// Which DevTools WebSocket the client asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsPath {
    /// `/devtools/browser[/{anything}]`; the real browser id comes from the pod.
    Browser,
    /// `/devtools/page/{target}`.
    Page(TargetId),
}

/// Which DevTools HTTP endpoint the client asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonEndpoint {
    /// `/json/version`.
    Version,
    /// `/json/list` and `/json`.
    List,
    /// `/json/protocol`.
    Protocol,
    /// `PUT /json/new?<url>`: the raw query (at most 8 KiB); the proxy applies the URL policy.
    New(String),
    /// `/json/activate/{target}`.
    Activate(TargetId),
    /// `/json/close/{target}`.
    Close(TargetId),
}

/// Where and how to proxy one CDP request (P's `CdpTarget` plus the policy inputs P's
/// `CdpPolicy` is built from). `ws_base` holds the session token when the request used the path
/// form: it goes into `/json/*` answers only, never into logs (`Debug` masks it).
#[derive(Clone, PartialEq, Eq)]
pub struct CdpTarget {
    /// The pod's DevTools address (`<pod ip>:9222`).
    pub addr: SocketAddr,
    /// What `ws://<pod>/devtools/<rest>` becomes in `/json/*` answers:
    /// `wss://<public host>/cdp/<id>` plus `/t/<token>` when the request used the path token.
    pub ws_base: String,
    /// The team allows client proxies (`Target.createBrowserContext{proxyServer}`).
    pub allow_client_proxy: bool,
    /// `cdp.navigationAudit`.
    pub navigation_audit: NavigationAudit,
    /// `cdp.maxClientMessageBytes`.
    pub max_client_message_bytes: u64,
    /// `cdp.maxBrowserMessageBytes`.
    pub max_browser_message_bytes: u64,
}

impl std::fmt::Debug for CdpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpTarget")
            .field("addr", &self.addr)
            .field("ws_base", &"****")
            .field("allow_client_proxy", &self.allow_client_proxy)
            .finish_non_exhaustive()
    }
}

impl CdpTarget {
    /// The target of a session's pod for a team.
    pub fn new(
        addr: SocketAddr,
        ws_base: String,
        team: &TeamPolicy,
        cdp: &faststeer_core::config::CdpConfig,
    ) -> Self {
        Self {
            addr,
            ws_base,
            allow_client_proxy: team.allow_client_proxy,
            navigation_audit: cdp.navigation_audit,
            max_client_message_bytes: cdp.max_client_message_bytes,
            max_browser_message_bytes: cdp.max_browser_message_bytes,
        }
    }
}

/// The CDP proxy. Like [`crate::proxy::PlaywrightProxy`], a WebSocket response carries an
/// `UpgradeOutcome` extension (or is `101`), and after an upgrade the proxy has called
/// [`ProxyHooks::on_open`] and calls [`ProxyHooks::on_close`] exactly once.
#[async_trait]
pub trait CdpProxy: Send + Sync + 'static {
    /// Proxies a DevTools WebSocket until either side closes or `stop` fires; every client
    /// message goes through the CDP filter (§4.6).
    async fn proxy_ws(
        &self,
        req: Request<Body>,
        target: CdpTarget,
        path: WsPath,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body>;

    /// Proxies one `/json/*` request with the URLs rewritten to `target.ws_base`.
    async fn proxy_json(
        &self,
        endpoint: JsonEndpoint,
        target: &CdpTarget,
        conn: &ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
    ) -> Response<Body>;

    /// Waits until the browser answers `/json/version` (CDP sessions, after the pod is Ready).
    async fn browser_ready(&self, addr: SocketAddr, timeout: Duration) -> Result<(), String>;
}

/// The stand-in until P's CDP proxy is merged: the browser counts as ready when the pod is,
/// and proxy calls answer 503.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unwired;

fn unwired() -> Response<Body> {
    let mut r = refusal::text(&ErrorReply::new(
        ErrorCode::Unavailable,
        "The CDP proxy is not part of this FastSteer build.",
    ));
    *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    r
}

#[async_trait]
impl CdpProxy for Unwired {
    async fn proxy_ws(
        &self,
        _req: Request<Body>,
        _target: CdpTarget,
        _path: WsPath,
        _conn: ConnInfo,
        _hooks: Arc<dyn ProxyHooks>,
        _stop: Stop,
    ) -> Response<Body> {
        unwired()
    }

    async fn proxy_json(
        &self,
        _endpoint: JsonEndpoint,
        _target: &CdpTarget,
        _conn: &ConnInfo,
        _hooks: Arc<dyn ProxyHooks>,
    ) -> Response<Body> {
        unwired()
    }

    async fn browser_ready(&self, _addr: SocketAddr, _timeout: Duration) -> Result<(), String> {
        Ok(())
    }
}
