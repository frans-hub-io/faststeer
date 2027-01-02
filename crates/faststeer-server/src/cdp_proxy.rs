//! The seam to `faststeer_proxy::cdp` (`30-interfaces.md` §11): the CDP routes call the proxy
//! through [`CdpProxy`] so tests can put fakes in its place; [`Cdp`] is the real one over
//! `proxy_ws`, `proxy_json` and `browser_ready`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response};
use faststeer_core::error::{ErrorCode, ErrorReply};
use faststeer_core::hooks::{ConnInfo, ProxyHooks};
use faststeer_core::policy::TeamPolicy;
pub use faststeer_proxy::budget::{BudgetKey, BudgetLimits, MessageBudget};
pub use faststeer_proxy::cdp::{CdpPolicy, JsonEndpoint, WsPath};
use url::Url;

use crate::proxy::{ProxyLimits, Stop};
use crate::refusal;

/// Where and how to proxy one CDP request. `ws_base` holds the session token when the request
/// used the path form: it goes into `/json/*` answers only, never into logs (`Debug` masks it).
#[derive(Clone, PartialEq, Eq)]
pub struct CdpTarget {
    /// The pod's DevTools address (`<pod ip>:`[`faststeer_core::model::CDP_PORT`]).
    pub addr: SocketAddr,
    /// What `ws://<pod>/devtools/<rest>` becomes in `/json/*` answers:
    /// `wss://<public host>/cdp/<id>` plus `/t/<token>` when the request used the path token.
    pub ws_base: String,
    /// Filter rules and limits of the session's team.
    pub policy: Arc<CdpPolicy>,
}

impl std::fmt::Debug for CdpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpTarget")
            .field("addr", &self.addr)
            .field("ws_base", &"****")
            .field("policy", &self.policy)
            .finish()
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
            policy: Arc::new(CdpPolicy::new(cdp, team)),
        }
    }

    fn to_proxy(
        &self,
        budget: &MessageBudget,
    ) -> Result<faststeer_proxy::cdp::CdpTarget, ErrorReply> {
        let ws_base = Url::parse(&self.ws_base).map_err(|_| {
            ErrorReply::new(
                ErrorCode::Unavailable,
                "server.publicUrl does not give a valid WebSocket base.",
            )
        })?;
        Ok(faststeer_proxy::cdp::CdpTarget {
            addr: self.addr,
            ws_base,
            policy: self.policy.clone(),
            budget: budget.clone(),
        })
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

/// The real CDP proxy (`faststeer_proxy::cdp`) with its connection limits.
#[derive(Clone, Debug, Default)]
pub struct Cdp {
    /// Connect, handshake and close timeouts.
    pub limits: ProxyLimits,
    /// Memory for messages, shared with the live view.
    pub budget: MessageBudget,
}

#[async_trait]
impl CdpProxy for Cdp {
    async fn proxy_ws(
        &self,
        req: Request<Body>,
        target: CdpTarget,
        path: WsPath,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body> {
        match target.to_proxy(&self.budget) {
            Ok(t) => {
                faststeer_proxy::cdp::proxy_ws(req, t, path, conn, hooks, self.limits, stop).await
            }
            Err(r) => refusal::text(&r),
        }
    }

    async fn proxy_json(
        &self,
        endpoint: JsonEndpoint,
        target: &CdpTarget,
        conn: &ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
    ) -> Response<Body> {
        match target.to_proxy(&self.budget) {
            Ok(t) => faststeer_proxy::cdp::proxy_json(endpoint, &t, conn, hooks.as_ref()).await,
            Err(r) => refusal::text(&r),
        }
    }

    async fn browser_ready(&self, addr: SocketAddr, timeout: Duration) -> Result<(), String> {
        faststeer_proxy::cdp::browser_ready(addr, timeout)
            .await
            .map_err(|e| e.to_string())
    }
}
