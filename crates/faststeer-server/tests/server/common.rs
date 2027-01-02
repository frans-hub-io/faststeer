use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use std::net::SocketAddr;

use chrono::Utc;
use faststeer_core::config::Config;
use faststeer_core::hooks::{CloseCause, ConnInfo, ConnStats, ProxyHooks};
use faststeer_core::ids::ReplicaId;
use faststeer_core::testing::{FakeBackend, FakeKnobs};
use faststeer_server::audit::{AuditOut, LineAudit};
use faststeer_server::cdp_proxy::{CdpProxy, CdpTarget, JsonEndpoint, WsPath};
use faststeer_server::proxy::{PlaywrightProxy, PlaywrightTarget, Stop, UpgradeOutcome};
use faststeer_server::setup::{self, Loaded};
use faststeer_server::state::{AppState, Wiring};
use faststeer_server::stores::Stores;
use franshub_access::AccessPolicy;
use franshub_auth::{ApiToken, MemoryTokenStore, StaticTokens, TokenStore, hash_token};
use http_body_util::BodyExt;
use tokio_util::sync::CancellationToken;

pub const DIGEST: &str = "1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579";

pub fn config_yaml() -> String {
    format!(
        r#"
server:
  publicUrl: https://faststeer.example.com
  allowedHosts: [faststeer.example.com, 127.0.0.1]
  listen: 127.0.0.1:18080
  metricsListen: 127.0.0.1:19090
playwright:
  liveView: false
  versions:
    - minor: "1.65"
      image: mcr.microsoft.com/playwright:v1.65.1-noble@sha256:{DIGEST}
      serverImage: docker.io/franshub/faststeer-playwright-server:1.65.1
      browsers: [chromium, firefox, webkit]
      channels: [chromium, chromium-headless-shell]
cdp:
  image: docker.io/chromedp/headless-shell:159.0.8154.59@sha256:{DIGEST}
platform:
  store: memory
teams:
  - name: web
    maxSessions: 2
    browsers: [chromium]
    userLabels: [pipeline]
"#
    )
}

pub const CI_TOKEN: &str = "ci-secret-token-0123456789";
pub const VIEWER_TOKEN: &str = "viewer-secret-token-0123456789";
pub const ADMIN_TOKEN: &str = "admin-secret-token-0123456789";
pub const LEAD_TOKEN: &str = "lead-secret-token-0123456789";
pub const OTHER_TOKEN: &str = "other-secret-token-0123456789";

pub fn tokens_file() -> String {
    format!(
        "ci:user:{CI_TOKEN}\nviewer:viewer:{VIEWER_TOKEN}\nops:admin:{ADMIN_TOKEN}\nlead:lead:{LEAD_TOKEN}\nother:user:{OTHER_TOKEN}\n"
    )
}

pub const UA_165: &str = "Playwright/1.65.1 (x64; linux) node/22.12";

#[derive(Clone, Debug)]
pub enum Mode {
    Accept,
    Reject(u16, &'static str),
}

struct Held {
    client_close: CancellationToken,
}

pub struct FakeProxy {
    mode: Mutex<Mode>,
    pub calls: Mutex<Vec<(PlaywrightTarget, ConnInfo)>>,
    held: Mutex<Vec<Held>>,
}

impl FakeProxy {
    pub fn new(mode: Mode) -> Arc<Self> {
        Arc::new(Self {
            mode: Mutex::new(mode),
            calls: Mutex::new(Vec::new()),
            held: Mutex::new(Vec::new()),
        })
    }

    pub fn calls(&self) -> Vec<(PlaywrightTarget, ConnInfo)> {
        self.calls.lock().unwrap().clone()
    }

    pub fn close_client(&self, i: usize) {
        self.held.lock().unwrap()[i].client_close.cancel();
    }
}

#[async_trait]
impl PlaywrightProxy for FakeProxy {
    async fn proxy_upgrade(
        &self,
        _req: Request<Body>,
        target: PlaywrightTarget,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body> {
        self.calls
            .lock()
            .unwrap()
            .push((target.clone(), conn.clone()));
        let mode = self.mode.lock().unwrap().clone();
        match mode {
            Mode::Reject(status, body) => {
                hooks.on_upstream_rejected(&conn, status);
                let mut r = Response::builder()
                    .status(status)
                    .body(Body::from(body))
                    .unwrap();
                r.extensions_mut()
                    .insert(UpgradeOutcome::UpstreamRejected(status));
                r
            }
            Mode::Accept => {
                hooks.on_open(&conn);
                let client_close = CancellationToken::new();
                self.held.lock().unwrap().push(Held {
                    client_close: client_close.clone(),
                });
                tokio::spawn(async move {
                    let cause = tokio::select! {
                        c = stop.fired() => c,
                        _ = client_close.cancelled() => CloseCause::ClientClosed,
                    };
                    let stats = ConnStats {
                        bytes_to_browser: 10,
                        bytes_to_client: 20,
                        duration: Duration::from_secs(1),
                    };
                    hooks.on_close(&conn, stats, cause);
                });
                let mut r = Response::builder()
                    .status(StatusCode::SWITCHING_PROTOCOLS)
                    .header(header::UPGRADE, "websocket")
                    .header(header::CONNECTION, "Upgrade")
                    .body(Body::empty())
                    .unwrap();
                r.extensions_mut().insert(UpgradeOutcome::Upgraded);
                r
            }
        }
    }
}

/// A fake CDP proxy: WebSockets are accepted (hooks called like the real proxy), `/json/*`
/// answers with the rewritten browser URL, `browser_ready` answers what the test set.
pub struct FakeCdp {
    pub ws_calls: Mutex<Vec<(WsPath, CdpTarget, ConnInfo)>>,
    pub json_calls: Mutex<Vec<(JsonEndpoint, CdpTarget, ConnInfo)>>,
    pub ready: Mutex<Result<(), String>>,
    held: Mutex<Vec<CancellationToken>>,
}

impl FakeCdp {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            ws_calls: Mutex::new(Vec::new()),
            json_calls: Mutex::new(Vec::new()),
            ready: Mutex::new(Ok(())),
            held: Mutex::new(Vec::new()),
        })
    }

    pub fn ws(&self) -> Vec<(WsPath, CdpTarget, ConnInfo)> {
        self.ws_calls.lock().unwrap().clone()
    }

    pub fn json(&self) -> Vec<(JsonEndpoint, CdpTarget, ConnInfo)> {
        self.json_calls.lock().unwrap().clone()
    }

    pub fn close_client(&self, i: usize) {
        self.held.lock().unwrap()[i].cancel();
    }
}

#[async_trait]
impl CdpProxy for FakeCdp {
    async fn proxy_ws(
        &self,
        _req: Request<Body>,
        target: CdpTarget,
        path: WsPath,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body> {
        self.ws_calls
            .lock()
            .unwrap()
            .push((path, target, conn.clone()));
        hooks.on_open(&conn);
        let client_close = CancellationToken::new();
        self.held.lock().unwrap().push(client_close.clone());
        tokio::spawn(async move {
            let cause = tokio::select! {
                c = stop.fired() => c,
                _ = client_close.cancelled() => CloseCause::ClientClosed,
            };
            hooks.on_close(&conn, ConnStats::default(), cause);
        });
        let mut r = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .body(Body::empty())
            .unwrap();
        r.extensions_mut().insert(UpgradeOutcome::Upgraded);
        r
    }

    async fn proxy_json(
        &self,
        endpoint: JsonEndpoint,
        target: &CdpTarget,
        conn: &ConnInfo,
        _hooks: Arc<dyn ProxyHooks>,
    ) -> Response<Body> {
        self.json_calls
            .lock()
            .unwrap()
            .push((endpoint, target.clone(), conn.clone()));
        let body = serde_json::json!({
            "Browser": "HeadlessChrome/159.0.0.0",
            "webSocketDebuggerUrl": format!("{}/devtools/browser/0b5e1c2d", target.ws_base),
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    async fn browser_ready(&self, _addr: SocketAddr, _timeout: Duration) -> Result<(), String> {
        self.ready.lock().unwrap().clone()
    }
}

/// Optional parts of [`TestApp::with_extras`].
#[derive(Default)]
pub struct Extras {
    pub live_view: Option<Arc<dyn faststeer_server::live_view::LiveViewConnector>>,
    pub fastproof: Option<Arc<faststeer_server::fastproof::Signals>>,
}

pub struct TestApp {
    pub state: AppState,
    pub router: Router,
    pub backend: Arc<FakeBackend>,
    pub cdp: Arc<FakeCdp>,
    pub tokens: Arc<MemoryTokenStore>,
    pub lines: Arc<Mutex<Vec<String>>>,
}

impl TestApp {
    pub fn new(knobs: FakeKnobs, proxy: Arc<dyn PlaywrightProxy>) -> Self {
        Self::with_config(&config_yaml(), knobs, proxy)
    }

    /// The default config and knobs with a Playwright proxy that accepts.
    pub fn basic() -> Self {
        Self::new(FakeKnobs::default(), FakeProxy::new(Mode::Accept))
    }

    pub fn with_config(yaml: &str, knobs: FakeKnobs, proxy: Arc<dyn PlaywrightProxy>) -> Self {
        Self::with_cdp(yaml, knobs, proxy, None)
    }

    /// With a CDP proxy of the test's choice instead of the fake (`self.cdp` then sees nothing).
    pub fn with_cdp(
        yaml: &str,
        knobs: FakeKnobs,
        proxy: Arc<dyn PlaywrightProxy>,
        cdp_proxy: Option<Arc<dyn CdpProxy>>,
    ) -> Self {
        Self::with_extras(yaml, knobs, proxy, cdp_proxy, Extras::default())
    }

    /// With a live-view connector and FastProof signals of the test's choice.
    pub fn with_extras(
        yaml: &str,
        knobs: FakeKnobs,
        proxy: Arc<dyn PlaywrightProxy>,
        cdp_proxy: Option<Arc<dyn CdpProxy>>,
        extras: Extras,
    ) -> Self {
        let cfg = Config::from_yaml_with_env(yaml, |_| None).unwrap();
        let catalog = Arc::new(setup::catalog().unwrap());
        let policy = AccessPolicy::parse(catalog, "bindings: []\n").unwrap();
        let static_tokens = StaticTokens::parse(&tokens_file(), &policy).unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let loaded = Loaded {
            config_file: "config.yaml".into(),
            cfg: Arc::new(cfg),
            policy: Arc::new(policy),
            static_tokens,
            oidc: None,
            bind_identity: true,
            pairwise_subjects: false,
            seal_key: None,
        };
        let tokens = Arc::new(MemoryTokenStore::default());
        let stores = Stores {
            tokens: tokens.clone(),
            ..Stores::memory()
        };
        let (built, cfg) = setup::platform(
            loaded,
            Arc::new(LineAudit::new(AuditOut::Memory(lines.clone()))),
            stores,
        )
        .unwrap();
        let backend = Arc::new(FakeBackend::new(knobs));
        let cdp = FakeCdp::new();
        let state = AppState::new(
            cfg,
            built.platform,
            Wiring {
                backend: backend.clone(),
                proxy,
                cdp: cdp_proxy.unwrap_or_else(|| cdp.clone()),
                replica: ReplicaId {
                    pod_name: "faststeer-0".into(),
                    pod_uid: "6f1c1f3e-8a5b-4b6c-9d2e-0a1b2c3d4e5f".into(),
                },
                live_view: extras.live_view.unwrap_or_else(|| {
                    Arc::new(faststeer_server::live_view::RealLiveView::default())
                }),
                fastproof: extras.fastproof,
            },
        );
        Self {
            router: faststeer_server::app::router(state.clone()),
            state,
            backend,
            cdp,
            tokens,
            lines,
        }
    }

    /// A managed API token with `role` in `team` only (static tokens are global).
    pub async fn scoped_token(&self, name: &str, role: &str, team: &str) -> String {
        let value = format!("fst_{}", hex64(name));
        let now = Utc::now();
        let t = ApiToken {
            id: uuid::Uuid::new_v4(),
            name: name.into(),
            sha256: hash_token(&value),
            role: role.into(),
            scopes: vec![team.into()],
            global: false,
            description: None,
            created_by: "test".into(),
            created_at: now,
            expires_at: now + chrono::Duration::days(1),
            last_used_at: None,
            revoked_at: None,
            revoked: false,
            parent_id: None,
        };
        assert!(self.tokens.create(&t, now).await.unwrap());
        value
    }

    pub fn audit_of(&self, action: &str) -> Vec<serde_json::Value> {
        self.audit()
            .into_iter()
            .filter(|v| v["fields"]["action"] == action)
            .collect()
    }

    pub async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
        use tower::ServiceExt;
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    pub fn audit(&self) -> Vec<serde_json::Value> {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    pub fn actions(&self) -> Vec<String> {
        self.audit()
            .iter()
            .map(|v| v["fields"]["action"].as_str().unwrap().to_string())
            .collect()
    }
}

pub fn ws(path: &str) -> axum::http::request::Builder {
    Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, "faststeer.example.com")
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .header(header::USER_AGENT, UA_165)
}

pub fn authed(path: &str, token: &str) -> axum::http::request::Builder {
    ws(path).header(header::AUTHORIZATION, format!("Bearer {token}"))
}

pub fn with_ua(mut req: Request<Body>, ua: &str) -> Request<Body> {
    req.headers_mut()
        .insert(header::USER_AGENT, ua.parse().unwrap());
    req
}

pub async fn eventually(what: &str, f: impl Fn() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn hex64(seed: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (i, b) in seed.bytes().cycle().take(32).enumerate() {
        let _ = write!(out, "{:02x}", b.wrapping_add(i as u8));
    }
    out
}

pub fn req(method: &str, path: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "faststeer.example.com")
}

pub fn bearer(b: axum::http::request::Builder, token: &str) -> axum::http::request::Builder {
    b.header(header::AUTHORIZATION, format!("Bearer {token}"))
}

pub fn json_body(v: serde_json::Value) -> Body {
    Body::from(v.to_string())
}

/// Creates an explicit CDP session through the API as `token`; returns (id, session token, body).
pub async fn create_cdp(
    app: &TestApp,
    token: &str,
    body: serde_json::Value,
) -> (String, String, serde_json::Value) {
    let (status, _, text) = app
        .send(
            bearer(req("POST", "/api/v1/sessions"), token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(json_body(body))
                .unwrap(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    (
        v["session"]["id"].as_str().unwrap().to_string(),
        v["token"].as_str().unwrap().to_string(),
        v,
    )
}

/// The default config plus a second team, `data`.
pub fn two_teams() -> String {
    format!(
        "{}  - name: data\n    maxSessions: 2\n    browsers: [chromium]\n",
        config_yaml()
    )
}

pub fn yaml_with(extra_team_settings: &str) -> String {
    config_yaml().replace(
        "    userLabels: [pipeline]\n",
        &format!("    userLabels: [pipeline]\n{extra_team_settings}"),
    )
}
