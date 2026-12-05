use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use faststeer_core::config::Config;
use faststeer_core::hooks::{CloseCause, ConnInfo, ConnStats, ProxyHooks};
use faststeer_core::ids::ReplicaId;
use faststeer_core::testing::{FakeBackend, FakeKnobs};
use faststeer_server::audit::{AuditOut, LineAudit};
use faststeer_server::proxy::{PlaywrightProxy, PlaywrightTarget, Stop, UpgradeOutcome};
use faststeer_server::setup::{self, Loaded};
use faststeer_server::state::{AppState, Wiring};
use franshub_access::AccessPolicy;
use franshub_auth::StaticTokens;
use http_body_util::BodyExt;
use tokio_util::sync::CancellationToken;

pub const DIGEST: &str = "1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579";

pub fn config_yaml() -> String {
    format!(
        r#"
server:
  publicUrl: https://faststeer.example.com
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

pub fn tokens_file() -> String {
    format!("ci:user:{CI_TOKEN}\nviewer:viewer:{VIEWER_TOKEN}\nops:admin:{ADMIN_TOKEN}\n")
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

pub struct TestApp {
    pub state: AppState,
    pub router: Router,
    pub backend: Arc<FakeBackend>,
    pub lines: Arc<Mutex<Vec<String>>>,
}

impl TestApp {
    pub fn new(knobs: FakeKnobs, proxy: Arc<dyn PlaywrightProxy>) -> Self {
        Self::with_config(&config_yaml(), knobs, proxy)
    }

    pub fn with_config(yaml: &str, knobs: FakeKnobs, proxy: Arc<dyn PlaywrightProxy>) -> Self {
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
        };
        let (built, cfg) = setup::platform(
            loaded,
            Arc::new(LineAudit::new(AuditOut::Memory(lines.clone()))),
        )
        .unwrap();
        let backend = Arc::new(FakeBackend::new(knobs));
        let state = AppState::new(
            cfg,
            built.platform,
            Wiring {
                backend: backend.clone(),
                proxy,
                replica: ReplicaId {
                    pod_name: "faststeer-0".into(),
                    pod_uid: "6f1c1f3e-8a5b-4b6c-9d2e-0a1b2c3d4e5f".into(),
                },
            },
        );
        Self {
            router: faststeer_server::app::router(state.clone()),
            state,
            backend,
            lines,
        }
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
