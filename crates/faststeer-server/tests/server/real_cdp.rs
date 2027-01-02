//! Gated by `FASTSTEER_TEST_CHROME` (a Chromium headless shell binary) and
//! `FASTSTEER_TEST_PLAYWRIGHT_DIR` (as for the Playwright test): an explicit CDP session created
//! through the REST API, then Playwright's `chromium.connectOverCDP` through the broker's real
//! listener, the `/cdp/{id}/...` routes and P's real CDP proxy, against a local headless shell
//! (the in-memory backend's pod address is replaced by the local browser). Once with the session
//! token in the path (`cdpHttp`), once in a header (`cdpWebSocketHeaderAuth`). The browser
//! inherits `LD_LIBRARY_PATH`; `FASTSTEER_TEST_NODE` overrides `node`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response};
use faststeer_core::backend::SessionBackend;
use faststeer_core::hooks::{ConnInfo, ProxyHooks};
use faststeer_core::ids::SessionId;
use faststeer_core::testing::FakeKnobs;
use faststeer_server::cdp_proxy::{Cdp, CdpProxy, CdpTarget, JsonEndpoint, WsPath};
use faststeer_server::proxy::{ProxyLimits, Stop};
use franshub_http::ServeOptions;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

use crate::common::*;

/// The real CDP proxy with every pod address replaced by the local browser.
pub(crate) struct ToLocal {
    pub(crate) browser: SocketAddr,
    pub(crate) inner: Cdp,
}

#[async_trait]
impl CdpProxy for ToLocal {
    async fn proxy_ws(
        &self,
        req: Request<Body>,
        mut target: CdpTarget,
        path: WsPath,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body> {
        target.addr = self.browser;
        self.inner
            .proxy_ws(req, target, path, conn, hooks, stop)
            .await
    }

    async fn proxy_json(
        &self,
        endpoint: JsonEndpoint,
        target: &CdpTarget,
        conn: &ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
    ) -> Response<Body> {
        let mut t = target.clone();
        t.addr = self.browser;
        self.inner.proxy_json(endpoint, &t, conn, hooks).await
    }

    async fn browser_ready(&self, _addr: SocketAddr, timeout: Duration) -> Result<(), String> {
        self.inner.browser_ready(self.browser, timeout).await
    }
}

pub(crate) struct Chrome {
    pub(crate) addr: SocketAddr,
    _child: Child,
    dir: PathBuf,
}

impl Drop for Chrome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(crate) async fn chrome(bin: &str, name: &str) -> Chrome {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "faststeer-server-cdp-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let child = Command::new(bin)
        .args([
            "--headless",
            "--no-sandbox",
            "--no-first-run",
            "--disable-gpu",
            "--remote-debugging-address=127.0.0.1",
            &format!("--remote-debugging-port={port}"),
            &format!("--user-data-dir={}", dir.join("profile").display()),
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start FASTSTEER_TEST_CHROME");
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    faststeer_proxy::cdp::browser_ready(addr, Duration::from_secs(30))
        .await
        .expect("the browser did not become ready");
    Chrome {
        addr,
        _child: child,
        dir,
    }
}

const CLIENT_JS: &str = r#"
const [pwPath, endpoint, headerToken] = process.argv.slice(-3);
const pw = require(pwPath);
(async () => {
  try {
    const opts = { timeout: 30000 };
    if (headerToken !== '-') opts.headers = { 'X-FastSteer-Session-Token': headerToken };
    const browser = await pw.chromium.connectOverCDP(endpoint, opts);
    const ctx = browser.contexts()[0];
    const page = await ctx.newPage();
    await page.setContent('<h1>FastSteer</h1>');
    const text = await page.textContent('h1');
    const shot = await page.screenshot();
    let blocked = '';
    try { await page.goto('file:///etc/passwd'); } catch (e) { blocked = String(e.message || e); }
    console.log(JSON.stringify({ ok: true, text, shot: shot.length, blocked, version: browser.version() }));
    await browser.close();
  } catch (e) {
    console.log(JSON.stringify({ ok: false, error: String((e && e.message) || e) }));
  }
  process.exit(0);
})();
"#;

pub(crate) fn playwright_core(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("node_modules/playwright-core");
    if direct.join("package.json").exists() {
        return Some(direct);
    }
    let mut all: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| {
            let p = e.ok()?.path().join("node_modules/playwright-core");
            p.join("package.json").exists().then_some(p)
        })
        .collect();
    all.sort();
    all.pop()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_cdp_connect_over_cdp_through_the_broker() {
    let (Ok(bin), Some(dir)) = (
        std::env::var("FASTSTEER_TEST_CHROME"),
        std::env::var_os("FASTSTEER_TEST_PLAYWRIGHT_DIR"),
    ) else {
        eprintln!(
            "skipped: set FASTSTEER_TEST_CHROME and FASTSTEER_TEST_PLAYWRIGHT_DIR to run connectOverCDP through the broker"
        );
        return;
    };
    let core = playwright_core(Path::new(&dir)).expect("no playwright-core found");
    let node = std::env::var("FASTSTEER_TEST_NODE").unwrap_or_else(|_| "node".into());
    for header_auth in [false, true] {
        let c = chrome(&bin, if header_auth { "header" } else { "path" }).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let yaml = config_yaml().replace(
            "publicUrl: https://faststeer.example.com",
            &format!("publicUrl: http://{addr}"),
        );
        let cdp = ToLocal {
            browser: c.addr,
            inner: Cdp {
                limits: ProxyLimits {
                    connect_timeout: Duration::from_secs(5),
                    handshake_timeout: Duration::from_secs(15),
                    close_grace: Duration::from_secs(2),
                },
                ..Cdp::default()
            },
        };
        let app = TestApp::with_cdp(
            &yaml,
            FakeKnobs::default(),
            FakeProxy::new(Mode::Accept),
            Some(Arc::new(cdp)),
        );
        let stop = CancellationToken::new();
        tokio::spawn(franshub_http::serve(
            listener,
            app.router.clone(),
            None,
            stop.clone().cancelled_owned(),
            ServeOptions::default(),
        ));
        let (id, token, created) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
        let (endpoint, header) = if header_auth {
            (
                created["urls"]["cdpWebSocketHeaderAuth"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                token.clone(),
            )
        } else {
            (
                created["urls"]["cdpHttp"].as_str().unwrap().to_string(),
                "-".to_string(),
            )
        };
        let out = Command::new(&node)
            .arg("-e")
            .arg(CLIENT_JS)
            .arg(core.display().to_string())
            .arg(&endpoint)
            .arg(&header)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let out = tokio::time::timeout(Duration::from_secs(90), out)
            .await
            .expect("node did not finish in 90 s")
            .expect("run node");
        let line = String::from_utf8_lossy(&out.stdout);
        let v: Value = serde_json::from_str(line.trim().lines().last().unwrap_or(""))
            .unwrap_or_else(|_| {
                panic!(
                    "node output: {line} / {}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
        let shown = if header_auth {
            "header token"
        } else {
            "path token"
        };
        assert_eq!(v["ok"], true, "{shown}: {v}");
        assert_eq!(v["text"], "FastSteer");
        assert!(v["shot"].as_u64().unwrap() > 500);
        assert!(
            v["blocked"]
                .as_str()
                .unwrap()
                .contains("FastSteer policy: file URLs cannot be opened"),
            "{v}"
        );
        eprintln!("connectOverCDP ({shown}): {v}");
        app.state.hooks.idle().await;
        let attach = app.audit_of("session.attach");
        let want = if header_auth {
            "session-token"
        } else {
            "path-token"
        };
        assert!(
            attach
                .iter()
                .any(|a| a["fields"]["detail"]["via"] == "cdp-browser"
                    && a["fields"]["detail"]["auth"] == want),
            "{attach:?}"
        );
        assert!(!app.audit_of("cdp.blocked").is_empty());
        for l in app.lines.lock().unwrap().iter() {
            assert!(!l.contains(&token), "token in an audit line");
        }
        assert!(
            app.backend.get(&SessionId::parse(&id).unwrap()).is_some(),
            "an explicit session outlives its connection"
        );
        stop.cancel();
    }
}
