#![allow(missing_docs)]
//! Gated by `FASTSTEER_TEST_CHROME` (a Chromium headless shell binary): raw CDP like Puppeteer,
//! the DevTools HTTP endpoints and the screencast client through the proxy against a real
//! browser. With `FASTSTEER_TEST_PLAYWRIGHT_DIR` (a directory with
//! `node_modules/playwright-core`, or of version directories each with one) also Playwright's
//! `chromium.connectOverCDP` through the proxy. The browser inherits the environment
//! (`LD_LIBRARY_PATH`); `FASTSTEER_TEST_NODE` overrides the `node` binary.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use common::cdp::{CdpFront, cdp_front};
use faststeer_proxy::cdp::{CdpPolicy, browser_ready};
use faststeer_proxy::screencast::{self, LiveViewOptions};
use faststeer_proxy::{ProxyLimits, Stop};
use futures::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Chrome {
    addr: SocketAddr,
    _child: Child,
    dir: PathBuf,
}

impl Drop for Chrome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn chrome(bin: &str, name: &str) -> Chrome {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("faststeer-cdp-{name}-{}", std::process::id()));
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
    browser_ready(addr, Duration::from_secs(30))
        .await
        .expect("the browser did not become ready");
    Chrome {
        addr,
        _child: child,
        dir,
    }
}

fn limits() -> ProxyLimits {
    ProxyLimits {
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(15),
        close_grace: Duration::from_secs(2),
    }
}

async fn http(method: &str, url: &str) -> (u16, String) {
    let u: url::Url = url.parse().unwrap();
    let addr: SocketAddr = format!("{}:{}", u.host_str().unwrap(), u.port().unwrap())
        .parse()
        .unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let path = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    };
    let req = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "faststeer.example.com")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let r = s.send_request(req).await.unwrap();
    let status = r.status().as_u16();
    let body = r.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

struct Cdp {
    ws: Ws,
    next: i64,
}

impl Cdp {
    async fn open(url: &str) -> Self {
        Self {
            ws: connect_async(url).await.unwrap().0,
            next: 1,
        }
    }

    /// Sends a command and returns its reply, skipping events.
    async fn call(&mut self, method: &str, session: Option<&str>, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        self.ws.send(Message::text(m.to_string())).await.unwrap();
        loop {
            let m = tokio::time::timeout(Duration::from_secs(20), self.ws.next())
                .await
                .unwrap_or_else(|_| panic!("no reply to {method}"))
                .expect("socket ended")
                .expect("socket failed");
            if let Message::Text(t) = m {
                let v: Value = serde_json::from_str(t.as_str()).unwrap();
                if v["id"] == id {
                    return v;
                }
            }
        }
    }
}

fn front_ws(f: &CdpFront, url: &str) -> String {
    assert!(
        url.starts_with(&format!("ws://{}/cdp/devtools/", f.addr)),
        "not rewritten: {url}"
    );
    url.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_cdp_like_puppeteer() {
    let Ok(bin) = std::env::var("FASTSTEER_TEST_CHROME") else {
        eprintln!("skipped: set FASTSTEER_TEST_CHROME to run against a real Chromium");
        return;
    };
    let c = chrome(&bin, "raw").await;
    let f = cdp_front(c.addr, CdpPolicy::default(), limits(), Stop::default()).await;

    let (s, body) = http("GET", &format!("{}/json/version", f.http())).await;
    assert_eq!(s, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let browser_url = front_ws(&f, v["webSocketDebuggerUrl"].as_str().unwrap());
    assert!(!body.contains(&c.addr.to_string()));

    let mut b = Cdp::open(&browser_url).await;
    let r = b
        .call("Target.createTarget", None, json!({"url": "about:blank"}))
        .await;
    let target = r["result"]["targetId"].as_str().unwrap().to_string();
    let r = b
        .call(
            "Target.attachToTarget",
            None,
            json!({"targetId": target, "flatten": true}),
        )
        .await;
    let session = r["result"]["sessionId"].as_str().unwrap().to_string();
    let s = Some(session.as_str());
    let r = b
        .call("Runtime.evaluate", s, json!({"expression": "1+1"}))
        .await;
    assert_eq!(r["result"]["result"]["value"], 2);
    assert_eq!(r["sessionId"], session);

    for (method, url) in [
        ("Page.navigate", "file:///etc/passwd"),
        ("Page.navigate", " FILE:///etc/passwd"),
        ("Page.navigate", "view-source:file:///etc/passwd"),
        ("Page.navigate", "chrome://settings"),
        ("Page.navigate", "javascript:alert(1)"),
        ("Target.createTarget", "file:///etc/hostname"),
        (
            "Target.createTarget",
            "devtools://devtools/bundled/inspector.html",
        ),
    ] {
        let r = b.call(method, s, json!({"url": url})).await;
        assert_eq!(r["error"]["code"], -32000, "{method} {url}: {r}");
        assert!(
            r["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("FastSteer policy: "),
            "{r}"
        );
        assert_eq!(r["sessionId"], session);
    }
    let r = b
        .call(
            "Target.sendMessageToTarget",
            None,
            json!({"sessionId": session, "message": json!({"id": 1, "method": "Page.navigate", "params": {"url": "file:///etc/passwd"}}).to_string()}),
        )
        .await;
    assert_eq!(r["error"]["code"], -32000);
    let r = b
        .call(
            "Target.exposeDevToolsProtocol",
            None,
            json!({"targetId": target}),
        )
        .await;
    assert_eq!(r["error"]["code"], -32000);
    let r = b.call("SystemInfo.getInfo", None, json!({})).await;
    assert_eq!(r["error"]["code"], -32000);
    let r = b
        .call(
            "Target.createBrowserContext",
            None,
            json!({"proxyServer": "http://198.51.100.1:3128"}),
        )
        .await;
    assert_eq!(r["error"]["code"], -32000);
    let r = b
        .call(
            "Browser.setDownloadBehavior",
            None,
            json!({"behavior": "allowAndName", "downloadPath": "/tmp/somewhere-else", "eventsEnabled": true}),
        )
        .await;
    assert!(r.get("error").is_none(), "{r}");

    let r = b
        .call(
            "Runtime.evaluate",
            s,
            json!({"expression": "document.body.innerHTML = '<h1>FastSteer</h1>'; document.title = 'fs-real'; 1"}),
        )
        .await;
    assert_eq!(r["result"]["result"]["value"], 1);
    let r = b.call("Page.captureScreenshot", s, json!({})).await;
    let png = r["result"]["data"].as_str().unwrap();
    assert!(png.len() > 500);

    let (s2, body) = http("GET", &format!("{}/json/list", f.http())).await;
    assert_eq!(s2, 200);
    let list: Value = serde_json::from_str(&body).unwrap();
    let page = list
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == target.as_str())
        .expect("target in /json/list");
    assert!(page.get("devtoolsFrontendUrl").is_none());
    assert!(!body.contains(&c.addr.to_string()));
    let mut p = Cdp::open(&front_ws(
        &f,
        page["webSocketDebuggerUrl"].as_str().unwrap(),
    ))
    .await;
    let r = p
        .call(
            "Runtime.evaluate",
            None,
            json!({"expression": "document.title"}),
        )
        .await;
    assert_eq!(r["result"]["result"]["value"], "fs-real");
    let r = p
        .call("Page.navigate", None, json!({"url": "file:///etc/passwd"}))
        .await;
    assert_eq!(r["error"]["code"], -32000);

    let (s3, body) = http(
        "PUT",
        &format!("{}/json/new?file%3A%2F%2F%2Fetc%2Fhostname", f.http()),
    )
    .await;
    assert_eq!(s3, 403, "{body}");
    let (s4, body) = http("PUT", &format!("{}/json/new?about:blank", f.http())).await;
    assert_eq!(s4, 200, "{body}");
    let created: Value = serde_json::from_str(&body).unwrap();
    front_ws(&f, created["webSocketDebuggerUrl"].as_str().unwrap());
    let (s5, _) = http("GET", &format!("{}/json/protocol", f.http())).await;
    assert_eq!(s5, 200);

    let (sc, ctl) = screencast::start(c.addr, LiveViewOptions::default())
        .await
        .unwrap();
    let mut sc = sc;
    let _ = b
        .call(
            "Runtime.evaluate",
            s,
            json!({"expression": "document.body.style.background = 'red'; 1"}),
        )
        .await;
    let frame = tokio::time::timeout(Duration::from_secs(15), sc.frames.recv())
        .await
        .expect("no screencast frame within 15 s")
        .expect("screencast ended");
    assert_eq!(&frame.jpeg[..2], &[0xff, 0xd8], "not a JPEG");
    assert!(frame.width > 0 && frame.height > 0);
    let targets = sc.targets.borrow().clone();
    assert!(
        targets.iter().any(|t| t.id.as_str() == target),
        "{targets:?}"
    );
    ctl.stop().await;

    let (_, body) = http("GET", &format!("{}/json/list", f.http())).await;
    assert!(
        !body.contains("file://"),
        "a file URL reached the browser: {body}"
    );

    b.ws
        .send(Message::text(
            r#"{"id":99,"method":"Page.navigate","sessionId":"x","params":{"url":"about:blank","url":"file:///etc/passwd"}}"#,
        ))
        .await
        .unwrap();
    loop {
        match b.ws.next().await {
            Some(Ok(Message::Close(Some(cf)))) => {
                assert_eq!(u16::from(cf.code), 1008);
                break;
            }
            Some(Ok(_)) => {}
            other => panic!("{other:?}"),
        }
    }
}

const CONNECT_OVER_CDP_JS: &str = r#"
const [pwPath, endpoint] = process.argv.slice(-2);
const pw = require(pwPath);
(async () => {
  try {
    const browser = await pw.chromium.connectOverCDP(endpoint, { timeout: 30000 });
    const ctx = browser.contexts()[0];
    const page = await ctx.newPage();
    await page.setContent('<h1>FastSteer</h1>');
    const text = await page.textContent('h1');
    const shot = await page.screenshot();
    let blocked = '';
    try { await page.goto('file:///etc/passwd'); } catch (e) { blocked = String(e.message || e); }
    const ctx2 = await browser.newContext();
    const p2 = await ctx2.newPage();
    await p2.setContent('<p id="x">second</p>');
    const second = await p2.textContent('#x');
    await ctx2.close();
    console.log(JSON.stringify({ ok: true, text, second, shot: shot.length, blocked, version: browser.version() }));
    await browser.close();
  } catch (e) {
    console.log(JSON.stringify({ ok: false, error: String((e && e.message) || e) }));
  }
  process.exit(0);
})();
"#;

fn playwright_core(dir: &Path) -> Option<PathBuf> {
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
async fn playwright_connect_over_cdp() {
    let (Ok(bin), Some(dir)) = (
        std::env::var("FASTSTEER_TEST_CHROME"),
        std::env::var_os("FASTSTEER_TEST_PLAYWRIGHT_DIR"),
    ) else {
        eprintln!(
            "skipped: set FASTSTEER_TEST_CHROME and FASTSTEER_TEST_PLAYWRIGHT_DIR to run Playwright connectOverCDP through the proxy"
        );
        return;
    };
    let core = playwright_core(Path::new(&dir)).expect("no playwright-core found");
    let node = std::env::var("FASTSTEER_TEST_NODE").unwrap_or_else(|_| "node".into());
    for (i, http_endpoint) in [true, false].into_iter().enumerate() {
        let c = chrome(&bin, &format!("pw{i}")).await;
        let f = cdp_front(c.addr, CdpPolicy::default(), limits(), Stop::default()).await;
        let endpoint = if http_endpoint {
            f.http()
        } else {
            f.ws("/devtools/browser")
        };
        let out = Command::new(&node)
            .arg("-e")
            .arg(CONNECT_OVER_CDP_JS)
            .arg(core.display().to_string())
            .arg(&endpoint)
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
        assert_eq!(v["ok"], true, "{endpoint}: {v}");
        assert_eq!(v["text"], "FastSteer");
        assert_eq!(v["second"], "second");
        assert!(v["shot"].as_u64().unwrap() > 500);
        assert!(
            v["blocked"]
                .as_str()
                .unwrap()
                .contains("FastSteer policy: file URLs cannot be opened"),
            "{v}"
        );
        eprintln!("connectOverCDP via {endpoint}: {v}");
    }
}
