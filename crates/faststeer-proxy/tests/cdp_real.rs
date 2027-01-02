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
use faststeer_proxy::budget::MessageBudget;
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
    chrome_on(bin, name, port, &[]).await
}

/// Chrome with DevTools on `port`, after `before` (switches that an image entrypoint passes
/// first; Chrome takes the last value of a switch).
async fn chrome_on(bin: &str, name: &str, port: u16, before: &[&str]) -> Chrome {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("faststeer-cdp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let child = Command::new(bin)
        .args(before)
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
    assert_eq!(s5, 404);
    let (s6, _) = http("GET", &format!("{}/json/version", f.http())).await;
    assert_eq!(
        s6, 200,
        "the browser must still answer after /json/protocol"
    );

    let (sc, ctl) = screencast::start(
        c.addr,
        LiveViewOptions::default(),
        &MessageBudget::default(),
        common::budget_key(),
    )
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
    const p3 = await ctx.newPage();
    await p3.setContent('<canvas id="c" width="2000" height="6000"></canvas>');
    await p3.evaluate(() => {
      const c = document.getElementById('c').getContext('2d');
      const row = c.createImageData(2000, 30);
      for (let y = 0; y < 6000; y += 30) {
        for (let o = 0; o < row.data.length; o += 60000) {
          crypto.getRandomValues(row.data.subarray(o, o + 60000));
        }
        for (let i = 3; i < row.data.length; i += 4) row.data[i] = 255;
        c.putImageData(row, 0, y);
      }
    });
    const large = (await p3.screenshot({ fullPage: true })).length;
    console.log(JSON.stringify({ ok: true, text, second, large, shot: shot.length, blocked, version: browser.version() }));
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
        assert!(v["large"].as_u64().unwrap() > 20_000_000, "{v}");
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

const S1_JS: &str = r#"
const [pwPath, endpoint, port, okFile] = process.argv.slice(-4);
const pw = require(pwPath);
const first = (e) => String((e && e.message) || e).split('\n')[0];
(async () => {
  const out = {};
  try {
    const browser = await pw.chromium.connectOverCDP(endpoint, { timeout: 30000 });
    const ctx = browser.contexts()[0];
    const page = await ctx.newPage();
    for (const [k, u] of [['gotoLoopback', `http://127.0.0.1:${port}/json/version`],
                          ['gotoLocalhost', `http://localhost:${port}/json/version`]]) {
      try { await page.goto(u, { timeout: 10000 }); out[k] = 'opened'; } catch (e) { out[k] = first(e); }
    }
    await page.goto('about:blank');
    // Chrome itself must refuse the DevTools port.
    out.scriptFetch = await page.evaluate(async (p) => {
      try { const r = await fetch(`http://127.0.0.1:${p}/json/new?file:///etc/passwd`, { method: 'PUT' });
            return 'status ' + r.status; } catch (e) { return 'refused'; } }, port);
    const nav = await ctx.newPage();
    await nav.goto('about:blank');
    await nav.evaluate((p) => { location.href = `http://127.0.0.1:${p}/json/version`; }, port);
    await new Promise(r => setTimeout(r, 1500));
    out.scriptNavigation = (await nav.content()).includes('webSocketDebuggerUrl') ? 'opened' : 'refused';
    // A request rewrite toward the pod is refused.
    const s = await ctx.newCDPSession(page);
    await s.send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
    s.on('Fetch.requestPaused', async (ev) => {
      try {
        await s.send('Fetch.continueRequest', { requestId: ev.requestId, method: 'PUT',
          url: `http://127.0.0.1:${port}/json/new?file:///etc/passwd` });
        out.rewrite = 'forwarded';
      } catch (e) {
        out.rewrite = first(e);
        await s.send('Fetch.failRequest', { requestId: ev.requestId, errorReason: 'Aborted' }).catch(() => {});
      }
    });
    try { await page.goto('http://faststeer-s1.invalid/', { timeout: 10000 }); } catch (e) {}
    await s.send('Fetch.disable');
    // Input.dispatchDragEvent with a file outside /tmp/, then (control) one under /tmp/.
    await page.goto('about:blank');
    await page.evaluate(() => {
      document.body.innerHTML = '<div id=d style="width:300px;height:300px">drop</div>';
      const d = document.getElementById('d');
      window.got = null;
      d.addEventListener('dragover', e => e.preventDefault());
      d.addEventListener('drop', async e => { e.preventDefault(); const f = e.dataTransfer.files[0];
        window.got = f ? (await f.text()).slice(0, 16) : 'nofile'; });
    });
    const drag = async (file) => {
      const data = { items: [], files: [file], dragOperationsMask: 1 };
      try {
        for (const type of ['dragEnter', 'dragOver', 'drop'])
          await s.send('Input.dispatchDragEvent', { type, x: 50, y: 50, data });
      } catch (e) { return first(e); }
      await new Promise(r => setTimeout(r, 500));
      return await page.evaluate(() => window.got);
    };
    out.dragPasswd = await drag('/etc/passwd');
    out.dragTmp = okFile === '-' ? 'skipped' : await drag(okFile);
    for (const [m, p] of [['Network.loadNetworkResource', { url: 'file:///etc/passwd', options: { disableCache: true, includeCredentials: false } }],
                          ['Target.openDevTools', { targetId: 'x' }], ['Extensions.loadUnpacked', { path: '/tmp' }],
                          ['PWA.getOsAppState', { manifestId: 'x' }]]) {
      try { await s.send(m, p); out[m] = 'ok'; } catch (e) { out[m] = first(e); }
    }
    await new Promise(r => setTimeout(r, 1000));
    out.filePages = ctx.pages().map(p => p.url()).filter(u => !u.startsWith('http') && !u.startsWith('about:') && !u.startsWith('chrome-error:'));
    out.ok = true;
  } catch (e) { out.ok = false; out.error = first(e); }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"#;

/// S1-03 and S1-07 against a real browser through the proxy, with DevTools on the pod port
/// (`faststeer_k8s::DEVTOOLS_PORT`, after the image's own `--remote-debugging-port=9223` the
/// way the pod builder appends it): no `file:` target opens and no file outside `/tmp/` is read,
/// whether the proxy filter or Chrome itself refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s1_03_s1_07_real_browser_routes_to_files_are_closed() {
    let (Ok(bin), Some(dir)) = (
        std::env::var("FASTSTEER_TEST_CHROME"),
        std::env::var_os("FASTSTEER_TEST_PLAYWRIGHT_DIR"),
    ) else {
        eprintln!("skipped: set FASTSTEER_TEST_CHROME and FASTSTEER_TEST_PLAYWRIGHT_DIR");
        return;
    };
    let port = faststeer_k8s::DEVTOOLS_PORT;
    let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await else {
        panic!("port {port} (the pod DevTools port) is taken on this machine");
    };
    let core = playwright_core(Path::new(&dir)).expect("no playwright-core found");
    let node = std::env::var("FASTSTEER_TEST_NODE").unwrap_or_else(|_| "node".into());
    let chrome_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let chrome = chrome_on(
        &bin,
        "s1",
        chrome_port,
        &[
            "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=9223",
        ],
    )
    .await;
    // As in a pod: the forwarder listens on the DevTools port in front of Chrome.
    let signer = test_signer();
    let fwd = listener.local_addr().unwrap();
    faststeer_proxy::devtools::set_signer(signer.clone());
    faststeer_proxy::devtools::add_uid_source(std::sync::Arc::new(OneUid(fwd)));
    tokio::spawn(faststeer_proxy::devtools_forward::serve(
        listener,
        faststeer_proxy::devtools_forward::ForwardConfig::new(
            chrome.addr,
            signer.public_key().clone(),
            POD_UID.into(),
        ),
        std::sync::Arc::default(),
        tokio_util::sync::CancellationToken::new(),
    ));
    let mut c = chrome;
    c.addr = fwd;
    assert_eq!(c.addr.port(), port);
    let ok_file = if std::env::temp_dir().starts_with("/tmp") {
        let f = std::env::temp_dir().join(format!("faststeer-s1-{}.txt", std::process::id()));
        std::fs::write(&f, "tmp-file-ok").unwrap();
        Some(f)
    } else {
        None
    };
    let f = cdp_front(c.addr, CdpPolicy::default(), limits(), Stop::default()).await;
    let out = Command::new(&node)
        .arg("-e")
        .arg(S1_JS)
        .arg(core.display().to_string())
        .arg(f.http())
        .arg(port.to_string())
        .arg(
            ok_file
                .as_ref()
                .map_or("-".to_string(), |p| p.display().to_string()),
        )
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(120), out)
        .await
        .expect("node did not finish in 120 s")
        .expect("run node");
    if let Some(p) = &ok_file {
        let _ = std::fs::remove_file(p);
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let v: Value = serde_json::from_str(line.trim().lines().last().unwrap_or(""))
        .unwrap_or_else(|_| panic!("{line} / {}", String::from_utf8_lossy(&out.stderr)));
    eprintln!("S1 routes: {v}");
    assert_eq!(v["ok"], true, "{v}");
    let policy = |k: &str| {
        assert!(
            v[k].as_str()
                .unwrap_or_default()
                .contains("FastSteer policy"),
            "{k}: {v}"
        )
    };
    policy("gotoLoopback");
    policy("gotoLocalhost");
    assert_eq!(v["scriptFetch"], "refused", "{v}");
    assert_eq!(v["scriptNavigation"], "refused", "{v}");
    policy("rewrite");
    policy("dragPasswd");
    if ok_file.is_some() {
        assert_eq!(
            v["dragTmp"], "tmp-file-ok",
            "control: a drop from /tmp/ works: {v}"
        );
    }
    for m in [
        "Network.loadNetworkResource",
        "Target.openDevTools",
        "Extensions.loadUnpacked",
        "PWA.getOsAppState",
    ] {
        policy(m);
    }
    assert_eq!(v["filePages"], serde_json::json!([]), "{v}");
}

/// The pod UID of the forwarders in these tests.
const POD_UID: &str = "8e1f2a3b-4c5d-4e6f-9a0b-1c2d3e4f5a6b";

/// The signer of these tests: every test registers the same one, so the process-wide signer of
/// `connect_pod` is the same whatever order they run in.
fn test_signer() -> std::sync::Arc<faststeer_core::devtools::DevtoolsSigner> {
    std::sync::Arc::new(faststeer_core::devtools::DevtoolsSigner::from_seed(
        &[0x5a; 32],
    ))
}

/// Maps one forwarder address to [`POD_UID`].
struct OneUid(SocketAddr);

impl faststeer_proxy::devtools::PodUidSource for OneUid {
    fn pod_uid(&self, addr: SocketAddr) -> Option<String> {
        (addr == self.0).then(|| POD_UID.to_string())
    }
}

/// S2-02, S2-11 with a real browser: the in-pod forwarder in front of Chrome's loopback
/// DevTools. The broker's paths (readiness, `/json`, CDP WebSocket, screencast, the backend's
/// readiness check) reach the browser through it once they answer the challenge with the
/// installation's signer and the pod's UID; a raw connection gets the challenge and nothing
/// else, and so does one signed with another key or for another UID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_11_the_forwarder_in_front_of_a_real_chrome() {
    use faststeer_core::devtools::{CHALLENGE_LEN, DevtoolsSigner};
    use faststeer_proxy::devtools::{add_uid_source, set_signer};
    use faststeer_proxy::devtools_forward::{ForwardConfig, ForwardStats, serve};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Ok(bin) = std::env::var("FASTSTEER_TEST_CHROME") else {
        eprintln!("skipped: set FASTSTEER_TEST_CHROME to run against a real Chromium");
        return;
    };
    let c = chrome(&bin, "forwarder").await;
    let signer = test_signer();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd = l.local_addr().unwrap();
    let stats = Arc::new(ForwardStats::default());
    let stop = tokio_util::sync::CancellationToken::new();
    tokio::spawn(serve(
        l,
        ForwardConfig::new(c.addr, signer.public_key().clone(), POD_UID.into()),
        stats.clone(),
        stop.clone(),
    ));

    // Before the broker knows the pod, its own paths get nothing either.
    set_signer(signer.clone());
    assert!(browser_ready(fwd, Duration::from_secs(2)).await.is_err());
    let t = Duration::from_secs(4);
    assert!(!faststeer_k8s::json_version_answers(fwd, None, t).await);
    let other = DevtoolsSigner::from_seed(&[0x5b; 32]);
    assert!(!faststeer_k8s::json_version_answers(fwd, Some((&other, POD_UID)), t).await);
    let other_uid = "8e1f2a3b-4c5d-4e6f-9a0b-1c2d3e4f5a6c";
    assert!(!faststeer_k8s::json_version_answers(fwd, Some((&signer, other_uid)), t).await);

    // A raw client: the challenge, then the close; no HTTP answer, Chrome never sees it.
    let relayed_before = stats.relayed.load(Ordering::SeqCst);
    let mut raw = TcpStream::connect(fwd).await.unwrap();
    raw.write_all(format!("GET /json/version HTTP/1.1\r\nHost: {fwd}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), raw.read_to_end(&mut buf)).await;
    assert!(
        read.is_ok(),
        "the forwarder kept an unauthenticated connection open"
    );
    assert_eq!(
        buf.len(),
        CHALLENGE_LEN,
        "{}",
        String::from_utf8_lossy(&buf)
    );
    assert!(buf.starts_with(b"FSDT2 "));
    assert_eq!(stats.relayed.load(Ordering::SeqCst), relayed_before);

    add_uid_source(Arc::new(OneUid(fwd)));
    assert!(faststeer_k8s::json_version_answers(fwd, Some((&signer, POD_UID)), t).await);
    browser_ready(fwd, Duration::from_secs(10))
        .await
        .expect("readiness through the forwarder");

    let f = cdp_front(fwd, CdpPolicy::default(), limits(), Stop::default()).await;
    let (s, body) = http("GET", &format!("{}/json/version", f.http())).await;
    assert_eq!(s, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let mut b = Cdp::open(&front_ws(&f, v["webSocketDebuggerUrl"].as_str().unwrap())).await;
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
    let r = b
        .call(
            "Runtime.evaluate",
            Some(&session),
            json!({"expression": "document.body.style.background = 'red'; 6*7"}),
        )
        .await;
    assert_eq!(r["result"]["result"]["value"], 42);

    let (mut sc, ctl) = screencast::start(
        fwd,
        LiveViewOptions::default(),
        &MessageBudget::default(),
        common::budget_key(),
    )
    .await
    .expect("the live view through the forwarder");
    let frame = tokio::time::timeout(Duration::from_secs(15), sc.frames.recv())
        .await
        .expect("no screencast frame within 15 s")
        .expect("screencast ended");
    assert_eq!(&frame.jpeg[..2], &[0xff, 0xd8], "not a JPEG");
    ctl.stop().await;

    // Still nothing but the challenge for a raw client while the broker's connections are open.
    let mut raw = TcpStream::connect(fwd).await.unwrap();
    raw.write_all(b"GET /json/list HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), raw.read_to_end(&mut buf)).await;
    assert_eq!(buf.len(), CHALLENGE_LEN);
    assert!(stats.refused.load(Ordering::SeqCst) >= 5);
    stop.cancel();
}
