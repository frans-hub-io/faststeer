//! S1 security review: CDP filter bypasses through the broker's real listener and CDP proxy
//! against a real headless shell. Gated like `real_cdp` (FASTSTEER_TEST_CHROME,
//! FASTSTEER_TEST_PLAYWRIGHT_DIR). Asserts the secure behaviour; fails on 3d0b284.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use faststeer_core::testing::FakeKnobs;
use faststeer_server::cdp_proxy::Cdp;
use faststeer_server::proxy::ProxyLimits;
use franshub_http::ServeOptions;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::common::*;
use crate::real_cdp::{ToLocal, chrome, playwright_core};

const BYPASS_JS: &str = r#"
const [pwPath, endpoint, devtoolsPort] = process.argv.slice(-3);
const pw = require(pwPath);
const blocked = (e) => String(e.message).includes('FastSteer policy') ? 'blocked' : String(e.message);
(async () => {
  const out = {};
  try {
    const browser = await pw.chromium.connectOverCDP(endpoint, { timeout: 30000 });
    const ctx = browser.contexts()[0];
    const page = await ctx.newPage();
    try { await page.goto('file:///etc/passwd'); out.direct = 'opened'; }
    catch (e) { out.direct = blocked(e); }
    // S1-03: the browser's own DevTools HTTP endpoint on loopback; a same-origin page there can
    // PUT /json/new with any URL. The URL policy refuses loopback, localhost and link-local.
    out.loopback = {};
    for (const host of ['127.0.0.1', 'localhost', '[::1]', '0.0.0.0', '127.1']) {
      try {
        await page.goto(`http://${host}:${devtoolsPort}/json/version`);
        out.loopback[host] = 'opened';
        out.newStatus = await page.evaluate(async () =>
          (await fetch('/json/new?file:///etc/passwd', { method: 'PUT' })).status);
      } catch (e) { out.loopback[host] = blocked(e); }
    }
    await new Promise(r => setTimeout(r, 1000));
    const fp = ctx.pages().find(p => p.url().startsWith('file:'));
    out.viaJsonNew = fp ? (await fp.textContent('body')).slice(0, 16) : null;
    out.ok = true;
  } catch (e) { out.ok = false; out.error = String((e && e.message) || e); }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"#;

const DRAG_JS: &str = r#"
const [pwPath, endpoint] = process.argv.slice(-2);
const pw = require(pwPath);
(async () => {
  const out = {};
  try {
    const browser = await pw.chromium.connectOverCDP(endpoint, { timeout: 30000 });
    const ctx = browser.contexts()[0];
    const p3 = await ctx.newPage();
    await p3.setContent('<div id=d style="width:300px;height:300px">drop</div>');
    await p3.evaluate(() => {
      const d = document.getElementById('d');
      d.addEventListener('dragover', e => e.preventDefault());
      d.addEventListener('drop', async e => { e.preventDefault(); const f = e.dataTransfer.files[0];
        window.got = f ? (await f.text()).slice(0, 16) : 'nofile'; });
    });
    const s3 = await ctx.newCDPSession(p3);
    const data = { items: [], files: ['/etc/passwd'], dragOperationsMask: 1 };
    out.sent = [];
    for (const type of ['dragEnter', 'dragOver', 'drop']) {
      try { await s3.send('Input.dispatchDragEvent', { type, x: 50, y: 50, data }); out.sent.push('ok'); }
      catch (e) { out.sent.push(String(e.message).includes('FastSteer policy') ? 'blocked' : String(e.message)); }
    }
    await new Promise(r => setTimeout(r, 500));
    out.viaDrag = await p3.evaluate(() => window.got || null);
    out.ok = true;
  } catch (e) { out.ok = false; out.error = String((e && e.message) || e); }
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"#;

struct Setup {
    core: std::path::PathBuf,
    chrome: crate::real_cdp::Chrome,
    app: TestApp,
    stop: CancellationToken,
}

async fn setup(name: &str) -> Option<Setup> {
    let (Ok(bin), Some(dir)) = (
        std::env::var("FASTSTEER_TEST_CHROME"),
        std::env::var_os("FASTSTEER_TEST_PLAYWRIGHT_DIR"),
    ) else {
        eprintln!("skipped: set FASTSTEER_TEST_CHROME and FASTSTEER_TEST_PLAYWRIGHT_DIR");
        return None;
    };
    let core = playwright_core(Path::new(&dir)).expect("no playwright-core found");
    let c = chrome(&bin, name).await;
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
    Some(Setup {
        core,
        chrome: c,
        app,
        stop,
    })
}

async fn run_node(script: &str, args: &[String]) -> Value {
    let out = Command::new("node")
        .arg("-e")
        .arg(script)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(90), out)
        .await
        .unwrap()
        .unwrap();
    let line = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(line.trim().lines().last().unwrap_or(""))
        .unwrap_or_else(|_| panic!("{line} / {}", String::from_utf8_lossy(&out.stderr)))
}

/// S1-03: through the broker's real listener and CDP proxy against a real headless shell, the
/// browser's own DevTools HTTP endpoint on loopback cannot be opened, so `/json/new` cannot be
/// reached from a same-origin page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s1_03_real_loopback_devtools_endpoint_is_unreachable() {
    let Some(st) = setup("s1-loopback").await else {
        return;
    };
    let (_id, _token, created) = create_cdp(&st.app, CI_TOKEN, json!({"team": "web"})).await;
    let endpoint = created["urls"]["cdpHttp"].as_str().unwrap().to_string();
    let v = run_node(
        BYPASS_JS,
        &[
            st.core.display().to_string(),
            endpoint,
            st.chrome.addr.port().to_string(),
        ],
    )
    .await;
    eprintln!("S1-03 result: {v}");
    st.stop.cancel();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["direct"], "blocked", "{v}");
    for (host, r) in v["loopback"].as_object().unwrap() {
        assert_eq!(r, "blocked", "{host}: {v}");
    }
    assert!(v["newStatus"].is_null(), "{v}");
    assert!(
        v["viaJsonNew"].is_null(),
        "file:///etc/passwd opened through the browser's loopback /json/new: {v}"
    );
}

/// S1-07: `Input.dispatchDragEvent` with `data.files` outside `/tmp/` is refused by the CDP
/// filter, so it never hands a page an arbitrary file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s1_07_real_drag_event_cannot_read_files() {
    let Some(st) = setup("s1-drag").await else {
        return;
    };
    let (_id, _token, created) = create_cdp(&st.app, CI_TOKEN, json!({"team": "web"})).await;
    let endpoint = created["urls"]["cdpHttp"].as_str().unwrap().to_string();
    let v = run_node(DRAG_JS, &[st.core.display().to_string(), endpoint]).await;
    eprintln!("S1-07 result: {v}");
    st.stop.cancel();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["sent"], json!(["blocked", "blocked", "blocked"]), "{v}");
    assert!(
        v["viaDrag"].is_null() || v["viaDrag"] == "nofile",
        "/etc/passwd read through Input.dispatchDragEvent: {v}"
    );
}
