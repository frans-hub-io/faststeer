#![allow(missing_docs)]
//! Gated by `FASTSTEER_TEST_PLAYWRIGHT_DIR`: either a directory with
//! `node_modules/playwright-core`, or a directory of version directories each with one
//! (`<dir>/1.65.1/node_modules/playwright-core`, `<dir>/1.64.1/...`). The newest version runs
//! `run-server` behind the proxy; every version connects as a client. The server's minor must get
//! a working browser (connect, `setContent`, screenshot); other minors must get Playwright's own
//! 428 text. `FASTSTEER_TEST_NODE` overrides the `node` binary. The run-server inherits the
//! environment (`PLAYWRIGHT_BROWSERS_PATH`, `LD_LIBRARY_PATH`); its stdin stays open because
//! run-server exits when stdin closes.

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use common::{Ev, front};
use faststeer_proxy::playwright::{PlaywrightTarget, UpgradeOutcome};
use faststeer_proxy::{CloseCause, ProxyLimits, Stop};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

const CLIENT_JS: &str = r#"
const [pwPath, endpoint] = process.argv.slice(-2);
const pw = require(pwPath);
(async () => {
  try {
    const browser = await pw.chromium.connect(endpoint, { timeout: 60000 });
    const page = await browser.newPage();
    await page.setContent('<h1>FastSteer</h1>');
    const text = await page.textContent('h1');
    const shot = await page.screenshot();
    console.log(JSON.stringify({ ok: true, text, shot: shot.length, browser: browser.version() }));
    await browser.close();
  } catch (e) {
    console.log(JSON.stringify({ ok: false, error: String((e && e.message) || e) }));
  }
  process.exit(0);
})();
"#;

fn versions(dir: &Path) -> Vec<(Vec<u32>, PathBuf)> {
    let read = |p: &Path| -> Option<(Vec<u32>, PathBuf)> {
        let core = p.join("node_modules/playwright-core");
        let pkg = std::fs::read_to_string(core.join("package.json")).ok()?;
        let v = pkg
            .split("\"version\"")
            .nth(1)?
            .split('"')
            .nth(1)?
            .to_string();
        let parsed = v.split('.').map(|x| x.parse().unwrap_or(0)).collect();
        Some((parsed, core))
    };
    if let Some(v) = read(dir) {
        return vec![v];
    }
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("FASTSTEER_TEST_PLAYWRIGHT_DIR {}: {e}", dir.display()))
        .filter_map(|e| read(&e.ok()?.path()))
        .collect();
    out.sort();
    out
}

fn show(v: &[u32]) -> String {
    v.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_run_server_through_the_proxy() {
    let Some(dir) = std::env::var_os("FASTSTEER_TEST_PLAYWRIGHT_DIR") else {
        eprintln!(
            "skipped: set FASTSTEER_TEST_PLAYWRIGHT_DIR to run against a real Playwright run-server"
        );
        return;
    };
    let node = std::env::var("FASTSTEER_TEST_NODE").unwrap_or_else(|_| "node".into());
    let all = versions(Path::new(&dir));
    let (server_v, server_core) = all.last().expect("no playwright-core found").clone();
    eprintln!(
        "run-server {} ; clients {:?}",
        show(&server_v),
        all.iter().map(|(v, _)| show(v)).collect::<Vec<_>>()
    );

    let mut server = Command::new(&node)
        .arg(server_core.join("cli.js"))
        .args(["run-server", "--port", "0", "--host", "127.0.0.1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("start run-server");
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let ws_url = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(l) = lines.next_line().await.unwrap() {
            if let Some(u) = l.trim().strip_prefix("Listening on ") {
                return u.to_string();
            }
        }
        panic!("run-server exited before listening");
    })
    .await
    .expect("run-server did not start within 30 s");
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    let port: u16 = ws_url
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no port in {ws_url}"));

    let target = PlaywrightTarget {
        browser: Some("chromium".into()),
        launch_options: Some(r#"{"headless":true}"#.into()),
        ..PlaywrightTarget::new(([127, 0, 0, 1], port).into())
    };
    let limits = ProxyLimits {
        handshake_timeout: Duration::from_secs(30),
        ..ProxyLimits::default()
    };
    let mut f = front(target, limits, Stop::default()).await;
    let endpoint = format!("ws://{}/playwright", f.addr);

    for (v, core) in &all {
        let out = tokio::time::timeout(
            Duration::from_secs(120),
            Command::new(&node)
                .args(["-e", CLIENT_JS])
                .arg(core)
                .arg(&endpoint)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("client did not finish within 120 s")
        .expect("run node client");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        eprintln!("client {}: {}", show(v), stdout.trim());
        let same_minor = v[..2] == server_v[..2];
        if same_minor {
            assert_eq!(f.next_event().await, Ev::Open);
            match f.next_event().await {
                Ev::Close(stats, cause) => {
                    assert!(
                        matches!(cause, CloseCause::ClientClosed | CloseCause::UpstreamClosed),
                        "{cause:?}"
                    );
                    assert!(stats.bytes_to_client > 0 && stats.bytes_to_browser > 0);
                    eprintln!("client {}: closed {cause:?} {stats:?}", show(v));
                }
                e => panic!("unexpected {e:?}"),
            }
            if stdout.contains("Executable doesn't exist") {
                eprintln!(
                    "client {}: browser binary missing in the run-server environment; only the handshake and pass-through to run-server were verified",
                    show(v)
                );
            } else {
                assert!(stdout.contains(r#""ok":true"#), "{stdout}");
                assert!(stdout.contains(r#""text":"FastSteer""#), "{stdout}");
            }
        } else {
            assert!(stdout.contains(r#""ok":false"#), "{stdout}");
            assert!(stdout.contains("428 Precondition Required"), "{stdout}");
            assert!(stdout.contains("Playwright version mismatch"), "{stdout}");
            let server_minor = format!("server version: v{}", show(&server_v[..2]));
            let client_minor = format!("client version: v{}", show(&v[..2]));
            assert!(stdout.contains(&server_minor), "{stdout}");
            assert!(stdout.contains(&client_minor), "{stdout}");
            assert_eq!(f.next_event().await, Ev::Rejected(428));
        }
    }
    let outcomes = f.outcomes();
    assert_eq!(outcomes.len(), all.len());
    assert!(outcomes.contains(&UpgradeOutcome::Upgraded));
    let _ = server.kill().await;
}
