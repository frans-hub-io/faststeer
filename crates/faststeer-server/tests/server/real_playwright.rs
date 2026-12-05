//! Gated by `FASTSTEER_TEST_PLAYWRIGHT_DIR` (a directory of `<version>/node_modules/playwright-core`
//! installs, as for the proxy crate's test): the newest version runs `run-server` locally, the
//! broker routes `/playwright` to it through the real proxy (the in-memory backend's pod address
//! is replaced by the local server), and every version connects with a static token. The server's
//! minor gets a working browser; other minors get FastSteer's 428 text. The run-server inherits
//! `PLAYWRIGHT_BROWSERS_PATH` and `LD_LIBRARY_PATH`; `FASTSTEER_TEST_NODE` overrides `node`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use faststeer_core::backend::SessionBackend;
use faststeer_core::model::{EndReason, SessionFilter};
use faststeer_core::testing::FakeKnobs;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

use crate::common::*;
use crate::socket::{redirect, serve};

const CLIENT_JS: &str = r#"
const [pwPath, endpoint, token] = process.argv.slice(-3);
const pw = require(pwPath);
(async () => {
  try {
    const browser = await pw.chromium.connect(endpoint, { timeout: 60000, headers: { Authorization: 'Bearer ' + token } });
    const page = await browser.newPage();
    await page.setContent('<h1>FastSteer</h1>');
    const text = await page.textContent('h1');
    const shot = await page.screenshot();
    console.log(JSON.stringify({ ok: true, text, shot: shot.length }));
    await browser.close();
  } catch (e) {
    console.log(JSON.stringify({ ok: false, error: String((e && e.message) || e) }));
  }
  process.exit(0);
})();
"#;

fn versions(dir: &Path) -> Vec<(Vec<u32>, PathBuf)> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("FASTSTEER_TEST_PLAYWRIGHT_DIR {}: {e}", dir.display()))
        .filter_map(|e| {
            let core = e.ok()?.path().join("node_modules/playwright-core");
            let pkg = std::fs::read_to_string(core.join("package.json")).ok()?;
            let v = pkg
                .split("\"version\"")
                .nth(1)?
                .split('"')
                .nth(1)?
                .to_string();
            Some((v.split('.').map(|x| x.parse().unwrap_or(0)).collect(), core))
        })
        .collect();
    out.sort();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_playwright_clients_through_the_broker() {
    let Some(dir) = std::env::var_os("FASTSTEER_TEST_PLAYWRIGHT_DIR") else {
        eprintln!(
            "skipped: set FASTSTEER_TEST_PLAYWRIGHT_DIR to run real Playwright clients through the broker"
        );
        return;
    };
    let node = std::env::var("FASTSTEER_TEST_NODE").unwrap_or_else(|_| "node".into());
    let all = versions(Path::new(&dir));
    let (server_v, server_core) = all.last().expect("no playwright-core found").clone();
    assert_eq!(server_v[..2], [1, 65], "the test config supports 1.65 only");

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
    let url = tokio::time::timeout(Duration::from_secs(30), async {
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
    let port: u16 = url
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    let app = TestApp::new(
        FakeKnobs::default(),
        redirect(([127, 0, 0, 1], port).into()),
    );
    let (addr, stop) = serve(&app).await;
    let endpoint = format!("ws://{addr}/playwright");

    for (v, core) in &all {
        let out = tokio::time::timeout(
            Duration::from_secs(120),
            Command::new(&node)
                .args(["-e", CLIENT_JS])
                .arg(core)
                .arg(&endpoint)
                .arg(CI_TOKEN)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("client did not finish within 120 s")
        .expect("run node client");
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let shown = v.iter().map(u32::to_string).collect::<Vec<_>>().join(".");
        eprintln!("client {shown}: {}", stdout.trim());
        if v[..2] == server_v[..2] {
            assert!(stdout.contains(r#""ok":true"#), "{stdout}");
            assert!(stdout.contains(r#""text":"FastSteer""#), "{stdout}");
        } else {
            assert!(stdout.contains(r#""ok":false"#), "{stdout}");
            assert!(stdout.contains("428"), "{stdout}");
            assert!(
                stdout.contains(&format!(
                    "FastSteer: Playwright client {shown} is not supported."
                )),
                "{stdout}"
            );
            assert!(
                stdout.contains("Supported Playwright versions: 1.65."),
                "{stdout}"
            );
        }
    }
    eventually("the session end", || {
        app.backend.list(&SessionFilter::default()).is_empty()
    })
    .await;
    app.state.hooks.idle().await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].end_reason, Some(EndReason::ClientClosed));
    assert_eq!(app.backend.created_count(), 1);
    let actions = app.actions();
    assert_eq!(
        actions,
        [
            "session.create",
            "session.start",
            "session.attach",
            "session.detach",
            "session.end"
        ]
    );
    stop.cancel();
    let _ = server.kill().await;
}
