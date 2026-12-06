//! Gated by `FASTSTEER_TEST_CHROME` (a Chromium headless shell binary): the broker's readiness
//! check answers against a real DevTools listener, which keeps the connection open after
//! answering `/json/version`.

use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Kill(std::process::Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn json_version_answers_a_real_chrome() {
    let Ok(bin) = std::env::var("FASTSTEER_TEST_CHROME") else {
        eprintln!("skipped: set FASTSTEER_TEST_CHROME to run against a real Chromium");
        return;
    };
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dir = std::env::temp_dir().join(format!("faststeer-k8s-cdp-real-{port}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let _chrome = Kill(
        Command::new(bin)
            .args([
                "--headless",
                "--no-sandbox",
                "--no-first-run",
                "--disable-gpu",
                &format!("--remote-debugging-port={port}"),
                &format!("--user-data-dir={}", dir.join("profile").display()),
                "about:blank",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start FASTSTEER_TEST_CHROME"),
    );
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut answered = false;
    while Instant::now() < deadline {
        let started = Instant::now();
        if faststeer_k8s::json_version_answers(addr, None, Duration::from_secs(2)).await {
            answered = true;
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "the answer took {:?}: the check waited for the connection to close",
                started.elapsed()
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(answered, "the real Chrome never answered /json/version");
}
