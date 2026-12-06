//! FS-N8 and S2-01 through the real start path: `RUST_LOG=trace`, the `serve` log filter
//! ([`cli::pin_log_filter`], which re-executes the process) and the platform's global subscriber
//! ([`cli::telemetry_config`] into `franshub_observe::init`). The subscriber is global and writes
//! to standard output, so each case runs this test binary again as a child process and greps
//! what the child printed.

#[allow(dead_code)]
#[path = "server/common.rs"]
mod common;

use std::process::Command;

use axum::body::Body;
use axum::http::{StatusCode, header};
use faststeer_server::cli;
use serde_json::{Value, json};

use crate::common::*;

const CHILD: &str = "FASTSTEER_TEST_TRACE_CHILD";
const DONE: &str = "trace-child-done";

fn run_child(mode: &str, rust_log: &str) -> String {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "child_creates_sessions_and_rotates_a_token",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            "--include-ignored",
        ])
        .env(CHILD, mode)
        .env("RUST_LOG", rust_log)
        .env("OTEL_SDK_DISABLED", "true")
        .env_remove(cli::LOG_FILTER_PINNED_ENV)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "child failed:\n{text}");
    assert!(text.contains(DONE), "the child test did not run:\n{text}");
    text
}

/// The token of an MCP `create_session` answer (JSON or one SSE `data:` line).
fn mcp_token(body: &str) -> String {
    let json_text = body
        .lines()
        .find_map(|l| l.strip_prefix("data:"))
        .unwrap_or(body)
        .trim();
    let v: Value = serde_json::from_str(json_text).unwrap();
    let url = v["result"]["structuredContent"]["cdpWebSocketUrl"]
        .as_str()
        .unwrap()
        .to_string();
    url.split("/t/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string()
}

async fn flows() {
    let app = TestApp::basic();
    let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "create_session", "arguments": {"team": "web"}}})
    .to_string();
    let (s, _, body) = app
        .send(
            bearer(req("POST", "/mcp"), CI_TOKEN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header("mcp-protocol-version", "2025-06-18")
                .header(header::CONTENT_LENGTH, call.len())
                .body(Body::from(call))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let mut tokens = vec![mcp_token(&body)];
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    tokens.push(token.clone());
    let (s, _, _) = app
        .send(
            req("GET", &format!("/cdp/{id}/t/{token}/json/version"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, body) = app
        .send(
            bearer(
                req("POST", &format!("/api/v1/sessions/{id}/token")),
                CI_TOKEN,
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_str(&body).unwrap();
    tokens.push(v["token"].as_str().unwrap().to_string());
    app.state.hooks.idle().await;
    assert!(tokens.iter().all(|t| t.starts_with("fss_")));
}

/// The child: runs only under [`run_child`].
#[test]
#[ignore = "run by the trace log tests as a child process"]
fn child_creates_sessions_and_rotates_a_token() {
    let Ok(mode) = std::env::var(CHILD) else {
        return;
    };
    if mode == "pinned" {
        cli::pin_log_filter().unwrap();
        assert!(
            std::env::var_os(cli::LOG_FILTER_PINNED_ENV).is_some(),
            "pin_log_filter returned without restarting"
        );
    }
    let filter = std::env::var("RUST_LOG").unwrap();
    let _telemetry =
        franshub_observe::init(cli::telemetry_config(franshub_observe::LogFormat::Json)).unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(flows());
    tracing::trace!(target: "faststeer_trace_probe", "trace reached the log");
    println!("{DONE} filter={filter}");
}

/// S2-01 / FS-N8: with `RUST_LOG=trace` (and an operator trying to raise `rmcp` and
/// `tungstenite` or to enable everything inside the request span), no session token reaches the
/// log output: MCP `create_session`, REST create, a path-token request and a token rotation.
#[test]
fn s2_01_no_session_token_in_trace_logs_through_the_real_start_path() {
    for rust_log in [
        "trace",
        "trace,rmcp=trace,rmcp::service=trace,tungstenite=trace",
        "info,[http_request]=trace,[{route}]=trace",
    ] {
        let out = run_child("pinned", rust_log);
        assert!(
            out.contains(&format!(
                "{DONE} filter={}",
                cli::pinned_log_filter(rust_log).0
            )),
            "the child ran with the pinned filter: {out}"
        );
        if rust_log.starts_with("trace") {
            assert!(
                out.contains("trace reached the log"),
                "trace events reach the output:\n{out}"
            );
        }
        let hit = out.lines().find(|l| l.contains("fss_"));
        assert!(
            hit.is_none(),
            "{rust_log}: a session token in the log: {}",
            hit.unwrap_or_default()
                .chars()
                .take(300)
                .collect::<String>()
        );
    }
}

/// Control: the same child without the pinned filter does log a token (`rmcp` at debug), so the
/// test above can see one.
#[test]
fn s2_control_unpinned_trace_filter_logs_the_mcp_token() {
    let out = run_child("raw", "trace");
    assert!(out.contains("fss_"), "no token without the pinned filter");
}
