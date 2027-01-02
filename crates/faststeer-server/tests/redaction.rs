//! FS-N8 in a test binary of its own: log capture uses a thread-local subscriber, and tracing
//! caches callsite interest process-wide, so other tests running in parallel would hide events.

#[allow(dead_code)]
#[path = "server/common.rs"]
mod common;

use axum::body::Body;
use axum::http::{StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::ids::{SessionId, SessionToken};
use faststeer_core::model::EndReason;
use serde_json::json;

use crate::common::*;
use faststeer_server::cli::pinned_log_filter;
use std::sync::{Arc, Mutex};

fn ws_req(path: &str) -> axum::http::request::Builder {
    req("GET", path)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
}

/// FS-N8 (the brief's N5): a session token in the URL never reaches log lines, span fields
/// (requests carry a `traceparent`), audit lines or error bodies, also on error paths: an unknown
/// endpoint, a wrong token, an ended session, an upstream failure.
#[tokio::test]
async fn fs_n8_token_in_url_never_reaches_logs_spans_audit_or_errors() {
    let (logs, _guard) = capture_logs();
    let app = TestApp::basic();
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let wrong = SessionToken::generate();
    let base = format!("/cdp/{id}/t/{token}");
    let mut bodies = Vec::new();
    let paths = [
        (
            ws_req(&format!("{base}/devtools/browser")),
            StatusCode::SWITCHING_PROTOCOLS,
        ),
        (req("GET", &format!("{base}/json/version")), StatusCode::OK),
        (
            req("GET", &format!("{base}/json/nothing")),
            StatusCode::NOT_FOUND,
        ),
        (
            req("GET", &format!("{base}/json/version?{token}")),
            StatusCode::OK,
        ),
        (
            req(
                "GET",
                &format!("/cdp/{id}/t/{}/json/version", wrong.expose()),
            ),
            StatusCode::UNAUTHORIZED,
        ),
        (
            req("GET", &format!("/cdp/{token}/t/{token}/json")),
            StatusCode::UNAUTHORIZED,
        ),
        (req("GET", &format!("/x/{token}")), StatusCode::NOT_FOUND),
    ];
    for (r, want) in paths {
        let (s, _, body) = app
            .send(r.header("traceparent", tp).body(Body::empty()).unwrap())
            .await;
        assert_eq!(s, want);
        bodies.push(body);
    }
    app.backend
        .end(
            &SessionId::parse(&id).unwrap(),
            EndReason::EndedByUser,
            None,
        )
        .await
        .unwrap();
    let (s, _, body) = app
        .send(
            req("GET", &format!("{base}/json/version"))
                .header("traceparent", tp)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    bodies.push(body);
    app.state.hooks.idle().await;
    for (i, b) in bodies.iter().enumerate() {
        if i == 1 || i == 3 {
            assert!(
                b.contains(&format!("/t/{token}/devtools/browser")),
                "the client's own rewritten URL"
            );
            continue;
        }
        assert!(!b.contains(&token), "error body {i}: {b}");
        assert!(!b.contains(wrong.expose()), "error body {i}: {b}");
    }
    let text = logs.text();
    assert!(text.contains("http_request"), "spans were captured: {text}");
    assert!(
        text.contains("route=/cdp/{id}/t/{token}/devtools/browser"),
        "{text}"
    );
    assert!(text.contains(&id), "session ids stay in logs (FS-R40)");
    assert!(!text.contains(&token), "token in the logs:\n{text}");
    assert!(!text.contains(wrong.expose()), "wrong token in the logs");
    assert!(!text.contains("fss_"), "{text}");
    for line in app.lines.lock().unwrap().iter() {
        assert!(!line.contains("fss_"), "audit: {line}");
    }
    assert_eq!(app.state.redactor.scrub(&format!("x {token} y")), "x *** y");
}

fn mcp_call(name: &str, args: serde_json::Value) -> Body {
    Body::from(
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": name, "arguments": args}})
            .to_string(),
    )
}

/// The MCP and live-view paths add no token leak: `create_session` returns the session token in
/// its answer only (never in logs, spans or audit), a token passed as an argument is not echoed in
/// the error, and a session token presented to the live view is refused without echoing it.
#[tokio::test]
async fn mcp_and_live_view_keep_tokens_out_of_logs() {
    let (logs, _guard) = capture_logs_with(&pinned_log_filter("trace").0);
    let app = TestApp::basic();
    let post = |body: Body| {
        bearer(req("POST", "/mcp"), CI_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(body)
            .unwrap()
    };
    let (s, _, body) = app
        .send(post(mcp_call("create_session", json!({"team": "web"}))))
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let url = v["result"]["structuredContent"]["cdpWebSocketUrl"]
        .as_str()
        .unwrap_or_else(|| panic!("{body}"))
        .to_string();
    let token = url
        .split("/t/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    assert!(token.starts_with("fss_"));
    let id = v["result"]["structuredContent"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, _, body) = app
        .send(post(mcp_call("get_session", json!({"sessionId": token}))))
        .await;
    assert!(!body.contains(&token), "MCP error echoes the token: {body}");
    let (_, _, body) = app
        .send(post(mcp_call(
            "end_session",
            json!({"sessionId": id, "token": token}),
        )))
        .await;
    assert!(!body.contains(&token), "MCP error echoes the token: {body}");
    let (s, _, body) = app
        .send(
            ws_req(&format!("/api/v1/sessions/{id}/screencast"))
                .header("x-faststeer-session-token", token.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(!body.contains(&token));
    app.state.hooks.idle().await;
    let text = logs.text();
    assert!(text.contains("route=/mcp"), "{text}");
    assert!(!text.contains(&token), "token in the logs:\n{text}");
    assert!(!text.contains("fss_"), "{text}");
    for line in app.lines.lock().unwrap().iter() {
        assert!(!line.contains("fss_"), "audit: {line}");
    }
}

/// Log output captured on this thread (current-thread runtimes: spawned tasks included), with
/// span fields, at TRACE.
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> (Logs, tracing::subscriber::DefaultGuard) {
    capture_logs_with("trace")
}

/// [`capture_logs`] with a `RUST_LOG` style filter, applied like the platform applies it (an
/// `EnvFilter` on the formatting layer).
fn capture_logs_with(filter: &str) -> (Logs, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::Layer;
    use tracing_subscriber::fmt::format::FmtSpan;
    use tracing_subscriber::layer::SubscriberExt;
    let buf = Arc::new(Mutex::new(Vec::new()));
    let w = buf.clone();
    let fmt = tracing_subscriber::fmt::layer()
        .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE)
        .with_ansi(false)
        .with_writer(move || LogWriter(w.clone()))
        .with_filter(tracing_subscriber::EnvFilter::new(filter));
    let sub = tracing_subscriber::registry().with(fmt);
    let guard = tracing::subscriber::set_default(sub);
    tracing::callsite::rebuild_interest_cache();
    (Logs(buf), guard)
}

// S2-01: `logLevel: debug` (RUST_LOG=debug) made rmcp log the MCP `create_session` result, which
// carries the session token. `serve` pins rmcp (and the WebSocket frame loggers) at warn whatever
// RUST_LOG says.

/// Calls `create_session` over `/mcp` with the log filter `filter` and returns the session token
/// and everything logged meanwhile.
async fn mcp_create_logged(filter: &str) -> (String, String) {
    let (logs, _guard) = capture_logs_with(filter);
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
    assert_eq!(s, StatusCode::OK, "{body}");
    let json_text = body
        .lines()
        .find_map(|l| l.strip_prefix("data:"))
        .unwrap_or(&body)
        .trim()
        .to_string();
    let v: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    let url = v["result"]["structuredContent"]["cdpWebSocketUrl"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"));
    let token = url
        .split("/t/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    assert!(token.starts_with("fss_"));
    app.state.hooks.idle().await;
    (token, logs.text())
}

/// S2-01 / FS-N8: at debug and trace, also when the operator raises rmcp or enables a span, the
/// token is not logged.
#[tokio::test]
async fn s2_01_mcp_token_not_logged_at_debug_or_trace() {
    for rust_log in [
        "debug",
        "trace",
        "trace,rmcp=trace",
        "debug,rmcp::service=trace,rmcp::transport=trace",
        "info,[http_request]=trace",
        "info,[{route}]=trace",
        "rmcp",
    ] {
        let (token, logs) = mcp_create_logged(&pinned_log_filter(rust_log).0).await;
        let hit = logs
            .lines()
            .find(|l| l.contains(&token) || l.contains("fss_"));
        assert!(
            hit.is_none(),
            "{rust_log}: the session token is in the log: {}",
            hit.unwrap_or_default()
                .chars()
                .take(400)
                .collect::<String>()
        );
        if rust_log.starts_with("debug") || rust_log.starts_with("trace") {
            assert!(
                logs.contains("route=/mcp"),
                "{rust_log}: nothing logged:\n{logs}"
            );
        }
    }
}

/// Control: without the pinned targets an rmcp trace filter logs the token (rmcp's `response message
/// payload`), so the test above would see it.
#[tokio::test]
async fn s2_control_unpinned_trace_filter_logs_the_mcp_token() {
    let (token, logs) = mcp_create_logged("debug,rmcp=trace").await;
    assert!(logs.contains(&token), "rmcp no longer logs tool results");
}

/// The precedence the pinned filter relies on: the most specific directive wins, the last of
/// equal ones wins, and a span directive enables every event inside the span.
#[test]
fn env_filter_precedence_behind_the_pinned_filter() {
    fn logged(filter: &str) -> String {
        let (logs, _guard) = capture_logs_with(filter);
        tracing::debug!(target: "rmcp::service", "rmcp-debug");
        tracing::trace!(target: "tungstenite::protocol", "frame-trace");
        tracing::warn!(target: "rmcp::service", "rmcp-warn");
        tracing::trace!(target: "faststeer_server::x", "own-trace");
        tracing::info_span!("http_request").in_scope(|| {
            tracing::debug!(target: "rmcp::service", "rmcp-in-span");
        });
        logs.text()
    }
    let raw = logged("trace,rmcp=trace,rmcp=warn");
    assert!(
        !raw.contains("rmcp-debug"),
        "the last of equal directives wins"
    );
    assert!(logged("rmcp=warn,rmcp::service=trace").contains("rmcp-debug"));
    assert!(logged("rmcp=warn,[http_request]=trace").contains("rmcp-in-span"));
    for rust_log in [
        "trace",
        "trace,rmcp=trace",
        "rmcp::service=trace,tungstenite=trace,trace",
        "warn,[http_request]=trace",
        "trace,[{x}]=trace,rmcp[span]=trace",
    ] {
        let (filter, _) = pinned_log_filter(rust_log);
        let out = logged(&filter);
        assert!(!out.contains("rmcp-debug"), "{rust_log} -> {filter}");
        assert!(!out.contains("rmcp-in-span"), "{rust_log} -> {filter}");
        assert!(!out.contains("frame-trace"), "{rust_log} -> {filter}");
        assert!(out.contains("rmcp-warn"), "{rust_log} -> {filter}");
        assert_eq!(
            out.contains("own-trace"),
            rust_log.starts_with("trace") || rust_log.ends_with(",trace"),
            "{rust_log} -> {filter}"
        );
    }
}

#[test]
fn pinned_log_filter_is_idempotent_and_reports_what_it_drops() {
    let (f, dropped) = pinned_log_filter("info, rmcp=debug,faststeer=trace,[x]=trace,,");
    assert_eq!(
        f,
        "info,faststeer=trace,rmcp=warn,tungstenite=warn,tokio_tungstenite=warn"
    );
    assert_eq!(dropped, ["rmcp=debug", "[x]=trace"]);
    assert_eq!(pinned_log_filter(&f), (f.clone(), Vec::new()));
    assert_eq!(
        pinned_log_filter("").0,
        "rmcp=warn,tungstenite=warn,tokio_tungstenite=warn"
    );
    let d =
        faststeer_server::cli::telemetry_config(franshub_observe::LogFormat::Json).default_filter;
    assert!(
        d.starts_with("info,") && d.ends_with(",rmcp=warn,tungstenite=warn,tokio_tungstenite=warn"),
        "{d}"
    );
}
