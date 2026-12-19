//! `/mcp` with a real rmcp client over the broker's listener, plus the HTTP checks before rmcp.

use std::net::SocketAddr;

use axum::body::Body;
use axum::http::{StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::testing::FakeKnobs;
use franshub_http::ServeOptions;
use rmcp::ServiceExt;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::{RoleClient, RunningService, ServiceError};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::common::*;

struct Mcp {
    app: TestApp,
    addr: SocketAddr,
    _stop: tokio_util::sync::DropGuard,
}

async fn serve() -> Mcp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = TestApp::with_config(
        &config_yaml(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
    );
    let stop = CancellationToken::new();
    tokio::spawn(franshub_http::serve(
        listener,
        app.router.clone(),
        None,
        stop.clone().cancelled_owned(),
        ServeOptions::default(),
    ));
    Mcp {
        app,
        addr,
        _stop: stop.drop_guard(),
    }
}

#[allow(deprecated)]
async fn client(addr: SocketAddr, token: &str) -> RunningService<RoleClient, ()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"))
        .auth_header(token);
    ().serve(StreamableHttpClientTransport::from_config(cfg))
        .await
        .unwrap()
}

async fn call(
    c: &RunningService<RoleClient, ()>,
    name: &'static str,
    a: Value,
) -> Result<Value, (String, Value)> {
    let p = CallToolRequestParams::new(name).with_arguments(a.as_object().unwrap().clone());
    match c.call_tool(p).await {
        Ok(CallToolResult {
            structured_content: Some(v),
            is_error: Some(false),
            ..
        }) => Ok(v),
        Ok(other) => panic!("{name}: unexpected result {other:?}"),
        Err(ServiceError::McpError(e)) => {
            Err((e.message.to_string(), e.data.unwrap_or(Value::Null)))
        }
        Err(e) => panic!("{name}: {e}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_through_an_rmcp_client() {
    let m = serve().await;
    let c = client(m.addr, CI_TOKEN).await;
    let mut names: Vec<String> = c
        .list_all_tools()
        .await
        .unwrap()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "create_session",
            "end_session",
            "get_session",
            "list_browsers",
            "list_sessions"
        ]
    );
    for t in c.list_all_tools().await.unwrap() {
        let a = t.annotations.as_ref().unwrap();
        let (read_only, destructive) = match t.name.as_ref() {
            "end_session" => (false, Some(true)),
            "create_session" => (false, Some(false)),
            _ => (true, None),
        };
        assert_eq!(a.read_only_hint, Some(read_only), "{}", t.name);
        assert_eq!(a.destructive_hint, destructive, "{}", t.name);
    }

    let b = call(&c, "list_browsers", json!({})).await.unwrap();
    assert_eq!(b["playwright"], json!(["1.65"]));
    assert_eq!(b["cdp"]["browser"], "chromium");
    assert_eq!(b["cdp"]["version"], "159");
    assert_eq!(b["teams"], json!(["web"]));

    let created = call(
        &c,
        "create_session",
        json!({"team": "web", "ttlSeconds": 600, "ref": "agent-77", "labels": {"pipeline": "nightly"}}),
    )
    .await
    .unwrap();
    let id = created["sessionId"].as_str().unwrap().to_string();
    let ws = created["cdpWebSocketUrl"].as_str().unwrap();
    assert!(
        ws.starts_with(&format!("wss://faststeer.example.com/cdp/{id}/t/fss_"))
            && ws.ends_with("/devtools/browser"),
        "{ws}"
    );
    assert_eq!(
        created["viewUrl"],
        format!("https://faststeer.example.com/sessions/{id}")
    );
    assert!(created["expiresAt"].is_string());
    let mut keys: Vec<&String> = created.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        ["cdpWebSocketUrl", "expiresAt", "sessionId", "viewUrl"]
    );
    let token = ws
        .split("/t/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();

    let got = call(&c, "get_session", json!({"sessionId": id}))
        .await
        .unwrap();
    assert_eq!(got["id"], id.as_str());
    assert_eq!(got["ref"], "agent-77");
    assert_eq!(got["ttl"]["maxSeconds"], 600);
    let list = call(&c, "list_sessions", json!({"mine": true, "limit": 5}))
        .await
        .unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert!(list.get("next").is_none());

    let (_, data) = call(&c, "list_sessions", json!({"limit": 51}))
        .await
        .unwrap_err();
    assert_eq!(data["code"], "bad_request");
    let (_, data) = call(
        &c,
        "create_session",
        json!({"team": "web", "ttlSeconds": 999999}),
    )
    .await
    .unwrap_err();
    assert_eq!(data["code"], "bad_request");
    let (_, data) = call(&c, "create_session", json!({"team": "nope"}))
        .await
        .unwrap_err();
    assert!(
        data["code"] == "forbidden" || data["code"] == "bad_request",
        "{data}"
    );
    let (_, data) = call(
        &c,
        "get_session",
        json!({"sessionId": faststeer_core::ids::SessionId::generate().as_str()}),
    )
    .await
    .unwrap_err();
    assert_eq!(data["code"], "not_found");
    let (_, data) = call(&c, "get_session", json!({"sessionId": id, "extra": 1}))
        .await
        .unwrap_err();
    assert_eq!(data["code"], "bad_request");

    let other = client(m.addr, OTHER_TOKEN).await;
    let (msg, data) = call(&other, "end_session", json!({"sessionId": id}))
        .await
        .unwrap_err();
    assert_eq!(data["code"], "forbidden", "{msg}");
    assert!(
        m.app
            .backend
            .list(&Default::default())
            .iter()
            .any(|r| r.spec.id.as_str() == id)
    );
    let viewer = client(m.addr, VIEWER_TOKEN).await;
    let (_, data) = call(&viewer, "create_session", json!({"team": "web"}))
        .await
        .unwrap_err();
    assert!(
        data["code"] == "forbidden"
            || data["code"] == "team_required"
            || data["code"] == "bad_request",
        "{data}"
    );
    assert_eq!(
        call(&viewer, "get_session", json!({"sessionId": id}))
            .await
            .unwrap()["id"],
        id.as_str()
    );

    let ended = call(&c, "end_session", json!({"sessionId": id}))
        .await
        .unwrap();
    assert_eq!(ended, json!({"ended": true}));
    // The end is recorded before the answer: the session no longer reads `ready`.
    let after = call(&c, "get_session", json!({"sessionId": id}))
        .await
        .unwrap();
    assert!(
        after["state"] == "ending" || after["state"] == "ended",
        "{after}"
    );
    m.app.state.hooks.idle().await;
    let end = m.app.audit_of("session.end");
    assert_eq!(end[0]["fields"]["detail"]["reason"], "ended_by_user");
    for l in m.app.lines.lock().unwrap().iter() {
        assert!(!l.contains(&token), "session token in an audit line");
    }
    let _ = c.cancel().await;
    let _ = other.cancel().await;
    let _ = viewer.cancel().await;
}

fn post(body: &str) -> axum::http::request::Builder {
    req("POST", "/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_LENGTH, body.len())
}

/// FS-N9 on `/mcp`: a foreign Origin is 403, a foreign Host 421; no credentials 401; bodies over
/// 256 KiB 413.
#[tokio::test]
async fn http_checks_before_rmcp() {
    let app = TestApp::basic();
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).to_string();
    let (s, _, body) = app
        .send(
            bearer(post(&init), CI_TOKEN)
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::from(init.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let mut evil_host = bearer(post(&init), CI_TOKEN)
        .body(Body::from(init.clone()))
        .unwrap();
    evil_host
        .headers_mut()
        .insert(header::HOST, "evil.example".parse().unwrap());
    let (s, _, _) = app.send(evil_host).await;
    assert_eq!(s, StatusCode::MISDIRECTED_REQUEST);
    let (s, _, _) = app
        .send(post(&init).body(Body::from(init.clone())).unwrap())
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = app
        .send(
            post(&init)
                .header(header::COOKIE, "__Host-faststeer_session=abc")
                .body(Body::from(init.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, body) = app
        .send(
            bearer(post(&init), CI_TOKEN)
                .header(header::ORIGIN, "https://faststeer.example.com")
                .body(Body::from(init.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("faststeer"), "{body}");
    let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(300 * 1024));
    let (s, h, body) = app
        .send(
            bearer(post(&big), CI_TOKEN)
                .body(Body::from(big.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(h[header::CONTENT_TYPE], "application/json", "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["code"], "payload_too_large", "{body}");
    assert_eq!(v["details"]["limit"], 256 * 1024);

    // Without Content-Length (a streamed body) the limit holds as well.
    let chunks = futures::stream::iter(
        (0..40).map(|_| Ok::<_, std::io::Error>(bytes::Bytes::from(vec![b' '; 8 * 1024]))),
    );
    let (s, _, body) = app
        .send(
            bearer(req("POST", "/mcp"), CI_TOKEN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::from_stream(chunks))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert!(body.contains("\"payload_too_large\""), "{body}");

    // A body within the limit still reaches rmcp.
    let (s, _, body) = app
        .send(
            bearer(post(&init), CI_TOKEN)
                .body(Body::from(init.clone()))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
}
