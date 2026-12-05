//! Over real sockets: a WebSocket client, the broker route with the real `proxy_upgrade`, and fake
//! upstreams (a WebSocket echo server, a server that refuses the handshake).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::hooks::{ConnInfo, ProxyHooks};
use faststeer_core::model::{EndReason, SessionFilter};
use faststeer_core::testing::FakeKnobs;
use faststeer_server::proxy::{PlaywrightProxy, PlaywrightTarget, Proxy, Stop};
use franshub_http::ServeOptions;
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;

use crate::common::*;

async fn echo_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = seen2.clone();
            tokio::spawn(async move {
                let cb = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          resp| {
                    let mut names: Vec<String> = req
                        .headers()
                        .keys()
                        .map(|k| k.as_str().to_string())
                        .collect();
                    names.sort();
                    seen.lock().unwrap().extend(names);
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, cb).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if msg.is_text() || msg.is_binary() {
                        if ws.send(msg).await.is_err() {
                            break;
                        }
                    } else if msg.is_close() {
                        break;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// The real proxy, with the fake backend's pod address replaced by a local upstream.
pub struct Redirect {
    upstream: SocketAddr,
    inner: Proxy,
}

#[async_trait]
impl PlaywrightProxy for Redirect {
    async fn proxy_upgrade(
        &self,
        req: Request<Body>,
        mut target: PlaywrightTarget,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        stop: Stop,
    ) -> Response<Body> {
        target.addr = self.upstream;
        self.inner
            .proxy_upgrade(req, target, conn, hooks, stop)
            .await
    }
}

pub fn redirect(upstream: SocketAddr) -> Arc<Redirect> {
    Arc::new(Redirect {
        upstream,
        inner: Proxy::default(),
    })
}

async fn refusing_upstream(status: &'static str, body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

pub async fn serve(app: &TestApp) -> (SocketAddr, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    tokio::spawn(franshub_http::serve(
        listener,
        app.router.clone(),
        None,
        stop.clone().cancelled_owned(),
        ServeOptions::default(),
    ));
    (addr, stop)
}

#[tokio::test]
async fn playwright_connection_over_real_sockets() {
    let (upstream, seen) = echo_upstream().await;
    let app = TestApp::new(FakeKnobs::default(), redirect(upstream));
    let (addr, stop) = serve(&app).await;

    let mut req = format!("ws://{addr}/playwright")
        .into_client_request()
        .unwrap();
    let h = req.headers_mut();
    h.insert(
        header::AUTHORIZATION,
        format!("Bearer {CI_TOKEN}").parse().unwrap(),
    );
    h.insert(header::USER_AGENT, UA_165.parse().unwrap());
    h.insert(
        "x-playwright-launch-options",
        r#"{"headless":false}"#.parse().unwrap(),
    );
    let (mut ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    ws.send(Message::text("hello browser")).await.unwrap();
    let echoed = ws.next().await.unwrap().unwrap();
    assert_eq!(echoed.into_text().unwrap().as_str(), "hello browser");

    app.state.hooks.idle().await;
    let live = app.backend.list(&SessionFilter::default());
    assert_eq!(live.len(), 1);
    let id = live[0].spec.id.clone();
    assert_eq!(live[0].attached(), 1);
    let names = seen.lock().unwrap().clone();
    assert!(!names.iter().any(|n| n == "authorization"), "{names:?}");
    assert!(names.iter().any(|n| n == "x-playwright-launch-options"));

    ws.close(None).await.unwrap();
    while ws.next().await.is_some() {}
    drop(ws);
    eventually("the session end", || app.backend.get(&id).is_none()).await;
    app.state.hooks.idle().await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::ClientClosed));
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
    let detach = &app.audit()[3]["fields"]["detail"];
    assert!(detach["bytesIn"].as_u64().unwrap() > 0);
    assert!(detach["bytesOut"].as_u64().unwrap() > 0);
    stop.cancel();
}

#[tokio::test]
async fn refusal_over_real_sockets_reaches_the_client() {
    let (upstream, _) = echo_upstream().await;
    let app = TestApp::new(FakeKnobs::default(), redirect(upstream));
    let (addr, stop) = serve(&app).await;
    let mut req = format!("ws://{addr}/playwright")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        header::USER_AGENT,
        "Playwright/1.62.0 (x64; linux) node/22.12".parse().unwrap(),
    );
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {CI_TOKEN}").parse().unwrap(),
    );
    let err = tokio_tungstenite::connect_async(req).await.unwrap_err();
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::PRECONDITION_REQUIRED);
            let body = String::from_utf8(resp.body().clone().unwrap_or_default()).unwrap();
            assert!(body.starts_with("FastSteer: Playwright client 1.62.0 is not supported."));
        }
        other => panic!("{other}"),
    }
    assert_eq!(app.backend.created_count(), 0);
    stop.cancel();
}

#[tokio::test]
async fn upstream_refusal_passes_through_the_real_proxy() {
    let body = "Playwright version mismatch:\n  - server version: v1.65\n  - client version: v1.64";
    let upstream = refusing_upstream("428 Precondition Required", body).await;
    let app = TestApp::new(FakeKnobs::default(), redirect(upstream));
    let (addr, stop) = serve(&app).await;
    let mut req = format!("ws://{addr}/playwright")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {CI_TOKEN}").parse().unwrap(),
    );
    req.headers_mut()
        .insert(header::USER_AGENT, UA_165.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await.unwrap_err() {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::PRECONDITION_REQUIRED);
            let got = String::from_utf8(resp.body().clone().unwrap_or_default()).unwrap();
            assert_eq!(got, body);
        }
        other => panic!("{other}"),
    }
    assert_eq!(app.backend.created_count(), 1);
    eventually("the session end", || {
        app.backend.list(&SessionFilter::default()).is_empty()
    })
    .await;
    app.state.hooks.idle().await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::UpstreamRejected));
    assert!(!app.actions().contains(&"session.attach".to_string()));
    stop.cancel();
}

#[tokio::test]
async fn unreachable_pod_is_502_and_ends_the_session() {
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let app = TestApp::new(FakeKnobs::default(), redirect(closed));
    let (addr, stop) = serve(&app).await;
    let mut req = format!("ws://{addr}/playwright")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {CI_TOKEN}").parse().unwrap(),
    );
    req.headers_mut()
        .insert(header::USER_AGENT, UA_165.parse().unwrap());
    match tokio_tungstenite::connect_async(req).await.unwrap_err() {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        }
        other => panic!("{other}"),
    }
    eventually("the session end", || {
        app.backend.list(&SessionFilter::default()).is_empty()
    })
    .await;
    let ended = app.backend.recently_ended(&SessionFilter::default());
    assert_eq!(ended[0].end_reason, Some(EndReason::Unknown));
    stop.cancel();
}
