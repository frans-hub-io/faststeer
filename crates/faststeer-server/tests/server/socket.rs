//! Over real sockets: a Playwright-like WebSocket client, the broker, a minimal pass-through proxy
//! standing in for `faststeer_proxy`, and a fake upstream that echoes messages.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderValue, Request, Response, StatusCode, header};
use faststeer_core::backend::SessionBackend;
use faststeer_core::hooks::{CloseCause, ConnInfo, ConnStats, ProxyHooks};
use faststeer_core::model::{EndReason, SessionFilter};
use faststeer_core::testing::FakeKnobs;
use faststeer_server::proxy::{PlaywrightProxy, PlaywrightTarget};
use franshub_http::ServeOptions;
use futures::{SinkExt, StreamExt};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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

/// Upstream handshake first, then 101 to the client and byte copying, as `proxy_upgrade` does;
/// the pod address of the fake backend is replaced by the local upstream.
struct PassThrough {
    upstream: SocketAddr,
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap() == 0 {
            break;
        }
        head.push(b[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

#[async_trait]
impl PlaywrightProxy for PassThrough {
    async fn proxy_upgrade(
        &self,
        mut req: Request<Body>,
        target: PlaywrightTarget,
        conn: ConnInfo,
        hooks: Arc<dyn ProxyHooks>,
        shutdown: CancellationToken,
    ) -> Response<Body> {
        let key = req.headers()["sec-websocket-key"]
            .to_str()
            .unwrap()
            .to_string();
        let mut up = TcpStream::connect(self.upstream).await.unwrap();
        let mut head = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n",
            target.addr
        );
        if let Some(l) = &target.launch_options {
            head.push_str(&format!("x-playwright-launch-options: {l}\r\n"));
        }
        head.push_str("\r\n");
        up.write_all(head.as_bytes()).await.unwrap();
        let answer = read_head(&mut up).await;
        if !answer.starts_with("HTTP/1.1 101") {
            hooks.on_upstream_rejected(&conn, 502);
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap();
        }
        let accept = answer
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("sec-websocket-accept")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let on_upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let mut client = TokioIo::new(upgraded);
            let started = Instant::now();
            hooks.on_open(&conn);
            let (res, cause) = tokio::select! {
                r = tokio::io::copy_bidirectional(&mut client, &mut up) => (r.ok(), CloseCause::ClientClosed),
                _ = shutdown.cancelled() => (None, CloseCause::Shutdown),
            };
            let (to_browser, to_client) = res.unwrap_or_default();
            hooks.on_close(
                &conn,
                ConnStats {
                    bytes_to_browser: to_browser,
                    bytes_to_client: to_client,
                    duration: started.elapsed(),
                },
                cause,
            );
        });
        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::UPGRADE, "websocket")
            .header(header::CONNECTION, "Upgrade")
            .header(
                "sec-websocket-accept",
                HeaderValue::from_str(&accept).unwrap(),
            )
            .body(Body::empty())
            .unwrap()
    }
}

#[tokio::test]
async fn playwright_connection_over_real_sockets() {
    let (upstream, seen) = echo_upstream().await;
    let app = TestApp::new(FakeKnobs::default(), Arc::new(PassThrough { upstream }));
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
    let app = TestApp::new(FakeKnobs::default(), Arc::new(PassThrough { upstream }));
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
