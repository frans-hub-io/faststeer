#![allow(missing_docs)]

mod common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::{Ev, Front, front};
use faststeer_proxy::playwright::{PlaywrightTarget, UpgradeOutcome};
use faststeer_proxy::{CloseCause, ProxyLimits, Stop};
use futures::{SinkExt, StreamExt};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{WebSocketStream, connect_async};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy)]
enum Mode {
    Echo,
    CloseAfterFirst,
}

/// A WebSocket upstream on hyper: answers 101 and echoes, recording each request.
async fn ws_upstream(mode: Mode) -> (SocketAddr, mpsc::UnboundedReceiver<(String, HeaderMap)>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |mut req: Request<hyper::body::Incoming>| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send((req.uri().to_string(), req.headers().clone()));
                        let key = req.headers()["sec-websocket-key"].as_bytes().to_vec();
                        let proto = req.headers().get("sec-websocket-protocol").map(|v| {
                            v.to_str()
                                .unwrap()
                                .split(',')
                                .next()
                                .unwrap()
                                .trim()
                                .to_string()
                        });
                        let on = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            let io = on.await.unwrap();
                            let mut ws = WebSocketStream::from_raw_socket(
                                TokioIo::new(io),
                                Role::Server,
                                None,
                            )
                            .await;
                            while let Some(Ok(m)) = ws.next().await {
                                if m.is_close() {
                                    break;
                                }
                                if m.is_text() || m.is_binary() {
                                    ws.send(m).await.unwrap();
                                    if matches!(mode, Mode::CloseAfterFirst) {
                                        let _ = ws.close(None).await;
                                        while ws.next().await.is_some() {}
                                        return;
                                    }
                                }
                            }
                        });
                        let mut r = Response::builder()
                            .status(101)
                            .header("upgrade", "websocket")
                            .header("connection", "Upgrade")
                            .header("sec-websocket-accept", derive_accept_key(&key));
                        if let Some(p) = proto {
                            r = r.header("sec-websocket-protocol", p);
                        }
                        Ok::<_, Infallible>(r.body(Empty::<Bytes>::new()).unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    (addr, rx)
}

/// A raw TCP upstream: reads the request head, writes what `answer` returns for it, then either
/// closes or holds the connection until the peer closes. Counts accepted connections.
async fn raw_upstream(
    answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    hold: bool,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = l.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tcp.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&b[..n]),
                    }
                }
                let out = answer(&String::from_utf8_lossy(&head));
                if !out.is_empty() {
                    tcp.write_all(&out).await.unwrap();
                }
                if hold || out.is_empty() {
                    while matches!(tcp.read(&mut b).await, Ok(n) if n > 0) {}
                }
            });
        }
    });
    (addr, accepted)
}

fn header_of(head: &str, name: &str) -> String {
    head.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
        .unwrap()
}

/// Sends an upgrade request with plain hyper and returns status, headers and the whole body.
async fn raw_client(addr: SocketAddr, ua: &str) -> (StatusCode, HeaderMap, Bytes) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let req = Request::get("/playwright")
        .header("host", addr.to_string())
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("user-agent", ua)
        .body(Full::<Bytes>::default())
        .unwrap();
    let r = s.send_request(req).await.unwrap();
    let (parts, body) = r.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, body)
}

fn limits() -> ProxyLimits {
    ProxyLimits {
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: Duration::from_secs(2),
        close_grace: Duration::from_millis(500),
    }
}

async fn open_client(f: &Front) -> WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let mut req = format!(
        "ws://{}/playwright?browser=firefox&team=web&launch-options=%7B%22headless%22%3Afalse%7D&proxy=*",
        f.addr
    )
    .into_client_request()
    .unwrap();
    let h = req.headers_mut();
    h.insert(
        "user-agent",
        "Playwright/1.65.1 (x64; linux) node/22.12".parse().unwrap(),
    );
    h.insert("authorization", "Bearer fst_secret".parse().unwrap());
    h.insert("cookie", "fh_session=abc".parse().unwrap());
    h.insert("x-faststeer-team", "web".parse().unwrap());
    h.insert(
        "x-playwright-launch-options",
        r#"{"executablePath":"/bin/sh"}"#.parse().unwrap(),
    );
    h.insert("sec-websocket-protocol", "pw-test".parse().unwrap());
    let (ws, resp) = connect_async(req).await.unwrap();
    assert_eq!(resp.status(), 101);
    assert_eq!(resp.headers()["sec-websocket-protocol"], "pw-test");
    ws
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_forwards_the_allow_list_and_copies_bytes() {
    let (up, mut seen) = ws_upstream(Mode::Echo).await;
    let target = PlaywrightTarget {
        browser: Some("chromium".into()),
        launch_options: Some(r#"{"headless":true}"#.into()),
        ..PlaywrightTarget::new(up)
    };
    let mut f = front(target, limits(), Stop::default()).await;
    let mut ws = open_client(&f).await;
    assert_eq!(f.next_event().await, Ev::Open);

    let (uri, h) = seen.recv().await.unwrap();
    assert_eq!(uri, "/?browser=chromium");
    assert_eq!(h["host"], up.to_string());
    assert_eq!(h["x-playwright-browser"], "chromium");
    assert_eq!(h["x-playwright-launch-options"], r#"{"headless":true}"#);
    assert_eq!(h["user-agent"], "Playwright/1.65.1 (x64; linux) node/22.12");
    for absent in [
        "authorization",
        "cookie",
        "x-faststeer-team",
        "origin",
        "x-playwright-proxy",
    ] {
        assert!(h.get(absent).is_none(), "{absent} was forwarded");
    }

    ws.send(Message::text("hello")).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("hello"));
    let big = vec![7u8; 300_000];
    ws.send(Message::binary(big.clone())).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::binary(big));
    ws.close(None).await.unwrap();
    while ws.next().await.is_some() {}

    match f.next_event().await {
        Ev::Close(stats, cause) => {
            assert_eq!(cause, CloseCause::ClientClosed);
            assert!(stats.bytes_to_browser > 300_000, "{stats:?}");
            assert!(stats.bytes_to_client > 300_000, "{stats:?}");
        }
        e => panic!("unexpected {e:?}"),
    }
    assert_eq!(f.outcomes(), [UpgradeOutcome::Upgraded]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_close_is_reported() {
    let (up, _seen) = ws_upstream(Mode::CloseAfterFirst).await;
    let mut f = front(PlaywrightTarget::new(up), limits(), Stop::default()).await;
    let mut ws = open_client(&f).await;
    assert_eq!(f.next_event().await, Ev::Open);
    ws.send(Message::text("bye")).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("bye"));
    assert!(matches!(ws.next().await, Some(Ok(Message::Close(_)))));
    while ws.next().await.is_some() {}
    match f.next_event().await {
        Ev::Close(_, cause) => assert_eq!(cause, CloseCause::UpstreamClosed),
        e => panic!("unexpected {e:?}"),
    }
}

const PW_428: &str = "╔══════════════════════════╗\n║ Playwright version mismatch: ║\n║   - server version: v1.65    ║\n║   - client version: v1.64    ║\n╚══════════════════════════╝";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_428_reaches_the_client() {
    let (up, accepted) = raw_upstream(
        |_| format!("HTTP/1.1 428 Precondition Required\r\n\r\n{PW_428}").into_bytes(),
        false,
    )
    .await;
    let mut f = front(PlaywrightTarget::new(up), limits(), Stop::default()).await;
    let (status, headers, body) = raw_client(f.addr, "Playwright/1.64.1 (x64; linux)").await;
    assert_eq!(status, 428);
    assert_eq!(body, PW_428.as_bytes());
    assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
    assert_eq!(f.next_event().await, Ev::Rejected(428));
    assert_eq!(f.outcomes(), [UpgradeOutcome::UpstreamRejected(428)]);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let err = connect_async(format!("ws://{}/playwright", f.addr))
        .await
        .unwrap_err();
    match err {
        tungstenite::Error::Http(r) => assert_eq!(r.status(), 428),
        e => panic!("unexpected {e:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_error_body_is_truncated() {
    let (up, _) = raw_upstream(
        |_| {
            let body = "x".repeat(40_000);
            format!(
                "HTTP/1.1 500 Internal Server Error\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        },
        true,
    )
    .await;
    let f = front(PlaywrightTarget::new(up), limits(), Stop::default()).await;
    let (status, headers, body) = raw_client(f.addr, "Playwright/1.65.1").await;
    assert_eq!(status, 500);
    assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
    assert_eq!(body.len(), 16 * 1024);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_frame_in_the_101_packet_is_kept() {
    let (up, _) = raw_upstream(
        |head| {
            let accept = derive_accept_key(header_of(head, "sec-websocket-key").as_bytes());
            let mut out = format!(
                "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            out.extend_from_slice(&[0x81, 0x02, b'h', b'i']);
            out
        },
        true,
    )
    .await;
    let mut f = front(PlaywrightTarget::new(up), limits(), Stop::default()).await;
    let (mut ws, _) = connect_async(format!("ws://{}/playwright", f.addr))
        .await
        .unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("hi"));
    assert_eq!(f.next_event().await, Ev::Open);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_accept_is_a_502() {
    let (up, _) = raw_upstream(
        |_| {
            b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n".to_vec()
        },
        true,
    )
    .await;
    let f = front(PlaywrightTarget::new(up), limits(), Stop::default()).await;
    let (status, _, body) = raw_client(f.addr, "Playwright/1.65.1").await;
    assert_eq!(status, 502);
    assert!(
        String::from_utf8_lossy(&body).contains("answered the WebSocket handshake incorrectly"),
        "{body:?}"
    );
    assert_eq!(f.outcomes(), [UpgradeOutcome::UpstreamFailed]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_upstream_is_a_502() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let mut f = front(PlaywrightTarget::new(dead), limits(), Stop::default()).await;
    let (status, _, body) = raw_client(f.addr, "Playwright/1.65.1").await;
    assert_eq!(status, 502);
    let text = String::from_utf8_lossy(&body).to_string();
    assert!(text.starts_with("FastSteer: could not connect to the browser server of session "));
    assert!(text.contains("connection refused"), "{text}");
    assert!(
        !text.contains(&dead.to_string()),
        "pod address leaked: {text}"
    );
    assert_eq!(f.outcomes(), [UpgradeOutcome::UpstreamFailed]);
    assert!(f.events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_upstream_is_a_504() {
    let (up, _) = raw_upstream(|_| Vec::new(), true).await;
    let l = ProxyLimits {
        handshake_timeout: Duration::from_millis(300),
        ..limits()
    };
    let f = front(PlaywrightTarget::new(up), l, Stop::default()).await;
    let (status, _, body) = raw_client(f.addr, "Playwright/1.65.1").await;
    assert_eq!(status, 504);
    assert!(String::from_utf8_lossy(&body).contains("did not answer the WebSocket handshake"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_during_the_handshake_is_a_503() {
    let (up, _) = raw_upstream(|_| Vec::new(), true).await;
    let shutdown = CancellationToken::new();
    let f = front(PlaywrightTarget::new(up), limits(), shutdown.clone().into()).await;
    let t = shutdown.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        t.cancel();
    });
    let (status, _, _) = raw_client(f.addr, "Playwright/1.65.1").await;
    assert_eq!(status, 503);
    assert_eq!(
        f.outcomes(),
        [UpgradeOutcome::Stopped(CloseCause::Shutdown)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_get_never_reaches_the_pod() {
    let (up, accepted) = raw_upstream(|_| Vec::new(), true).await;
    let f = front(PlaywrightTarget::new(up), limits(), Stop::default()).await;
    let tcp = TcpStream::connect(f.addr).await.unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let r = s
        .send_request(
            Request::get("/playwright")
                .header("host", "faststeer.example.com")
                .body(Full::<Bytes>::default())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(f.outcomes(), [UpgradeOutcome::InvalidRequest]);
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_end_closes_both_sides() {
    let (up, _) = ws_upstream(Mode::Echo).await;
    let stop = Stop::default();
    let mut f = front(PlaywrightTarget::new(up), limits(), stop.clone()).await;
    let mut ws = open_client(&f).await;
    assert_eq!(f.next_event().await, Ev::Open);
    ws.send(Message::text("x")).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), Message::text("x"));
    stop.session_ended.cancel();
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(end.is_ok(), "client connection stayed open");
    match f.next_event().await {
        Ev::Close(stats, cause) => {
            assert_eq!(cause, CloseCause::SessionEnded);
            assert!(stats.bytes_to_browser > 0 && stats.bytes_to_client > 0);
        }
        e => panic!("unexpected {e:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_ttl_deadline_closes_the_tunnel() {
    let (up, _) = ws_upstream(Mode::Echo).await;
    let stop = Stop {
        deadline: Some(tokio::time::Instant::now() + Duration::from_millis(500)),
        ..Stop::default()
    };
    let mut f = front(PlaywrightTarget::new(up), limits(), stop).await;
    let mut ws = open_client(&f).await;
    assert_eq!(f.next_event().await, Ev::Open);
    match f.next_event().await {
        Ev::Close(_, cause) => assert_eq!(cause, CloseCause::MaxTtl),
        e => panic!("unexpected {e:?}"),
    }
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), ws.next()).await,
        Ok(None | Some(Err(_)))
    ));
}
