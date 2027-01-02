#![allow(missing_docs)]
//! `proxy_ws`, `proxy_json`, `browser_ready` and the screencast client against an in-process fake
//! CDP browser.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::Ev;
use common::cdp::{
    BROWSER_ID, CdpFront, FRAME_B64, FakeBrowser, PAGE_A, PAGE_B, Seen, cdp_front, cdp_front_with,
    fake_browser,
};
use faststeer_core::ids::TargetId;
use faststeer_proxy::budget::{BudgetLimits, MessageBudget};
use faststeer_proxy::cdp::{CdpPolicy, browser_ready};
use faststeer_proxy::screencast::{self, LiveViewOptions};
use faststeer_proxy::{CloseCause, ProxyError, ProxyLimits, Stop, UpgradeOutcome};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use tokio_util::sync::CancellationToken;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn limits() -> ProxyLimits {
    ProxyLimits {
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: Duration::from_secs(5),
        close_grace: Duration::from_millis(500),
    }
}

async fn setup(policy: CdpPolicy, stop: Stop) -> (FakeBrowser, CdpFront) {
    let b = fake_browser().await;
    let f = cdp_front(b.addr, policy, limits(), stop).await;
    (b, f)
}

async fn open(f: &CdpFront, path: &str) -> Ws {
    let mut req = f.ws(path).into_client_request().unwrap();
    req.headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    req.headers_mut()
        .insert("authorization", "Bearer secret".parse().unwrap());
    connect_async(req).await.unwrap().0
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::text(v.to_string())).await.unwrap();
}

async fn recv(ws: &mut Ws) -> Message {
    tokio::time::timeout(Duration::from_secs(10), ws.next())
        .await
        .expect("nothing from the proxy within 10 s")
        .expect("stream ended")
        .expect("WebSocket error")
}

async fn recv_json(ws: &mut Ws) -> Value {
    match recv(ws).await {
        Message::Text(t) => serde_json::from_str(t.as_str()).unwrap(),
        m => panic!("expected text, got {m:?}"),
    }
}

async fn recv_close(ws: &mut Ws) -> (u16, String) {
    loop {
        match recv(ws).await {
            Message::Close(Some(f)) => return (f.code.into(), f.reason.to_string()),
            Message::Close(None) => return (1005, String::new()),
            _ => {}
        }
    }
}

async fn close_event(f: &mut CdpFront) -> (faststeer_proxy::ConnStats, CloseCause) {
    loop {
        if let Ev::Close(s, c) = f.next_event().await {
            return (s, c);
        }
    }
}

async fn fake_close(b: &mut FakeBrowser) -> Option<u16> {
    loop {
        if let Seen::Close(c) = b.next().await {
            return c;
        }
    }
}

#[tokio::test]
async fn browser_socket_forwards_filters_and_rewrites() {
    let (mut b, mut f) = setup(CdpPolicy::default(), Stop::default()).await;
    let mut ws = open(&f, "/devtools/browser/whatever").await;
    assert_eq!(f.next_event().await, Ev::Open);
    let fake = b.addr.to_string();
    match b.next().await {
        Seen::Http {
            method,
            path,
            host,
            origin,
            ..
        } => {
            assert_eq!((method.as_str(), path.as_str()), ("GET", "/json/version"));
            assert_eq!(host, fake);
            assert!(!origin);
        }
        s => panic!("{s:?}"),
    }
    assert_eq!(
        b.next().await,
        Seen::WsOpen {
            path: format!("/devtools/browser/{BROWSER_ID}"),
            host: fake.clone(),
            origin: false,
        }
    );

    send(
        &mut ws,
        json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "1+1"}}),
    )
    .await;
    let r = recv_json(&mut ws).await;
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["method"], "Runtime.evaluate");

    send(&mut ws, json!({"id": 2, "sessionId": "S1", "method": "Page.navigate", "params": {"url": "https://example.com/x?q=1"}})).await;
    assert_eq!(
        f.next_event().await,
        Ev::Nav("https://example.com/x?q=1".into(), "Page.navigate")
    );
    let r = recv_json(&mut ws).await;
    assert_eq!(
        (r["id"].clone(), r["sessionId"].clone()),
        (json!(2), json!("S1"))
    );

    send(&mut ws, json!({"id": 3, "sessionId": "S1", "method": "Page.navigate", "params": {"url": "file:///etc/passwd"}})).await;
    let r = recv_json(&mut ws).await;
    assert_eq!(
        r,
        json!({"id": 3, "sessionId": "S1", "error": {"code": -32000,
            "message": "FastSteer policy: file URLs cannot be opened; only http, https and about:blank are allowed"}})
    );
    match f.next_event().await {
        Ev::Blocked(m, reason) => {
            assert_eq!(m, "Page.navigate");
            assert!(reason.starts_with("file URLs"));
        }
        e => panic!("{e:?}"),
    }
    send(&mut ws, json!({"id": 4, "method": "Target.sendMessageToTarget", "params": {"sessionId": "S1", "message": "{\"id\":1,\"method\":\"Page.navigate\",\"params\":{\"url\":\"file:///etc/passwd\"}}"}})).await;
    let r = recv_json(&mut ws).await;
    assert_eq!(r["id"], 4);
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("flatten: true")
    );
    send(&mut ws, json!({"id": 5, "method": "Browser.setDownloadBehavior", "params": {"behavior": "allowAndName", "downloadPath": "/tmp/playwright-artifacts-Xy1", "eventsEnabled": true}})).await;
    let r = recv_json(&mut ws).await;
    assert_eq!(r["result"]["params"]["downloadPath"], "/tmp/downloads");

    let got: Vec<i64> = [b.next_msg().await, b.next_msg().await, b.next_msg().await]
        .iter()
        .map(|v| v["id"].as_i64().unwrap())
        .collect();
    assert_eq!(
        got,
        [1, 2, 5],
        "blocked commands must never reach the browser"
    );

    ws.close(None).await.unwrap();
    assert_eq!(fake_close(&mut b).await, None);
    let (stats, cause) = close_event(&mut f).await;
    assert_eq!(cause, CloseCause::ClientClosed);
    assert!(stats.bytes_to_browser > 100 && stats.bytes_to_client > 100);
    assert_eq!(
        f.outcomes.lock().unwrap().as_slice(),
        [UpgradeOutcome::Upgraded]
    );
}

#[tokio::test]
async fn page_socket_goes_straight_to_the_page() {
    let (mut b, mut f) = setup(CdpPolicy::default(), Stop::default()).await;
    let mut ws = open(&f, &format!("/devtools/page/{PAGE_A}")).await;
    assert_eq!(
        b.next().await,
        Seen::WsOpen {
            path: format!("/devtools/page/{PAGE_A}"),
            host: b.addr.to_string(),
            origin: false,
        }
    );
    assert_eq!(f.next_event().await, Ev::Open);
    send(
        &mut ws,
        json!({"id": 9, "method": "Target.createTarget", "params": {"url": "chrome://settings"}}),
    )
    .await;
    assert_eq!(recv_json(&mut ws).await["error"]["code"], -32000);
    send(
        &mut ws,
        json!({"id": 10, "method": "Target.createTarget", "params": {"url": ""}}),
    )
    .await;
    assert_eq!(recv_json(&mut ws).await["id"], 10);
    drop(ws);
    let (_, cause) = close_event(&mut f).await;
    assert_eq!(cause, CloseCause::ClientClosed);

    let unknown = "DEADBEEFDEADBEEFDEADBEEFDEADBEEF";
    match connect_async(f.ws(&format!("/devtools/page/{unknown}"))).await {
        Err(tungstenite::Error::Http(r)) => {
            assert_eq!(r.status(), 404);
            let body = String::from_utf8(r.body().clone().unwrap_or_default()).unwrap();
            assert!(body.contains("has no page target"), "{body}");
        }
        r => panic!("{:?}", r.map(|_| ())),
    }
    assert_eq!(
        f.outcomes.lock().unwrap().last(),
        Some(&UpgradeOutcome::UpstreamRejected(404))
    );
}

#[tokio::test]
async fn invalid_and_binary_messages_close_with_1008() {
    for bad in [
        Message::text("not json"),
        Message::text(
            r#"{"id":1,"method":"Page.navigate","params":{"url":"about:blank","url":"file:///etc/passwd"}}"#,
        ),
        Message::binary(br#"{"id":1,"method":"Runtime.enable"}"#.to_vec()),
    ] {
        let (mut b, mut f) = setup(CdpPolicy::default(), Stop::default()).await;
        let mut ws = open(&f, "/devtools/browser").await;
        ws.send(bad).await.unwrap();
        let (code, reason) = recv_close(&mut ws).await;
        assert_eq!(code, 1008);
        assert!(reason.starts_with("FastSteer policy: "), "{reason}");
        let (_, cause) = close_event(&mut f).await;
        assert_eq!(cause, CloseCause::PolicyViolation);
        let seen = {
            fake_close(&mut b).await;
            b.drain()
        };
        assert!(!seen.iter().any(|s| matches!(s, Seen::Msg(_))), "{seen:?}");
    }
}

#[tokio::test]
async fn oversized_messages_close_with_1009() {
    let policy = CdpPolicy {
        max_client_message: 1024,
        max_browser_message: 2048,
        ..CdpPolicy::default()
    };
    let (mut b, mut f) = setup(policy.clone(), Stop::default()).await;
    let mut ws = open(&f, "/devtools/browser").await;
    let big =
        json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "x".repeat(2000)}});
    send(&mut ws, big).await;
    let (code, reason) = recv_close(&mut ws).await;
    assert_eq!(code, 1009);
    assert_eq!(reason, "FastSteer: a CDP message is larger than 1024 bytes");
    assert_eq!(close_event(&mut f).await.1, CloseCause::MessageTooLarge);
    fake_close(&mut b).await;
    assert!(!b.drain().iter().any(|s| matches!(s, Seen::Msg(_))));

    let (_b, mut f) = setup(policy, Stop::default()).await;
    let mut ws = open(&f, "/devtools/browser").await;
    send(
        &mut ws,
        json!({"id": 1, "method": "Test.big", "params": {"size": 1000}}),
    )
    .await;
    assert!(matches!(recv(&mut ws).await, Message::Text(t) if t.len() == 1000));
    send(
        &mut ws,
        json!({"id": 2, "method": "Test.big", "params": {"size": 5000}}),
    )
    .await;
    let (code, reason) = recv_close(&mut ws).await;
    assert_eq!(code, 1009);
    assert_eq!(
        reason,
        "FastSteer: a browser message is larger than 2048 bytes"
    );
    assert_eq!(close_event(&mut f).await.1, CloseCause::MessageTooLarge);
}

#[tokio::test]
async fn large_answers_pass_and_never_mix_with_answers_of_the_broker() {
    let (_b, f) = setup(CdpPolicy::default(), Stop::default()).await;
    let cfg = tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(None)
        .max_frame_size(None);
    let (mut ws, _) =
        tokio_tungstenite::connect_async_with_config(f.ws("/devtools/browser"), Some(cfg), false)
            .await
            .unwrap();
    let size = 20 * 1024 * 1024;
    send(
        &mut ws,
        json!({"id": 1, "method": "Test.big", "params": {"size": size}}),
    )
    .await;
    for i in 0..50 {
        send(&mut ws, json!({"id": i, "method": "Browser.crash"})).await;
    }
    let (mut big, mut blocked) = (0, 0);
    while big + blocked < 51 {
        match recv(&mut ws).await {
            Message::Text(t) if t.len() == size => big += 1,
            Message::Text(t) => {
                assert!(t.contains("Browser.crash is not allowed"), "{t}");
                blocked += 1;
            }
            m => panic!("{m:?}"),
        }
    }
    assert_eq!((big, blocked), (1, 50));
}

#[tokio::test]
async fn pings_are_answered_by_the_broker() {
    let (_b, f) = setup(CdpPolicy::default(), Stop::default()).await;
    let mut ws = open(&f, "/devtools/browser").await;
    ws.send(Message::Ping("p1".into())).await.unwrap();
    assert_eq!(recv(&mut ws).await, Message::Pong("p1".into()));
}

#[tokio::test]
async fn a_command_without_room_closes_with_1013() {
    let b = fake_browser().await;
    let budget = MessageBudget::new(BudgetLimits {
        total: 1024 * 1024,
        per_team: 1024 * 1024,
        per_session: 100 * 1024,
        wait: Duration::from_millis(100),
    });
    let mut f = cdp_front_with(
        b.addr,
        CdpPolicy::default(),
        limits(),
        Stop::default(),
        budget.clone(),
    )
    .await;
    let mut ws = open(&f, "/devtools/browser").await;
    let eval = |n: usize| json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "x".repeat(n)}});
    send(&mut ws, eval(90 * 1024)).await;
    assert_eq!(recv_json(&mut ws).await["id"], 1);
    assert_eq!(budget.reserved(), 0);
    send(&mut ws, eval(200 * 1024)).await;
    let (code, reason) = recv_close(&mut ws).await;
    assert_eq!(code, 1013);
    assert!(reason.contains("too many large messages"), "{reason}");
    assert_eq!(close_event(&mut f).await.1, CloseCause::Busy);
}

/// A browser whose every `/json` answer has this status line, an HTML type and an HTML body.
async fn html_browser(status: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut s, _)) = l.accept().await {
            let mut buf = [0; 1024];
            let _ = s.read(&mut buf).await;
            let r = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nLocation: https://example.com/\r\nContent-Length: 12\r\n\r\n<h1>Hi!</h1>"
            );
            let _ = s.write_all(r.as_bytes()).await;
        }
    });
    addr
}

#[tokio::test]
async fn json_answers_have_the_status_type_and_text_of_the_broker() {
    for (status, close, list) in [
        ("200 OK", 200, 502),
        ("404 Not Found", 404, 404),
        ("302 Found", 502, 502),
        ("401 Unauthorized", 502, 502),
    ] {
        let pod = html_browser(status).await;
        let f = cdp_front(pod, CdpPolicy::default(), limits(), Stop::default()).await;
        for (path, want) in [
            (format!("/json/close/{PAGE_A}"), close),
            (format!("/json/activate/{PAGE_A}"), close),
            ("/json/list".to_string(), list),
        ] {
            let (head, body) = raw_get(f.addr, &format!("/cdp{path}")).await;
            assert!(
                head.starts_with(&format!("HTTP/1.1 {want} ")),
                "{status} {path}: {head}"
            );
            assert!(
                head.contains("content-type: text/plain; charset=utf-8"),
                "{head}"
            );
            assert!(!head.contains("location") && !body.contains('<'), "{body}");
        }
    }
}

async fn raw_get(addr: SocketAddr, path: &str) -> (String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = TcpStream::connect(addr).await.unwrap();
    let r = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    s.write_all(r.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    (
        head.to_lowercase().replace("http/1.1", "HTTP/1.1"),
        body.to_string(),
    )
}

#[tokio::test]
async fn browser_close_and_drop_reach_the_client() {
    let (mut b, mut f) = setup(CdpPolicy::default(), Stop::default()).await;
    let mut ws = open(&f, "/devtools/browser").await;
    send(&mut ws, json!({"id": 1, "method": "Test.close"})).await;
    assert_eq!(recv_close(&mut ws).await, (4000, "bye".into()));
    assert_eq!(close_event(&mut f).await.1, CloseCause::UpstreamClosed);
    drop(b.drain());

    let mut ws = open(&f, "/devtools/browser").await;
    send(&mut ws, json!({"id": 1, "method": "Test.drop"})).await;
    let (code, reason) = recv_close(&mut ws).await;
    assert_eq!(code, 1001);
    assert_eq!(reason, "FastSteer: the browser closed the connection");
    assert_eq!(close_event(&mut f).await.1, CloseCause::UpstreamClosed);
}

#[tokio::test]
async fn stop_signals_close_with_1001() {
    for (which, want, text) in [
        (
            0,
            CloseCause::Shutdown,
            "FastSteer: the broker is shutting down",
        ),
        (1, CloseCause::SessionEnded, "FastSteer: the session ended"),
        (
            2,
            CloseCause::MaxTtl,
            "FastSteer: the session reached its max TTL",
        ),
    ] {
        let stop = Stop {
            shutdown: CancellationToken::new(),
            session_ended: CancellationToken::new(),
            deadline: (which == 2).then(|| Instant::now() + Duration::from_millis(1500)),
        };
        let (mut b, mut f) = setup(CdpPolicy::default(), stop.clone()).await;
        let mut ws = open(&f, "/devtools/browser").await;
        assert_eq!(f.next_event().await, Ev::Open);
        match which {
            0 => stop.shutdown.cancel(),
            1 => stop.session_ended.cancel(),
            _ => {}
        }
        assert_eq!(recv_close(&mut ws).await, (1001, text.to_string()));
        assert_eq!(close_event(&mut f).await.1, want);
        assert_eq!(fake_close(&mut b).await, None);
    }
}

#[tokio::test]
async fn shutdown_before_the_handshake_is_a_503() {
    let stop = Stop::default();
    stop.shutdown.cancel();
    let (_b, f) = setup(CdpPolicy::default(), stop).await;
    match connect_async(f.ws("/devtools/browser")).await {
        Err(tungstenite::Error::Http(r)) => assert_eq!(r.status(), 503),
        r => panic!("{:?}", r.map(|_| ())),
    }
}

#[tokio::test]
async fn fast_clients_are_delayed_not_dropped() {
    let policy = CdpPolicy {
        max_messages_per_second: 20,
        ..CdpPolicy::default()
    };
    let (_b, f) = setup(policy, Stop::default()).await;
    let mut ws = open(&f, "/devtools/browser").await;
    let start = Instant::now();
    for i in 0..45 {
        send(&mut ws, json!({"id": i, "method": "Runtime.enable"})).await;
    }
    for i in 0..45 {
        assert_eq!(recv_json(&mut ws).await["id"], i);
    }
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(1900), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
}

async fn http(method: &str, url: &str) -> (u16, String) {
    let u: url::Url = url.parse().unwrap();
    let addr: SocketAddr = format!("{}:{}", u.host_str().unwrap(), u.port().unwrap())
        .parse()
        .unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut s, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let path = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    };
    let req = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "faststeer.example.com")
        .header("origin", "https://evil.example")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let r = s.send_request(req).await.unwrap();
    let status = r.status().as_u16();
    use http_body_util::BodyExt;
    let body = r.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn json_endpoints_are_rewritten() {
    let (mut b, mut f) = setup(CdpPolicy::default(), Stop::default()).await;
    let front = f.addr;
    for path in ["/json/version", "/json/version/"] {
        let (s, body) = http("GET", &format!("{}{path}", f.http())).await;
        assert_eq!(s, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["webSocketDebuggerUrl"],
            format!("ws://{front}/cdp/devtools/browser/{BROWSER_ID}")
        );
        assert_eq!(v["Browser"], "HeadlessChrome/159.0.8154.6");
        match b.next().await {
            Seen::Http { host, origin, .. } => {
                assert_eq!(host, b.addr.to_string());
                assert!(!origin);
            }
            s => panic!("{s:?}"),
        }
    }
    for path in ["/json/list", "/json"] {
        let (s, body) = http("GET", &format!("{}{path}", f.http())).await;
        assert_eq!(s, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v[0]["webSocketDebuggerUrl"],
            format!("ws://{front}/cdp/devtools/page/{PAGE_A}")
        );
        assert!(v[0].get("devtoolsFrontendUrl").is_none());
        assert!(!body.contains(&b.addr.to_string()));
    }
    while b.seen.try_recv().is_ok() {}
    let (s, body) = http("GET", &format!("{}/json/protocol", f.http())).await;
    assert_eq!(s, 404, "{body}");
    assert!(body.contains("not offered"), "{body}");
    assert!(
        b.seen.try_recv().is_err(),
        "/json/protocol must not reach the browser"
    );

    let (s, body) = http("GET", &format!("{}/json/activate/{PAGE_A}", f.http())).await;
    assert_eq!((s, body.as_str()), (200, "Target activated"));
    let (s, _) = http("GET", &format!("{}/json/close/{PAGE_B}", f.http())).await;
    assert_eq!(s, 404);
    drop(b.drain());
    while f.events.try_recv().is_ok() {}

    for blocked in [
        "file:///etc/passwd",
        "file%3A%2F%2F%2Fetc%2Fpasswd",
        "%66ile:///etc/passwd",
        "chrome%3A%2F%2Fsettings",
        "view-source:file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,x",
        "%ff",
    ] {
        let (s, body) = http("PUT", &format!("{}/json/new?{blocked}", f.http())).await;
        assert_eq!(s, 403, "{blocked}");
        assert!(body.starts_with("FastSteer policy: "), "{body}");
        assert!(!body.contains("passwd"));
        assert!(matches!(f.next_event().await, Ev::Blocked(m, _) if m == "/json/new"));
    }
    assert!(b.drain().is_empty(), "a refused /json/new reached the pod");

    let (s, body) = http(
        "PUT",
        &format!("{}/json/new?https://example.com/a?b=c", f.http()),
    )
    .await;
    assert_eq!(s, 200);
    match b.next().await {
        Seen::Http {
            method,
            path,
            query,
            ..
        } => {
            assert_eq!((method.as_str(), path.as_str()), ("PUT", "/json/new"));
            assert_eq!(
                query.as_deref(),
                Some("https%3A%2F%2Fexample.com%2Fa%3Fb%3Dc")
            );
        }
        s => panic!("{s:?}"),
    }
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["webSocketDebuggerUrl"],
        format!("ws://{front}/cdp/devtools/page/{PAGE_B}")
    );
    assert_eq!(
        f.next_event().await,
        Ev::Nav("https://example.com/a?b=c".into(), "json/new")
    );

    let (s, _) = http("PUT", &format!("{}/json/new", f.http())).await;
    assert_eq!(s, 200);
    let long = format!("https://example.com/{}", "a".repeat(9000));
    let (s, body) = http("PUT", &format!("{}/json/new?{long}", f.http())).await;
    assert_eq!(s, 400);
    assert!(
        body.contains("URL of /json/new is 9020 bytes; the limit is 8192 bytes"),
        "{body}"
    );
}

#[tokio::test]
async fn unreachable_pod() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let mut f = cdp_front(dead, CdpPolicy::default(), limits(), Stop::default()).await;
    let (s, body) = http("GET", &format!("{}/json/version", f.http())).await;
    assert_eq!(s, 502);
    assert!(
        body.starts_with("FastSteer: the browser of session "),
        "{body}"
    );
    assert!(!body.contains(&dead.to_string()));
    assert_eq!(f.next_event().await, Ev::Open);
    assert!(matches!(
        f.next_event().await,
        Ev::Close(_, CloseCause::UpstreamError)
    ));
    match connect_async(f.ws("/devtools/browser")).await {
        Err(tungstenite::Error::Http(r)) => assert_eq!(r.status(), 502),
        r => panic!("{:?}", r.map(|_| ())),
    }
    assert_eq!(
        f.outcomes.lock().unwrap().as_slice(),
        [UpgradeOutcome::UpstreamFailed]
    );

    let start = Instant::now();
    let e = browser_ready(dead, Duration::from_millis(600))
        .await
        .unwrap_err();
    assert!(matches!(e, ProxyError::Connect(_)), "{e:?}");
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn browser_ready_on_a_live_browser() {
    let b = fake_browser().await;
    browser_ready(b.addr, Duration::from_secs(5)).await.unwrap();
}

#[tokio::test]
async fn screencast_follows_targets_and_acks() {
    let mut b = fake_browser().await;
    let opts = LiveViewOptions {
        max_fps: 15,
        ..LiveViewOptions::default()
    };
    let (mut sc, ctl) = screencast::start(
        b.addr,
        opts,
        &MessageBudget::default(),
        common::budget_key(),
    )
    .await
    .unwrap();
    let jpeg = data_encoding::BASE64.decode(FRAME_B64.as_bytes()).unwrap();
    for _ in 0..3 {
        let fr = tokio::time::timeout(Duration::from_secs(5), sc.frames.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fr.target.as_str(), PAGE_A);
        assert_eq!((fr.width, fr.height), (800, 600));
        assert_eq!(fr.jpeg.as_ref(), jpeg.as_slice());
    }
    let targets = sc.targets.borrow().clone();
    let ids: Vec<&str> = targets.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, [PAGE_A, PAGE_B]);
    assert_eq!(targets[1].url, "https://example.com/b");
    assert_eq!(targets[1].title, "B");

    let mut start = None;
    let mut acks = 0;
    while acks < 2 {
        let m = b.next_msg().await;
        match m["method"].as_str().unwrap() {
            "Page.startScreencast" => {
                assert_eq!(m["sessionId"], format!("S-{PAGE_A}"));
                assert_eq!(m["params"]["format"], "jpeg");
                assert_eq!(m["params"]["quality"], 60);
                assert_eq!(m["params"]["maxWidth"], 1280);
                start = Some(());
            }
            "Page.screencastFrameAck" => {
                assert_eq!(m["sessionId"], format!("S-{PAGE_A}"));
                acks += 1;
            }
            _ => {}
        }
    }
    assert!(start.is_some());

    ctl.select(TargetId::parse(PAGE_B).unwrap()).await;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let fr = tokio::time::timeout_at(deadline, sc.frames.recv())
            .await
            .unwrap()
            .unwrap();
        if fr.target.as_str() == PAGE_B {
            break;
        }
    }
    ctl.stop().await;
    let rest: Vec<Value> = {
        let mut v = Vec::new();
        loop {
            match b.next().await {
                Seen::Msg(m) => v.push(serde_json::from_str(&m).unwrap()),
                Seen::Close(_) => break,
                _ => {}
            }
        }
        v
    };
    assert!(
        rest.iter().any(
            |m| m["method"] == "Page.stopScreencast" && m["sessionId"] == format!("S-{PAGE_B}")
        ),
        "{rest:?}"
    );
    for m in &rest {
        let method = m["method"].as_str().unwrap_or("");
        assert!(
            screencast::method_allowed(method),
            "the live view sent {method}"
        );
    }
    assert!(sc.frames.recv().await.is_none() || sc.frames.recv().await.is_none());
}

#[tokio::test]
async fn screencast_frames_are_paced_by_acks() {
    let mut b = fake_browser().await;
    let opts = LiveViewOptions {
        max_fps: 2,
        ..LiveViewOptions::default()
    };
    let (mut sc, ctl) = screencast::start(
        b.addr,
        opts,
        &MessageBudget::default(),
        common::budget_key(),
    )
    .await
    .unwrap();
    let start = Instant::now();
    // The first ack goes at once, then one every 500 ms: frame 5 comes after 4 acks, 3 paced.
    for _ in 0..5 {
        tokio::time::timeout(Duration::from_secs(5), sc.frames.recv())
            .await
            .unwrap()
            .unwrap();
    }
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(1400), "{took:?}");
    ctl.stop().await;
    drop(b.drain());
}

#[tokio::test]
async fn screencast_needs_a_browser() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let e = screencast::start(
        dead,
        LiveViewOptions::default(),
        &MessageBudget::default(),
        common::budget_key(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, ProxyError::Connect(_)), "{e:?}");
}

/// A browser that sends the head and 5 bytes of a ping, and the rest of its payload on a signal.
async fn slow_ping_browser(rest: Vec<u8>, go: CancellationToken) -> SocketAddr {
    use tokio::io::AsyncWriteExt;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (rest, go) = (rest.clone(), go.clone());
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                if !head.starts_with("GET /devtools/") {
                    let v = r#"{"webSocketDebuggerUrl":"ws://x/devtools/browser/b"}"#;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{v}", v.len());
                    let _ = s.write_all(r.as_bytes()).await;
                    return;
                }
                let key = head
                    .lines()
                    .find_map(|l| l.strip_prefix("sec-websocket-key: "))
                    .unwrap();
                let accept = faststeer_proxy::accept_key(key.trim().as_bytes());
                let r = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    accept.to_str().unwrap()
                );
                s.write_all(r.as_bytes()).await.unwrap();
                s.write_all(&[0x89, 125, b'a', b'b', b'c', b'd', b'e'])
                    .await
                    .unwrap();
                go.cancelled().await;
                let _ = s.write_all(&rest).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    addr
}

async fn read_head(s: &mut TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        match s.read_u8().await {
            Ok(b) => buf.push(b),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// After the client closed it gets the close frame only, also when the broker was reading a
/// control frame of the browser.
#[tokio::test]
async fn the_rest_of_a_control_frame_is_not_sent_to_the_client() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let text = br#"{"id":1,"result":{}}"#;
    let mut rest = vec![0x81, text.len() as u8];
    rest.extend_from_slice(text);
    rest.resize(120, b' ');
    let go = CancellationToken::new();
    let pod = slow_ping_browser(rest, go.clone()).await;
    let f = cdp_front(pod, CdpPolicy::default(), limits(), Stop::default()).await;
    let mut s = TcpStream::connect(f.addr).await.unwrap();
    s.write_all(
        b"GET /cdp/devtools/browser HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();
    let head = read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A close frame with code 1000, masked with zeros.
    s.write_all(&[0x88, 0x82, 0, 0, 0, 0, 0x03, 0xe8])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    go.cancel();
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut got)).await;
    assert_eq!(got.first(), Some(&0x88), "{got:?}");
    assert_eq!(got.len(), 2 + usize::from(got[1]), "{got:?}");
}
