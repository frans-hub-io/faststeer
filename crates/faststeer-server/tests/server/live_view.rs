//! The live-view socket over real sockets: the broker's listener, the real screencast client
//! redirected to a fake DevTools browser that records every message it receives.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::extract::ws::{Message as AxMessage, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use faststeer_core::backend::SessionBackend;
use faststeer_core::ids::SessionId;
use faststeer_core::model::{SessionFilter, SessionKind};
use faststeer_core::testing::FakeKnobs;
use faststeer_proxy::screencast::method_allowed;
use faststeer_server::cdp_proxy::BudgetKey;
use faststeer_server::live_view::{
    LiveViewConnector, LiveViewOptions, RealLiveView, Screencast, ScreencastControl,
};
use franshub_http::ServeOptions;
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;

use crate::common::*;

pub const PAGE_A: &str = "2C102082BC053A72A8D6C000A42B9652";
pub const PAGE_B: &str = "59FAC8380C645DE993DB43C6CEE622CD";
const FRAME_B64: &str = "/9j/wAALCAJYAyABAREA/9k=";

/// Every text message the fake browser received.
#[derive(Clone, Default)]
pub struct Seen(Arc<Mutex<Vec<String>>>);

impl Seen {
    pub fn methods(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|m| serde_json::from_str::<Value>(m).ok())
            .map(|v| v["method"].as_str().unwrap_or("").to_string())
            .collect()
    }

    pub fn raw(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

async fn version(headers: HeaderMap) -> impl IntoResponse {
    let h = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    axum::Json(json!({
        "Browser": "HeadlessChrome/159.0.0.0",
        "webSocketDebuggerUrl": format!("ws://{h}/devtools/browser/0b5e1c2d-64f7-4675-a4a1-71581d8463ce"),
    }))
}

async fn devtools(State(seen): State<Seen>, ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(move |s| session(s, seen))
}

fn ev(method: &str, session: Option<&str>, params: Value) -> AxMessage {
    let mut m = json!({"method": method, "params": params});
    if let Some(s) = session {
        m["sessionId"] = json!(s);
    }
    AxMessage::Text(m.to_string().into())
}

async fn session(mut s: WebSocket, seen: Seen) {
    let mut n = 0;
    while let Some(Ok(m)) = s.recv().await {
        let AxMessage::Text(t) = m else { continue };
        seen.0.lock().unwrap().push(t.to_string());
        let v: Value = serde_json::from_str(t.as_str()).unwrap_or(Value::Null);
        let id = v["id"].clone();
        let sid = v.get("sessionId").cloned();
        let mut out = Vec::new();
        match v["method"].as_str().unwrap_or("") {
            "Target.setDiscoverTargets" => {
                for (p, u) in [
                    (PAGE_A, "https://example.com/private/a?x=1"),
                    (PAGE_B, "https://example.org/b"),
                ] {
                    out.push(ev(
                        "Target.targetCreated",
                        None,
                        json!({"targetInfo": {"targetId": p, "type": "page", "url": u, "title": "T", "attached": false}}),
                    ));
                }
            }
            "Target.attachToTarget" => {
                let t = v["params"]["targetId"].as_str().unwrap_or("").to_string();
                out.push(AxMessage::Text(
                    json!({"id": id, "result": {"sessionId": format!("S-{t}")}})
                        .to_string()
                        .into(),
                ));
                continue_send(&mut s, out).await;
                continue;
            }
            "Page.startScreencast" | "Page.screencastFrameAck" => {
                n += 1;
                let sid = sid
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                out.push(ev(
                    "Page.screencastFrame",
                    Some(&sid),
                    json!({"data": FRAME_B64, "sessionId": n, "metadata": {"deviceWidth": 800, "deviceHeight": 600}}),
                ));
            }
            _ => {}
        }
        let mut reply = json!({"id": id, "result": {}});
        if let Some(sid) = sid {
            reply["sessionId"] = sid;
        }
        out.insert(0, AxMessage::Text(reply.to_string().into()));
        if !continue_send(&mut s, out).await {
            return;
        }
    }
}

async fn continue_send(s: &mut WebSocket, out: Vec<AxMessage>) -> bool {
    for m in out {
        if s.send(m).await.is_err() {
            return false;
        }
    }
    true
}

pub async fn fake_browser() -> (SocketAddr, Seen) {
    let seen = Seen::default();
    let app = Router::new()
        .route("/json/version", get(version))
        .route("/devtools/browser/{id}", get(devtools))
        .with_state(seen.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (addr, seen)
}

/// The real screencast client with every session's DevTools address replaced by `browser`.
pub struct ToBrowser(pub SocketAddr);

#[async_trait]
impl LiveViewConnector for ToBrowser {
    async fn start(
        &self,
        key: BudgetKey,
        _addr: SocketAddr,
        opts: LiveViewOptions,
    ) -> Result<(Screencast, ScreencastControl), String> {
        RealLiveView::default().start(key, self.0, opts).await
    }
}

pub struct Served {
    pub app: TestApp,
    pub addr: SocketAddr,
    pub seen: Seen,
    _stop: tokio_util::sync::DropGuard,
}

pub async fn serve_with(yaml: &str) -> Served {
    let (browser, seen) = fake_browser().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = TestApp::with_extras(
        yaml,
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
        None,
        Extras {
            live_view: Some(Arc::new(ToBrowser(browser))),
            fastproof: None,
        },
    );
    let stop = CancellationToken::new();
    tokio::spawn(franshub_http::serve(
        listener,
        app.router.clone(),
        None,
        stop.clone().cancelled_owned(),
        ServeOptions::default(),
    ));
    Served {
        app,
        addr,
        seen,
        _stop: stop.drop_guard(),
    }
}

pub type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub enum Opened {
    Ws(Box<Ws>),
    Refused(u16, String),
}

pub async fn open(addr: SocketAddr, id: &str, headers: &[(&str, &str)]) -> Opened {
    let mut r = format!("ws://{addr}/api/v1/sessions/{id}/screencast")
        .into_client_request()
        .unwrap();
    for (k, v) in headers {
        r.headers_mut().insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    match tokio_tungstenite::connect_async(r).await {
        Ok((ws, _)) => Opened::Ws(Box::new(ws)),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            let body = resp
                .body()
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            Opened::Refused(resp.status().as_u16(), body)
        }
        Err(e) => panic!("connect: {e}"),
    }
}

pub async fn open_ok(addr: SocketAddr, id: &str, token: &str) -> Ws {
    let auth = format!("Bearer {token}");
    match open(addr, id, &[("authorization", &auth)]).await {
        Opened::Ws(ws) => *ws,
        Opened::Refused(s, b) => panic!("refused {s}: {b}"),
    }
}

/// The next text message as JSON (skipping binary frames when `skip_binary`).
pub async fn next_json(ws: &mut Ws) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("no message within 10 s")
            .expect("socket ended")
            .expect("socket error");
        match m {
            Message::Text(t) => return serde_json::from_str(t.as_str()).unwrap(),
            Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(c) => panic!("closed: {c:?}"),
            Message::Frame(_) => {}
        }
    }
}

/// Reads until the close frame; returns its code and reason.
pub async fn closed(ws: &mut Ws) -> (u16, String) {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("no close within 10 s");
        match m {
            Some(Ok(Message::Close(Some(f)))) => return (u16::from(f.code), f.reason.to_string()),
            Some(Ok(Message::Close(None))) | None => return (1005, String::new()),
            Some(Err(e)) => panic!("socket error before close: {e}"),
            Some(Ok(_)) => {}
        }
    }
}

fn yaml_with_view(lv: &str) -> String {
    format!("{}liveView: {lv}\n", config_yaml())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_gets_targets_and_frames_and_can_select() {
    let sv = serve_with(&config_yaml()).await;
    let (id, _, _) = create_cdp(&sv.app, CI_TOKEN, json!({"team": "web"})).await;
    let mut ws = open_ok(sv.addr, &id, CI_TOKEN).await;
    let mut saw_full_url = false;
    let mut frames_a = 0;
    while frames_a < 2 {
        let m = next_json(&mut ws).await;
        match m["type"].as_str().unwrap() {
            "targets" => {
                if m["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|t| t["url"] == "https://example.com/private/a?x=1")
                {
                    saw_full_url = true;
                }
            }
            "frame" => {
                assert_eq!(m["width"], 800);
                assert_eq!(m["height"], 600);
                assert!(m["at"].as_str().unwrap().ends_with('Z'));
                let b = tokio::time::timeout(Duration::from_secs(5), ws.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert!(
                    matches!(&b, Message::Binary(d) if d.starts_with(&[0xff, 0xd8])),
                    "{b:?}"
                );
                if m["target"] == PAGE_A {
                    frames_a += 1;
                }
            }
            other => panic!("unexpected {other}: {m}"),
        }
    }
    assert!(saw_full_url, "the owner sees full URLs");
    ws.send(Message::text(
        json!({"type": "select", "target": PAGE_B}).to_string(),
    ))
    .await
    .unwrap();
    loop {
        let m = next_json(&mut ws).await;
        if m["type"] == "frame" && m["target"] == PAGE_B {
            break;
        }
    }
    ws.close(None).await.unwrap();
    eventually("view.end", || {
        !sv.app.audit_of("session.view.end").is_empty()
    })
    .await;
    let start = sv.app.audit_of("session.view.start");
    assert_eq!(start.len(), 1);
    assert_eq!(start[0]["fields"]["detail"]["viewer"], "ci");
    assert_eq!(start[0]["fields"]["detail"]["sessionId"], id.as_str());
    let end = sv.app.audit_of("session.view.end");
    assert!(end[0]["fields"]["detail"]["seconds"].as_f64().is_some());
    let methods = sv.seen.methods();
    assert!(methods.iter().any(|m| m == "Page.startScreencast"));
    for m in &methods {
        assert!(method_allowed(m), "the broker sent {m} to the browser");
    }
    assert_eq!(
        sv.app
            .state
            .viewers
            .on_session(&SessionId::parse(&id).unwrap()),
        0
    );
}

/// FS-N12: a CDP command, a binary message or an oversized message from a viewer closes the
/// socket (1008, 1008, 1009) and nothing of it reaches the browser.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fs_n12_viewer_messages_never_reach_the_browser() {
    let sv = serve_with(&config_yaml()).await;
    let (id, _, _) = create_cdp(&sv.app, CI_TOKEN, json!({"team": "web"})).await;
    let cdp = json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "document.title='fs-n12'"}}).to_string();
    let select_with_extra =
        json!({"type": "select", "target": PAGE_B, "method": "Page.navigate"}).to_string();
    let big = json!({"type": "select", "target": PAGE_B, "pad": "x".repeat(2000)}).to_string();
    let cases: Vec<(Message, u16)> = vec![
        (Message::text(cdp.clone()), 1008),
        (Message::text(select_with_extra), 1008),
        (Message::binary(cdp.clone().into_bytes()), 1008),
        (Message::text(big), 1009),
        (Message::text("x".repeat(100 * 1024)), 1009),
    ];
    for (msg, want) in cases {
        let mut ws = open_ok(sv.addr, &id, CI_TOKEN).await;
        let first = next_json(&mut ws).await;
        assert_eq!(first["type"], "targets");
        ws.send(msg).await.unwrap();
        let (code, reason) = closed(&mut ws).await;
        assert_eq!(code, want, "{reason}");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for raw in sv.seen.raw() {
        assert!(
            !raw.contains("fs-n12"),
            "a viewer message reached the browser: {raw}"
        );
        assert!(!raw.contains("Runtime.evaluate") && !raw.contains("Page.navigate"));
    }
    for m in sv.seen.methods() {
        assert!(method_allowed(&m), "{m}");
    }
    eventually("five view ends", || {
        sv.app.audit_of("session.view.end").len() == 5
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_permission_and_url_reduction() {
    let sv = serve_with(&config_yaml()).await;
    let (id, token, _) = create_cdp(&sv.app, CI_TOKEN, json!({"team": "web"})).await;
    let mut lead = open_ok(sv.addr, &id, LEAD_TOKEN).await;
    let m = loop {
        let m = next_json(&mut lead).await;
        if m["type"] == "targets" && m["items"].as_array().unwrap().len() == 2 {
            break m;
        }
    };
    let urls: Vec<&str> = m["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["url"].as_str().unwrap())
        .collect();
    assert_eq!(urls, ["https://example.com", "https://example.org"]);
    assert!(
        m["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["title"] == ""),
        "S2-04: a watcher gets no page titles: {m}"
    );
    drop(lead);

    for (who, headers, want) in [
        (
            "viewer",
            vec![(
                "authorization".to_string(),
                format!("Bearer {VIEWER_TOKEN}"),
            )],
            4403,
        ),
        (
            "other user",
            vec![("authorization".to_string(), format!("Bearer {OTHER_TOKEN}"))],
            4403,
        ),
        (
            "session token",
            vec![("x-faststeer-session-token".to_string(), token.clone())],
            4403,
        ),
    ] {
        let h: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        match open(sv.addr, &id, &h).await {
            Opened::Ws(mut ws) => {
                let m = next_json(&mut ws).await;
                assert_eq!(m["type"], "error", "{who}");
                let (code, _) = closed(&mut ws).await;
                assert_eq!(code, want, "{who}");
            }
            Opened::Refused(s, b) => panic!("{who}: refused {s} {b}"),
        }
    }
    let unknown = SessionId::generate();
    match open(
        sv.addr,
        unknown.as_str(),
        &[("authorization", &format!("Bearer {CI_TOKEN}"))],
    )
    .await
    {
        Opened::Ws(mut ws) => {
            assert_eq!(next_json(&mut ws).await["code"], "not_found");
            assert_eq!(closed(&mut ws).await.0, 4404);
        }
        Opened::Refused(s, b) => panic!("refused {s} {b}"),
    }
    match open(sv.addr, &id, &[]).await {
        Opened::Refused(s, _) => assert_eq!(s, 401),
        Opened::Ws(_) => panic!("no credentials must not upgrade"),
    }
    for l in sv.app.lines.lock().unwrap().iter() {
        assert!(!l.contains(&token), "session token in an audit line");
    }
}

/// FS-N9: Origin and Host checks answer on the handshake.
#[tokio::test]
async fn origin_host_and_cookie_checks_answer_on_the_handshake() {
    let app = TestApp::basic();
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let path = format!("/api/v1/sessions/{id}/screencast");
    let (s, _, body) = app
        .send(
            authed(&path, CI_TOKEN)
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let mut evil_host = authed(&path, CI_TOKEN).body(Body::empty()).unwrap();
    evil_host
        .headers_mut()
        .insert(header::HOST, "evil.example".parse().unwrap());
    let (s, _, _) = app.send(evil_host).await;
    assert_eq!(s, StatusCode::MISDIRECTED_REQUEST);
    let (s, _, _) = app
        .send(
            ws(&path)
                .header(header::COOKIE, "__Host-faststeer_session=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a cookie without Origin");
    let (s, _, _) = app
        .send(
            authed(&path, CI_TOKEN)
                .header(header::ORIGIN, "https://faststeer.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "allowed origin passes the checks (no real upgrade in oneshot)"
    );
    let (s, _, body) = app
        .send(
            ws(&path)
                .header("x-faststeer-session-token", token.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(!body.contains(&token));
    let (s, _, _) = app.send(ws(&path).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn viewer_caps_close_4429() {
    let sv = serve_with(&yaml_with_view(
        "{maxViewersPerSession: 2, maxViewersPerUser: 3}",
    ))
    .await;
    let (a, _, _) = create_cdp(&sv.app, CI_TOKEN, json!({"team": "web"})).await;
    let (b, _, _) = create_cdp(&sv.app, CI_TOKEN, json!({"team": "web"})).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut ws = open_ok(sv.addr, &a, CI_TOKEN).await;
        next_json(&mut ws).await;
        held.push(ws);
    }
    let mut third = open_ok(sv.addr, &a, LEAD_TOKEN).await;
    let m = next_json(&mut third).await;
    assert_eq!(
        (m["type"].as_str(), m["code"].as_str()),
        (Some("error"), Some("rate_limited"))
    );
    assert_eq!(closed(&mut third).await, (4429, "viewer_limit".to_string()));
    let mut ws = open_ok(sv.addr, &b, CI_TOKEN).await;
    next_json(&mut ws).await;
    held.push(ws);
    let mut fourth = open_ok(sv.addr, &b, CI_TOKEN).await;
    assert_eq!(next_json(&mut fourth).await["code"], "user_limit");
    assert_eq!(closed(&mut fourth).await.0, 4429);
    drop(held);
    let ida = SessionId::parse(&a).unwrap();
    eventually("places freed", || {
        sv.app.state.viewers.on_session(&ida) == 0
    })
    .await;
    let mut again = open_ok(sv.addr, &a, LEAD_TOKEN).await;
    assert_eq!(next_json(&mut again).await["type"], "targets");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_end_sends_ended() {
    let sv = serve_with(&config_yaml()).await;
    let (id, _, _) = create_cdp(&sv.app, CI_TOKEN, json!({"team": "web"})).await;
    let mut ws = open_ok(sv.addr, &id, CI_TOKEN).await;
    next_json(&mut ws).await;
    let (s, _, _) = sv
        .app
        .send(
            bearer(req("DELETE", &format!("/api/v1/sessions/{id}")), CI_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    loop {
        let m = next_json(&mut ws).await;
        if m["type"] == "ended" {
            assert_eq!(m["reason"], "ended_by_user");
            break;
        }
    }
    assert_eq!(closed(&mut ws).await.0, 1000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn playwright_without_devtools_port_is_not_available() {
    let sv = serve_with(&config_yaml()).await;
    let (s, _, _) = sv
        .app
        .send(authed("/playwright", CI_TOKEN).body(Body::empty()).unwrap())
        .await;
    assert_eq!(s, StatusCode::SWITCHING_PROTOCOLS);
    let rec = sv
        .app
        .backend
        .list(&SessionFilter {
            limit: 10,
            ..Default::default()
        })
        .into_iter()
        .find(|r| r.spec.kind == SessionKind::Playwright)
        .unwrap();
    let mut ws = open_ok(sv.addr, rec.spec.id.as_str(), CI_TOKEN).await;
    let m = next_json(&mut ws).await;
    assert_eq!(m["type"], "error");
    assert_eq!(m["message"], "live view not available for this session");
    assert_eq!(
        closed(&mut ws).await,
        (4409, "live view not available for this session".to_string())
    );
    assert!(sv.seen.raw().is_empty(), "no browser connection was opened");
    assert!(sv.app.audit_of("session.view.start").is_empty());
}

/// Reads frames until one of `target` arrives (other messages skipped).
async fn frame_of(ws: &mut Ws, target: &str) {
    loop {
        let m = next_json(ws).await;
        if m["type"] == "frame" && m["target"] == target {
            return;
        }
    }
}

fn connections(seen: &Seen) -> usize {
    seen.methods()
        .iter()
        .filter(|m| *m == "Target.setDiscoverTargets")
        .count()
}

fn screencasts_started(seen: &Seen) -> usize {
    seen.methods()
        .iter()
        .filter(|m| *m == "Page.startScreencast")
        .count()
}

/// S2-06: viewers of the same page of a session on one replica share one screencast of the
/// browser; a viewer that selects another page gets that page's own screencast, shared again by
/// the next viewer of that page, and a screencast stops with its last viewer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_06_viewers_of_a_page_share_one_screencast() {
    let sv = serve_with(&config_yaml()).await;
    let (id, _, _) = create_cdp(&sv.app, CI_TOKEN, json!({"team": "web"})).await;
    let sid = SessionId::parse(&id).unwrap();
    let mut a = open_ok(sv.addr, &id, CI_TOKEN).await;
    frame_of(&mut a, PAGE_A).await;
    let mut b = open_ok(sv.addr, &id, LEAD_TOKEN).await;
    let mut c = open_ok(sv.addr, &id, CI_TOKEN).await;
    frame_of(&mut b, PAGE_A).await;
    frame_of(&mut c, PAGE_A).await;
    frame_of(&mut a, PAGE_A).await;
    assert_eq!(
        connections(&sv.seen),
        1,
        "three viewers, one browser connection"
    );
    assert_eq!(screencasts_started(&sv.seen), 1);
    assert_eq!(sv.app.state.viewers.screencasts_of(&sid), 1);

    let select_b = Message::text(json!({"type": "select", "target": PAGE_B}).to_string());
    a.send(select_b.clone()).await.unwrap();
    frame_of(&mut a, PAGE_B).await;
    assert_eq!(connections(&sv.seen), 2, "page B gets its own screencast");
    b.send(select_b).await.unwrap();
    frame_of(&mut b, PAGE_B).await;
    frame_of(&mut c, PAGE_A).await;
    assert_eq!(
        connections(&sv.seen),
        2,
        "the second viewer of page B shares it"
    );
    assert_eq!(sv.app.state.viewers.screencasts_of(&sid), 2);

    drop(c);
    eventually("page A's screencast stops with its last viewer", || {
        sv.app.state.viewers.screencasts_of(&sid) == 1
    })
    .await;
    frame_of(&mut a, PAGE_B).await;
    drop(a);
    drop(b);
    eventually("every screencast stopped", || {
        sv.app.state.viewers.screencasts_of(&sid) == 0
    })
    .await;
    eventually("three view ends", || {
        sv.app.audit_of("session.view.end").len() == 3
    })
    .await;
    for m in sv.seen.methods() {
        assert!(method_allowed(&m), "{m}");
    }
}
