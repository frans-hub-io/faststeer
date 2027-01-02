//! A fake CDP browser (DevTools HTTP + WebSockets on axum) and a broker front whose routes call
//! `proxy_ws` / `proxy_json`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, RawQuery, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use faststeer_core::ids::TargetId;
use faststeer_proxy::budget::MessageBudget;
use faststeer_proxy::cdp::{CdpPolicy, CdpTarget, JsonEndpoint, WsPath, proxy_json, proxy_ws};
use faststeer_proxy::{ConnKind, ProxyHooks, ProxyLimits, Stop, UpgradeOutcome};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::{Ev, Recorder, conn_info};

pub const BROWSER_ID: &str = "a07e2f6c-64f7-4675-a4a1-71581d8463ce";
pub const PAGE_A: &str = "2C102082BC053A72A8D6C000A42B9652";
pub const PAGE_B: &str = "59FAC8380C645DE993DB43C6CEE622CD";
/// The headers of an 800x600 JPEG.
pub const FRAME_B64: &str = "/9j/wAALCAJYAyABAREA/9k=";

/// What the fake browser saw.
#[derive(Clone, Debug, PartialEq)]
pub enum Seen {
    Http {
        method: String,
        path: String,
        query: Option<String>,
        host: String,
        origin: bool,
    },
    WsOpen {
        path: String,
        host: String,
        origin: bool,
    },
    Msg(String),
    Close(Option<u16>),
}

#[derive(Clone)]
struct FakeState {
    seen: mpsc::UnboundedSender<Seen>,
}

pub struct FakeBrowser {
    pub addr: SocketAddr,
    pub seen: mpsc::UnboundedReceiver<Seen>,
}

impl FakeBrowser {
    pub async fn next(&mut self) -> Seen {
        tokio::time::timeout(Duration::from_secs(10), self.seen.recv())
            .await
            .expect("fake browser saw nothing within 10 s")
            .expect("fake browser gone")
    }

    /// Next client message as JSON, skipping other records.
    pub async fn next_msg(&mut self) -> Value {
        loop {
            if let Seen::Msg(m) = self.next().await {
                return serde_json::from_str(&m).unwrap();
            }
        }
    }

    pub fn drain(&mut self) -> Vec<Seen> {
        let mut out = Vec::new();
        while let Ok(s) = self.seen.try_recv() {
            out.push(s);
        }
        out
    }
}

fn host(h: &HeaderMap) -> String {
    h.get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn page(h: &str, id: &str, url: &str) -> Value {
    json!({
        "description": "",
        "devtoolsFrontendUrl": format!("https://chrome-devtools-frontend.appspot.com/serve_rev/@x/inspector.html?ws={h}/devtools/page/{id}"),
        "id": id,
        "title": "t",
        "type": "page",
        "url": url,
        "webSocketDebuggerUrl": format!("ws://{h}/devtools/page/{id}"),
    })
}

async fn http(State(st): State<FakeState>, req: Request) -> Response {
    let h = host(req.headers());
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let _ = st.seen.send(Seen::Http {
        method: req.method().to_string(),
        path: path.clone(),
        query: query.clone(),
        host: h.clone(),
        origin: req.headers().contains_key("origin"),
    });
    match path.as_str() {
        "/json/version" => axum::Json(json!({
            "Browser": "HeadlessChrome/159.0.8154.6",
            "Protocol-Version": "1.3",
            "webSocketDebuggerUrl": format!("ws://{h}/devtools/browser/{BROWSER_ID}"),
        }))
        .into_response(),
        "/json/list" | "/json" => {
            axum::Json(json!([page(&h, PAGE_A, "about:blank")])).into_response()
        }
        "/json/protocol" => {
            axum::Json(json!({"version": {"major": "1"}, "domains": []})).into_response()
        }
        "/json/new" => {
            let u = query.unwrap_or_default();
            axum::Json(page(&h, PAGE_B, &u)).into_response()
        }
        p if p.starts_with("/json/activate/") || p.starts_with("/json/close/") => {
            if p.ends_with(PAGE_A) {
                "Target activated".into_response()
            } else {
                (StatusCode::NOT_FOUND, "No such target id").into_response()
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn devtools(
    State(st): State<FakeState>,
    Path((kind, id)): Path<(String, String)>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if kind == "page" && id != PAGE_A && id != PAGE_B {
        return (StatusCode::NOT_FOUND, "No such target id").into_response();
    }
    let _ = st.seen.send(Seen::WsOpen {
        path: format!("/devtools/{kind}/{id}"),
        host: host(&headers),
        origin: headers.contains_key("origin"),
    });
    ws.max_message_size(256 * 1024 * 1024)
        .on_upgrade(move |s| fake_session(s, st))
}

fn reply(id: &Value, session: Option<&Value>, result: Value) -> Message {
    let mut m = json!({"id": id, "result": result});
    if let Some(s) = session {
        m["sessionId"] = s.clone();
    }
    Message::Text(m.to_string().into())
}

fn event(method: &str, session: Option<&str>, params: Value) -> Message {
    let mut m = json!({"method": method, "params": params});
    if let Some(s) = session {
        m["sessionId"] = json!(s);
    }
    Message::Text(m.to_string().into())
}

/// Replies `{"id", "result": {"method", "params"}}` to every command, plus these test commands:
/// `Test.big` (`params.size` bytes back), `Test.close` (close 4000), `Test.drop` (TCP drop) and a
/// minimal screencast: `Target.setDiscoverTargets` announces pages A and B,
/// `Target.attachToTarget` answers `S-<target>`, `Page.startScreencast` and each ack send a frame.
async fn fake_session(mut s: WebSocket, st: FakeState) {
    let mut frame_no = 0;
    while let Some(m) = s.recv().await {
        let text = match m {
            Ok(Message::Text(t)) => t.to_string(),
            Ok(Message::Close(f)) => {
                let _ = st.seen.send(Seen::Close(f.map(|f| f.code)));
                return;
            }
            Ok(_) => continue,
            Err(_) => {
                let _ = st.seen.send(Seen::Close(None));
                return;
            }
        };
        let _ = st.seen.send(Seen::Msg(text.clone()));
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let id = v["id"].clone();
        let session = v.get("sessionId");
        let method = v["method"].as_str().unwrap_or("").to_string();
        let out = match method.as_str() {
            "Test.big" => {
                let n = v["params"]["size"].as_u64().unwrap_or(0) as usize;
                vec![Message::Text("x".repeat(n).into())]
            }
            "Test.close" => {
                let _ = s
                    .send(Message::Close(Some(CloseFrame {
                        code: 4000,
                        reason: "bye".into(),
                    })))
                    .await;
                continue;
            }
            "Test.drop" => return,
            "Target.setDiscoverTargets" => vec![
                event(
                    "Target.targetCreated",
                    None,
                    json!({"targetInfo": {"targetId": PAGE_A, "type": "page", "url": "https://example.com/a", "title": "A", "attached": false}}),
                ),
                event(
                    "Target.targetCreated",
                    None,
                    json!({"targetInfo": {"targetId": "F00D", "type": "service_worker", "url": "https://example.com/sw.js", "title": "", "attached": false}}),
                ),
                event(
                    "Target.targetCreated",
                    None,
                    json!({"targetInfo": {"targetId": PAGE_B, "type": "page", "url": "https://example.com/b", "title": "B", "attached": false}}),
                ),
                reply(&id, None, json!({})),
            ],
            "Target.attachToTarget" => {
                let t = v["params"]["targetId"].as_str().unwrap_or("");
                vec![reply(&id, None, json!({"sessionId": format!("S-{t}")}))]
            }
            "Page.startScreencast" | "Page.screencastFrameAck" => {
                frame_no += 1;
                let sid = session.and_then(Value::as_str).unwrap_or("").to_string();
                vec![
                    reply(&id, session, json!({})),
                    event(
                        "Page.screencastFrame",
                        Some(&sid),
                        json!({"data": FRAME_B64, "sessionId": frame_no,
                               "metadata": {"deviceWidth": 800, "deviceHeight": 600, "offsetTop": 0, "pageScaleFactor": 1, "scrollOffsetX": 0, "scrollOffsetY": 0}}),
                    ),
                ]
            }
            _ => vec![reply(
                &id,
                session,
                json!({"method": method, "params": v.get("params")}),
            )],
        };
        for m in out {
            if s.send(m).await.is_err() {
                return;
            }
        }
    }
    let _ = st.seen.send(Seen::Close(None));
}

pub async fn fake_browser() -> FakeBrowser {
    let (tx, seen) = mpsc::unbounded_channel();
    let st = FakeState { seen: tx };
    let app = Router::new()
        .route("/devtools/{kind}/{id}", get(devtools))
        .fallback(http)
        .with_state(st);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    FakeBrowser { addr, seen }
}

#[derive(Clone)]
struct FrontState {
    target: CdpTarget,
    hooks: Arc<dyn ProxyHooks>,
    limits: ProxyLimits,
    stop: Stop,
    outcomes: Arc<Mutex<Vec<UpgradeOutcome>>>,
}

pub struct CdpFront {
    pub addr: SocketAddr,
    pub events: mpsc::UnboundedReceiver<Ev>,
    pub outcomes: Arc<Mutex<Vec<UpgradeOutcome>>>,
}

impl CdpFront {
    pub async fn next_event(&mut self) -> Ev {
        tokio::time::timeout(Duration::from_secs(10), self.events.recv())
            .await
            .expect("no hook event within 10 s")
            .expect("hooks dropped")
    }

    pub fn http(&self) -> String {
        format!("http://{}/cdp", self.addr)
    }

    pub fn ws(&self, rest: &str) -> String {
        format!("ws://{}/cdp{rest}", self.addr)
    }
}

async fn ws_handler(st: FrontState, p: WsPath, req: Request) -> Response {
    let mut c = conn_info();
    c.kind = match p {
        WsPath::Browser => ConnKind::CdpBrowser,
        WsPath::Page(_) => ConnKind::CdpPage,
    };
    let r = proxy_ws(
        req,
        st.target.clone(),
        p,
        c,
        st.hooks.clone(),
        st.limits,
        st.stop.clone(),
    )
    .await;
    st.outcomes
        .lock()
        .unwrap()
        .push(*r.extensions().get::<UpgradeOutcome>().unwrap());
    r
}

async fn json_handler(st: FrontState, e: JsonEndpoint) -> Response {
    let mut c = conn_info();
    c.kind = ConnKind::Json;
    proxy_json(e, &st.target, &c, &*st.hooks).await
}

fn target_id(s: &str) -> Result<TargetId, Response> {
    TargetId::parse(s).map_err(|_| (StatusCode::NOT_FOUND, "bad target").into_response())
}

pub fn routes(
    st_target: CdpTarget,
    hooks: Arc<dyn ProxyHooks>,
    limits: ProxyLimits,
    stop: Stop,
) -> (Router, Arc<Mutex<Vec<UpgradeOutcome>>>) {
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let st = FrontState {
        target: st_target,
        hooks,
        limits,
        stop,
        outcomes: outcomes.clone(),
    };
    let r = Router::new()
        .route(
            "/json/version",
            get(|State(s): State<FrontState>| json_handler(s, JsonEndpoint::Version)),
        )
        .route(
            "/json/version/",
            get(|State(s): State<FrontState>| json_handler(s, JsonEndpoint::Version)),
        )
        .route(
            "/json/list",
            get(|State(s): State<FrontState>| json_handler(s, JsonEndpoint::List)),
        )
        .route(
            "/json",
            get(|State(s): State<FrontState>| json_handler(s, JsonEndpoint::List)),
        )
        .route(
            "/json/protocol",
            get(|State(s): State<FrontState>| json_handler(s, JsonEndpoint::Protocol)),
        )
        .route(
            "/json/new",
            put(|State(s): State<FrontState>, RawQuery(q): RawQuery| {
                json_handler(s, JsonEndpoint::New(q.unwrap_or_default()))
            }),
        )
        .route(
            "/json/activate/{id}",
            get(
                |State(s): State<FrontState>, Path(id): Path<String>| async move {
                    match target_id(&id) {
                        Ok(t) => json_handler(s, JsonEndpoint::Activate(t)).await,
                        Err(r) => r,
                    }
                },
            ),
        )
        .route(
            "/json/close/{id}",
            get(
                |State(s): State<FrontState>, Path(id): Path<String>| async move {
                    match target_id(&id) {
                        Ok(t) => json_handler(s, JsonEndpoint::Close(t)).await,
                        Err(r) => r,
                    }
                },
            ),
        )
        .route(
            "/devtools/browser",
            get(|State(s): State<FrontState>, req: Request| ws_handler(s, WsPath::Browser, req)),
        )
        .route(
            "/devtools/browser/{any}",
            get(|State(s): State<FrontState>, req: Request| ws_handler(s, WsPath::Browser, req)),
        )
        .route(
            "/devtools/page/{id}",
            get(
                |State(s): State<FrontState>, Path(id): Path<String>, req: Request| async move {
                    match target_id(&id) {
                        Ok(t) => ws_handler(s, WsPath::Page(t), req).await,
                        Err(r) => r,
                    }
                },
            ),
        )
        .with_state(st);
    (r, outcomes)
}

/// A broker front for the pod at `pod`: routes under `/cdp`, `ws_base` `ws://<front>/cdp`.
pub async fn cdp_front(
    pod: SocketAddr,
    policy: CdpPolicy,
    limits: ProxyLimits,
    stop: Stop,
) -> CdpFront {
    cdp_front_with(pod, policy, limits, stop, MessageBudget::default()).await
}

/// [`cdp_front`] with a message budget of its own.
pub async fn cdp_front_with(
    pod: SocketAddr,
    policy: CdpPolicy,
    limits: ProxyLimits,
    stop: Stop,
    budget: MessageBudget,
) -> CdpFront {
    let (tx, events) = mpsc::unbounded_channel();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let target = CdpTarget {
        addr: pod,
        ws_base: format!("ws://{addr}/cdp").parse().unwrap(),
        policy: Arc::new(policy),
        budget,
    };
    let (r, outcomes) = routes(target, Arc::new(Recorder(tx)), limits, stop);
    let app = Router::new().nest("/cdp", r);
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    CdpFront {
        addr,
        events,
        outcomes,
    }
}
