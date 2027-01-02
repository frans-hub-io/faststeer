#![allow(dead_code, missing_docs)]

pub mod cdp;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::response::Response;
use axum::routing::get;
use faststeer_core::audit::AttachAuth;
use faststeer_core::ids::{SessionId, TeamName};
use faststeer_proxy::playwright::{PlaywrightTarget, UpgradeOutcome, proxy_upgrade};
use faststeer_proxy::{CloseCause, ConnInfo, ConnKind, ConnStats, ProxyHooks, ProxyLimits, Stop};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ev {
    Open,
    Close(ConnStats, CloseCause),
    Rejected(u16),
    Blocked(String, String),
    Nav(String, &'static str),
}

pub struct Recorder(pub mpsc::UnboundedSender<Ev>);

impl ProxyHooks for Recorder {
    fn on_open(&self, _: &ConnInfo) {
        let _ = self.0.send(Ev::Open);
    }
    fn on_close(&self, _: &ConnInfo, stats: ConnStats, cause: CloseCause) {
        let _ = self.0.send(Ev::Close(stats, cause));
    }
    fn on_blocked(&self, _: &ConnInfo, method: &str, reason: &str) {
        let _ = self.0.send(Ev::Blocked(method.into(), reason.into()));
    }
    fn on_navigation(&self, _: &ConnInfo, url: &url::Url, via: &'static str) {
        let _ = self.0.send(Ev::Nav(url.to_string(), via));
    }
    fn on_upstream_rejected(&self, _: &ConnInfo, status: u16) {
        let _ = self.0.send(Ev::Rejected(status));
    }
}

pub fn conn_info() -> ConnInfo {
    ConnInfo {
        session: SessionId::generate(),
        team: TeamName::parse("web").unwrap(),
        principal: "alice@example.com".into(),
        auth: AttachAuth::Owner,
        kind: ConnKind::Playwright,
        remote: "127.0.0.1".parse().unwrap(),
    }
}

#[derive(Clone)]
struct FrontState {
    target: PlaywrightTarget,
    hooks: Arc<dyn ProxyHooks>,
    limits: ProxyLimits,
    stop: Stop,
    outcomes: Arc<Mutex<Vec<UpgradeOutcome>>>,
}

/// A broker front: an axum server whose `/playwright` route calls `proxy_upgrade`.
pub struct Front {
    pub addr: SocketAddr,
    pub events: mpsc::UnboundedReceiver<Ev>,
    pub outcomes: Arc<Mutex<Vec<UpgradeOutcome>>>,
}

async fn handler(State(st): State<FrontState>, req: Request) -> Response {
    let r = proxy_upgrade(
        req,
        st.target.clone(),
        conn_info(),
        st.hooks.clone(),
        st.limits,
        st.stop.clone(),
    )
    .await;
    let outcome = *r.extensions().get::<UpgradeOutcome>().unwrap();
    st.outcomes.lock().unwrap().push(outcome);
    r
}

pub async fn front(target: PlaywrightTarget, limits: ProxyLimits, stop: Stop) -> Front {
    let (tx, events) = mpsc::unbounded_channel();
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let st = FrontState {
        target,
        hooks: Arc::new(Recorder(tx)),
        limits,
        stop,
        outcomes: outcomes.clone(),
    };
    let app = Router::new()
        .route("/playwright", get(handler))
        .route("/playwright/{minor}", get(handler))
        .with_state(st);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Front {
        addr,
        events,
        outcomes,
    }
}

impl Front {
    pub async fn next_event(&mut self) -> Ev {
        tokio::time::timeout(Duration::from_secs(10), self.events.recv())
            .await
            .expect("no hook event within 10 s")
            .expect("hooks dropped")
    }

    pub fn outcomes(&self) -> Vec<UpgradeOutcome> {
        self.outcomes.lock().unwrap().clone()
    }
}

/// Whom the live-view tests count their frames for.
pub fn budget_key() -> faststeer_proxy::budget::BudgetKey {
    let c = conn_info();
    faststeer_proxy::budget::BudgetKey {
        session: c.session,
        team: c.team,
    }
}
