//! Regression tests of the second security review (S2-04, S2-05); S2-01 is in
//! `tests/redaction.rs` and `tests/trace_log.rs`. `s2_control_` tests pin the behaviour around
//! each fix.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use faststeer_core::backend::SessionBackend;
use faststeer_core::hooks::{ConnInfo, ProxyHooks};
use faststeer_core::ids::TargetId;
use faststeer_core::model::{SessionFilter, SessionKind, SessionState};
use faststeer_core::testing::FakeKnobs;
use faststeer_server::cdp_proxy::{CdpProxy, CdpTarget, JsonEndpoint, WsPath};
use faststeer_server::live_view::{TargetInfo, targets_message};
use faststeer_server::proxy::{Stop, UpgradeOutcome};
use franshub_http::ServeOptions;
use futures::SinkExt;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use crate::common::*;
use crate::live_view::{ToBrowser, fake_browser, next_json, open_ok};

// ---------------------------------------------------------------------------------------------
// S2-04: titles in the live-view `targets` message are not reduced for non-owners.
// ---------------------------------------------------------------------------------------------

#[test]
fn s2_04_non_owner_targets_do_not_carry_page_titles_verbatim() {
    let t = TargetInfo {
        id: TargetId::parse("2C102082BC053A72A8D6C000A42B9652").unwrap(),
        url: "https://mail.example.com/inbox/4711?q=salary".into(),
        title: "Re: salary review 2027 - alice@example.com - Inbox (4711)".into(),
        kind: "page".into(),
    };
    let v = targets_message(std::slice::from_ref(&t), false);
    assert_eq!(v["items"][0]["url"], "https://mail.example.com");
    assert_ne!(
        v["items"][0]["title"], t.title,
        "a watcher gets the full page title while the URL is reduced to its origin"
    );
    assert_eq!(v["items"][0]["title"], "");
    let v = targets_message(std::slice::from_ref(&t), true);
    assert_eq!(
        v["items"][0]["title"],
        t.title.as_str(),
        "the owner sees the title"
    );
}

// ---------------------------------------------------------------------------------------------
// S2-05: a live view opened on an implicit `/cdp` session while its client's handshake is in
// flight marks the session "opened"; when that handshake then fails, the session is not ended.
// ---------------------------------------------------------------------------------------------

/// A CDP proxy whose WebSocket handshake waits for the test, then fails (502).
struct GateCdp {
    entered: Notify,
    release: Notify,
}

#[async_trait]
impl CdpProxy for GateCdp {
    async fn proxy_ws(
        &self,
        _req: Request<Body>,
        _target: CdpTarget,
        _path: WsPath,
        _conn: ConnInfo,
        _hooks: Arc<dyn ProxyHooks>,
        _stop: Stop,
    ) -> Response<Body> {
        self.entered.notify_one();
        self.release.notified().await;
        let mut r = Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::from("FastSteer: the browser did not answer"))
            .unwrap();
        r.extensions_mut().insert(UpgradeOutcome::UpstreamFailed);
        r
    }

    async fn proxy_json(
        &self,
        _endpoint: JsonEndpoint,
        _target: &CdpTarget,
        _conn: &ConnInfo,
        _hooks: Arc<dyn ProxyHooks>,
    ) -> Response<Body> {
        Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap()
    }

    async fn browser_ready(&self, _addr: SocketAddr, _timeout: Duration) -> Result<(), String> {
        Ok(())
    }
}

async fn implicit_with_failed_handshake(with_viewer: bool) -> (TestApp, String) {
    let (browser, _seen) = fake_browser().await;
    let gate = Arc::new(GateCdp {
        entered: Notify::new(),
        release: Notify::new(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = TestApp::with_extras(
        &config_yaml(),
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
        Some(gate.clone()),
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
    let router = app.router.clone();
    let client = tokio::spawn(async move {
        use tower::ServiceExt;
        let r = authed("/cdp", CI_TOKEN).body(Body::empty()).unwrap();
        router.oneshot(r).await.unwrap().status()
    });
    tokio::time::timeout(Duration::from_secs(10), gate.entered.notified())
        .await
        .expect("the implicit handshake never reached the proxy");
    let rec = app
        .backend
        .list(&SessionFilter {
            limit: 10,
            ..Default::default()
        })
        .into_iter()
        .find(|r| r.spec.kind == SessionKind::Cdp)
        .expect("implicit session");
    let id = rec.spec.id.to_string();
    let mut ws = None;
    if with_viewer {
        // The owner (or a lead with sessions:watch) opens the live view in the window.
        let mut v = open_ok(addr, &id, CI_TOKEN).await;
        let m = next_json(&mut v).await;
        assert_eq!(m["type"], "targets", "{m}");
        ws = Some(v);
    }
    gate.release.notify_one();
    let status = client.await.unwrap();
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    if let Some(mut v) = ws {
        let _ = v.send(Message::Close(None)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    app.state.hooks.idle().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(stop);
    (app, id)
}

fn still_running(app: &TestApp, id: &str) -> bool {
    app.backend
        .list(&SessionFilter {
            limit: 10,
            ..Default::default()
        })
        .into_iter()
        .any(|r| r.spec.id.as_str() == id && r.state == SessionState::Ready)
}

/// Control: without a viewer the failed handshake ends the implicit session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_control_failed_implicit_handshake_ends_the_session() {
    let (app, id) = implicit_with_failed_handshake(false).await;
    assert!(!still_running(&app, &id), "session still running");
    assert_eq!(app.audit_of("session.end").len(), 1);
}

/// S2-05: with a viewer in the window, the session must still end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_05_live_view_does_not_keep_a_failed_implicit_session_alive() {
    let (app, id) = implicit_with_failed_handshake(true).await;
    assert!(
        !still_running(&app, &id),
        "the implicit session outlived its only client: actions {:?}",
        app.actions()
    );
}
