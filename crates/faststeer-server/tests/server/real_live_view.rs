//! Gated by `FASTSTEER_TEST_CHROME`: the live view of an explicit CDP session against a real
//! headless Chromium (the in-memory backend's pod address replaced by the local browser): JPEG
//! frames arrive, and a CDP command sent by the viewer closes the socket with 1008 without
//! reaching the browser.

use std::sync::Arc;
use std::time::Duration;

use faststeer_core::testing::FakeKnobs;
use faststeer_server::cdp_proxy::Cdp;
use faststeer_server::proxy::ProxyLimits;
use franshub_http::ServeOptions;
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use crate::common::*;
use crate::live_view::{ToBrowser, closed, next_json, open_ok};
use crate::real_cdp::{ToLocal, chrome};

async fn evaluate(
    addr: std::net::SocketAddr,
    id: &str,
    token: &str,
    target: &str,
    expr: &str,
) -> Value {
    let url = format!("ws://{addr}/cdp/{id}/t/{token}/devtools/page/{target}");
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    ws.send(Message::text(
        json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": expr, "returnByValue": true}}).to_string(),
    ))
    .await
    .unwrap();
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Message::Text(t) = m {
            let v: Value = serde_json::from_str(t.as_str()).unwrap();
            if v["id"] == 1 {
                let _ = ws.close(None).await;
                return v;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_live_view_frames_and_fs_n12() {
    let Ok(bin) = std::env::var("FASTSTEER_TEST_CHROME") else {
        eprintln!("skipped: set FASTSTEER_TEST_CHROME to run the live view against a real browser");
        return;
    };
    let c = chrome(&bin, "live-view").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let yaml = config_yaml().replace(
        "publicUrl: https://faststeer.example.com",
        &format!("publicUrl: http://{addr}"),
    );
    let app = TestApp::with_extras(
        &yaml,
        FakeKnobs::default(),
        FakeProxy::new(Mode::Accept),
        Some(Arc::new(ToLocal {
            browser: c.addr,
            inner: Cdp {
                limits: ProxyLimits::default(),
                ..Cdp::default()
            },
        })),
        Extras {
            live_view: Some(Arc::new(ToBrowser(c.addr))),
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
    let (id, token, _) = create_cdp(&app, CI_TOKEN, json!({"team": "web"})).await;
    let mut view = open_ok(addr, &id, CI_TOKEN).await;
    let target = loop {
        let m = next_json(&mut view).await;
        if m["type"] == "targets"
            && let Some(t) = m["items"].as_array().and_then(|a| a.first())
        {
            break t["id"].as_str().unwrap().to_string();
        }
    };
    let r = evaluate(
        addr,
        &id,
        &token,
        &target,
        "document.body.style.background = 'red'; document.title = 'fs-live'; 1",
    )
    .await;
    assert_eq!(r["result"]["result"]["value"], 1, "{r}");
    let jpeg = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match view.next().await {
                Some(Ok(Message::Binary(b))) => return b,
                Some(Ok(_)) => {}
                other => panic!("live view ended: {other:?}"),
            }
        }
    })
    .await
    .expect("no frame within 15 s");
    assert_eq!(&jpeg[..2], &[0xff, 0xd8], "not a JPEG");
    eprintln!("live view frame: {} bytes", jpeg.len());

    // S2-06 and S2-04: a second viewer (a lead, not the owner) shares the screencast, gets the
    // newest frame at once although the page does not repaint, and sees no page title.
    let mut lead = open_ok(addr, &id, LEAD_TOKEN).await;
    let m = next_json(&mut lead).await;
    assert_eq!(m["type"], "targets", "{m}");
    assert!(
        m["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["title"] == ""),
        "{m}"
    );
    let frame = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match lead.next().await {
                Some(Ok(Message::Binary(b))) => return b,
                Some(Ok(_)) => {}
                other => panic!("live view ended: {other:?}"),
            }
        }
    })
    .await
    .expect("the joining viewer got no frame");
    assert_eq!(&frame[..2], &[0xff, 0xd8]);
    let sid = faststeer_core::ids::SessionId::parse(&id).unwrap();
    assert_eq!(app.state.viewers.screencasts_of(&sid), 1);

    view.send(Message::text(
        json!({"id": 99, "method": "Runtime.evaluate", "params": {"expression": "document.title = 'fs-n12-pwned'"}}).to_string(),
    ))
    .await
    .unwrap();
    let (code, reason) = closed(&mut view).await;
    assert_eq!(code, 1008, "{reason}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = evaluate(addr, &id, &token, &target, "document.title").await;
    assert_eq!(
        r["result"]["result"]["value"], "fs-live",
        "the viewer's command reached the browser"
    );
    app.state.hooks.idle().await;
    lead.close(None).await.unwrap();
    eventually("both views end", || {
        app.audit_of("session.view.end").len() == 2
    })
    .await;
    assert_eq!(app.audit_of("session.view.start").len(), 2);
    eventually("the screencast stops with its last viewer", || {
        app.state.viewers.screencasts_of(&sid) == 0
    })
    .await;
    stop.cancel();
}
