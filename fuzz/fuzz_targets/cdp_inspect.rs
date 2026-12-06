#![no_main]

use faststeer_proxy::cdp::{
    CdpPolicy, ClientMessage, Verdict, check_client_message, inspect, is_pod_local,
    upload_path_allowed,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use serde_json::value::RawValue;

const DENIED: &[&str] = &[
    "Target.sendMessageToTarget",
    "Target.exposeDevToolsProtocol",
    "Target.setRemoteLocations",
    "Browser.crash",
    "Browser.crashGpuProcess",
    "Browser.executeBrowserCommand",
    "Network.loadNetworkResource",
    "Target.openDevTools",
];

const DENIED_DOMAINS: &[&str] = &["tethering.", "systeminfo.", "extensions.", "pwa."];

fn navigable(u: &url::Url) -> bool {
    (matches!(u.scheme(), "http" | "https") || u.as_str() == "about:blank") && !is_pod_local(u)
}

/// A forwarded request rewrite (`Fetch.continueRequest`) has no URL or a navigable one.
fn rewrite_ok(p: &Value) -> bool {
    match p.get("url") {
        None => true,
        Some(Value::String(u)) => {
            let t = u.trim_matches(|c: char| c.is_ascii_whitespace());
            url::Url::parse(t).is_ok_and(|u| navigable(&u))
        }
        Some(_) => false,
    }
}

/// A forwarded drag carries no files outside `/tmp/`.
fn drag_ok(p: &Value) -> bool {
    match p.get("data").and_then(|d| d.get("files")) {
        None | Some(Value::Null) => true,
        Some(Value::Array(f)) => f.iter().all(|f| f.as_str().is_some_and(upload_path_allowed)),
        Some(_) => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let policy = CdpPolicy {
        allow_client_proxy: flags & 1 == 1,
        max_client_message: 1 << 20,
        ..CdpPolicy::default()
    };
    match check_client_message(text, &policy) {
        ClientMessage::Forward { navigation } => {
            if let Some((u, _)) = &navigation {
                assert!(navigable(u), "forwarded navigation to {u}");
            }
            let v: Value = serde_json::from_str(text).expect("a forwarded message is JSON");
            let m = v["method"]
                .as_str()
                .expect("a forwarded message has a method");
            for d in DENIED {
                assert!(!m.eq_ignore_ascii_case(d), "forwarded {m}");
            }
            let lower = m.to_ascii_lowercase();
            for d in DENIED_DOMAINS {
                assert!(!lower.starts_with(d), "forwarded {m}");
            }
            if lower == "fetch.continuerequest" || lower == "network.continueinterceptedrequest" {
                assert!(rewrite_ok(&v["params"]), "{m} forwarded with a rewritten URL");
            }
            if lower == "input.dispatchdragevent" {
                assert!(drag_ok(&v["params"]), "{m} forwarded with files");
            }
            if lower == "page.navigate" {
                assert!(
                    navigation.is_some(),
                    "Page.navigate forwarded without a URL check"
                );
            }
            if lower == "target.createtarget" && navigation.is_none() {
                assert_eq!(
                    v["params"]["url"], "",
                    "createTarget forwarded without a URL check"
                );
            }
            if lower == "target.createbrowsercontext" && !policy.allow_client_proxy {
                let p = &v["params"];
                assert!(p.get("proxyServer").is_none() && p.get("proxyBypassList").is_none());
            }
        }
        ClientMessage::Rewritten { text: out } => match check_client_message(&out, &policy) {
            ClientMessage::Forward { .. } => {}
            other => panic!("a rewritten message is not accepted as it is: {other:?}"),
        },
        ClientMessage::Blocked { reply, .. } => {
            let v: Value = serde_json::from_str(&reply).expect("the reply is JSON");
            assert_eq!(v["error"]["code"], -32000);
        }
        ClientMessage::Invalid(_) => {}
    }
    if let Some(i) = text.find('\u{1}') {
        let (method, params) = (&text[..i], &text[i + 1..]);
        let raw = serde_json::from_str::<&RawValue>(params).ok();
        if let Verdict::Navigation { url, .. } = inspect(method, raw, &policy) {
            assert!(navigable(&url), "navigation to {url}");
        }
    }
});
