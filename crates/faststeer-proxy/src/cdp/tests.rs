//! Unit tests of the CDP filter and discovery rewriting.

use serde_json::{Value, json};

use super::*;

fn policy() -> CdpPolicy {
    CdpPolicy::default()
}

fn raw(v: &Value) -> Box<serde_json::value::RawValue> {
    serde_json::value::to_raw_value(v).unwrap()
}

fn check(method: &str, params: Value) -> Verdict {
    inspect(method, Some(&raw(&params)), &policy())
}

fn blocked(v: &Verdict) -> Option<(&'static str, &str)> {
    match v {
        Verdict::Block { method, reason } => Some((method, reason.as_str())),
        _ => None,
    }
}

const BAD_URLS: &[&str] = &[
    "file:///etc/passwd",
    "FILE:///etc/passwd",
    "FiLe:///etc/passwd",
    " file:///etc/passwd",
    "\tfile:///etc/passwd",
    "\nfile:///etc/passwd",
    "fi\tle:///etc/passwd",
    "fi\nle:///etc/passwd",
    "\u{0}file:///etc/passwd",
    "\u{1f}file:///etc/passwd",
    "file:/etc/passwd",
    "file:etc/passwd",
    "file://localhost/etc/passwd",
    "file%3A///etc/passwd",
    "%66ile:///etc/passwd",
    "chrome://settings",
    "CHROME://settings",
    "chrome-untrusted://print",
    "devtools://devtools/bundled/inspector.html",
    "view-source:file:///etc/passwd",
    "view-source:https://example.com/",
    "javascript:alert(1)",
    " JavaScript:alert(1)",
    "data:text/html,<script>1</script>",
    "blob:https://example.com/8c5a7a3a-0000-0000-0000-000000000000",
    "about:srcdoc",
    "about:blank#x",
    "about:blank?x",
    "chrome-extension://abc/x.html",
    "filesystem:https://example.com/temporary/x",
    "ws://example.com/",
    "ftp://example.com/",
    "/etc/passwd",
    "",
    "   ",
    "\u{a0}https://example.com/",
];

const GOOD_URLS: &[&str] = &[
    "https://example.com/",
    "http://example.com/a?b=c#d",
    "HTTPS://EXAMPLE.COM/",
    " https://example.com/ ",
    "about:blank",
    "http://198.51.100.7:8080/",
];

#[test]
fn navigation_urls_follow_the_url_policy() {
    for m in ["Page.navigate", "Target.createTarget"] {
        for u in BAD_URLS {
            if m == "Target.createTarget" && u.is_empty() {
                continue;
            }
            let v = check(m, json!({ "url": u }));
            let (method, reason) = blocked(&v).unwrap_or_else(|| panic!("{m} {u:?}: {v:?}"));
            assert_eq!(method, m);
            assert!(
                reason.contains("cannot be opened") || reason.contains("not valid"),
                "{reason}"
            );
            assert!(
                !reason.contains("passwd"),
                "reason echoes the URL: {reason}"
            );
        }
        for u in GOOD_URLS {
            match check(m, json!({ "url": u })) {
                Verdict::Navigation { url, via } => {
                    assert_eq!(via, m);
                    assert!(matches!(url.scheme(), "http" | "https" | "about"));
                }
                v => panic!("{m} {u:?}: {v:?}"),
            }
        }
    }
}

#[test]
fn url_reasons_name_the_scheme_only() {
    let v = check("Page.navigate", json!({"url": "FILE:///etc/passwd"}));
    assert_eq!(
        blocked(&v).unwrap().1,
        "file URLs cannot be opened; only http, https and about:blank are allowed"
    );
    let v = check("Page.navigate", json!({"url": "nope"}));
    assert_eq!(
        blocked(&v).unwrap().1,
        "the URL is not valid; only http, https and about:blank can be opened"
    );
}

#[test]
fn create_target_empty_url_is_about_blank() {
    assert_eq!(
        check("Target.createTarget", json!({"url": ""})),
        Verdict::Forward
    );
    assert!(blocked(&check("Page.navigate", json!({"url": ""}))).is_some());
}

#[test]
fn navigation_needs_a_string_url() {
    for p in [
        json!({}),
        json!({"url": null}),
        json!({"url": 1}),
        json!({"url": ["file:///etc/passwd"]}),
        json!({"url": {"href": "file:///etc/passwd"}}),
        json!({"URL": "file:///etc/passwd"}),
    ] {
        for m in ["Page.navigate", "Target.createTarget"] {
            let v = check(m, p.clone());
            assert_eq!(blocked(&v).unwrap().1, format!("{m} needs a string url"));
        }
    }
    assert!(blocked(&inspect("Page.navigate", None, &policy())).is_some());
    let not_object = raw(&json!(["file:///etc/passwd"]));
    let v = inspect("Page.navigate", Some(&not_object), &policy());
    assert_eq!(blocked(&v).unwrap().1, "params must be a JSON object");
}

#[test]
fn method_names_match_without_case() {
    for m in ["page.navigate", "PAGE.NAVIGATE", "Page.Navigate"] {
        let v = check(m, json!({"url": "file:///etc/passwd"}));
        assert_eq!(blocked(&v).unwrap().0, "Page.navigate");
    }
    for m in [
        "target.sendMessageToTarget",
        "TARGET.SENDMESSAGETOTARGET",
        "tethering.bind",
        "SYSTEMINFO.getInfo",
        "browser.CRASH",
    ] {
        assert!(blocked(&check(m, json!({}))).is_some(), "{m}");
    }
    assert_eq!(check("Page.navigateX", json!({})), Verdict::Forward);
    assert_eq!(check(" Page.navigate", json!({})), Verdict::Forward);
}

#[test]
fn denied_methods() {
    let cases = [
        ("Target.sendMessageToTarget", "Target.sendMessageToTarget"),
        (
            "Target.exposeDevToolsProtocol",
            "Target.exposeDevToolsProtocol",
        ),
        ("Target.setRemoteLocations", "Target.setRemoteLocations"),
        ("Browser.crash", "Browser.crash"),
        ("Browser.crashGpuProcess", "Browser.crashGpuProcess"),
        ("Tethering.bind", "Tethering.*"),
        ("Tethering.unbind", "Tethering.*"),
        ("SystemInfo.getInfo", "SystemInfo.*"),
        ("SystemInfo.getProcessInfo", "SystemInfo.*"),
        ("SystemInfo.", "SystemInfo.*"),
    ];
    for (m, canonical) in cases {
        let v = check(m, json!({}));
        assert_eq!(blocked(&v).unwrap().0, canonical, "{m}");
        let v = inspect(m, None, &policy());
        assert_eq!(blocked(&v).unwrap().0, canonical, "{m} without params");
    }
}

#[test]
fn send_message_to_target_is_blocked_whatever_it_wraps() {
    for inner in [
        json!({"id": 1, "method": "Runtime.evaluate", "params": {"expression": "1"}}).to_string(),
        json!({"id": 1, "method": "Page.navigate", "params": {"url": "file:///etc/passwd"}})
            .to_string(),
        json!({"id": 1, "method": "Target.sendMessageToTarget", "params": {"message": "{}"}})
            .to_string(),
        "not json".to_string(),
    ] {
        let v = check(
            "Target.sendMessageToTarget",
            json!({"sessionId": "S", "message": inner}),
        );
        let (m, reason) = blocked(&v).unwrap();
        assert_eq!(m, "Target.sendMessageToTarget");
        assert!(reason.contains("flatten: true"));
    }
}

#[test]
fn forwarded_methods() {
    for (m, p) in [
        ("Page.reload", json!({})),
        ("Page.navigateToHistoryEntry", json!({"entryId": 3})),
        ("Browser.close", json!({})),
        ("Browser.getVersion", json!({})),
        (
            "Browser.grantPermissions",
            json!({"permissions": ["geolocation"]}),
        ),
        (
            "Runtime.evaluate",
            json!({"expression": "location = 'file:///etc/passwd'"}),
        ),
        ("Network.enable", json!({})),
        ("Fetch.enable", json!({})),
        ("Storage.getCookies", json!({})),
        ("Input.dispatchKeyEvent", json!({"type": "keyDown"})),
        ("Emulation.setDeviceMetricsOverride", json!({})),
        (
            "Target.attachToTarget",
            json!({"targetId": "X", "flatten": true}),
        ),
        (
            "Target.attachToTarget",
            json!({"targetId": "X", "flatten": false}),
        ),
        (
            "Target.setAutoAttach",
            json!({"autoAttach": true, "flatten": true}),
        ),
        ("Unknown.method", json!({"url": "file:///etc/passwd"})),
    ] {
        assert_eq!(check(m, p), Verdict::Forward, "{m}");
    }
}

#[test]
fn context_proxy() {
    for p in [
        json!({"proxyServer": "http://10.0.0.1:3128"}),
        json!({"proxyBypassList": "<-loopback>"}),
        json!({"proxyServer": ""}),
        json!({"proxyServer": null}),
        json!({"disposeOnDetach": true, "proxyServer": "socks5://203.0.113.5:1080"}),
    ] {
        let v = check("Target.createBrowserContext", p.clone());
        let (m, reason) = blocked(&v).unwrap();
        assert_eq!(m, "Target.createBrowserContext");
        assert!(reason.contains("proxy"));
        let allow = CdpPolicy {
            allow_client_proxy: true,
            ..CdpPolicy::default()
        };
        assert_eq!(
            inspect("Target.createBrowserContext", Some(&raw(&p)), &allow),
            Verdict::Forward
        );
    }
    assert_eq!(
        check(
            "Target.createBrowserContext",
            json!({"disposeOnDetach": true})
        ),
        Verdict::Forward
    );
    assert_eq!(
        inspect("Target.createBrowserContext", None, &policy()),
        Verdict::Forward
    );
}

#[test]
fn download_paths() {
    for ok in [
        "/tmp/downloads",
        "/tmp/downloads/",
        "/tmp/downloads/a",
        "//tmp//downloads//a",
    ] {
        assert!(download_path_allowed(ok), "{ok}");
    }
    for bad in [
        "/tmp",
        "/tmp/",
        "/tmp/downloadsX",
        "/tmp/downloads/../profile",
        "/tmp/downloads/./x/..",
        "/tmp/./downloads",
        "tmp/downloads",
        "/etc",
        "",
        "/tmp/downloads/\0",
        "/TMP/downloads",
    ] {
        assert!(!download_path_allowed(bad), "{bad:?}");
    }
    for m in ["Browser.setDownloadBehavior", "Page.setDownloadBehavior"] {
        assert_eq!(
            check(m, json!({"behavior": "allow"})),
            Verdict::Forward,
            "{m}"
        );
        assert_eq!(
            check(
                m,
                json!({"behavior": "allow", "downloadPath": "/tmp/downloads/x"})
            ),
            Verdict::Forward
        );
        for outside in [
            "/tmp/playwright-artifacts-AbC123",
            "/tmp/downloads/../../etc",
            "/root",
            "relative",
        ] {
            match check(
                m,
                json!({"behavior": "allowAndName", "browserContextId": "C", "downloadPath": outside, "eventsEnabled": true}),
            ) {
                Verdict::Rewrite { method, params } => {
                    assert_eq!(method, m);
                    assert_eq!(params["downloadPath"], "/tmp/downloads");
                    assert_eq!(params["browserContextId"], "C");
                    assert_eq!(params["behavior"], "allowAndName");
                    assert_eq!(params["eventsEnabled"], true);
                }
                v => panic!("{m} {outside}: {v:?}"),
            }
        }
        for not_string in [json!(1), json!(["/tmp/downloads"]), json!(null)] {
            let v = check(m, json!({"behavior": "allow", "downloadPath": not_string}));
            assert_eq!(blocked(&v).unwrap().1, "downloadPath must be a string");
        }
    }
}

#[test]
fn file_inputs() {
    let ok = |files: Value| {
        check(
            "DOM.setFileInputFiles",
            json!({"files": files, "nodeId": 1}),
        )
    };
    assert_eq!(
        ok(json!(["/tmp/a.txt", "/tmp/dir/b.png"])),
        Verdict::Forward
    );
    assert_eq!(ok(json!([])), Verdict::Forward);
    for bad in [
        json!(["/etc/passwd"]),
        json!(["/tmp/a", "/etc/passwd"]),
        json!(["/tmp/../etc/passwd"]),
        json!(["/tmp/./x"]),
        json!(["tmp/a"]),
        json!(["/tmp"]),
        json!(["/tmp/"]),
        json!(["/proc/self/environ"]),
        json!([1]),
        json!("/tmp/a"),
        json!(null),
    ] {
        let v = ok(bad.clone());
        assert_eq!(
            blocked(&v).unwrap().1,
            "DOM.setFileInputFiles accepts only files under /tmp/",
            "{bad}"
        );
    }
    let v = check("DOM.setFileInputFiles", json!({"nodeId": 1}));
    assert!(blocked(&v).is_some());
}

// ---- whole messages ----

fn msg(text: &str) -> ClientMessage {
    check_client_message(text, &policy())
}

#[test]
fn forwarded_message_reports_navigation() {
    match msg(
        r#"{"id":7,"method":"Page.navigate","params":{"url":"https://example.com/"},"sessionId":"AB"}"#,
    ) {
        ClientMessage::Forward {
            navigation: Some((u, via)),
        } => {
            assert_eq!(u.as_str(), "https://example.com/");
            assert_eq!(via, "Page.navigate");
        }
        m => panic!("{m:?}"),
    }
    assert_eq!(
        msg(r#"{"id":1,"method":"Runtime.enable"}"#),
        ClientMessage::Forward { navigation: None }
    );
    assert_eq!(
        msg(r#"  {"id":1,"method":"Runtime.enable","params":null}  "#),
        ClientMessage::Forward { navigation: None }
    );
    assert_eq!(
        msg(r#"{"id":1,"method":"Runtime.enable","params":{},"extra":{"a":[1,2]}}"#),
        ClientMessage::Forward { navigation: None }
    );
}

#[test]
fn blocked_reply_shape_with_and_without_session() {
    let m = msg(
        r#"{"id":42,"sessionId":"9A1F","method":"Page.navigate","params":{"url":"file:///etc/passwd"}}"#,
    );
    let ClientMessage::Blocked {
        method,
        reason,
        reply,
    } = m
    else {
        panic!("{m:?}")
    };
    assert_eq!(method, "Page.navigate");
    let v: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(
        v,
        json!({"id": 42, "sessionId": "9A1F", "error": {"code": -32000, "message": format!("FastSteer policy: {reason}")}})
    );
    assert!(!reply.contains("passwd"));
    let m = msg(r#"{"id":-3,"method":"Browser.crash"}"#);
    let ClientMessage::Blocked { reply, .. } = m else {
        panic!()
    };
    assert_eq!(
        reply,
        r#"{"id":-3,"error":{"code":-32000,"message":"FastSteer policy: Browser.crash is not allowed"}}"#
    );
}

#[test]
fn rewritten_message_keeps_id_and_session() {
    let m = msg(
        r#"{"id":5,"method":"Browser.setDownloadBehavior","sessionId":"S1","params":{"behavior":"allowAndName","downloadPath":"/tmp/playwright-artifacts-x","eventsEnabled":true}}"#,
    );
    let ClientMessage::Rewritten { text } = m else {
        panic!("{m:?}")
    };
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v,
        json!({"id": 5, "method": "Browser.setDownloadBehavior", "sessionId": "S1",
               "params": {"behavior": "allowAndName", "downloadPath": "/tmp/downloads", "eventsEnabled": true}})
    );
}

#[test]
fn escapes_are_decoded_before_the_check() {
    for text in [
        r#"{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Page.navigate","params":{"url":"FILE:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Page.navigate","params":{"url":"\u0000file:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Target.createTarget","params":{"url":"view-source:file:///etc/passwd"}}"#,
    ] {
        assert!(matches!(msg(text), ClientMessage::Blocked { .. }), "{text}");
    }
}

#[test]
fn duplicate_keys_are_refused_everywhere() {
    for text in [
        r#"{"id":1,"method":"Runtime.enable","method":"Page.navigate"}"#,
        r#"{"id":1,"id":2,"method":"Runtime.enable"}"#,
        r#"{"id":1,"method":"Target.createTarget","params":{"url":"about:blank","url":"file:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Page.navigate","params":{"url":"https://example.com/","url":"file:///etc/passwd"}}"#,
        r#"{"id":1,"method":"Runtime.evaluate","params":{"a":{"b":[{"c":1,"c":2}]}}}"#,
        r#"{"id":1,"method":"Runtime.enable","params":{},"params":{}}"#,
        r#"{"id":1,"method":"Runtime.enable","x":{"y":1,"y":1}}"#,
    ] {
        assert_eq!(msg(text), ClientMessage::Invalid(DUPLICATE_KEY), "{text}");
    }
}

#[test]
fn malformed_messages_close_the_socket() {
    for text in [
        "",
        "null",
        "[]",
        "42",
        r#""Page.navigate""#,
        "{",
        "not json",
        r#"{"method":"Runtime.enable"}"#,
        r#"{"id":1}"#,
        r#"{"id":"1","method":"Runtime.enable"}"#,
        r#"{"id":1.0,"method":"Runtime.enable"}"#,
        r#"{"id":1.5,"method":"Runtime.enable"}"#,
        r#"{"id":null,"method":"Runtime.enable"}"#,
        r#"{"id":18446744073709551615,"method":"Runtime.enable"}"#,
        r#"{"id":1,"method":7}"#,
        r#"{"id":1,"method":null}"#,
        r#"{"id":1,"method":"Runtime.enable","sessionId":5}"#,
        r#"{"id":1,"method":"Runtime.enable","params":[]}"#,
        r#"{"id":1,"method":"Runtime.enable","params":"x"}"#,
        r#"{"id":1,"method":"Runtime.enable","params":1}"#,
        r#"{"id":1,"method":"Runtime.enable"} {"id":2,"method":"Page.navigate"}"#,
        r#"{"id":1,"method":"Runtime.enable"}x"#,
        r#"{"id":1,"method":"Runtime.enable","params":{"a":"\ud800"}}"#,
        r#"{"id":1,"method":"Runtime.enable",}"#,
        "{'id':1,'method':'Runtime.enable'}",
        r#"{"id":1,"method":"Runtime.enable","params":{"n":1e999}}"#,
    ] {
        assert_eq!(msg(text), ClientMessage::Invalid(NOT_A_COMMAND), "{text}");
    }
}

#[test]
fn deep_nesting_does_not_overflow() {
    let deep = format!(
        r#"{{"id":1,"method":"Runtime.evaluate","params":{{"a":{}1{}}}}}"#,
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert_eq!(msg(&deep), ClientMessage::Invalid(NOT_A_COMMAND));
    let deep_extra = format!(
        r#"{{"id":1,"method":"Runtime.enable","x":{}1{}}}"#,
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert_eq!(msg(&deep_extra), ClientMessage::Invalid(NOT_A_COMMAND));
}

#[test]
fn single_fields_have_limits() {
    let long = "x".repeat(1025);
    for text in [
        format!(r#"{{"id":1,"method":"{long}"}}"#),
        format!(r#"{{"id":1,"method":"Runtime.enable","sessionId":"{long}"}}"#),
    ] {
        assert_eq!(msg(&text), ClientMessage::Invalid(NOT_A_COMMAND));
    }
    let url = format!("https://example.com/{}", "a".repeat(2 * 1024 * 1024));
    assert_eq!(
        blocked(&check("Page.navigate", json!({"url": url}))),
        Some(("Page.navigate", "the URL is longer than 2 MiB"))
    );
    let params = json!({"downloadPath": "/var/x", "pad": "x".repeat(64 * 1024)});
    assert_eq!(
        blocked(&check("Browser.setDownloadBehavior", params)),
        Some((
            "Browser.setDownloadBehavior",
            "the params are longer than 64 KiB"
        ))
    );
    let body =
        json!({"requestId": "1", "url": "https://example.com/", "postData": "x".repeat(3 << 20)});
    assert_eq!(check("Fetch.continueRequest", body), Verdict::Forward);
}

#[test]
fn size_limit_is_checked_too() {
    let small = CdpPolicy {
        max_client_message: 64,
        ..CdpPolicy::default()
    };
    let text = format!(
        r#"{{"id":1,"method":"Runtime.evaluate","params":{{"expression":"{}"}}}}"#,
        "x".repeat(100)
    );
    assert_eq!(
        check_client_message(&text, &small),
        ClientMessage::Invalid(TOO_LARGE)
    );
}

// ---- discovery ----

fn base() -> url::Url {
    "wss://faststeer.example.com/cdp/abcdefghijklmnopqrstuvwxyz"
        .parse()
        .unwrap()
}

#[test]
fn ws_base_forms() {
    let id = faststeer_core::SessionId::parse("abcdefghijklmnopqrstuvwxyz").unwrap();
    let public: url::Url = "https://faststeer.example.com".parse().unwrap();
    assert_eq!(
        ws_base(&public, &id, None).as_str(),
        "wss://faststeer.example.com/cdp/abcdefghijklmnopqrstuvwxyz"
    );
    assert_eq!(
        ws_base(&public, &id, Some("fss_tok")).as_str(),
        "wss://faststeer.example.com/cdp/abcdefghijklmnopqrstuvwxyz/t/fss_tok"
    );
    let prefixed: url::Url = "http://198.51.100.4:8080/fs/?q=1#f".parse().unwrap();
    assert_eq!(
        ws_base(&prefixed, &id, None).as_str(),
        "ws://198.51.100.4:8080/fs/cdp/abcdefghijklmnopqrstuvwxyz"
    );
}

#[test]
fn rewrites_version() {
    let body = br#"{"Browser":"HeadlessChrome/159.0.8154.6","Protocol-Version":"1.3",
        "webSocketDebuggerUrl":"ws://192.0.2.10:6000/devtools/browser/a07e2f6c-64f7-4675-a4a1-71581d8463ce"}"#;
    let out: Value = serde_json::from_slice(&rewrite_discovery(body, &base()).unwrap()).unwrap();
    assert_eq!(
        out["webSocketDebuggerUrl"],
        "wss://faststeer.example.com/cdp/abcdefghijklmnopqrstuvwxyz/devtools/browser/a07e2f6c-64f7-4675-a4a1-71581d8463ce"
    );
    assert_eq!(out["Browser"], "HeadlessChrome/159.0.8154.6");
    assert!(!out.to_string().contains("192.0.2.10"));
}

#[test]
fn rewrites_list_with_token_form() {
    let body = br#"[{"description":"","devtoolsFrontendUrl":"https://chrome-devtools-frontend.appspot.com/serve_rev/@x/inspector.html?ws=192.0.2.10:6000/devtools/page/2C10",
        "devtoolsFrontendUrlCompat":"x","id":"2C102082BC053A72A8D6C000A42B9652","title":"about:blank","type":"page","url":"about:blank",
        "webSocketDebuggerUrl":"ws://192.0.2.10:6000/devtools/page/2C102082BC053A72A8D6C000A42B9652"},
        {"id":"B","type":"service_worker","url":"https://example.com/sw.js"}]"#;
    let b: url::Url = format!("{}/t/fss_abc", base()).parse().unwrap();
    let out: Value = serde_json::from_slice(&rewrite_discovery(body, &b).unwrap()).unwrap();
    assert_eq!(
        out[0]["webSocketDebuggerUrl"],
        "wss://faststeer.example.com/cdp/abcdefghijklmnopqrstuvwxyz/t/fss_abc/devtools/page/2C102082BC053A72A8D6C000A42B9652"
    );
    assert!(out[0].get("devtoolsFrontendUrl").is_none());
    assert!(out[0].get("devtoolsFrontendUrlCompat").is_none());
    assert_eq!(out[0]["title"], "about:blank");
    assert_eq!(out[1]["type"], "service_worker");
    assert!(!out.to_string().contains("192.0.2.10"));
}

#[test]
fn unexpected_urls_are_removed() {
    for u in [
        json!("http://192.0.2.10:6000/devtools/page/X"),
        json!("wss://192.0.2.10:6000/devtools/page/X"),
        json!("ws://192.0.2.10:6000/other/page/X"),
        json!("ws://192.0.2.10:6000/devtools/"),
        json!("ws://192.0.2.10:6000/devtools/../json"),
        json!("ws://192.0.2.10:6000/devtools/page//X"),
        json!("ws://192.0.2.10:6000/devtools/page/X?ws=1"),
        json!("ws://192.0.2.10:6000/devtools/page/X#f"),
        json!("ws://192.0.2.10:6000/devtools/page/%2e%2e"),
        json!("ws://192.0.2.10:6000"),
        json!(1),
        json!(null),
    ] {
        let body = serde_json::to_vec(&json!({"webSocketDebuggerUrl": u, "id": "X"})).unwrap();
        let out: Value =
            serde_json::from_slice(&rewrite_discovery(&body, &base()).unwrap()).unwrap();
        assert!(out.get("webSocketDebuggerUrl").is_none(), "{u}");
        assert_eq!(out["id"], "X");
    }
}

#[test]
fn rewrite_refuses_other_shapes() {
    assert_eq!(
        rewrite_discovery(b"not json", &base()),
        Err(RewriteError::NotJson)
    );
    assert_eq!(rewrite_discovery(b"", &base()), Err(RewriteError::NotJson));
    for s in [&b"1"[..], b"\"x\"", b"null", b"[1]", b"[{}, []]"] {
        assert_eq!(rewrite_discovery(s, &base()), Err(RewriteError::Shape));
    }
    assert!(rewrite_discovery(b"[]", &base()).is_ok());
    let deep = format!("[{}]", "[".repeat(10_000) + &"]".repeat(10_000));
    assert!(rewrite_discovery(deep.as_bytes(), &base()).is_err());
}

#[test]
fn rewrite_keeps_only_the_strings_chrome_sends() {
    let body = br#"[{"id":"A","title":"t\u00e9","parentId":"B","attached":true,"x":{"y":[1]},"type":5,"url":["a"]}]"#;
    let out: Value = serde_json::from_slice(&rewrite_discovery(body, &base()).unwrap()).unwrap();
    assert_eq!(
        out,
        json!([{"id": "A", "title": "t\u{e9}", "parentId": "B"}])
    );
    let list = |n: usize| format!("[{}]", vec!["{}"; n].join(","));
    assert!(rewrite_discovery(list(1024).as_bytes(), &base()).is_ok());
    assert_eq!(
        rewrite_discovery(list(1025).as_bytes(), &base()),
        Err(RewriteError::Shape)
    );
}

#[test]
fn new_url_decoding() {
    assert_eq!(
        decode_new_url("file%3A%2F%2F%2Fetc%2Fpasswd").as_deref(),
        Some("file:///etc/passwd")
    );
    assert_eq!(
        decode_new_url("https://example.com/?a=b+c").as_deref(),
        Some("https://example.com/?a=b+c")
    );
    assert_eq!(decode_new_url("%zz%4").as_deref(), Some("%zz%4"));
    assert_eq!(decode_new_url("%66ile:").as_deref(), Some("file:"));
    assert_eq!(decode_new_url("%ff"), None);
    assert_eq!(decode_new_url("").as_deref(), Some(""));
}

/// S1-03: navigations and `/json/new` to the pod's own host are refused whatever the port and the
/// spelling.
#[test]
fn s1_03_navigation_to_the_pods_own_host_is_blocked() {
    const LOCAL: &[&str] = &[
        "http://127.0.0.1:6000/json/version",
        "http://127.0.0.1:9222/json/new?file:///etc/passwd",
        "http://127.1.2.3/",
        "http://0x7f.1:9223/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://localhost:9222/",
        "http://LOCALHOST./",
        "https://a.b.localhost/",
        "http://0.0.0.0:9222/",
        "http://0/",
        "http://[::1]:9222/",
        "http://[::]/",
        "http://[::ffff:127.0.0.1]:9222/",
        "http://[::ffff:7f00:1]/",
        "http://[fe80::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.20.10:53/",
        " http://127.0.0.1/",
    ];
    for u in LOCAL {
        for m in ["Page.navigate", "Target.createTarget"] {
            let v = check(m, json!({ "url": u }));
            assert_eq!(
                blocked(&v),
                Some((
                    if m == "Page.navigate" {
                        "Page.navigate"
                    } else {
                        "Target.createTarget"
                    },
                    LOCAL_HOST_REASON
                )),
                "{m} {u}"
            );
        }
        assert_eq!(check_url(u).unwrap_err(), LOCAL_HOST_REASON, "{u}");
    }
    for u in [
        "http://198.51.100.7:9222/",
        "https://localhost.example.com/",
        "https://example.com/localhost",
        "http://[2001:db8::1]/",
        "http://10.0.0.1/",
        "about:blank",
    ] {
        assert!(check_url(u).is_ok(), "{u}");
    }
}

/// S1-07: `Input.dispatchDragEvent` gets the `DOM.setFileInputFiles` rule (files only under
/// `/tmp/`); a drag without files is forwarded (Playwright's drag and drop).
#[test]
fn s1_07_drag_event_files_are_limited_to_tmp() {
    let m = "Input.dispatchDragEvent";
    for files in [
        json!(["/etc/passwd"]),
        json!(["/tmp/ok.txt", "/proc/self/environ"]),
        json!(["/tmp/../etc/passwd"]),
        json!(["tmp/x"]),
        json!([1]),
        json!("/tmp/x"),
        json!({"0": "/etc/passwd"}),
    ] {
        let p = json!({"type": "drop", "x": 1, "y": 1, "data": {"items": [], "files": files, "dragOperationsMask": 1}});
        assert_eq!(
            blocked(&check(m, p)),
            Some((m, "Input.dispatchDragEvent accepts only files under /tmp/")),
            "{files}"
        );
    }
    for data in [json!(1), json!("x"), json!([])] {
        assert!(blocked(&check(m, json!({"type": "drop", "data": data}))).is_some());
    }
    for p in [
        json!({"type": "dragEnter", "x": 1, "y": 1, "data": {"items": [{"mimeType": "text/plain", "data": "x"}], "dragOperationsMask": 1}}),
        json!({"type": "drop", "x": 1, "y": 1, "data": {"items": [], "files": [], "dragOperationsMask": 1}}),
        json!({"type": "drop", "x": 1, "y": 1, "data": {"items": [], "files": null, "dragOperationsMask": 1}}),
        json!({"type": "drop", "x": 1, "y": 1, "data": {"items": [], "files": ["/tmp/upload/a.txt"], "dragOperationsMask": 1}}),
        json!({"type": "dragCancel", "x": 1, "y": 1}),
    ] {
        assert_eq!(check(m, p.clone()), Verdict::Forward, "{p}");
    }
    assert!(
        blocked(&check(
            "input.DISPATCHDRAGEVENT",
            json!({"data": {"files": ["/etc/passwd"]}})
        ))
        .is_some()
    );
}

/// S1-07: a URL that `Fetch.continueRequest` (or the older `Network.continueInterceptedRequest`)
/// rewrites a request to must pass the navigation policy and must not point at the pod.
/// Requests continued as they are, and rewrites to ordinary sites (Playwright's
/// `route.continue({url})`), pass.
#[test]
fn s1_07_request_rewrites_toward_the_pod_are_blocked() {
    for m in [
        "Fetch.continueRequest",
        "Network.continueInterceptedRequest",
    ] {
        for u in [
            "http://127.0.0.1:9222/json/new?file:///etc/passwd",
            "http://localhost:6000/json/new",
            "http://[::1]:9223/json/new",
            "file:///etc/passwd",
            "chrome://version",
        ] {
            let v = check(m, json!({"requestId": "r1", "url": u, "method": "PUT"}));
            assert_eq!(blocked(&v).map(|b| b.0), Some(m), "{m} {u}");
        }
        assert!(blocked(&check(m, json!({"requestId": "r1", "url": 7}))).is_some());
        assert_eq!(
            check(m, json!({"requestId": "r1", "method": "PUT"})),
            Verdict::Forward
        );
        assert_eq!(
            check(
                m,
                json!({"requestId": "r1", "url": "https://example.com/other", "method": "POST"})
            ),
            Verdict::Forward
        );
    }
}

/// Methods the review (I-03) and the proxy author flagged: absent or refused in today's headless
/// shell, unfiltered in a full Chrome. Playwright and Puppeteer connect flows use none of them.
#[test]
fn s1_info_methods_are_denied() {
    for (m, canonical) in [
        ("Network.loadNetworkResource", "Network.loadNetworkResource"),
        ("Target.openDevTools", "Target.openDevTools"),
        (
            "Browser.executeBrowserCommand",
            "Browser.executeBrowserCommand",
        ),
        ("Extensions.loadUnpacked", "Extensions.*"),
        ("extensions.getStorageItems", "Extensions.*"),
        ("PWA.install", "PWA.*"),
        ("pwa.launch", "PWA.*"),
    ] {
        assert_eq!(
            blocked(&check(m, json!({}))).map(|b| b.0),
            Some(canonical),
            "{m}"
        );
    }
    assert_eq!(check("PWAX.install", json!({})), Verdict::Forward);
    assert_eq!(check("Network.enable", json!({})), Verdict::Forward);
}
