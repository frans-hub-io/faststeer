#![no_main]

use faststeer_core::policy::check_navigation_url;
use faststeer_proxy::cdp::{decode_new_url, rewrite_discovery};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

const BASE: &str = "wss://faststeer.example.com/cdp/abcdefghijklmnopqrstuvwxyz/t/fss_x";

fn check(m: &Map<String, Value>) {
    assert!(!m.keys().any(|k| k.starts_with("devtoolsFrontendUrl")));
    if let Some(u) = m.get("webSocketDebuggerUrl") {
        let s = u.as_str().expect("a rewritten URL is a string");
        let rest = s
            .strip_prefix(BASE)
            .and_then(|r| r.strip_prefix("/devtools/"))
            .unwrap_or_else(|| panic!("not rewritten: {s}"));
        assert!(!rest.is_empty());
        assert!(
            rest.split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        );
        assert!(!rest.contains(['?', '#', '%', '\\', ':', '@']));
    }
}

fuzz_target!(|data: &[u8]| {
    let base: url::Url = BASE.parse().expect("base URL");
    if let Ok(out) = rewrite_discovery(data, &base) {
        let v: Value = serde_json::from_slice(&out).expect("rewritten output is JSON");
        match &v {
            Value::Object(m) => check(m),
            Value::Array(items) => {
                for i in items {
                    check(i.as_object().expect("list items are objects"));
                }
            }
            _ => panic!("rewritten output is not an object or a list"),
        }
    }
    if let Ok(s) = std::str::from_utf8(data)
        && let Some(u) = decode_new_url(s)
    {
        let _ = check_navigation_url(&u);
    }
});
