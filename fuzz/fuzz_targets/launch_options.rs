#![no_main]

use faststeer_core::ids::TeamName;
use faststeer_core::model::{ResolvedImage, Resources};
use faststeer_core::policy::{TeamPolicy, filter_launch_options};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let Ok(raw) = std::str::from_utf8(rest) else {
        return;
    };
    let mut team = TeamPolicy::builtin(TeamName::parse("web").expect("team name"));
    team.allow_client_proxy = flags & 1 == 1;
    let image = ResolvedImage {
        key: "playwright-1.65".into(),
        image: "mcr.microsoft.com/playwright@sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
        server_image: None,
        version: "1.65".into(),
        run_as_user: 1001,
        port: 3000,
        cdp_port: None,
        resources: Resources::default(),
        channels: vec!["chromium".into(), "chrome".into()],
    };
    let Ok(f) = filter_launch_options(raw, &team, &image) else {
        return;
    };
    let Some(h) = f.header else {
        return;
    };
    assert!(
        http::HeaderValue::from_str(&h).is_ok(),
        "filtered launch options are not a valid header value"
    );
    let v: Value = serde_json::from_str(&h).expect("filtered launch options are JSON");
    let o = v
        .as_object()
        .expect("filtered launch options are an object");
    assert_eq!(o.get("headless"), Some(&Value::Bool(true)));
    for (k, val) in o {
        match k.as_str() {
            "headless" | "channel" => {}
            "timeout" => assert!(val.as_f64().is_some_and(|t| (0.0..=60_000.0).contains(&t))),
            "slowMo" => assert!(val.as_f64().is_some_and(|t| (0.0..=2_000.0).contains(&t))),
            "proxy" => assert!(team.allow_client_proxy && val.is_object()),
            other => panic!("launch option {other} kept"),
        }
    }
});
