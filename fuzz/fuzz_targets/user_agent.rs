#![no_main]

use faststeer_core::playwright::{UaVersion, parse_user_agent, sanitize_client};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(h) = http::HeaderValue::from_bytes(data) else {
        return;
    };
    if let UaVersion::Playwright { full, .. } = parse_user_agent(Some(&h)) {
        assert!(full.len() <= 256);
        assert!(full.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    }
    if let Some(s) = sanitize_client(Some(&h)) {
        assert!(s.len() <= 128, "client is {} bytes", s.len());
        assert!(!s.chars().any(char::is_control));
        assert!(!s.is_empty() && s.trim() == s);
    }
});
