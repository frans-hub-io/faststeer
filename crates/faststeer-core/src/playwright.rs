//! Version routing: which image serves a Playwright client, read from the `User-Agent` that
//! Playwright itself sends (`Playwright/1.65.1 (x64; linux) node/22.12`), or from the
//! `/playwright/{minor}` path override.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use http::HeaderValue;
use regex::Regex;
use serde_json::json;

use crate::config::Config;
use crate::error::{ErrorCode, ErrorReply};
use crate::limits;
use crate::model::{
    BrowserName, CDP_PORT, CLIENT_MAX_BYTES, PLAYWRIGHT_PORT, PlaywrightMinor, ResolvedImage,
    Resources, truncate_utf8,
};

/// Image map key of the CDP image.
pub const CDP_IMAGE_KEY: &str = "cdp-chromium";

/// Image map key of a Playwright minor: `playwright-1.65`.
pub fn playwright_image_key(m: PlaywrightMinor) -> String {
    format!("playwright-{m}")
}

/// What the `User-Agent` says about the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UaVersion {
    /// A Playwright client.
    Playwright {
        /// `major.minor`.
        minor: PlaywrightMinor,
        /// `major.minor.patch` as sent.
        full: String,
    },
    /// Some other client (or a Playwright version that does not fit `u16`).
    Other,
    /// No `User-Agent`, or an empty one.
    Missing,
}

static UA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Playwright/([0-9]+)\.([0-9]+)\.([0-9]+)").unwrap_or_else(|_| unreachable!())
});

/// The first `max` bytes of a header value as text, cut at the last complete UTF-8 character.
fn header_prefix(v: &HeaderValue, max: usize) -> &str {
    let b = v.as_bytes();
    let b = &b[..b.len().min(max)];
    match std::str::from_utf8(b) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&b[..e.valid_up_to()]).unwrap_or(""),
    }
}

/// Reads the Playwright version from the first 256 bytes of a `User-Agent`, matching
/// `^Playwright/(\d+)\.(\d+)\.(\d+)` with ASCII digits only.
pub fn parse_user_agent(ua: Option<&HeaderValue>) -> UaVersion {
    let Some(ua) = ua else {
        return UaVersion::Missing;
    };
    if ua.as_bytes().iter().all(u8::is_ascii_whitespace) {
        return UaVersion::Missing;
    }
    let s = header_prefix(ua, limits::USER_AGENT_PARSED.default as usize);
    let Some(c) = UA_RE.captures(s) else {
        return UaVersion::Other;
    };
    let num = |i: usize| c.get(i).and_then(|m| m.as_str().parse::<u16>().ok());
    match (num(1), num(2)) {
        (Some(major), Some(minor)) => UaVersion::Playwright {
            minor: PlaywrightMinor { major, minor },
            full: c.get(0).map_or_else(String::new, |m| {
                m.as_str()["Playwright/".len()..].to_string()
            }),
        },
        _ => UaVersion::Other,
    }
}

/// The `User-Agent` as stored on a session: the first 128 bytes, control characters removed;
/// `None` when nothing printable is left.
pub fn sanitize_client(ua: Option<&HeaderValue>) -> Option<String> {
    let ua = ua?;
    let lossy = String::from_utf8_lossy(&ua.as_bytes()[..ua.len().min(4 * CLIENT_MAX_BYTES)]);
    let clean: String = lossy
        .chars()
        .filter(|c| !c.is_control() && *c != char::REPLACEMENT_CHARACTER)
        .collect();
    let out = truncate_utf8(clean.trim(), CLIENT_MAX_BYTES).trim_end();
    (!out.is_empty()).then(|| out.to_string())
}

/// Why no image serves a Playwright request.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VersionError {
    /// The client's minor is not in the image map (428).
    #[error("Playwright client {client} is not supported")]
    Unsupported {
        /// The client version as sent (`1.62.0`), or the path minor (`1.62`).
        client: String,
        /// Supported minors, ascending.
        supported: Vec<PlaywrightMinor>,
    },
    /// No parseable `User-Agent` and no path override (400).
    #[error("the Playwright version is unknown")]
    Unknown,
    /// The `User-Agent` and the path override disagree (400).
    #[error("the Playwright client is {ua} but the path asks for {path}")]
    Mismatch {
        /// Minor from the `User-Agent`.
        ua: PlaywrightMinor,
        /// Minor from the path.
        path: PlaywrightMinor,
    },
    /// The image of that minor does not contain the browser (400).
    #[error("the Playwright image does not provide {0}")]
    BrowserNotInImage(BrowserName),
}

fn join_minors(v: &[PlaywrightMinor]) -> String {
    v.iter()
        .map(|m| m.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

impl VersionError {
    /// HTTP status: 428 for an unsupported version, 400 otherwise.
    pub fn status(&self) -> u16 {
        self.code().status()
    }

    /// The API error code.
    pub fn code(&self) -> ErrorCode {
        match self {
            VersionError::Unsupported { .. } => ErrorCode::PlaywrightVersionUnsupported,
            VersionError::Unknown => ErrorCode::PlaywrightVersionUnknown,
            VersionError::Mismatch { .. } | VersionError::BrowserNotInImage(_) => {
                ErrorCode::BadRequest
            }
        }
    }

    /// The plain-text body the Playwright client prints.
    pub fn text(&self) -> String {
        match self {
            VersionError::Unsupported { client, supported } => {
                let client_minor = {
                    let mut parts = client.split('.');
                    match (parts.next(), parts.next()) {
                        (Some(a), Some(b)) => format!("{a}.{b}"),
                        _ => client.clone(),
                    }
                };
                match supported.last() {
                    Some(newest) => format!(
                        "FastSteer: Playwright client {client} is not supported.\n\
                         Supported Playwright versions: {}.\n\
                         Install a supported version (npm i -D @playwright/test@{newest}) or ask your FastSteer admin to add {client_minor}.",
                        join_minors(supported)
                    ),
                    None => format!(
                        "FastSteer: Playwright client {client} is not supported.\n\
                         No Playwright versions are configured.\n\
                         Ask your FastSteer admin to add {client_minor}."
                    ),
                }
            }
            VersionError::Unknown => "FastSteer: the Playwright version could not be read from the User-Agent header.\n\
                 Connect with a Playwright client, or put the version in the path: /playwright/<major>.<minor>.\n\
                 The supported versions are listed at /api/v1/info."
                .to_string(),
            VersionError::Mismatch { ua, path } => format!(
                "FastSteer: the Playwright client is version {ua}, but the path asks for {path}.\n\
                 Remove the version from the path or connect with a {path} client."
            ),
            VersionError::BrowserNotInImage(b) => {
                format!("FastSteer: the Playwright image for this version does not provide {b}.")
            }
        }
    }

    /// The API reply, with `details.supported` for 428.
    pub fn to_reply(&self) -> ErrorReply {
        let r = ErrorReply::new(self.code(), self.text());
        match self {
            VersionError::Unsupported { supported, .. } => {
                r.with_details(json!({ "supported": supported }))
            }
            VersionError::Mismatch { .. } => r.with_details(json!({ "field": "version" })),
            VersionError::BrowserNotInImage(_) => r.with_details(json!({ "field": "browser" })),
            VersionError::Unknown => r,
        }
    }
}

impl From<VersionError> for ErrorReply {
    fn from(e: VersionError) -> Self {
        e.to_reply()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PlaywrightImage {
    image: String,
    server_image: String,
    browsers: Vec<BrowserName>,
    channels: Vec<String>,
    run_as_user: i64,
}

/// The configured images by Playwright minor, plus the CDP image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageMap {
    playwright: BTreeMap<PlaywrightMinor, PlaywrightImage>,
    cdp: ResolvedImage,
    live_view: bool,
    resources: Resources,
}

/// The Chrome major of an image tag such as `headless-shell:159.0.8154.59@sha256:...`.
pub fn chrome_major_from_image(image: &str) -> Option<String> {
    let name = image.split('@').next().unwrap_or(image);
    let last = name.rsplit('/').next().unwrap_or(name);
    let tag = last.split_once(':')?.1;
    let major: String = tag.chars().take_while(char::is_ascii_digit).collect();
    (!major.is_empty() && major.len() <= 5).then_some(major)
}

impl ImageMap {
    /// Builds the map from configuration; resources come from the resolved `defaults`.
    pub fn from_config(cfg: &Config) -> Self {
        let resources = cfg.defaults_policy().resources;
        let playwright: BTreeMap<_, _> = cfg
            .playwright
            .versions
            .iter()
            .map(|v| {
                (
                    v.minor,
                    PlaywrightImage {
                        image: v.image.clone(),
                        server_image: v.server_image.clone(),
                        browsers: v.browsers.clone(),
                        channels: v.channels.clone(),
                        run_as_user: v.run_as_user,
                    },
                )
            })
            .collect();
        let cdp = match cfg
            .cdp
            .from_playwright
            .and_then(|m| playwright.get(&m).map(|p| (m, p)))
        {
            Some((m, p)) => ResolvedImage {
                key: CDP_IMAGE_KEY.into(),
                image: p.image.clone(),
                server_image: None,
                version: playwright_image_key(m),
                run_as_user: p.run_as_user,
                port: CDP_PORT,
                cdp_port: Some(CDP_PORT),
                resources: resources.clone(),
                channels: Vec::new(),
            },
            None => ResolvedImage {
                key: CDP_IMAGE_KEY.into(),
                image: cfg.cdp.image.clone(),
                server_image: None,
                version: chrome_major_from_image(&cfg.cdp.image)
                    .unwrap_or_else(|| "unknown".into()),
                run_as_user: cfg.cdp.run_as_user,
                port: CDP_PORT,
                cdp_port: Some(CDP_PORT),
                resources: resources.clone(),
                channels: Vec::new(),
            },
        };
        Self {
            playwright,
            cdp,
            live_view: cfg.playwright.live_view,
            resources,
        }
    }

    /// Resolves the image of a Playwright request. A path override wins when the `User-Agent`
    /// is not Playwright; when both are present they must agree.
    pub fn resolve_playwright(
        &self,
        ua: &UaVersion,
        path_override: Option<PlaywrightMinor>,
        browser: BrowserName,
    ) -> Result<ResolvedImage, VersionError> {
        let minor = match (ua, path_override) {
            (UaVersion::Playwright { minor, .. }, Some(p)) if *minor != p => {
                return Err(VersionError::Mismatch {
                    ua: *minor,
                    path: p,
                });
            }
            (_, Some(p)) => p,
            (UaVersion::Playwright { minor, .. }, None) => *minor,
            (_, None) => return Err(VersionError::Unknown),
        };
        let Some(img) = self.playwright.get(&minor) else {
            let client = match ua {
                UaVersion::Playwright { full, .. } => full.clone(),
                _ => minor.to_string(),
            };
            return Err(VersionError::Unsupported {
                client,
                supported: self.supported_minors(),
            });
        };
        if !img.browsers.contains(&browser) {
            return Err(VersionError::BrowserNotInImage(browser));
        }
        let live = self.live_view && browser == BrowserName::Chromium;
        Ok(ResolvedImage {
            key: playwright_image_key(minor),
            image: img.image.clone(),
            server_image: Some(img.server_image.clone()),
            version: minor.to_string(),
            run_as_user: img.run_as_user,
            port: PLAYWRIGHT_PORT,
            cdp_port: live.then_some(CDP_PORT),
            resources: self.resources.clone(),
            channels: img.channels.clone(),
        })
    }

    /// The CDP image.
    pub fn resolve_cdp(&self) -> ResolvedImage {
        self.cdp.clone()
    }

    /// Supported Playwright minors, ascending.
    pub fn supported_minors(&self) -> Vec<PlaywrightMinor> {
        self.playwright.keys().copied().collect()
    }

    /// Browsers of each supported minor (for `/api/v1/info`).
    pub fn browsers(&self) -> BTreeMap<PlaywrightMinor, Vec<BrowserName>> {
        self.playwright
            .iter()
            .map(|(m, p)| (*m, p.browsers.clone()))
            .collect()
    }

    /// Every image key: `playwright-<minor>` for each minor, then `cdp-chromium`.
    pub fn keys(&self) -> Vec<String> {
        self.playwright
            .keys()
            .map(|m| playwright_image_key(*m))
            .chain(std::iter::once(CDP_IMAGE_KEY.to_string()))
            .collect()
    }

    /// Every image to pre-pull: image key -> image references (the browser image and, for
    /// Playwright, the server init image).
    pub fn prepull_images(&self) -> BTreeMap<String, Vec<String>> {
        let mut m: BTreeMap<String, Vec<String>> = self
            .playwright
            .iter()
            .map(|(k, p)| {
                (
                    playwright_image_key(*k),
                    vec![p.image.clone(), p.server_image.clone()],
                )
            })
            .collect();
        m.insert(CDP_IMAGE_KEY.into(), vec![self.cdp.image.clone()]);
        m
    }
}

/// Value of the `version` label of `faststeer_playwright_requests_total`: the minor when it is
/// supported, `unsupported` or `unknown` otherwise.
pub fn request_version_label(result: &Result<ResolvedImage, VersionError>) -> String {
    match result {
        Ok(img) => img.version.clone(),
        Err(VersionError::Unsupported { .. }) => "unsupported".into(),
        Err(VersionError::Unknown) => "unknown".into(),
        Err(VersionError::Mismatch { path, .. }) => path.to_string(),
        Err(VersionError::BrowserNotInImage(_)) => "unknown".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579";

    fn hv(s: &str) -> HeaderValue {
        HeaderValue::from_str(s).unwrap()
    }

    fn m(s: &str) -> PlaywrightMinor {
        s.parse().unwrap()
    }

    fn config(extra: &str) -> Config {
        let mut versions = String::new();
        for (minor, browsers) in [
            ("1.63", "[chromium]"),
            ("1.64", "[chromium, firefox]"),
            ("1.65", "[chromium, firefox, webkit]"),
        ] {
            versions.push_str(&format!(
                "    - minor: \"{minor}\"\n      image: mcr.microsoft.com/playwright:v{minor}.0-noble@sha256:{DIGEST}\n      serverImage: docker.io/franshub/faststeer-playwright-server:{minor}.0\n      browsers: {browsers}\n      channels: [chromium]\n"
            ));
        }
        let yaml = format!(
            "server:\n  publicUrl: https://faststeer.example.com\nplaywright:\n  versions:\n{versions}{extra}cdp:\n  image: docker.io/chromedp/headless-shell:159.0.8154.59@sha256:{DIGEST}\nteams:\n  - name: web\n"
        );
        Config::from_yaml_with_env(&yaml, |_| None).unwrap()
    }

    #[test]
    fn user_agent_parsing() {
        assert_eq!(parse_user_agent(None), UaVersion::Missing);
        assert_eq!(parse_user_agent(Some(&hv(""))), UaVersion::Missing);
        assert_eq!(parse_user_agent(Some(&hv("   "))), UaVersion::Missing);
        assert_eq!(
            parse_user_agent(Some(&hv("Playwright/1.65.1 (x64; linux) node/22.12"))),
            UaVersion::Playwright {
                minor: m("1.65"),
                full: "1.65.1".into()
            }
        );
        assert_eq!(
            parse_user_agent(Some(&hv(
                "Playwright/1.66.0-alpha-2026-12-01 (arm64; darwin)"
            ))),
            UaVersion::Playwright {
                minor: m("1.66"),
                full: "1.66.0".into()
            }
        );
        for other in [
            "Mozilla/5.0 Playwright/1.65.1",
            "playwright/1.65.1",
            " Playwright/1.65.1",
            "Playwright/1.65",
            "Playwright/1.x.1",
            "Playwright/v1.65.1",
            "Playwright/70000.1.1",
            "Playwright/1.99999999999999999999.0",
            "Puppeteer/25.18.1",
        ] {
            assert_eq!(
                parse_user_agent(Some(&hv(other))),
                UaVersion::Other,
                "{other}"
            );
        }
    }

    #[test]
    fn user_agent_hostile_inputs() {
        let unicode_digits = HeaderValue::from_bytes("Playwright/١.٦٥.١".as_bytes()).unwrap();
        assert_eq!(parse_user_agent(Some(&unicode_digits)), UaVersion::Other);
        let fullwidth = HeaderValue::from_bytes("Playwright/１.65.1".as_bytes()).unwrap();
        assert_eq!(parse_user_agent(Some(&fullwidth)), UaVersion::Other);
        let obs = HeaderValue::from_bytes(b"Playwright/1.65.1 \xff\xfe").unwrap();
        assert_eq!(
            parse_user_agent(Some(&obs)),
            UaVersion::Playwright {
                minor: m("1.65"),
                full: "1.65.1".into()
            }
        );
        let invalid_start = HeaderValue::from_bytes(b"\xffPlaywright/1.65.1").unwrap();
        assert_eq!(parse_user_agent(Some(&invalid_start)), UaVersion::Other);
        // Only the first 256 bytes are read.
        let long_prefix = format!("{}Playwright/1.65.1", "x".repeat(300));
        assert_eq!(parse_user_agent(Some(&hv(&long_prefix))), UaVersion::Other);
        let long_patch = format!("Playwright/1.65.{}", "9".repeat(400));
        match parse_user_agent(Some(&hv(&long_patch))) {
            UaVersion::Playwright { minor, full } => {
                assert_eq!(minor, m("1.65"));
                assert_eq!(full.len(), 256 - "Playwright/".len());
            }
            other => panic!("{other:?}"),
        }
        let cut = format!("{}é", "a".repeat(255));
        assert_eq!(
            parse_user_agent(Some(&HeaderValue::from_bytes(cut.as_bytes()).unwrap())),
            UaVersion::Other
        );
    }

    #[test]
    fn user_agent_random_bytes_never_panic() {
        use rand::{RngExt, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        for _ in 0..5000 {
            let len = rng.random_range(0..400);
            let mut bytes: Vec<u8> = (0..len)
                .map(|_| {
                    let b: u8 = rng.random();
                    if b == 0x7f || (b < 0x20 && b != b'\t') {
                        b' '
                    } else {
                        b
                    }
                })
                .collect();
            if rng.random_bool(0.3) {
                let mut p = b"Playwright/".to_vec();
                p.append(&mut bytes);
                bytes = p;
            }
            if let Ok(v) = HeaderValue::from_bytes(&bytes) {
                let _ = parse_user_agent(Some(&v));
                let c = sanitize_client(Some(&v));
                assert!(c.as_ref().is_none_or(
                    |c| c.len() <= CLIENT_MAX_BYTES && !c.chars().any(char::is_control)
                ));
            }
        }
    }

    #[test]
    fn client_sanitizing() {
        assert_eq!(sanitize_client(None), None);
        assert_eq!(sanitize_client(Some(&hv("  "))), None);
        assert_eq!(
            sanitize_client(Some(&hv("Playwright/1.65.1 (x64; linux) node/22.12"))).unwrap(),
            "Playwright/1.65.1 (x64; linux) node/22.12"
        );
        let tabbed = sanitize_client(Some(&hv("a\tb"))).unwrap();
        assert_eq!(tabbed, "ab");
        let long = sanitize_client(Some(&hv(&"y".repeat(500)))).unwrap();
        assert_eq!(long.len(), 128);
        let obs = HeaderValue::from_bytes(b"agent \xe2\x82\xac \xff").unwrap();
        assert_eq!(sanitize_client(Some(&obs)).unwrap(), "agent €");
    }

    #[test]
    fn routing() {
        let map = config("").image_map();
        assert_eq!(
            map.supported_minors(),
            vec![m("1.63"), m("1.64"), m("1.65")]
        );
        let ua = parse_user_agent(Some(&hv("Playwright/1.64.1 (x64; linux)")));
        let img = map
            .resolve_playwright(&ua, None, BrowserName::Firefox)
            .unwrap();
        assert_eq!(img.key, "playwright-1.64");
        assert_eq!(img.version, "1.64");
        assert_eq!(img.port, 3000);
        assert_eq!(img.cdp_port, None);
        assert_eq!(img.run_as_user, 1001);
        assert_eq!(img.channels, vec!["chromium"]);
        assert!(img.server_image.as_deref().unwrap().ends_with(":1.64.0"));
        let img = map
            .resolve_playwright(&ua, None, BrowserName::Chromium)
            .unwrap();
        assert_eq!(img.cdp_port, Some(6665));
        let img = map
            .resolve_playwright(&ua, Some(m("1.64")), BrowserName::Chromium)
            .unwrap();
        assert_eq!(img.version, "1.64");
        let img = map
            .resolve_playwright(&UaVersion::Other, Some(m("1.65")), BrowserName::Webkit)
            .unwrap();
        assert_eq!(img.key, "playwright-1.65");
        let img = map
            .resolve_playwright(&UaVersion::Missing, Some(m("1.63")), BrowserName::Chromium)
            .unwrap();
        assert_eq!(img.key, "playwright-1.63");
    }

    #[test]
    fn routing_errors() {
        let map = config("").image_map();
        let old = parse_user_agent(Some(&hv("Playwright/1.62.0 (x64; linux)")));
        let e = map
            .resolve_playwright(&old, None, BrowserName::Chromium)
            .unwrap_err();
        assert_eq!(e.status(), 428);
        assert_eq!(
            e.text(),
            "FastSteer: Playwright client 1.62.0 is not supported.\n\
             Supported Playwright versions: 1.63, 1.64, 1.65.\n\
             Install a supported version (npm i -D @playwright/test@1.65) or ask your FastSteer admin to add 1.62."
        );
        let reply = e.to_reply();
        assert_eq!(reply.code, ErrorCode::PlaywrightVersionUnsupported);
        assert_eq!(
            reply.details.unwrap(),
            json!({"supported": ["1.63", "1.64", "1.65"]})
        );
        let e = map
            .resolve_playwright(&UaVersion::Other, Some(m("1.70")), BrowserName::Chromium)
            .unwrap_err();
        assert!(
            e.text()
                .starts_with("FastSteer: Playwright client 1.70 is not supported.")
        );
        assert!(e.text().ends_with("add 1.70."));

        for ua in [UaVersion::Missing, UaVersion::Other] {
            let e = map
                .resolve_playwright(&ua, None, BrowserName::Chromium)
                .unwrap_err();
            assert_eq!(e, VersionError::Unknown);
            assert_eq!(e.status(), 400);
            assert_eq!(e.code(), ErrorCode::PlaywrightVersionUnknown);
            assert!(e.text().contains("/playwright/<major>.<minor>"));
        }
        let ua = parse_user_agent(Some(&hv("Playwright/1.65.1")));
        let e = map
            .resolve_playwright(&ua, Some(m("1.64")), BrowserName::Chromium)
            .unwrap_err();
        assert_eq!(
            e,
            VersionError::Mismatch {
                ua: m("1.65"),
                path: m("1.64")
            }
        );
        assert_eq!(e.status(), 400);
        let ua = parse_user_agent(Some(&hv("Playwright/1.63.0")));
        let e = map
            .resolve_playwright(&ua, None, BrowserName::Webkit)
            .unwrap_err();
        assert_eq!(e, VersionError::BrowserNotInImage(BrowserName::Webkit));
        assert_eq!(e.status(), 400);
        assert_eq!(request_version_label(&Err(e)), "unknown");
        assert_eq!(
            request_version_label(&Err(VersionError::Unsupported {
                client: "1.0.0".into(),
                supported: vec![]
            })),
            "unsupported"
        );
        let none = VersionError::Unsupported {
            client: "1.62.0".into(),
            supported: vec![],
        };
        assert!(
            none.text()
                .contains("No Playwright versions are configured.")
        );
    }

    #[test]
    fn cdp_image() {
        let map = config("").image_map();
        let cdp = map.resolve_cdp();
        assert_eq!(cdp.key, "cdp-chromium");
        assert_eq!(cdp.version, "159");
        assert_eq!(cdp.port, 6665);
        assert_eq!(cdp.cdp_port, Some(6665));
        assert_eq!(cdp.run_as_user, 65534);
        assert_eq!(cdp.server_image, None);
        assert_eq!(
            map.keys(),
            vec![
                "playwright-1.63",
                "playwright-1.64",
                "playwright-1.65",
                "cdp-chromium"
            ]
        );
        assert_eq!(map.prepull_images()["playwright-1.65"].len(), 2);
        assert_eq!(
            chrome_major_from_image("registry.example.com:5000/chrome:latest"),
            None
        );
        assert_eq!(
            chrome_major_from_image("registry.example.com:5000/headless-shell:160.0.1@sha256:abc"),
            Some("160".into())
        );
        assert_eq!(chrome_major_from_image("chrome@sha256:abc"), None);
    }

    #[test]
    fn live_view_off_means_no_devtools_port_for_playwright() {
        let map = config("  liveView: false\n").image_map();
        let ua = parse_user_agent(Some(&hv("Playwright/1.65.1")));
        let img = map
            .resolve_playwright(&ua, None, BrowserName::Chromium)
            .unwrap();
        assert_eq!(img.cdp_port, None);
    }
}
