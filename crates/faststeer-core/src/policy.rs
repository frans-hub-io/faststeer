//! Team policy and the checks applied to client input: TTL requests, user labels, Playwright
//! launch options, navigation URLs and the choice of team.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use url::Url;

use crate::config::{EgressConfig, Toleration};
use crate::error::{ErrorCode, ErrorReply};
use crate::ids::{TeamName, is_label_like};
use crate::labels::PREFIX;
use crate::limits;
use crate::model::{BrowserName, ResolvedImage, Resources, SessionKind};

/// Queue settings of a team.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuePolicy {
    /// Waiting requests per replica.
    pub max_length: u32,
    /// Longest wait for a slot.
    pub max_wait: Duration,
}

/// TTL settings of a team.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtlPolicy {
    /// Idle TTL when the client asks for none.
    pub idle_default: Duration,
    /// Largest idle TTL a client may ask for.
    pub idle_max: Duration,
    /// Max TTL when the client asks for none.
    pub max_default: Duration,
    /// Largest max TTL a client may ask for.
    pub max_max: Duration,
}

/// The resolved policy of one team (`defaults` merged with the team's own settings).
#[derive(Clone, Debug, PartialEq)]
pub struct TeamPolicy {
    /// Team name.
    pub name: TeamName,
    /// Hard limit of concurrent sessions (slot Leases).
    pub max_sessions: u32,
    /// Soft limit per user.
    pub max_sessions_per_user: u32,
    /// Queue.
    pub queue: QueuePolicy,
    /// TTLs.
    pub ttl: TtlPolicy,
    /// Allowed kinds.
    pub kinds: Vec<SessionKind>,
    /// Allowed browsers.
    pub browsers: Vec<BrowserName>,
    /// Browser container resources.
    pub resources: Resources,
    /// Clients may set a proxy.
    pub allow_client_proxy: bool,
    /// Playwright clients may use exposeNetwork (`x-playwright-proxy`).
    pub allow_expose_network: bool,
    /// exposeNetwork rules a client may ask for ([`check_expose_network_value`]).
    pub expose_network_patterns: Vec<String>,
    /// Keys clients may use for labels.
    pub user_labels: Vec<String>,
    /// RuntimeClass of session pods.
    pub runtime_class_name: Option<String>,
    /// PriorityClass of session pods.
    pub priority_class_name: Option<String>,
    /// Node selector of session pods.
    pub node_selector: BTreeMap<String, String>,
    /// Tolerations of session pods.
    pub tolerations: Vec<Toleration>,
    /// FastProof project for signals.
    pub fastproof_project: Option<String>,
    /// Egress rules (displayed; enforced by NetworkPolicy).
    pub egress: EgressConfig,
}

/// The exposeNetwork rule for the client machine's loopback addresses.
pub const EXPOSE_NETWORK_LOOPBACK: &str = "<loopback>";

impl TeamPolicy {
    /// The built-in defaults (`30-interfaces.md` §2.7) for a team name.
    pub fn builtin(name: TeamName) -> Self {
        let s = Duration::from_secs;
        Self {
            name,
            max_sessions: 10,
            max_sessions_per_user: 20,
            queue: QueuePolicy {
                max_length: limits::QUEUE_LENGTH.default as u32,
                max_wait: s(limits::QUEUE_WAIT.default),
            },
            ttl: TtlPolicy {
                idle_default: s(300),
                idle_max: s(3600),
                max_default: s(3600),
                max_max: s(86_400),
            },
            kinds: SessionKind::ALL.to_vec(),
            browsers: BrowserName::ALL.to_vec(),
            resources: Resources::default(),
            allow_client_proxy: false,
            allow_expose_network: false,
            expose_network_patterns: vec![EXPOSE_NETWORK_LOOPBACK.to_string()],
            user_labels: Vec::new(),
            runtime_class_name: None,
            priority_class_name: None,
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
            fastproof_project: None,
            egress: EgressConfig::default(),
        }
    }
}

/// A client request refused by policy. Messages are specific and never echo secrets.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// A field is invalid (400 `bad_request`, `details.field`).
    #[error("{field}: {message}")]
    InvalidField {
        /// API field name, such as `ttl.maxSeconds` or `labels.pipeline`.
        field: String,
        /// What is wrong.
        message: String,
    },
    /// Several teams possible and none named (400 `team_required`).
    #[error("name a team; you may create sessions in: {}", join_teams(.teams))]
    TeamRequired {
        /// Teams the caller may create in.
        teams: Vec<TeamName>,
    },
    /// The caller may not create sessions in this team, or in any team (403 `forbidden`).
    #[error("{0}")]
    Forbidden(String),
    /// The browser is not in the team's list (403 `browser_not_allowed`).
    #[error("team {team} does not allow the browser {browser}")]
    BrowserNotAllowed {
        /// Team.
        team: TeamName,
        /// Browser.
        browser: BrowserName,
    },
    /// The kind is not in the team's list (403 `kind_not_allowed`).
    #[error("team {team} does not allow {kind} sessions")]
    KindNotAllowed {
        /// Team.
        team: TeamName,
        /// Kind.
        kind: SessionKind,
    },
}

fn join_teams(t: &[TeamName]) -> String {
    t.iter()
        .map(TeamName::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn field(field: impl Into<String>, message: impl Into<String>) -> PolicyError {
    PolicyError::InvalidField {
        field: field.into(),
        message: message.into(),
    }
}

impl PolicyError {
    /// The API error code.
    pub fn code(&self) -> ErrorCode {
        match self {
            PolicyError::InvalidField { .. } => ErrorCode::BadRequest,
            PolicyError::TeamRequired { .. } => ErrorCode::TeamRequired,
            PolicyError::Forbidden(_) => ErrorCode::Forbidden,
            PolicyError::BrowserNotAllowed { .. } => ErrorCode::BrowserNotAllowed,
            PolicyError::KindNotAllowed { .. } => ErrorCode::KindNotAllowed,
        }
    }

    /// The HTTP status.
    pub fn status(&self) -> u16 {
        self.code().status()
    }
}

impl From<PolicyError> for ErrorReply {
    fn from(e: PolicyError) -> Self {
        match &e {
            PolicyError::InvalidField { field, message } => {
                ErrorReply::bad_field(field, format!("{field}: {message}"))
            }
            PolicyError::TeamRequired { teams } => ErrorReply::team_required(teams),
            PolicyError::BrowserNotAllowed { browser, .. } => {
                ErrorReply::new(e.code(), e.to_string()).with_details(json!({ "browser": browser }))
            }
            PolicyError::KindNotAllowed { kind, .. } => {
                ErrorReply::new(e.code(), e.to_string()).with_details(json!({ "kind": kind }))
            }
            PolicyError::Forbidden(_) => ErrorReply::new(e.code(), e.to_string()),
        }
    }
}

/// TTLs a client asks for (`CreateSession.ttl`, `X-FastSteer-Max-Seconds`, MCP `ttlSeconds`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TtlRequest {
    /// Requested idle TTL.
    pub idle_seconds: Option<u64>,
    /// Requested max TTL.
    pub max_seconds: Option<u64>,
}

/// The session TTLs: the team's defaults, or the client's values when they are at most the
/// team's maximums. Values above a maximum or of 0 are refused (`400` naming the field); a
/// requested idle TTL is refused for Playwright sessions, which live as long as their WebSocket.
/// The idle TTL never exceeds the max TTL.
pub fn resolve_ttl(
    team: &TeamPolicy,
    kind: SessionKind,
    req: Option<TtlRequest>,
) -> Result<crate::model::Ttl, PolicyError> {
    let req = req.unwrap_or_default();
    let pick = |name: &str, v: Option<u64>, default: Duration, max: Duration| match v {
        None => Ok(default),
        Some(0) => Err(field(name, "must be at least 1 second")),
        Some(s) if s > max.as_secs() => Err(field(
            name,
            format!(
                "{s} seconds is above the limit of team {} ({} seconds)",
                team.name,
                max.as_secs()
            ),
        )),
        Some(s) => Ok(Duration::from_secs(s)),
    };
    if kind == SessionKind::Playwright && req.idle_seconds.is_some() {
        return Err(field(
            "ttl.idleSeconds",
            "the idle TTL applies only to CDP sessions; Playwright sessions end when their connection closes",
        ));
    }
    let t = &team.ttl;
    let max = pick("ttl.maxSeconds", req.max_seconds, t.max_default, t.max_max)?;
    let idle = pick(
        "ttl.idleSeconds",
        req.idle_seconds,
        t.idle_default,
        t.idle_max,
    )?;
    Ok(crate::model::Ttl {
        idle: idle.min(max),
        max,
    })
}

/// Label keys clients can never use.
pub const RESERVED_LABEL_KEYS: &[&str] = &["team"];

/// Checks the syntax of a user label key: 1-63 characters of `[A-Za-z0-9._-]` starting and
/// ending with a letter or digit, not `team` and not under `faststeer.franshub.io/`.
pub fn check_label_key_syntax(key: &str) -> Result<(), String> {
    if RESERVED_LABEL_KEYS.contains(&key) || key.starts_with(PREFIX) {
        return Err(format!("label key {key} is reserved"));
    }
    let b = key.as_bytes();
    let ok = is_label_like(key, 63)
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err("label keys must be 1-63 characters of A-Z, a-z, 0-9, '.', '_' and '-', starting and ending with a letter or digit".into())
    }
}

/// Checks client labels: at most 8 pairs, keys from the team's `userLabels`, values 1-63
/// characters of `[A-Za-z0-9._-]`.
pub fn check_user_labels(
    team: &TeamPolicy,
    labels: &BTreeMap<String, String>,
) -> Result<(), PolicyError> {
    let max = limits::USER_LABELS.default as usize;
    if labels.len() > max {
        return Err(field(
            "labels",
            format!("{} labels; the limit is {max}", labels.len()),
        ));
    }
    for (k, v) in labels {
        let shown = crate::model::truncate_utf8(k, 64);
        if let Err(m) = check_label_key_syntax(k) {
            return Err(field(format!("labels.{shown}"), m));
        }
        if !team.user_labels.iter().any(|a| a == k) {
            let allowed = if team.user_labels.is_empty() {
                "none".to_string()
            } else {
                team.user_labels.join(", ")
            };
            return Err(field(
                format!("labels.{shown}"),
                format!(
                    "team {} does not allow the label key {shown}; allowed keys: {allowed}",
                    team.name
                ),
            ));
        }
        if !is_label_like(v, limits::USER_LABEL_VALUE.default as usize) {
            return Err(field(
                format!("labels.{shown}"),
                "label values must be 1-63 characters of A-Z, a-z, 0-9, '.', '_' and '-'",
            ));
        }
    }
    Ok(())
}

/// Parses one `X-FastSteer-Label: key=value` header.
pub fn parse_label_header(v: &str) -> Result<(String, String), PolicyError> {
    let (k, val) = v.split_once('=').ok_or_else(|| {
        field(
            "X-FastSteer-Label",
            "must be key=value, such as pipeline=nightly",
        )
    })?;
    Ok((k.trim().to_string(), val.trim().to_string()))
}

/// Checks that the team allows the kind and the browser; CDP sessions are Chromium only.
pub fn check_kind_and_browser(
    team: &TeamPolicy,
    kind: SessionKind,
    browser: BrowserName,
) -> Result<(), PolicyError> {
    if !team.kinds.contains(&kind) {
        return Err(PolicyError::KindNotAllowed {
            team: team.name.clone(),
            kind,
        });
    }
    if kind == SessionKind::Cdp && browser != BrowserName::Chromium {
        return Err(field("browser", "CDP sessions support chromium only"));
    }
    if !team.browsers.contains(&browser) {
        return Err(PolicyError::BrowserNotAllowed {
            team: team.name.clone(),
            browser,
        });
    }
    Ok(())
}

/// Picks the team of a new session. `principal_teams` are the teams where the caller holds
/// `sessions:create`. A named team must be one of them (403 otherwise, also for teams that do
/// not exist); without a name the caller's only team is used, and several teams need a name.
pub fn pick_team(
    principal_teams: &[TeamName],
    requested: Option<&str>,
) -> Result<TeamName, PolicyError> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            let t = TeamName::parse(name).map_err(|e| field("team", e.to_string()))?;
            if principal_teams.contains(&t) {
                Ok(t)
            } else {
                Err(PolicyError::Forbidden(format!(
                    "you may not create sessions in team {t}"
                )))
            }
        }
        None => match principal_teams {
            [] => Err(PolicyError::Forbidden(
                "you may not create sessions in any team".into(),
            )),
            [one] => Ok(one.clone()),
            many => Err(PolicyError::TeamRequired {
                teams: many.to_vec(),
            }),
        },
    }
}

/// Launch options after the allow-list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilteredLaunch {
    /// The `x-playwright-launch-options` value for the pod; `None` when the client sent none.
    pub header: Option<String>,
    /// Names of dropped keys for the audit event (`other` for keys that are not Playwright
    /// launch options), sorted and without duplicates.
    pub dropped: Vec<&'static str>,
}

/// Playwright launch option names that may appear in `dropped`. Keys outside this list are
/// reported as `other`, so the audit log never carries client-chosen strings.
pub const KNOWN_LAUNCH_OPTIONS: &[&str] = &[
    "args",
    "artifactsDir",
    "assistantMode",
    "channel",
    "chromiumSandbox",
    "cdpPort",
    "devtools",
    "downloadsPath",
    "env",
    "executablePath",
    "firefoxUserPrefs",
    "handleSIGHUP",
    "handleSIGINT",
    "handleSIGTERM",
    "headless",
    "ignoreAllDefaultArgs",
    "ignoreDefaultArgs",
    "logger",
    "proxy",
    "slowMo",
    "socksProxyPort",
    "timeout",
    "tracesDir",
    "userDataDir",
];

fn known(key: &str) -> &'static str {
    KNOWN_LAUNCH_OPTIONS
        .iter()
        .find(|k| **k == key)
        .copied()
        .unwrap_or("other")
}

fn launch_error(message: impl Into<String>) -> PolicyError {
    field("launchOptions", message)
}

/// Filters Playwright launch options (`x-playwright-launch-options` or the `launch-options`
/// query parameter). Allow-list: `headless` (always `true`), `timeout` (number, clamped to
/// 60 000 ms), `slowMo` (number, clamped to 2 000 ms), `channel` (one of the image's channels),
/// `proxy` (object, only when the team allows client proxies). Everything else, and allowed keys
/// with a wrong type or value, is dropped and named in `dropped`. Input over 4 KiB, invalid JSON,
/// a value that is not an object, or nesting deeper than 16 is a `400`. Empty input gives no
/// header.
pub fn filter_launch_options(
    raw: &str,
    team: &TeamPolicy,
    image: &ResolvedImage,
) -> Result<FilteredLaunch, PolicyError> {
    if raw.trim().is_empty() {
        return Ok(FilteredLaunch {
            header: None,
            dropped: Vec::new(),
        });
    }
    limits::LAUNCH_OPTIONS
        .check(raw.len() as u64)
        .map_err(|e| launch_error(e.to_string()))?;
    let v: Value = serde_json::from_str(raw)
        .map_err(|_| launch_error("launch options must be a JSON object"))?;
    let depth = limits::json_depth(&v) as u64;
    limits::JSON_DEPTH
        .check(depth)
        .map_err(|e| launch_error(e.to_string()))?;
    let Value::Object(input) = v else {
        return Err(launch_error("launch options must be a JSON object"));
    };
    let mut out = Map::new();
    out.insert("headless".into(), Value::Bool(true));
    let mut dropped = Vec::new();
    let clamp = |v: &Value, max: u64| -> Option<Value> {
        let n = v.as_f64()?;
        if !n.is_finite() || n < 0.0 {
            return None;
        }
        Some(if n > max as f64 {
            json!(max)
        } else {
            v.clone()
        })
    };
    for (k, v) in &input {
        let kept = match k.as_str() {
            "headless" => continue,
            "timeout" => clamp(v, limits::LAUNCH_TIMEOUT.ceiling),
            "slowMo" => clamp(v, limits::LAUNCH_SLOW_MO.ceiling),
            "channel" => v
                .as_str()
                .filter(|c| image.channels.iter().any(|x| x == c))
                .map(|c| Value::String(c.to_string())),
            "proxy" => (team.allow_client_proxy && v.is_object()).then(|| v.clone()),
            _ => None,
        };
        match kept {
            Some(val) => {
                out.insert(k.clone(), val);
            }
            None => dropped.push(known(k)),
        }
    }
    dropped.sort_unstable();
    dropped.dedup();
    Ok(FilteredLaunch {
        header: Some(ascii_json(&Value::Object(out))),
        dropped,
    })
}

/// Serialises JSON using only visible ASCII and space, so the result is a valid HTTP header
/// value: every other character (only possible inside strings) becomes a `\uXXXX` escape.
fn ascii_json(v: &Value) -> String {
    let raw = v.to_string();
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Whether a navigation target may be opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlVerdict {
    /// `http`, `https` or exactly `about:blank`.
    Allowed(Url),
    /// Anything else.
    Blocked {
        /// The lowercase scheme (at most 32 bytes), or `invalid` when the URL does not parse.
        scheme: String,
    },
}

/// The `scheme` of [`UrlVerdict::Blocked`] for an `http` or `https` URL to the pod itself
/// ([`is_pod_local`]).
pub const BLOCKED_LOOPBACK: &str = "loopback";

fn pod_local_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_link_local() || ip.octets()[0] == 0
}

fn pod_local_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return pod_local_v4(v4);
    }
    ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Whether a URL points at the browser's own pod: a `localhost` name (also `*.localhost` and with
/// a trailing dot), a loopback (`127.0.0.0/8`, `::1`), "this network" (`0.0.0.0/8`, `::`) or
/// link-local (`169.254.0.0/16`, `fe80::/10`) address, also in IPv4-mapped IPv6 form. Chrome's
/// own DevTools HTTP endpoint listens there, and a page on its origin could open any URL through
/// `/json/new` (S1-03); nothing a client needs runs there. The WHATWG parser has already turned
/// every IPv4 spelling (`0x7f.1`, `2130706433`, `0177.0.0.1`) into the dotted form.
pub fn is_pod_local(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
        Some(url::Host::Ipv4(ip)) => pod_local_v4(ip),
        Some(url::Host::Ipv6(ip)) => pod_local_v6(ip),
        None => false,
    }
}

/// The URL policy (`30-interfaces.md` §2.5): trims ASCII whitespace, parses with the WHATWG
/// parser (which lowercases the scheme, removes tabs and newlines and normalises IPv4 hosts),
/// and allows `http`, `https` and exactly `about:blank`. `http` and `https` URLs to the pod
/// itself ([`is_pod_local`]) are blocked with [`BLOCKED_LOOPBACK`]. The one implementation for
/// the server and the CDP proxy (`Page.navigate`, `Target.createTarget`, `/json/new`, request
/// rewrites).
pub fn check_navigation_url(url: &str) -> UrlVerdict {
    let trimmed = url.trim_matches(|c: char| c.is_ascii_whitespace());
    match Url::parse(trimmed) {
        Ok(u) => {
            let scheme = u.scheme();
            if (scheme == "http" || scheme == "https") && is_pod_local(&u) {
                UrlVerdict::Blocked {
                    scheme: BLOCKED_LOOPBACK.into(),
                }
            } else if scheme == "http" || scheme == "https" || u.as_str() == "about:blank" {
                UrlVerdict::Allowed(u)
            } else {
                UrlVerdict::Blocked {
                    scheme: crate::model::truncate_utf8(scheme, 32).to_string(),
                }
            }
        }
        Err(_) => UrlVerdict::Blocked {
            scheme: "invalid".into(),
        },
    }
}

/// Whether a Playwright client may use exposeNetwork (`x-playwright-proxy`).
pub fn check_expose_network(team: &TeamPolicy) -> Result<(), PolicyError> {
    if team.allow_expose_network {
        Ok(())
    } else {
        Err(PolicyError::Forbidden(format!(
            "team {} does not allow exposeNetwork (x-playwright-proxy)",
            team.name
        )))
    }
}

/// Most rules in one exposeNetwork value.
pub const EXPOSE_NETWORK_MAX_RULES: usize = 16;
/// Longest exposeNetwork value.
pub const EXPOSE_NETWORK_MAX_BYTES: usize = 1024;

fn is_host_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether `rule` is an exposeNetwork rule FastSteer accepts: `<loopback>`, `*`, `localhost`, a
/// host name, `*.` followed by a domain of at least two labels, or an IP address.
pub fn is_expose_network_rule(rule: &str) -> bool {
    let r = rule.trim();
    if r.len() > 253 || r.is_empty() {
        return false;
    }
    if r.eq_ignore_ascii_case(EXPOSE_NETWORK_LOOPBACK) || r == "*" || r.parse::<IpAddr>().is_ok() {
        return true;
    }
    let (wild, host) = match r.strip_prefix("*.") {
        Some(h) => (true, h),
        None => (false, r),
    };
    let labels: Vec<&str> = host.split('.').collect();
    (!wild || labels.len() >= 2) && labels.iter().all(|l| is_host_label(l))
}

/// Checks a client's exposeNetwork value (`x-playwright-proxy`): the team must allow
/// exposeNetwork, and every comma-separated rule must be one of the team's
/// `exposeNetworkPatterns` (compared without case). Without this a client could route the
/// browser's traffic to anything its own machine reaches, around the team's egress rules.
pub fn check_expose_network_value(team: &TeamPolicy, value: &str) -> Result<(), PolicyError> {
    check_expose_network(team)?;
    let bad = |message: String| PolicyError::InvalidField {
        field: "exposeNetwork".into(),
        message,
    };
    if value.len() > EXPOSE_NETWORK_MAX_BYTES {
        return Err(bad(format!(
            "exposeNetwork is longer than the limit of {EXPOSE_NETWORK_MAX_BYTES} bytes"
        )));
    }
    let rules: Vec<&str> = value.split(',').map(str::trim).collect();
    if rules.len() > EXPOSE_NETWORK_MAX_RULES {
        return Err(bad(format!(
            "exposeNetwork has more than {EXPOSE_NETWORK_MAX_RULES} rules"
        )));
    }
    for r in rules {
        if !is_expose_network_rule(r) {
            return Err(bad(
                "exposeNetwork rules must be <loopback>, *, localhost, a host name, *.domain or an IP address".into(),
            ));
        }
        if !team
            .expose_network_patterns
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(r))
        {
            return Err(PolicyError::Forbidden(format!(
                "team {} does not allow the exposeNetwork rule {}; allowed: {}",
                team.name,
                crate::model::truncate_utf8(r, 64),
                team.expose_network_patterns.join(", ")
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PLAYWRIGHT_PORT, Ttl};

    #[test]
    fn expose_network_rules_and_team_patterns() {
        for ok in [
            "<loopback>",
            "*",
            "localhost",
            "app.internal",
            "*.example.com",
            "198.51.100.7",
            "2001:db8::1",
        ] {
            assert!(is_expose_network_rule(ok), "{ok}");
        }
        for bad in [
            "",
            "*.com",
            "a b",
            "http://x",
            "*example.com",
            "-a.com",
            "host:80",
        ] {
            assert!(!is_expose_network_rule(bad), "{bad}");
        }
        let mut t = TeamPolicy::builtin(TeamName::parse("web").unwrap());
        assert!(!t.allow_expose_network);
        assert_eq!(
            check_expose_network_value(&t, "<loopback>")
                .unwrap_err()
                .status(),
            403
        );
        t.allow_expose_network = true;
        assert!(check_expose_network_value(&t, "<loopback>").is_ok());
        assert!(check_expose_network_value(&t, " <LOOPBACK> ").is_ok());
        assert_eq!(
            check_expose_network_value(&t, "*").unwrap_err().status(),
            403
        );
        assert_eq!(
            check_expose_network_value(&t, "<loopback>,*.example.com")
                .unwrap_err()
                .status(),
            403
        );
        assert_eq!(
            check_expose_network_value(&t, "x y").unwrap_err().status(),
            400
        );
        assert_eq!(
            check_expose_network_value(&t, &"a,".repeat(20))
                .unwrap_err()
                .status(),
            400
        );
        t.expose_network_patterns.push("*.example.com".into());
        assert!(check_expose_network_value(&t, "<loopback>,*.example.com").is_ok());
    }

    fn team() -> TeamPolicy {
        let mut t = TeamPolicy::builtin(TeamName::parse("web").unwrap());
        t.user_labels = vec!["pipeline".into(), "job".into()];
        t
    }

    fn image() -> ResolvedImage {
        ResolvedImage {
            key: "playwright-1.65".into(),
            image: "mcr.microsoft.com/playwright:v1.65.1-noble".into(),
            server_image: None,
            version: "1.65".into(),
            run_as_user: 1001,
            port: PLAYWRIGHT_PORT,
            cdp_port: None,
            resources: Resources::default(),
            channels: vec!["chromium".into(), "chromium-headless-shell".into()],
        }
    }

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn ttl_defaults_and_lowering() {
        let t = team();
        assert_eq!(
            resolve_ttl(&t, SessionKind::Cdp, None).unwrap(),
            Ttl {
                idle: s(300),
                max: s(3600)
            }
        );
        let r = TtlRequest {
            idle_seconds: Some(120),
            max_seconds: Some(900),
        };
        assert_eq!(
            resolve_ttl(&t, SessionKind::Cdp, Some(r)).unwrap(),
            Ttl {
                idle: s(120),
                max: s(900)
            }
        );
        let r = TtlRequest {
            idle_seconds: None,
            max_seconds: Some(60),
        };
        assert_eq!(
            resolve_ttl(&t, SessionKind::Cdp, Some(r)).unwrap(),
            Ttl {
                idle: s(60),
                max: s(60)
            }
        );
        let r = TtlRequest {
            idle_seconds: None,
            max_seconds: Some(86_400),
        };
        assert_eq!(
            resolve_ttl(&t, SessionKind::Playwright, Some(r))
                .unwrap()
                .max,
            s(86_400)
        );
    }

    #[test]
    fn ttl_refusals_name_the_field() {
        let t = team();
        let e = resolve_ttl(
            &t,
            SessionKind::Cdp,
            Some(TtlRequest {
                idle_seconds: None,
                max_seconds: Some(86_401),
            }),
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "ttl.maxSeconds: 86401 seconds is above the limit of team web (86400 seconds)"
        );
        assert_eq!(e.status(), 400);
        let e = resolve_ttl(
            &t,
            SessionKind::Cdp,
            Some(TtlRequest {
                idle_seconds: Some(3601),
                max_seconds: None,
            }),
        )
        .unwrap_err();
        assert!(
            e.to_string()
                .starts_with("ttl.idleSeconds: 3601 seconds is above")
        );
        let e = resolve_ttl(
            &t,
            SessionKind::Cdp,
            Some(TtlRequest {
                idle_seconds: Some(0),
                max_seconds: None,
            }),
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "ttl.idleSeconds: must be at least 1 second");
        let e = resolve_ttl(
            &t,
            SessionKind::Playwright,
            Some(TtlRequest {
                idle_seconds: Some(10),
                max_seconds: None,
            }),
        )
        .unwrap_err();
        assert!(
            e.to_string()
                .starts_with("ttl.idleSeconds: the idle TTL applies only to CDP")
        );
        let reply: ErrorReply = e.into();
        assert_eq!(reply.details.unwrap(), json!({"field": "ttl.idleSeconds"}));
    }

    #[test]
    fn user_labels() {
        let t = team();
        let ok: BTreeMap<_, _> = [("pipeline".to_string(), "nightly".to_string())].into();
        assert!(check_user_labels(&t, &ok).is_ok());
        let long = "x".repeat(64);
        let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
            (
                vec![("team", "x")],
                "labels.team: label key team is reserved",
            ),
            (
                vec![("faststeer.franshub.io/team", "x")],
                "labels.faststeer.franshub.io/team: label key faststeer.franshub.io/team is reserved",
            ),
            (
                vec![("owner", "x")],
                "labels.owner: team web does not allow the label key owner; allowed keys: pipeline, job",
            ),
            (
                vec![("pipeline", "")],
                "labels.pipeline: label values must be",
            ),
            (
                vec![("pipeline", "a b")],
                "labels.pipeline: label values must be",
            ),
            (
                vec![("job", long.as_str())],
                "labels.job: label values must be",
            ),
            (vec![("-job", "x")], "labels.-job: label keys must be"),
        ];
        for (pairs, expected) in cases {
            let m: BTreeMap<String, String> = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let e = check_user_labels(&t, &m).unwrap_err().to_string();
            assert!(e.starts_with(expected), "{e}");
        }
        let many: BTreeMap<String, String> =
            (0..9).map(|i| (format!("k{i}"), "v".into())).collect();
        assert_eq!(
            check_user_labels(&t, &many).unwrap_err().to_string(),
            "labels: 9 labels; the limit is 8"
        );
        let mut none = team();
        none.user_labels.clear();
        let e = check_user_labels(&none, &ok).unwrap_err().to_string();
        assert!(e.ends_with("allowed keys: none"), "{e}");
        assert_eq!(
            parse_label_header("pipeline = nightly").unwrap(),
            ("pipeline".into(), "nightly".into())
        );
        assert!(parse_label_header("pipeline").is_err());
    }

    #[test]
    fn kinds_and_browsers() {
        let mut t = team();
        assert!(check_kind_and_browser(&t, SessionKind::Playwright, BrowserName::Webkit).is_ok());
        let e = check_kind_and_browser(&t, SessionKind::Cdp, BrowserName::Firefox).unwrap_err();
        assert_eq!(e.to_string(), "browser: CDP sessions support chromium only");
        t.kinds = vec![SessionKind::Playwright];
        t.browsers = vec![BrowserName::Chromium];
        let e = check_kind_and_browser(&t, SessionKind::Cdp, BrowserName::Chromium).unwrap_err();
        assert_eq!(
            (e.status(), e.to_string().as_str()),
            (403, "team web does not allow cdp sessions")
        );
        let e =
            check_kind_and_browser(&t, SessionKind::Playwright, BrowserName::Firefox).unwrap_err();
        assert_eq!(e.code(), ErrorCode::BrowserNotAllowed);
        assert_eq!(e.to_string(), "team web does not allow the browser firefox");
        t.allow_expose_network = false;
        assert_eq!(check_expose_network(&t).unwrap_err().status(), 403);
    }

    #[test]
    fn team_choice() {
        let web = TeamName::parse("web").unwrap();
        let qa = TeamName::parse("qa").unwrap();
        assert_eq!(pick_team(std::slice::from_ref(&web), None).unwrap(), web);
        assert_eq!(
            pick_team(&[web.clone(), qa.clone()], Some("qa")).unwrap(),
            qa
        );
        let e = pick_team(&[web.clone(), qa.clone()], None).unwrap_err();
        assert_eq!(e.code(), ErrorCode::TeamRequired);
        assert_eq!(
            e.to_string(),
            "name a team; you may create sessions in: web, qa"
        );
        let e = pick_team(std::slice::from_ref(&web), Some("other")).unwrap_err();
        assert_eq!(
            (e.status(), e.to_string().as_str()),
            (403, "you may not create sessions in team other")
        );
        let e = pick_team(&[], None).unwrap_err();
        assert_eq!(e.status(), 403);
        let e = pick_team(&[web], Some("Bad Team")).unwrap_err();
        assert_eq!(e.status(), 400);
        assert!(e.to_string().starts_with("team: team name must be"));
    }

    fn header(f: &FilteredLaunch) -> Value {
        serde_json::from_str(f.header.as_deref().unwrap()).unwrap()
    }

    #[test]
    fn launch_options_allow_list() {
        let t = team();
        let img = image();
        let f = filter_launch_options(
            r#"{"headless":false,"timeout":30000,"slowMo":5000,"channel":"chromium","args":["--no-sandbox"],"executablePath":"/bin/sh","env":{"A":"1"},"proxy":{"server":"http://198.51.100.1:3128"},"x-custom":1}"#,
            &t,
            &img,
        )
        .unwrap();
        assert_eq!(
            header(&f),
            json!({"headless": true, "timeout": 30000, "slowMo": 2000, "channel": "chromium"})
        );
        assert_eq!(
            f.dropped,
            vec!["args", "env", "executablePath", "other", "proxy"]
        );
        assert_eq!(
            f.header.as_deref().unwrap(),
            r#"{"headless":true,"timeout":30000,"slowMo":2000,"channel":"chromium"}"#
        );

        let mut proxy_team = team();
        proxy_team.allow_client_proxy = true;
        let f = filter_launch_options(
            r#"{"proxy":{"server":"http://198.51.100.1:3128"}}"#,
            &proxy_team,
            &img,
        )
        .unwrap();
        assert_eq!(header(&f)["proxy"]["server"], "http://198.51.100.1:3128");
        assert!(f.dropped.is_empty());
        let f = filter_launch_options(r#"{"proxy":"http://198.51.100.1:3128"}"#, &proxy_team, &img)
            .unwrap();
        assert_eq!(f.dropped, vec!["proxy"]);

        let f = filter_launch_options(
            r#"{"channel":"msedge","timeout":-1,"slowMo":"fast"}"#,
            &t,
            &img,
        )
        .unwrap();
        assert_eq!(header(&f), json!({"headless": true}));
        assert_eq!(f.dropped, vec!["channel", "slowMo", "timeout"]);
        let f = filter_launch_options(r#"{"timeout":1,"timeout":999999}"#, &t, &img).unwrap();
        assert_eq!(header(&f)["timeout"], 60000);
        let f = filter_launch_options("  ", &t, &img).unwrap();
        assert_eq!(
            f,
            FilteredLaunch {
                header: None,
                dropped: vec![]
            }
        );
        let f = filter_launch_options("{}", &t, &img).unwrap();
        assert_eq!(f.header.as_deref(), Some(r#"{"headless":true}"#));
        let f = filter_launch_options(
            "{\"proxy\":{\"server\":\"http://slowM\u{7f}a\u{e9}\u{1f600}\"}}",
            &proxy_team,
            &img,
        )
        .unwrap();
        let h = f.header.unwrap();
        assert!(h.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{h}");
        assert!(http::HeaderValue::from_str(&h).is_ok());
        let back: Value = serde_json::from_str(&h).unwrap();
        assert_eq!(
            back["proxy"]["server"],
            "http://slowM\u{7f}a\u{e9}\u{1f600}"
        );
    }

    #[test]
    fn launch_options_refusals() {
        let t = team();
        let img = image();
        for bad in ["[]", "1", "\"x\"", "{", "{\"a\":}", "null"] {
            let e = filter_launch_options(bad, &t, &img).unwrap_err();
            assert_eq!(
                e.to_string(),
                "launchOptions: launch options must be a JSON object",
                "{bad}"
            );
            assert_eq!(e.status(), 400);
        }
        let big = format!("{{\"args\":[\"{}\"]}}", "a".repeat(5000));
        let e = filter_launch_options(&big, &t, &img).unwrap_err();
        assert!(
            e.to_string()
                .starts_with("launchOptions: launch options is 5"),
            "{e}"
        );
        assert!(e.to_string().ends_with("the limit is 4096 bytes"));
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(16), "]".repeat(16));
        let e = filter_launch_options(&deep, &t, &img).unwrap_err();
        assert_eq!(
            e.to_string(),
            "launchOptions: JSON nesting depth is 17 levels; the limit is 16 levels"
        );
        let ok = format!("{{\"a\":{}{}}}", "[".repeat(15), "]".repeat(15));
        assert!(filter_launch_options(&ok, &t, &img).is_ok());
        let very_deep = format!("{}{}", "[".repeat(2000), "]".repeat(2000));
        assert!(filter_launch_options(&very_deep, &t, &img).is_err());
    }

    #[test]
    fn launch_options_random_input_never_panics() {
        use rand::{RngExt, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(11);
        let alphabet = br#"{}[]":,0123456789.-eE truefalsnulheadlsimoutchanproxy\"#;
        let t = team();
        let img = image();
        for _ in 0..5000 {
            let len = rng.random_range(0..200);
            let s: String = (0..len)
                .map(|_| alphabet[rng.random_range(0..alphabet.len())] as char)
                .collect();
            if let Ok(f) = filter_launch_options(&s, &t, &img)
                && let Some(h) = f.header
            {
                let v: Value = serde_json::from_str(&h).unwrap();
                assert_eq!(v["headless"], true);
                assert!(v.as_object().unwrap().keys().all(|k| {
                    ["headless", "timeout", "slowMo", "channel"].contains(&k.as_str())
                }));
            }
        }
    }

    #[test]
    fn navigation_urls() {
        for ok in [
            "https://example.com/",
            "http://198.51.100.7:8080/x?y#z",
            "http://localhost.example.com/",
            "http://[2001:db8::1]/",
            "  HTTPS://EXAMPLE.COM ",
            "about:blank",
            "ht\ttp://example.com",
        ] {
            assert!(
                matches!(check_navigation_url(ok), UrlVerdict::Allowed(_)),
                "{ok:?}"
            );
        }
        let blocked = [
            ("file:///etc/passwd", "file"),
            ("FILE:///etc/passwd", "file"),
            (" \tfile:///etc/passwd", "file"),
            ("fi\nle:///etc/passwd", "file"),
            ("chrome://settings", "chrome"),
            ("chrome-untrusted://print", "chrome-untrusted"),
            ("devtools://devtools/bundled/inspector.html", "devtools"),
            ("view-source:file:///etc/passwd", "view-source"),
            ("javascript:alert(1)", "javascript"),
            ("JaVaScRiPt:alert(1)", "javascript"),
            ("data:text/html,<script>1</script>", "data"),
            ("blob:https://example.com/x", "blob"),
            ("about:blank#x", "about"),
            ("about:BLANK", "about"),
            ("about:config", "about"),
            ("ws://198.51.100.7:9222/devtools/browser", "ws"),
            ("example.com", "invalid"),
            ("", "invalid"),
            ("http://", "invalid"),
            ("\u{0}file:///x", "file"),
            ("http://127.0.0.1:9222/json/version", "loopback"),
            ("http://127.1:9223/", "loopback"),
            ("http://2130706433/", "loopback"),
            ("http://0x7f.0.0.1/", "loopback"),
            ("https://localhost/", "loopback"),
            ("http://LOCALHOST.:9222/", "loopback"),
            ("http://a.localhost/", "loopback"),
            ("http://0.0.0.0:9222/", "loopback"),
            ("http://[::1]:9222/", "loopback"),
            ("http://[::]/", "loopback"),
            ("http://[::ffff:127.0.0.1]/", "loopback"),
            ("http://169.254.169.254/latest", "loopback"),
            ("http://0/", "loopback"),
            ("http://0.1.2.3:6000/", "loopback"),
            ("http://0177.0.0.1/", "loopback"),
            ("http://127.1.2.3:6000/json/version", "loopback"),
            ("http://[::ffff:7f00:1]/", "loopback"),
            ("http://[::ffff:0.0.0.1]/", "loopback"),
            ("http://[::ffff:169.254.1.1]/", "loopback"),
            ("http://169.254.20.10:53/", "loopback"),
            ("https://a.b.localhost/", "loopback"),
            ("http://[fe80::1]/", "loopback"),
        ];
        for (url, scheme) in blocked {
            assert_eq!(
                check_navigation_url(url),
                UrlVerdict::Blocked {
                    scheme: scheme.into()
                },
                "{url:?}"
            );
        }
    }
}
