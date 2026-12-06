//! The CDP command filter (`30-interfaces.md` §4.6, FS-R17).
//!
//! [`check_client_message`] is what the WebSocket proxy runs on every client message: it parses
//! the envelope strictly, then applies [`inspect`] to the method and its params. Both are pure
//! and fuzzed. Method names are matched without regard to ASCII case (Chrome itself matches them
//! exactly, so a different case can only fail there, never slip past here).
//!
//! Parsing is stricter than Chrome's, so a message Chrome would read differently never passes:
//! duplicate object keys anywhere in the message are refused (Chrome keeps the last `url` of
//! `{"url": "about:blank", "url": "file:///etc/passwd"}`), `id` must be an integer, `method` and
//! `sessionId` strings, `params` an object or `null`, and the text one JSON value.

use std::collections::HashSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use faststeer_core::policy::{UrlVerdict, check_navigation_url};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use url::{Host, Url};

use super::CdpPolicy;

/// Prefix of every reason sent to a client (CDP error message, close reason).
pub const POLICY_PREFIX: &str = "FastSteer policy: ";

/// The JSON-RPC error code of a blocked command.
pub const BLOCKED_CODE: i64 = -32000;

/// Where downloads may go.
pub const DOWNLOAD_DIR: &str = "/tmp/downloads";

/// What [`inspect`] decided about one command.
#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    /// Forward unchanged.
    Forward,
    /// Forward unchanged; the command opens this URL (`via` is the canonical method name), which
    /// passed the URL policy.
    Navigation {
        /// The parsed URL.
        url: Url,
        /// `Page.navigate` or `Target.createTarget`.
        via: &'static str,
    },
    /// Forward with these params instead of the client's (a download path outside
    /// `/tmp/downloads` replaced by `/tmp/downloads`).
    Rewrite {
        /// Canonical method name.
        method: &'static str,
        /// The params to send.
        params: Map<String, Value>,
    },
    /// Do not forward; answer the client with a CDP error.
    Block {
        /// Canonical method name (never the client's spelling).
        method: &'static str,
        /// Why, without the client's values (except a URL scheme, at most 32 bytes).
        reason: String,
    },
}

#[derive(Clone, Copy)]
enum Rule {
    Url(&'static str),
    /// An optional `url` that rewrites an intercepted request: absent is fine, a string must pass
    /// [`check_url`], anything else is blocked.
    RequestUrl(&'static str),
    ContextProxy,
    Deny(&'static str, &'static str),
    Download(&'static str),
    FileInputs,
    DragFiles,
}

const DENIED_DOMAINS: &[(&str, &str, &str)] = &[
    (
        "Extensions.",
        "Extensions.*",
        "the Extensions domain is not allowed",
    ),
    ("PWA.", "PWA.*", "the PWA domain is not allowed"),
    (
        "Tethering.",
        "Tethering.*",
        "the Tethering domain is not allowed",
    ),
    (
        "SystemInfo.",
        "SystemInfo.*",
        "the SystemInfo domain is not allowed",
    ),
];

fn rule(method: &str) -> Option<Rule> {
    const TABLE: &[(&str, Rule)] = &[
        ("Target.createTarget", Rule::Url("Target.createTarget")),
        ("Page.navigate", Rule::Url("Page.navigate")),
        ("Target.createBrowserContext", Rule::ContextProxy),
        (
            "Target.sendMessageToTarget",
            Rule::Deny(
                "Target.sendMessageToTarget",
                "Target.sendMessageToTarget is not allowed; attach with flatten: true and send commands with a sessionId",
            ),
        ),
        (
            "Target.exposeDevToolsProtocol",
            Rule::Deny(
                "Target.exposeDevToolsProtocol",
                "Target.exposeDevToolsProtocol is not allowed",
            ),
        ),
        (
            "Target.setRemoteLocations",
            Rule::Deny(
                "Target.setRemoteLocations",
                "Target.setRemoteLocations is not allowed",
            ),
        ),
        (
            "Browser.crash",
            Rule::Deny("Browser.crash", "Browser.crash is not allowed"),
        ),
        (
            "Browser.crashGpuProcess",
            Rule::Deny(
                "Browser.crashGpuProcess",
                "Browser.crashGpuProcess is not allowed",
            ),
        ),
        (
            "Browser.setDownloadBehavior",
            Rule::Download("Browser.setDownloadBehavior"),
        ),
        (
            "Page.setDownloadBehavior",
            Rule::Download("Page.setDownloadBehavior"),
        ),
        ("DOM.setFileInputFiles", Rule::FileInputs),
        ("Input.dispatchDragEvent", Rule::DragFiles),
        (
            "Fetch.continueRequest",
            Rule::RequestUrl("Fetch.continueRequest"),
        ),
        (
            "Network.continueInterceptedRequest",
            Rule::RequestUrl("Network.continueInterceptedRequest"),
        ),
        (
            "Network.loadNetworkResource",
            Rule::Deny(
                "Network.loadNetworkResource",
                "Network.loadNetworkResource is not allowed",
            ),
        ),
        (
            "Target.openDevTools",
            Rule::Deny("Target.openDevTools", "Target.openDevTools is not allowed"),
        ),
        (
            "Browser.executeBrowserCommand",
            Rule::Deny(
                "Browser.executeBrowserCommand",
                "Browser.executeBrowserCommand is not allowed",
            ),
        ),
    ];
    if let Some((_, r)) = TABLE.iter().find(|(m, _)| m.eq_ignore_ascii_case(method)) {
        return Some(*r);
    }
    DENIED_DOMAINS
        .iter()
        .find(|(prefix, _, _)| {
            method.len() >= prefix.len()
                && method.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        })
        .map(|(_, canonical, reason)| Rule::Deny(canonical, reason))
}

fn block(method: &'static str, reason: impl Into<String>) -> Verdict {
    Verdict::Block {
        method,
        reason: reason.into(),
    }
}

fn params_object(params: Option<&RawValue>) -> Result<Map<String, Value>, ()> {
    match params {
        None => Ok(Map::new()),
        Some(raw) => match serde_json::from_str::<Value>(raw.get()) {
            Ok(Value::Object(m)) => Ok(m),
            Ok(Value::Null) => Ok(Map::new()),
            _ => Err(()),
        },
    }
}

/// Whether `path` is an absolute path whose first components are `first` (and, if given,
/// `second`), with no `.` or `..` component and no NUL byte.
fn path_under(path: &str, first: &str, second: Option<&str>) -> bool {
    if !path.starts_with('/') || path.contains('\0') {
        return false;
    }
    let parts: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    if parts.iter().any(|c| *c == "." || *c == "..") {
        return false;
    }
    match second {
        Some(s) => parts.len() >= 2 && parts[0] == first && parts[1] == s,
        None => parts.len() >= 2 && parts[0] == first,
    }
}

/// Whether a download path is absent-equivalent or under `/tmp/downloads`.
pub fn download_path_allowed(path: &str) -> bool {
    path_under(path, "tmp", Some("downloads"))
}

/// Whether a file for `DOM.setFileInputFiles` is under `/tmp/`.
pub fn upload_path_allowed(path: &str) -> bool {
    path_under(path, "tmp", None)
}

fn url_reason(scheme: &str) -> String {
    if scheme == "invalid" {
        "the URL is not valid; only http, https and about:blank can be opened".into()
    } else {
        format!("{scheme} URLs cannot be opened; only http, https and about:blank are allowed")
    }
}

/// Reason for a URL whose host is the browser's own pod.
pub const LOCAL_HOST_REASON: &str =
    "loopback, link-local and unspecified addresses (the browser's own pod) cannot be opened";

fn local_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_link_local() || ip.octets()[0] == 0
}

fn local_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return local_v4(v4);
    }
    ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Whether a URL points at the browser's own pod: a `localhost` name, a loopback (`127.0.0.0/8`,
/// `::1`), "this network" (`0.0.0.0/8`, `::`) or link-local (`169.254.0.0/16`, `fe80::/10`)
/// address, also in IPv4-mapped IPv6 form. Nothing a client needs runs there, so such URLs are
/// refused (S1-03, in addition to the DevTools port being one Chrome refuses to load). The
/// WHATWG parser has already turned every IPv4 spelling (`0x7f.1`, `2130706433`) into the dotted
/// form.
pub fn is_pod_local(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => local_v4(ip),
        Some(Host::Ipv6(ip)) => local_v6(ip),
        None => false,
    }
}

/// The URL policy of the proxy: [`check_navigation_url`] (`http`, `https`, `about:blank`), and
/// no host of the browser's own pod ([`is_pod_local`]). The error is the reason for the client,
/// which never contains the URL (at most its scheme).
pub fn check_url(url: &str) -> Result<Url, String> {
    match check_navigation_url(url) {
        UrlVerdict::Allowed(u) if is_pod_local(&u) => Err(LOCAL_HOST_REASON.to_string()),
        UrlVerdict::Allowed(u) => Ok(u),
        UrlVerdict::Blocked { scheme } => Err(url_reason(&scheme)),
    }
}

/// Whether every entry of `files` is a string path under `/tmp/` ([`upload_path_allowed`]).
fn files_allowed(files: &[Value]) -> bool {
    files
        .iter()
        .all(|f| f.as_str().is_some_and(upload_path_allowed))
}

/// Applies the filter table to one command. Pure: no I/O, no logging.
///
/// | Method | Rule |
/// |---|---|
/// | `Target.createTarget`, `Page.navigate` | `params.url` must pass [`check_url`] (`createTarget` also takes `""`, Chrome's `about:blank`) |
/// | `Fetch.continueRequest`, `Network.continueInterceptedRequest` | `params.url` absent, or a string that passes [`check_url`] |
/// | `Target.createBrowserContext` | blocked with `proxyServer` or `proxyBypassList` (any value) unless the team allows client proxies |
/// | `Target.sendMessageToTarget`, `Target.exposeDevToolsProtocol`, `Target.setRemoteLocations`, `Target.openDevTools`, `Browser.crash`, `Browser.crashGpuProcess`, `Browser.executeBrowserCommand`, `Network.loadNetworkResource`, `Tethering.*`, `SystemInfo.*`, `Extensions.*`, `PWA.*` | blocked |
/// | `Browser.setDownloadBehavior`, `Page.setDownloadBehavior` | `downloadPath` absent or under `/tmp/downloads/`; another string is replaced by `/tmp/downloads`; a non-string is blocked |
/// | `DOM.setFileInputFiles` | every file under `/tmp/` |
/// | `Input.dispatchDragEvent` | `params.data.files` absent, or every file under `/tmp/` |
/// | everything else | forwarded |
pub fn inspect(method: &str, params: Option<&RawValue>, policy: &CdpPolicy) -> Verdict {
    let Some(r) = rule(method) else {
        return Verdict::Forward;
    };
    if let Rule::Deny(m, reason) = r {
        return block(m, reason);
    }
    let canonical = match r {
        Rule::Url(m) | Rule::RequestUrl(m) | Rule::Download(m) => m,
        Rule::ContextProxy => "Target.createBrowserContext",
        Rule::FileInputs => "DOM.setFileInputFiles",
        Rule::DragFiles => "Input.dispatchDragEvent",
        Rule::Deny(m, _) => m,
    };
    let Ok(mut p) = params_object(params) else {
        return block(canonical, "params must be a JSON object");
    };
    match r {
        Rule::Url(m) => match p.get("url") {
            Some(Value::String(u)) if u.is_empty() && m == "Target.createTarget" => {
                Verdict::Forward
            }
            Some(Value::String(u)) => match check_url(u) {
                Ok(url) => Verdict::Navigation { url, via: m },
                Err(reason) => block(m, reason),
            },
            _ => block(m, format!("{m} needs a string url")),
        },
        Rule::RequestUrl(m) => match p.get("url") {
            None => Verdict::Forward,
            Some(Value::String(u)) => match check_url(u) {
                Ok(_) => Verdict::Forward,
                Err(reason) => block(m, reason),
            },
            Some(_) => block(m, format!("{m} needs a string url")),
        },
        Rule::ContextProxy => {
            if !policy.allow_client_proxy
                && (p.contains_key("proxyServer") || p.contains_key("proxyBypassList"))
            {
                block(
                    canonical,
                    "a browser context proxy (proxyServer, proxyBypassList) is not allowed for this team",
                )
            } else {
                Verdict::Forward
            }
        }
        Rule::Download(m) => match p.get("downloadPath") {
            None => Verdict::Forward,
            Some(Value::String(path)) if download_path_allowed(path) => Verdict::Forward,
            Some(Value::String(_)) => {
                p.insert("downloadPath".into(), Value::String(DOWNLOAD_DIR.into()));
                Verdict::Rewrite {
                    method: m,
                    params: p,
                }
            }
            Some(_) => block(m, "downloadPath must be a string"),
        },
        Rule::FileInputs => match p.get("files") {
            Some(Value::Array(files)) if files_allowed(files) => Verdict::Forward,
            _ => block(
                canonical,
                "DOM.setFileInputFiles accepts only files under /tmp/",
            ),
        },
        Rule::DragFiles => {
            let ok = match p.get("data") {
                None | Some(Value::Null) => true,
                Some(Value::Object(d)) => match d.get("files") {
                    None | Some(Value::Null) => true,
                    Some(Value::Array(files)) => files_allowed(files),
                    Some(_) => false,
                },
                Some(_) => false,
            };
            if ok {
                Verdict::Forward
            } else {
                block(
                    canonical,
                    "Input.dispatchDragEvent accepts only files under /tmp/",
                )
            }
        }
        Rule::Deny(m, reason) => block(m, reason),
    }
}

/// What the proxy does with one client message.
#[derive(Clone, Debug, PartialEq)]
pub enum ClientMessage {
    /// Forward the original text; report the navigation if there is one.
    Forward {
        /// URL and canonical method of a navigation that passed the URL policy.
        navigation: Option<(Url, &'static str)>,
    },
    /// Forward this text instead of the original.
    Rewritten {
        /// The message to send to the browser.
        text: String,
    },
    /// Answer the client with `reply` and forward nothing.
    Blocked {
        /// Canonical method name.
        method: &'static str,
        /// Reason without the `FastSteer policy: ` prefix.
        reason: String,
        /// The CDP error reply.
        reply: String,
    },
    /// Not a CDP command: close the socket with 1008 and this reason.
    Invalid(&'static str),
}

/// Reason for messages that are not a CDP command.
pub const NOT_A_COMMAND: &str =
    "not a CDP command (a JSON object with an integer id and a string method)";
/// Reason for messages with a repeated key.
pub const DUPLICATE_KEY: &str = "a CDP message must not repeat an object key";
/// Reason for messages over the size limit (normally caught by the WebSocket layer first).
pub const TOO_LARGE: &str = "the CDP message is over the size limit";

struct Envelope<'a> {
    id: i64,
    method: String,
    session_id: Option<String>,
    params: Option<&'a RawValue>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: i64,
    message: &'a str,
}

#[derive(Serialize)]
struct ErrorReply<'a> {
    id: i64,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct Command<'a> {
    id: i64,
    method: &'a str,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    params: &'a Map<String, Value>,
}

/// The CDP error reply to a blocked command: `{"id", "sessionId"?, "error": {"code": -32000,
/// "message": "FastSteer policy: <reason>"}}`.
pub fn blocked_reply(id: i64, session_id: Option<&str>, reason: &str) -> String {
    let message = format!("{POLICY_PREFIX}{reason}");
    serde_json::to_string(&ErrorReply {
        id,
        session_id,
        error: ErrorBody {
            code: BLOCKED_CODE,
            message: &message,
        },
    })
    .unwrap_or_else(|_| unreachable!("serializing strings and integers cannot fail"))
}

/// Parses one client message and applies [`inspect`]. Pure; never panics on any input.
pub fn check_client_message(text: &str, policy: &CdpPolicy) -> ClientMessage {
    if text.len() > policy.max_client_message {
        return ClientMessage::Invalid(TOO_LARGE);
    }
    let env = match parse_envelope(text) {
        Ok(e) => e,
        Err(reason) => return ClientMessage::Invalid(reason),
    };
    match inspect(&env.method, env.params, policy) {
        Verdict::Forward => ClientMessage::Forward { navigation: None },
        Verdict::Navigation { url, via } => ClientMessage::Forward {
            navigation: Some((url, via)),
        },
        Verdict::Rewrite { params, .. } => ClientMessage::Rewritten {
            text: serde_json::to_string(&Command {
                id: env.id,
                method: &env.method,
                session_id: env.session_id.as_deref(),
                params: &params,
            })
            .unwrap_or_else(|_| unreachable!("serializing a JSON map cannot fail")),
        },
        Verdict::Block { method, reason } => {
            let reply = blocked_reply(env.id, env.session_id.as_deref(), &reason);
            ClientMessage::Blocked {
                method,
                reason,
                reply,
            }
        }
    }
}

fn parse_envelope(text: &str) -> Result<Envelope<'_>, &'static str> {
    let mut de = serde_json::Deserializer::from_str(text);
    let env = EnvelopeSeed.deserialize(&mut de).map_err(|e| {
        if e.to_string().starts_with(DUPLICATE_KEY) {
            DUPLICATE_KEY
        } else {
            NOT_A_COMMAND
        }
    })?;
    de.end().map_err(|_| NOT_A_COMMAND)?;
    let (Some(id), Some(method)) = (env.id, env.method) else {
        return Err(NOT_A_COMMAND);
    };
    if let Some(p) = env.params {
        let t = p.get().trim_start();
        if !(t.starts_with('{') || t == "null") {
            return Err(NOT_A_COMMAND);
        }
        serde_json::from_str::<NoDup>(p.get()).map_err(|e| {
            if e.to_string().starts_with(DUPLICATE_KEY) {
                DUPLICATE_KEY
            } else {
                NOT_A_COMMAND
            }
        })?;
    }
    Ok(Envelope {
        id,
        method,
        session_id: env.session_id,
        params: env.params,
    })
}

struct RawEnvelope<'a> {
    id: Option<i64>,
    method: Option<String>,
    session_id: Option<String>,
    params: Option<&'a RawValue>,
}

struct EnvelopeSeed;

impl<'de> DeserializeSeed<'de> for EnvelopeSeed {
    type Value = RawEnvelope<'de>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(EnvelopeVisitor)
    }
}

struct EnvelopeVisitor;

impl<'de> Visitor<'de> for EnvelopeVisitor {
    type Value = RawEnvelope<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a CDP command object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
        let mut out = RawEnvelope {
            id: None,
            method: None,
            session_id: None,
            params: None,
        };
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(k) = a.next_key::<String>()? {
            if !seen.insert(k.clone()) {
                return Err(de::Error::custom(DUPLICATE_KEY));
            }
            match k.as_str() {
                "id" => out.id = Some(a.next_value::<IntOnly>()?.0),
                "method" => out.method = Some(a.next_value::<String>()?),
                "sessionId" => out.session_id = Some(a.next_value::<String>()?),
                "params" => out.params = Some(a.next_value::<&'de RawValue>()?),
                _ => {
                    a.next_value::<NoDup>()?;
                }
            }
        }
        Ok(out)
    }
}

struct IntOnly(i64);

impl<'de> Deserialize<'de> for IntOnly {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = IntOnly;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an integer")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<IntOnly, E> {
                Ok(IntOnly(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<IntOnly, E> {
                i64::try_from(v)
                    .map(IntOnly)
                    .map_err(|_| E::custom("id out of range"))
            }
        }
        d.deserialize_any(V)
    }
}

/// Validates any JSON value, refusing repeated keys in every object. Builds nothing.
struct NoDup;

impl<'de> Deserialize<'de> for NoDup {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDupVisitor)
    }
}

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = NoDup;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_unit<E: de::Error>(self) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_none<E: de::Error>(self) -> Result<NoDup, E> {
        Ok(NoDup)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<NoDup, A::Error> {
        while a.next_element::<NoDup>()?.is_some() {}
        Ok(NoDup)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<NoDup, A::Error> {
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(k) = a.next_key::<String>()? {
            if !seen.insert(k) {
                return Err(de::Error::custom(DUPLICATE_KEY));
            }
            a.next_value::<NoDup>()?;
        }
        Ok(NoDup)
    }
}
