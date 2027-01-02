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

use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

use faststeer_core::limits;
pub use faststeer_core::policy::is_pod_local;
use faststeer_core::policy::{BLOCKED_LOOPBACK, UrlVerdict, check_navigation_url};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use url::Url;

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

/// Reason for a URL whose host is the browser's own pod ([`is_pod_local`]).
pub const LOCAL_HOST_REASON: &str = "URLs of the browser's own pod (localhost, loopback, link-local and unspecified addresses) cannot be opened";

fn url_reason(scheme: &str) -> String {
    match scheme {
        "invalid" => "the URL is not valid; only http, https and about:blank can be opened".into(),
        BLOCKED_LOOPBACK => LOCAL_HOST_REASON.into(),
        _ => {
            format!("{scheme} URLs cannot be opened; only http, https and about:blank are allowed")
        }
    }
}

/// The URL policy of the proxy: [`check_navigation_url`] (`http`, `https`, `about:blank`, and no
/// host of the browser's own pod, [`is_pod_local`]). The error is the reason for the client,
/// which never contains the URL (at most its scheme).
pub fn check_url(url: &str) -> Result<Url, String> {
    match check_navigation_url(url) {
        UrlVerdict::Allowed(u) => Ok(u),
        UrlVerdict::Blocked { scheme } => Err(url_reason(&scheme)),
    }
}

/// Longest URL Chrome navigates to.
const MAX_URL: usize = 2 * 1024 * 1024;

/// `true` for a list whose entries are all string paths under `/tmp/` ([`upload_path_allowed`]).
/// Reads the list entry by entry and keeps nothing.
struct AllowedFiles;

impl<'de> Deserialize<'de> for AllowedFiles {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Path;
        impl<'de> Deserialize<'de> for Path {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl Visitor<'_> for V {
                    type Value = Path;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a path under /tmp/")
                    }
                    fn visit_str<E: de::Error>(self, v: &str) -> Result<Path, E> {
                        if upload_path_allowed(v) {
                            Ok(Path)
                        } else {
                            Err(E::custom("not under /tmp/"))
                        }
                    }
                }
                d.deserialize_str(V)
            }
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = AllowedFiles;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of paths")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<AllowedFiles, A::Error> {
                while a.next_element::<Path>()?.is_some() {}
                Ok(AllowedFiles)
            }
        }
        d.deserialize_seq(V)
    }
}

fn files_allowed(files: &RawValue) -> bool {
    serde_json::from_str::<AllowedFiles>(files.get()).is_ok()
}

/// The value of `key` in an object (`null` counts as empty), without reading the other values.
/// `Err` when `object` is something else.
fn field<'a>(object: &'a RawValue, key: &str) -> Result<Option<&'a RawValue>, ()> {
    struct Is<'k>(&'k str);
    impl<'de> DeserializeSeed<'de> for Is<'_> {
        type Value = bool;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
            d.deserialize_str(self)
        }
    }
    impl Visitor<'_> for Is<'_> {
        type Value = bool;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a key")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<bool, E> {
            Ok(v == self.0)
        }
    }
    struct Find<'k>(&'k str);
    impl<'de> Visitor<'de> for Find<'_> {
        type Value = Option<&'de RawValue>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            let mut found = None;
            while let Some(hit) = a.next_key_seed(Is(self.0))? {
                if hit {
                    found = Some(a.next_value()?);
                } else {
                    a.next_value::<IgnoredAny>()?;
                }
            }
            Ok(found)
        }
    }
    serde_json::Deserializer::from_str(object.get())
        .deserialize_any(Find(key))
        .map_err(|_| ())
}

fn string(v: &RawValue) -> Option<String> {
    serde_json::from_str(v.get()).ok()
}

fn is_null(v: &RawValue) -> bool {
    v.get().trim() == "null"
}

/// Applies the filter table to one command. Pure: no I/O, no logging.
///
/// | Method | Rule |
/// |---|---|
/// | `Target.createTarget`, `Page.navigate` | `params.url` must pass [`check_url`] (`createTarget` also takes `""`, Chrome's `about:blank`) |
/// | `Fetch.continueRequest`, `Network.continueInterceptedRequest` | `params.url` absent, or a string that passes [`check_url`] |
/// | `Target.createBrowserContext` | blocked with `proxyServer` or `proxyBypassList` (any value) unless the team allows client proxies |
/// | `Target.sendMessageToTarget`, `Target.exposeDevToolsProtocol`, `Target.setRemoteLocations`, `Target.openDevTools`, `Browser.crash`, `Browser.crashGpuProcess`, `Browser.executeBrowserCommand`, `Network.loadNetworkResource`, `Tethering.*`, `SystemInfo.*`, `Extensions.*`, `PWA.*` | blocked |
/// | `Browser.setDownloadBehavior`, `Page.setDownloadBehavior` | at most 64 KiB of params; `downloadPath` absent or under `/tmp/downloads/`; another string is replaced by `/tmp/downloads`; a non-string is blocked |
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
    const NOT_AN_OBJECT: &str = "params must be a JSON object";
    let get = |key: &str| match params {
        None => Ok(None),
        Some(p) => field(p, key),
    };
    // Every rule reads the one field it needs, so a large command is never copied into a tree.
    let verdict = || -> Result<Verdict, ()> {
        Ok(match r {
            Rule::Url(m) => match get("url")?.and_then(string) {
                Some(u) if u.is_empty() && m == "Target.createTarget" => Verdict::Forward,
                Some(u) if u.len() > MAX_URL => block(m, "the URL is longer than 2 MiB"),
                Some(u) => match check_url(&u) {
                    Ok(url) => Verdict::Navigation { url, via: m },
                    Err(reason) => block(m, reason),
                },
                None => block(m, format!("{m} needs a string url")),
            },
            Rule::RequestUrl(m) => match get("url")?.map(string) {
                None => Verdict::Forward,
                Some(Some(u)) => match check_url(&u) {
                    Ok(_) => Verdict::Forward,
                    Err(reason) => block(m, reason),
                },
                Some(None) => block(m, format!("{m} needs a string url")),
            },
            Rule::ContextProxy => {
                let proxy = get("proxyServer")?.is_some() || get("proxyBypassList")?.is_some();
                if proxy && !policy.allow_client_proxy {
                    block(
                        canonical,
                        "a browser context proxy (proxyServer, proxyBypassList) is not allowed for this team",
                    )
                } else {
                    Verdict::Forward
                }
            }
            Rule::Download(m) => match get("downloadPath")? {
                None => Verdict::Forward,
                Some(path) => match string(path) {
                    Some(path) if download_path_allowed(&path) => Verdict::Forward,
                    Some(_) => {
                        let max = limits::CDP_REWRITTEN_PARAMS.default as usize;
                        if params.is_some_and(|p| p.get().len() > max) {
                            return Ok(block(m, "the params are longer than 64 KiB"));
                        }
                        let mut p = params_object(params)?;
                        p.insert("downloadPath".into(), Value::String(DOWNLOAD_DIR.into()));
                        Verdict::Rewrite {
                            method: m,
                            params: p,
                        }
                    }
                    None => block(m, "downloadPath must be a string"),
                },
            },
            Rule::FileInputs => match get("files")? {
                Some(files) if files_allowed(files) => Verdict::Forward,
                _ => block(
                    canonical,
                    "DOM.setFileInputFiles accepts only files under /tmp/",
                ),
            },
            Rule::DragFiles => {
                let ok = match get("data")? {
                    None => true,
                    Some(d) => match field(d, "files") {
                        Ok(None) => true,
                        Ok(Some(files)) => is_null(files) || files_allowed(files),
                        Err(()) => false,
                    },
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
        })
    };
    verdict().unwrap_or_else(|()| block(canonical, NOT_AN_OBJECT))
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

/// Longest `method` and `sessionId`; real ones are shorter than 100 bytes.
const MAX_NAME: usize = 1024;

/// A `method` or `sessionId`.
struct Name(String);

impl<'de> Deserialize<'de> for Name {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Name;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a name of at most 1024 bytes")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Name, E> {
                if v.len() > MAX_NAME {
                    return Err(E::invalid_length(v.len(), &self));
                }
                Ok(Name(v.to_string()))
            }
        }
        d.deserialize_str(V)
    }
}

/// The keys of one object, kept as 64-bit keyed hashes: a message can have millions of them. Two
/// different keys with the same hash would refuse the message; that does not happen in practice.
#[derive(Default)]
struct Keys(Vec<u64>);

impl Keys {
    fn add(&mut self, key: &str) {
        static STATE: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        self.0.push(STATE.hash_one(key));
    }

    fn check<E: de::Error>(mut self) -> Result<(), E> {
        self.0.sort_unstable();
        if self.0.windows(2).any(|w| w[0] == w[1]) {
            return Err(E::custom(DUPLICATE_KEY));
        }
        Ok(())
    }
}

/// Adds a key to [`Keys`] and tells which field of the envelope it is.
struct AddKey<'k>(&'k mut Keys);

#[derive(Clone, Copy)]
enum Known {
    Id,
    Method,
    SessionId,
    Params,
    Other,
}

impl<'de> DeserializeSeed<'de> for AddKey<'_> {
    type Value = Known;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Known, D::Error> {
        d.deserialize_str(self)
    }
}

impl Visitor<'_> for AddKey<'_> {
    type Value = Known;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Known, E> {
        self.0.add(v);
        Ok(match v {
            "id" => Known::Id,
            "method" => Known::Method,
            "sessionId" => Known::SessionId,
            "params" => Known::Params,
            _ => Known::Other,
        })
    }
}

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
        let mut keys = Keys::default();
        let twice = || Err(de::Error::custom(DUPLICATE_KEY));
        while let Some(k) = a.next_key_seed(AddKey(&mut keys))? {
            match k {
                Known::Id if out.id.is_some() => return twice(),
                Known::Method if out.method.is_some() => return twice(),
                Known::SessionId if out.session_id.is_some() => return twice(),
                Known::Params if out.params.is_some() => return twice(),
                Known::Id => out.id = Some(a.next_value::<IntOnly>()?.0),
                Known::Method => out.method = Some(a.next_value::<Name>()?.0),
                Known::SessionId => out.session_id = Some(a.next_value::<Name>()?.0),
                Known::Params => out.params = Some(a.next_value::<&'de RawValue>()?),
                Known::Other => {
                    a.next_value::<NoDup>()?;
                }
            }
        }
        keys.check()?;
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
        let mut keys = Keys::default();
        while a.next_key_seed(AddKey(&mut keys))?.is_some() {
            a.next_value::<NoDup>()?;
        }
        keys.check()?;
        Ok(NoDup)
    }
}
