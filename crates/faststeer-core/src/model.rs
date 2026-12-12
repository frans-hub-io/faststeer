//! The session model: kinds, browsers, states and their transitions, end reasons, the spec the
//! scheduler hands to the backend, the record the backend keeps, and the API view of a session.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ids::{ClientRef, ReplicaId, SessionId, SessionToken, TeamName};

/// Default page size of session lists.
pub const LIST_DEFAULT: usize = 50;
/// Largest page size of session lists.
pub const LIST_MAX: usize = 200;
/// Longest stored `User-Agent` of a session, in bytes.
pub const CLIENT_MAX_BYTES: usize = 128;
/// Longest stored end message, in bytes.
pub const END_MESSAGE_MAX_BYTES: usize = 256;

/// A value that is not one of the names an enum accepts.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown {what} `{value}`; expected one of: {expected}")]
pub struct UnknownName {
    /// What was parsed, such as `session kind`.
    pub what: &'static str,
    /// The rejected value, at most 64 bytes of it.
    pub value: String,
    /// The accepted names, comma-separated.
    pub expected: String,
}

fn unknown(what: &'static str, value: &str, all: &[&str]) -> UnknownName {
    UnknownName {
        what,
        value: truncate_utf8(value, 64).to_string(),
        expected: all.join(", "),
    }
}

/// The longest prefix of `s` of at most `max` bytes that ends on a character boundary.
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

macro_rules! named_enum {
    ($(#[$m:meta])* $name:ident, $what:literal, { $($(#[$vm:meta])* $v:ident => $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $name {
            $($(#[$vm])* #[serde(rename = $s)] $v),+
        }
        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$v),+];
            /// The wire name, also used as label and metric label value.
            pub fn as_str(self) -> &'static str {
                match self { $($name::$v => $s),+ }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl FromStr for $name {
            type Err = UnknownName;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($s => Ok($name::$v),)+
                    _ => Err(unknown($what, s, &[$($s),+])),
                }
            }
        }
    };
}

named_enum!(
    /// How the client drives the browser.
    SessionKind, "session kind", {
        /// Playwright `connect` to `run-server` (implicit sessions only in 0.1).
        Playwright => "playwright",
        /// Raw Chrome DevTools Protocol.
        Cdp => "cdp",
    }
);

named_enum!(
    /// A browser engine.
    BrowserName, "browser", {
        /// Chromium (Playwright and CDP).
        Chromium => "chromium",
        /// Firefox (Playwright only).
        Firefox => "firefox",
        /// WebKit (Playwright only).
        Webkit => "webkit",
    }
);

named_enum!(
    /// Lifecycle state of a session; see [`SessionState::can_transition_to`].
    SessionState, "session state", {
        /// Admitted, waiting for a team slot; exists only in the memory of the replica holding
        /// the request.
        Queued => "queued",
        /// Slot claimed and pod created (or a warm pod claimed), not Ready yet.
        Starting => "starting",
        /// Pod Ready with an IP (for CDP also `/json/version` answered).
        Ready => "ready",
        /// The pod has an end reason or a deletion timestamp.
        Ending => "ending",
        /// The pod is gone.
        Ended => "ended",
    }
);

named_enum!(
    /// Why a session ended. The wire form is also the `reason` metric label.
    EndReason, "end reason", {
        /// The client closed its connection (implicit sessions) or left the queue.
        ClientClosed => "client_closed",
        /// The owner or token holder ended it.
        EndedByUser => "ended_by_user",
        /// A team member with `sessions:end` or an admin ended it.
        EndedByAdmin => "ended_by_admin",
        /// No control connection for the idle TTL (explicit CDP sessions).
        IdleTimeout => "idle_timeout",
        /// The max TTL passed.
        MaxTtl => "max_ttl",
        /// The pod was not Ready within the startup timeout.
        StartupTimeout => "startup_timeout",
        /// The image could not be pulled.
        ImagePull => "image_pull",
        /// The pod could not be scheduled.
        Unschedulable => "unschedulable",
        /// The pod failed to start for another reason.
        StartupFailed => "startup_failed",
        /// The browser container terminated.
        Crashed => "crashed",
        /// The browser container was OOM-killed.
        OomKilled => "oom_killed",
        /// The kubelet evicted the pod.
        Evicted => "evicted",
        /// The pod's node is gone.
        NodeLost => "node_lost",
        /// Nothing holds the session any more (implicit session whose replica is gone).
        Orphaned => "orphaned",
        /// The request waited the team's `queue.maxWaitSeconds`.
        QueueTimeout => "queue_timeout",
        /// The pod refused the Playwright handshake.
        UpstreamRejected => "upstream_rejected",
        /// The replica holding it shut down.
        Shutdown => "shutdown",
        /// The reason could not be determined.
        Unknown => "unknown",
    }
);

impl EndReason {
    /// Whether the end is abnormal enough to send a FastProof `grid` signal (FS-R43).
    pub fn is_abnormal(self) -> bool {
        matches!(
            self,
            EndReason::Crashed
                | EndReason::OomKilled
                | EndReason::StartupTimeout
                | EndReason::NodeLost
                | EndReason::Evicted
        )
    }

    /// Whether the reason describes a session that never became Ready.
    pub fn is_startup_failure(self) -> bool {
        matches!(
            self,
            EndReason::StartupTimeout
                | EndReason::ImagePull
                | EndReason::Unschedulable
                | EndReason::StartupFailed
        )
    }
}

/// A transition that the state machine does not allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a session cannot go from {from} to {to}")]
pub struct StateError {
    /// The current state.
    pub from: SessionState,
    /// The requested state.
    pub to: SessionState,
}

impl SessionState {
    /// Whether `self -> next` is an edge of the lifecycle (`30-interfaces.md` §5.1):
    ///
    /// - `queued -> starting` (slot claimed), `queued -> ended` (queue timeout, queue full,
    ///   client gone);
    /// - `starting -> ready`, `starting -> ending` (startup failure or end request);
    /// - `ready -> ending` (every end reason);
    /// - `ending -> ended` (pod gone);
    /// - `starting -> ended` and `ready -> ended`: a watch may see a pod disappear without
    ///   having seen its `ending` update.
    ///
    /// Staying in the same state is not a transition and returns `false`.
    pub fn can_transition_to(self, next: SessionState) -> bool {
        use SessionState::*;
        matches!(
            (self, next),
            (Queued, Starting)
                | (Queued, Ended)
                | (Starting, Ready)
                | (Starting, Ending)
                | (Starting, Ended)
                | (Ready, Ending)
                | (Ready, Ended)
                | (Ending, Ended)
        )
    }

    /// `next` when [`SessionState::can_transition_to`] allows it.
    pub fn transition(self, next: SessionState) -> Result<SessionState, StateError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(StateError {
                from: self,
                to: next,
            })
        }
    }

    /// Whether a pod exists for the session (`starting`, `ready` or `ending`).
    pub fn has_pod(self) -> bool {
        matches!(
            self,
            SessionState::Starting | SessionState::Ready | SessionState::Ending
        )
    }

    /// Whether the session still counts against the team limit (holds a slot).
    pub fn holds_slot(self) -> bool {
        self.has_pod()
    }

    /// Whether the session is over.
    pub fn is_terminal(self) -> bool {
        self == SessionState::Ended
    }
}

/// A Playwright `major.minor` such as `1.65`; the unit of version routing. Parsed strictly:
/// decimal digits without leading zeros, each part fitting `u16`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlaywrightMinor {
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
}

/// Why a string is not a Playwright `major.minor`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("Playwright version must look like 1.65 (major.minor)")]
pub struct MinorParseError;

fn parse_u16_strict(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

impl FromStr for PlaywrightMinor {
    type Err = MinorParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, b) = s.split_once('.').ok_or(MinorParseError)?;
        Ok(Self {
            major: parse_u16_strict(a).ok_or(MinorParseError)?,
            minor: parse_u16_strict(b).ok_or(MinorParseError)?,
        })
    }
}

impl fmt::Display for PlaywrightMinor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl Serialize for PlaywrightMinor {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// Deserializes a string through `parse`, raising the error inside the scalar so YAML errors
/// carry the full path (`playwright.versions[0].minor: ...`).
fn deserialize_parsed<'de, D, T>(d: D, expecting: &'static str) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    struct V<T>(&'static str, std::marker::PhantomData<T>);
    impl<T: FromStr> serde::de::Visitor<'_> for V<T>
    where
        T::Err: fmt::Display,
    {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<T, E> {
            v.parse().map_err(E::custom)
        }
    }
    d.deserialize_str(V(expecting, std::marker::PhantomData))
}

impl<'de> Deserialize<'de> for PlaywrightMinor {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_parsed(d, "a Playwright version such as \"1.65\"")
    }
}

/// Who a session belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Owner {
    /// Principal name.
    pub name: String,
    /// Platform principal kind: `user`, `token` or `apiToken`.
    pub kind: String,
    /// The owner's stable identity, compared by ownership checks instead of the name, which a
    /// later principal can reuse: `apiToken:<token id>`, `token:<name>` or `user:<name>`
    /// ([`Owner::subject_for`]). Kept on the pod, never in API answers; `None` for an ended-by
    /// record and for sessions created before it existed.
    #[serde(skip)]
    pub subject: Option<String>,
}

/// Longest [`Owner::subject`] accepted from a pod annotation.
pub const OWNER_SUBJECT_MAX_BYTES: usize = 320;

impl Owner {
    /// An owner without a stable subject (ended-by records, tests).
    pub fn named(name: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            subject: None,
        }
    }

    /// The stable subject of a principal: managed tokens by their id (names are reused once a
    /// token is revoked or expires), static tokens and users by kind and name.
    pub fn subject_for(kind: &str, name: &str, token_id: Option<&str>) -> String {
        match token_id {
            Some(id) => format!("{kind}:{id}"),
            None => format!("{kind}:{name}"),
        }
    }

    /// Whether the principal `(kind, subject)` is this owner. With a stored subject only the
    /// subject counts; without one (older sessions) a managed token never matches, since its
    /// name may belong to another token by now.
    pub fn is(&self, kind: &str, name: &str, subject: &str) -> bool {
        match &self.subject {
            Some(s) => s == subject && self.kind == kind,
            None => self.kind == kind && self.name == name && kind != "apiToken",
        }
    }
}

/// Idle and max time to live of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ttl {
    /// Time without an attached control connection before the session ends.
    pub idle: Duration,
    /// Time from creation after which the session ends.
    pub max: Duration,
}

/// A Kubernetes resource quantity such as `250m`, `384Mi` or `2`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(into = "String")]
pub struct Quantity(String);

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        deserialize_parsed(d, "a resource quantity such as 250m or 512Mi")
    }
}

impl FromStr for Quantity {
    type Err = QuantityError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Why a string is not a resource quantity.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid quantity; use a number with an optional suffix m, k, M, G, T, Ki, Mi, Gi or Ti, such as 250m or 512Mi"
)]
pub struct QuantityError;

impl Quantity {
    /// Parses a quantity: digits with an optional fraction and one optional suffix.
    pub fn parse(s: &str) -> Result<Self, QuantityError> {
        const SUFFIXES: [&str; 13] = [
            "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "m", "k", "M", "G", "T", "P", "E",
        ];
        let num = SUFFIXES
            .iter()
            .find_map(|suf| s.strip_suffix(suf))
            .unwrap_or(s);
        let (int, frac) = match num.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (num, None),
        };
        let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        if s.len() <= 32 && digits(int) && frac.is_none_or(digits) {
            Ok(Self(s.to_string()))
        } else {
            Err(QuantityError)
        }
    }

    /// The quantity as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl fmt::Display for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Quantity {
    type Error = QuantityError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<Quantity> for String {
    fn from(q: Quantity) -> Self {
        q.0
    }
}

/// CPU and memory requests of the browser container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceRequests {
    /// CPU request.
    pub cpu: Quantity,
    /// Memory request.
    pub memory: Quantity,
}

/// CPU, memory and ephemeral storage limits of the browser container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceLimits {
    /// CPU limit.
    pub cpu: Quantity,
    /// Memory limit.
    pub memory: Quantity,
    /// Ephemeral storage limit.
    pub ephemeral_storage: Quantity,
}

/// Requests and limits of the browser container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    /// Requests.
    pub requests: ResourceRequests,
    /// Limits.
    pub limits: ResourceLimits,
}

impl Default for Resources {
    fn default() -> Self {
        let q = |s: &str| Quantity(s.to_string());
        Self {
            requests: ResourceRequests {
                cpu: q("250m"),
                memory: q("384Mi"),
            },
            limits: ResourceLimits {
                cpu: q("2"),
                memory: q("1Gi"),
                ephemeral_storage: q("1Gi"),
            },
        }
    }
}

/// The image a session runs, resolved from the image map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedImage {
    /// Image map key: `playwright-1.65` or `cdp-chromium`.
    pub key: String,
    /// Full image reference, pinned by digest.
    pub image: String,
    /// The `faststeer-playwright-server` init image (Playwright only).
    pub server_image: Option<String>,
    /// Value of the `version` label: the Playwright minor (`1.65`) or the Chrome major (`159`).
    pub version: String,
    /// UID of the browser container.
    pub run_as_user: i64,
    /// Session port: [`PLAYWRIGHT_PORT`] for Playwright, [`CDP_PORT`] for CDP.
    pub port: u16,
    /// DevTools port: [`CDP_PORT`] for CDP sessions and for Chromium Playwright sessions with
    /// live view.
    pub cdp_port: Option<u16>,
    /// Browser container resources. [`crate::ImageMap`] fills in the configured defaults; the
    /// server replaces them with the team's resources.
    pub resources: Resources,
    /// Playwright launch channels the image provides (checked by the launch-options filter).
    pub channels: Vec<String>,
}

/// Playwright `run-server` port.
pub const PLAYWRIGHT_PORT: u16 = 3000;
/// DevTools port of session pods (S1-03) on the pod's addresses: the port the broker dials, the
/// readiness probe checks and the session NetworkPolicy opens (`networkPolicy.sessions.cdpPort`
/// in the chart). Chrome itself listens on loopback only ([`CHROME_DEVTOOLS_PORT`]); a TCP
/// forwarder in the browser container listens on this port and connects to it. The single source
/// of truth: the Kubernetes backend's `DEVTOOLS_PORT` uses this value.
///
/// Both ports must be on Chrome's restricted-port list (`net/base/port_util.cc`,
/// `ERR_UNSAFE_PORT`), so nothing that runs inside the browser can load, fetch or
/// WebSocket-connect to either of them, whatever the host. 6665 (IRC) and 6000 (X11) are on the
/// list and are not privileged.
pub const CDP_PORT: u16 = 6665;

/// Port of Chrome's own DevTools listener inside session pods. Current Chrome binds it to
/// loopback whatever `--remote-debugging-address` says, so the pod exposes [`CDP_PORT`] through
/// a forwarder instead.
pub const CHROME_DEVTOOLS_PORT: u16 = 6000;

/// Environment variable of the browser container with the installation's DevTools public key:
/// 64 lowercase hex characters (the 32-byte Ed25519 public key of the broker's signer, see
/// [`crate::devtools`]). The same value for every pod of an installation and public: the pod
/// spec carries no DevTools secret (S2-11).
pub const DEVTOOLS_PUBKEY_ENV: &str = "FASTSTEER_DEVTOOLS_PUBKEY";
/// Environment variable of the browser container with the pod's own UID, from the downward API
/// (`valueFrom.fieldRef.fieldPath: metadata.uid`). The broker signs the forwarder's challenge
/// together with this UID, so a signature for one pod is worthless for another (S2-11).
pub const DEVTOOLS_POD_UID_ENV: &str = "FASTSTEER_POD_UID";
/// First bytes of the forwarder's challenge on every connection to [`CDP_PORT`]: the prefix,
/// 64 lowercase hex characters of a fresh nonce and `\n` (protocol FSDT2, S2-11).
pub const DEVTOOLS_CHALLENGE_PREFIX: &[u8] = b"FSDT2 ";
/// Seconds the forwarder gives a connection, from its accept, to answer the challenge; the
/// broker waits as long for the challenge. Short, so unauthenticated connections hold a
/// pending slot only briefly (S2-13).
pub const DEVTOOLS_HANDSHAKE_TIMEOUT_SECONDS: u64 = 2;

/// Chrome switches `cdp.args` must not set: they would move the DevTools listener off
/// [`CDP_PORT`], allow restricted ports again, or allow page origins on the DevTools socket.
pub const FORBIDDEN_CDP_SWITCHES: &[&str] = &[
    "explicitly-allowed-ports",
    "remote-debugging-port",
    "remote-debugging-address",
    "remote-debugging-pipe",
    "remote-allow-origins",
];

/// The switch of [`FORBIDDEN_CDP_SWITCHES`] that `arg` sets, if any. Chrome on Linux takes
/// `--name`, `-name`, `--name=value` and `-name=value` and matches names exactly; this also
/// matches without regard to ASCII case, after surrounding whitespace and with any number of
/// leading dashes. An argument without a leading dash is not a switch.
pub fn forbidden_cdp_switch(arg: &str) -> Option<&'static str> {
    let a = arg.trim();
    if !a.starts_with('-') {
        return None;
    }
    let name = a.trim_start_matches('-');
    let name = name.split('=').next().unwrap_or_default().trim();
    FORBIDDEN_CDP_SWITCHES
        .iter()
        .copied()
        .find(|f| f.eq_ignore_ascii_case(name))
}

/// What the scheduler asks the backend to start. Built by the server after authorization and
/// policy.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionSpec {
    /// Session id.
    pub id: SessionId,
    /// Session kind.
    pub kind: SessionKind,
    /// Browser.
    pub browser: BrowserName,
    /// Team (scope).
    pub team: TeamName,
    /// Owner.
    pub owner: Owner,
    /// Image.
    pub image: ResolvedImage,
    /// TTLs after policy.
    pub ttl: Ttl,
    /// SHA-256 of the session token; `None` for implicit sessions.
    pub token_sha256: Option<String>,
    /// Client ref.
    pub client_ref: Option<ClientRef>,
    /// Client labels after [`crate::policy::check_user_labels`].
    pub user_labels: BTreeMap<String, String>,
    /// W3C `traceparent` of the creating request, validated by [`sanitize_traceparent`].
    pub traceparent: Option<String>,
    /// `User-Agent` after [`crate::playwright::sanitize_client`].
    pub client: Option<String>,
    /// Replica that will hold the first connection.
    pub holder: ReplicaId,
    /// The session lives as long as one WebSocket.
    pub implicit: bool,
}

/// [`SessionSpec`] without the holder and the token hash, as kept in a [`SessionRecord`].
#[derive(Clone, Debug, PartialEq)]
pub struct SessionSpecView {
    /// Session id.
    pub id: SessionId,
    /// Session kind.
    pub kind: SessionKind,
    /// Browser.
    pub browser: BrowserName,
    /// Team.
    pub team: TeamName,
    /// Owner.
    pub owner: Owner,
    /// Image.
    pub image: ResolvedImage,
    /// TTLs.
    pub ttl: Ttl,
    /// Client ref.
    pub client_ref: Option<ClientRef>,
    /// Client labels.
    pub user_labels: BTreeMap<String, String>,
    /// W3C `traceparent`.
    pub traceparent: Option<String>,
    /// Sanitized `User-Agent`.
    pub client: Option<String>,
    /// Implicit session.
    pub implicit: bool,
}

impl From<&SessionSpec> for SessionSpecView {
    fn from(s: &SessionSpec) -> Self {
        Self {
            id: s.id.clone(),
            kind: s.kind,
            browser: s.browser,
            team: s.team.clone(),
            owner: s.owner.clone(),
            image: s.image.clone(),
            ttl: s.ttl,
            client_ref: s.client_ref.clone(),
            user_labels: s.user_labels.clone(),
            traceparent: s.traceparent.clone(),
            client: s.client.clone(),
            implicit: s.implicit,
        }
    }
}

/// Everything the cache knows about one session (one pod).
#[derive(Clone, Debug, PartialEq)]
pub struct SessionRecord {
    /// The spec.
    pub spec: SessionSpecView,
    /// SHA-256 of the current session token.
    pub token_sha256: Option<String>,
    /// State.
    pub state: SessionState,
    /// Pod name.
    pub pod_name: String,
    /// Pod UID.
    pub pod_uid: String,
    /// Pod IP once assigned.
    pub pod_ip: Option<IpAddr>,
    /// Node once scheduled.
    pub node: Option<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// When it became Ready.
    pub ready_at: Option<DateTime<Utc>>,
    /// When it ended.
    pub ended_at: Option<DateTime<Utc>>,
    /// Replica pod name -> open control connections.
    pub attachments: BTreeMap<String, u32>,
    /// Since when no control connection is attached.
    pub idle_since: Option<DateTime<Utc>>,
    /// Why it ended or is ending.
    pub end_reason: Option<EndReason>,
    /// Message from the pod status, at most [`END_MESSAGE_MAX_BYTES`].
    pub end_message: Option<String>,
    /// Claimed from the warm pool.
    pub warm: bool,
}

/// Where a Ready session's pod answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    /// Session id.
    pub session: SessionId,
    /// Pod UID (checked before dialing).
    pub pod_uid: String,
    /// Session kind.
    pub kind: SessionKind,
    /// Session port address.
    pub addr: SocketAddr,
    /// DevTools address, when the pod has one.
    pub cdp_addr: Option<SocketAddr>,
}

impl SessionRecord {
    /// The pod's addresses; `None` unless the session is Ready with an IP.
    pub fn upstream(&self) -> Option<Upstream> {
        if self.state != SessionState::Ready {
            return None;
        }
        let ip = self.pod_ip?;
        Some(Upstream {
            session: self.spec.id.clone(),
            pod_uid: self.pod_uid.clone(),
            kind: self.spec.kind,
            addr: SocketAddr::new(ip, self.spec.image.port),
            cdp_addr: self.spec.image.cdp_port.map(|p| SocketAddr::new(ip, p)),
        })
    }

    /// Open control connections over every replica.
    pub fn attached(&self) -> u32 {
        self.attachments
            .values()
            .fold(0u32, |a, n| a.saturating_add(*n))
    }

    /// `created_at + max TTL`.
    pub fn expires_at(&self) -> DateTime<Utc> {
        let max = chrono::Duration::from_std(self.spec.ttl.max).unwrap_or(chrono::Duration::MAX);
        self.created_at
            .checked_add_signed(max)
            .unwrap_or(DateTime::<Utc>::MAX_UTC)
    }

    /// Whether the broker can show a live view of the session (a DevTools port exists and the
    /// session has not ended).
    pub fn live_view(&self) -> bool {
        self.spec.image.cdp_port.is_some() && self.state != SessionState::Ended
    }
}

/// A change seen by the backend's cache.
#[derive(Clone, Debug)]
pub enum SessionEvent {
    /// Created or changed.
    Upserted(Arc<SessionRecord>),
    /// Gone (moved to the recently ended list).
    Ended(Arc<SessionRecord>),
}

impl SessionEvent {
    /// The record the event carries.
    pub fn record(&self) -> &Arc<SessionRecord> {
        match self {
            SessionEvent::Upserted(r) | SessionEvent::Ended(r) => r,
        }
    }
}

/// Usage of one team.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamUsage {
    /// Team.
    pub team: TeamName,
    /// Sessions in `ready` or `ending`.
    pub active: u32,
    /// Sessions in `starting`.
    pub starting: u32,
    /// The team's `maxSessions`.
    pub limit: u32,
}

/// Which sessions a list returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionFilter {
    /// Only these teams; `None` for every team.
    pub teams: Option<Vec<TeamName>>,
    /// Only this owner name.
    pub owner: Option<String>,
    /// Only this state.
    pub state: Option<SessionState>,
    /// Only this kind.
    pub kind: Option<SessionKind>,
    /// Page size; 0 means [`LIST_DEFAULT`], larger than [`LIST_MAX`] means [`LIST_MAX`].
    pub limit: usize,
    /// Start after this session (the `next` of the previous page).
    pub after: Option<SessionId>,
}

impl Default for SessionFilter {
    fn default() -> Self {
        Self {
            teams: None,
            owner: None,
            state: None,
            kind: None,
            limit: LIST_DEFAULT,
            after: None,
        }
    }
}

impl SessionFilter {
    /// Whether a record passes the team, owner, state and kind conditions.
    pub fn matches(&self, r: &SessionRecord) -> bool {
        self.teams.as_ref().is_none_or(|t| t.contains(&r.spec.team))
            && self.owner.as_ref().is_none_or(|o| *o == r.spec.owner.name)
            && self.state.is_none_or(|s| s == r.state)
            && self.kind.is_none_or(|k| k == r.spec.kind)
    }

    /// The effective page size.
    pub fn page_size(&self) -> usize {
        match self.limit {
            0 => LIST_DEFAULT,
            n => n.min(LIST_MAX),
        }
    }

    /// Applies the filter to `records`: matching records, newest first (ties by id), starting
    /// after `after`, at most [`SessionFilter::page_size`]. An `after` id that is not in the
    /// matching set gives an empty page. Every backend lists through this function so pages
    /// agree across replicas.
    pub fn apply<I>(&self, records: I) -> Vec<Arc<SessionRecord>>
    where
        I: IntoIterator<Item = Arc<SessionRecord>>,
    {
        let mut v: Vec<_> = records.into_iter().filter(|r| self.matches(r)).collect();
        v.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.spec.id.cmp(&b.spec.id))
        });
        let start = match &self.after {
            None => 0,
            Some(after) => match v.iter().position(|r| &r.spec.id == after) {
                Some(i) => i + 1,
                None => return Vec::new(),
            },
        };
        v.into_iter().skip(start).take(self.page_size()).collect()
    }

    /// The `next` cursor for a page returned by [`SessionFilter::apply`]: the last id when the
    /// page is full.
    pub fn next_cursor(&self, page: &[Arc<SessionRecord>]) -> Option<SessionId> {
        if page.len() == self.page_size() {
            page.last().map(|r| r.spec.id.clone())
        } else {
            None
        }
    }
}

/// TTLs in the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TtlView {
    /// Idle TTL in seconds.
    pub idle_seconds: u64,
    /// Max TTL in seconds.
    pub max_seconds: u64,
}

impl From<Ttl> for TtlView {
    fn from(t: Ttl) -> Self {
        Self {
            idle_seconds: t.idle.as_secs(),
            max_seconds: t.max.as_secs(),
        }
    }
}

/// Links of a session in the API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLinks {
    /// The session page in the UI.
    #[serde(rename = "self")]
    pub self_: String,
}

/// The API representation of a session, shared by REST, MCP and the UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    /// Session id.
    pub id: SessionId,
    /// Kind.
    pub kind: SessionKind,
    /// Browser.
    pub browser: BrowserName,
    /// Team.
    pub team: TeamName,
    /// Owner.
    pub owner: Owner,
    /// State.
    pub state: SessionState,
    /// Playwright minor or Chrome major.
    pub version: String,
    /// Image reference.
    pub image: String,
    /// Sanitized `User-Agent`.
    pub client: Option<String>,
    /// Client ref.
    #[serde(rename = "ref")]
    pub client_ref: Option<ClientRef>,
    /// Client labels.
    pub labels: BTreeMap<String, String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Ready time.
    pub ready_at: Option<DateTime<Utc>>,
    /// End time.
    pub ended_at: Option<DateTime<Utc>>,
    /// TTLs.
    pub ttl: TtlView,
    /// `createdAt + ttl.maxSeconds`.
    pub expires_at: DateTime<Utc>,
    /// Open control connections.
    pub attached: u32,
    /// Since when nothing is attached.
    pub idle_since: Option<DateTime<Utc>>,
    /// End reason.
    pub end_reason: Option<EndReason>,
    /// End message.
    pub end_message: Option<String>,
    /// Whether a live view is available.
    pub live_view: bool,
    /// Links.
    pub links: SessionLinks,
}

/// `public_url` with `path` appended (the public URL has no path of its own).
fn join(public_url: &Url, path: &str) -> String {
    format!("{}{}", public_url.as_str().trim_end_matches('/'), path)
}

impl SessionView {
    /// The view of a record; links are built from `public_url` (never from the request's `Host`).
    pub fn from_record(r: &SessionRecord, public_url: &Url) -> Self {
        Self {
            id: r.spec.id.clone(),
            kind: r.spec.kind,
            browser: r.spec.browser,
            team: r.spec.team.clone(),
            owner: r.spec.owner.clone(),
            state: r.state,
            version: r.spec.image.version.clone(),
            image: r.spec.image.image.clone(),
            client: r.spec.client.clone(),
            client_ref: r.spec.client_ref.clone(),
            labels: r.spec.user_labels.clone(),
            created_at: r.created_at,
            ready_at: r.ready_at,
            ended_at: r.ended_at,
            ttl: r.spec.ttl.into(),
            expires_at: r.expires_at(),
            attached: r.attached(),
            idle_since: r.idle_since,
            end_reason: r.end_reason,
            end_message: r.end_message.clone(),
            live_view: r.live_view(),
            links: SessionLinks {
                self_: join(public_url, &format!("/sessions/{}", r.spec.id)),
            },
        }
    }
}

/// The URLs handed out with a session token (`CreatedSession.urls`, token rotation, MCP).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionUrls {
    /// Browser WebSocket with the token in the path.
    pub cdp_web_socket: String,
    /// DevTools HTTP base with the token in the path.
    pub cdp_http: String,
    /// Browser WebSocket for clients that send the token in a header.
    pub cdp_web_socket_header_auth: String,
    /// Session page in the UI.
    pub view: String,
}

/// `ws` for `http`, `wss` for `https`.
fn ws_scheme(public_url: &Url) -> &'static str {
    if public_url.scheme() == "http" {
        "ws"
    } else {
        "wss"
    }
}

/// `public_url` with its scheme switched to the WebSocket scheme and `path` appended.
fn ws_join(public_url: &Url, path: &str) -> String {
    let http = join(public_url, path);
    let rest = http.split_once("://").map_or(http.as_str(), |(_, r)| r);
    format!("{}://{rest}", ws_scheme(public_url))
}

impl SessionUrls {
    /// The URLs of a CDP session.
    pub fn for_cdp(public_url: &Url, id: &SessionId, token: &SessionToken) -> Self {
        let t = token.expose();
        Self {
            cdp_web_socket: ws_join(public_url, &format!("/cdp/{id}/t/{t}/devtools/browser")),
            cdp_http: join(public_url, &format!("/cdp/{id}/t/{t}")),
            cdp_web_socket_header_auth: ws_join(public_url, &format!("/cdp/{id}/devtools/browser")),
            view: join(public_url, &format!("/sessions/{id}")),
        }
    }
}

/// The base that `/json/*` rewriting puts in front of `/devtools/<rest>`:
/// `wss://<public host>/cdp/<id>`, plus `/t/<token>` when the request used the path token.
pub fn cdp_ws_base(public_url: &Url, id: &SessionId, path_token: Option<&SessionToken>) -> String {
    match path_token {
        Some(t) => ws_join(public_url, &format!("/cdp/{id}/t/{}", t.expose())),
        None => ws_join(public_url, &format!("/cdp/{id}")),
    }
}

/// A valid W3C `traceparent` (`00-<32 hex>-<16 hex>-<2 hex>`, ids not all zero), lowercased;
/// `None` for anything else.
pub fn sanitize_traceparent(v: &str) -> Option<String> {
    let v = v.trim();
    let parts: Vec<&str> = v.split('-').collect();
    if parts.len() != 4 {
        return None;
    }
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    let zero = |s: &str| s.bytes().all(|b| b == b'0');
    let ok = hex(parts[0], 2)
        && !parts[0].eq_ignore_ascii_case("ff")
        && parts[0] == "00"
        && hex(parts[1], 32)
        && !zero(parts[1])
        && hex(parts[2], 16)
        && !zero(parts[2])
        && hex(parts[3], 2);
    ok.then(|| v.to_ascii_lowercase())
}

/// The trace id of a `traceparent` accepted by [`sanitize_traceparent`].
pub fn trace_id(traceparent: &str) -> Option<String> {
    sanitize_traceparent(traceparent).map(|t| t[3..35].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdp_port_is_chrome_restricted_and_switches_are_matched() {
        assert_eq!(CDP_PORT, 6665);
        assert_eq!(CHROME_DEVTOOLS_PORT, 6000);
        for (arg, want) in [
            (
                "--explicitly-allowed-ports=6000",
                Some("explicitly-allowed-ports"),
            ),
            (
                "-EXPLICITLY-ALLOWED-PORTS=1",
                Some("explicitly-allowed-ports"),
            ),
            (
                "--remote-debugging-port=9222",
                Some("remote-debugging-port"),
            ),
            (
                "  --Remote-Debugging-Address=0.0.0.0 ",
                Some("remote-debugging-address"),
            ),
            ("--remote-debugging-pipe", Some("remote-debugging-pipe")),
            ("---remote-allow-origins=*", Some("remote-allow-origins")),
            ("--remote-allow-origins =*", Some("remote-allow-origins")),
            ("--lang=en-US", None),
            ("--remote-debugging-portx", None),
            ("explicitly-allowed-ports", None),
            ("", None),
        ] {
            assert_eq!(forbidden_cdp_switch(arg), want, "{arg}");
        }
    }

    #[test]
    fn s1_02_owner_is_matched_by_subject() {
        let id = "6f1c1f3e-8a5b-4b6c-9d2e-0a1b2c3d4e5f";
        let sub = Owner::subject_for("apiToken", "ci-bot", Some(id));
        assert_eq!(sub, format!("apiToken:{id}"));
        let o = Owner {
            name: "ci-bot".into(),
            kind: "apiToken".into(),
            subject: Some(sub.clone()),
        };
        assert!(o.is("apiToken", "ci-bot", &sub));
        let other = Owner::subject_for("apiToken", "ci-bot", Some("another-id"));
        assert!(!o.is("apiToken", "ci-bot", &other), "same name, new token");
        assert!(!o.is("token", "ci-bot", &sub));
        let legacy = Owner::named("ci-bot", "apiToken");
        assert!(
            !legacy.is("apiToken", "ci-bot", &sub),
            "a managed token without a stored subject never matches"
        );
        let legacy = Owner::named("ci", "token");
        assert!(legacy.is("token", "ci", &Owner::subject_for("token", "ci", None)));
        let v = serde_json::to_value(&o).unwrap();
        assert_eq!(v, serde_json::json!({"name": "ci-bot", "kind": "apiToken"}));
    }
    use SessionState::*;

    #[test]
    fn state_machine_edges() {
        let allowed = [
            (Queued, Starting),
            (Queued, Ended),
            (Starting, Ready),
            (Starting, Ending),
            (Starting, Ended),
            (Ready, Ending),
            (Ready, Ended),
            (Ending, Ended),
        ];
        for from in SessionState::ALL {
            for to in SessionState::ALL {
                let expected = allowed.contains(&(*from, *to));
                assert_eq!(from.can_transition_to(*to), expected, "{from} -> {to}");
                assert_eq!(from.transition(*to).is_ok(), expected);
            }
        }
        assert_eq!(
            Ended.transition(Ready).unwrap_err().to_string(),
            "a session cannot go from ended to ready"
        );
    }

    #[test]
    fn state_machine_has_no_way_back() {
        for s in SessionState::ALL {
            assert!(!Ended.can_transition_to(*s));
            assert!(!s.can_transition_to(Queued));
        }
        assert!(Starting.holds_slot() && Ready.holds_slot() && Ending.holds_slot());
        assert!(!Queued.holds_slot() && !Ended.holds_slot());
        assert!(Ended.is_terminal());
    }

    #[test]
    fn enum_names_round_trip() {
        for r in EndReason::ALL {
            assert_eq!(r.as_str().parse::<EndReason>().unwrap(), *r);
            assert_eq!(
                serde_json::to_string(r).unwrap(),
                format!("\"{}\"", r.as_str())
            );
        }
        assert_eq!(EndReason::OomKilled.as_str(), "oom_killed");
        assert_eq!(EndReason::ALL.len(), 18);
        for k in SessionKind::ALL {
            assert_eq!(k.as_str().parse::<SessionKind>().unwrap(), *k);
        }
        assert_eq!(
            serde_json::to_string(&BrowserName::Webkit).unwrap(),
            "\"webkit\""
        );
        let e = "Chrome".parse::<BrowserName>().unwrap_err();
        assert_eq!(
            e.to_string(),
            "unknown browser `Chrome`; expected one of: chromium, firefox, webkit"
        );
    }

    #[test]
    fn end_reason_classes() {
        let abnormal: Vec<_> = EndReason::ALL.iter().filter(|r| r.is_abnormal()).collect();
        assert_eq!(abnormal.len(), 5);
        assert!(EndReason::ImagePull.is_startup_failure());
        assert!(!EndReason::ClientClosed.is_startup_failure());
    }

    #[test]
    fn playwright_minor_parsing() {
        let m: PlaywrightMinor = "1.65".parse().unwrap();
        assert_eq!(
            m,
            PlaywrightMinor {
                major: 1,
                minor: 65
            }
        );
        assert_eq!(m.to_string(), "1.65");
        assert!("1.65".parse::<PlaywrightMinor>().unwrap() < "1.100".parse().unwrap());
        assert!("0.0".parse::<PlaywrightMinor>().is_ok());
        for bad in [
            "", "1", "1.", ".65", "1.65.0", "01.65", "1.065", "v1.65", "1.65 ", "1.-1", "1.70000",
            "１.65", "1.6５",
        ] {
            assert!(bad.parse::<PlaywrightMinor>().is_err(), "{bad:?}");
        }
        let j: PlaywrightMinor = serde_json::from_str("\"1.63\"").unwrap();
        assert_eq!(serde_json::to_string(&j).unwrap(), "\"1.63\"");
    }

    #[test]
    fn quantities() {
        for ok in ["250m", "384Mi", "2", "1Gi", "0.5", "1.5Gi", "100k"] {
            assert!(Quantity::parse(ok).is_ok(), "{ok}");
        }
        for bad in ["", "Mi", "1.Mi", "-1", "1 Gi", "1Gb", "1e3", "1..5", ".5"] {
            assert!(Quantity::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn traceparent_validation() {
        let tp = "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01";
        assert_eq!(
            sanitize_traceparent(tp).unwrap(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );
        assert_eq!(trace_id(tp).unwrap(), "4bf92f3577b34da6a3ce929d0e0e4736");
        for bad in [
            "",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01",
        ] {
            assert!(sanitize_traceparent(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn truncation_keeps_char_boundaries() {
        assert_eq!(truncate_utf8("abc", 5), "abc");
        assert_eq!(truncate_utf8("aéb", 2), "a");
        assert_eq!(truncate_utf8("ééé", 5), "éé");
    }

    #[test]
    fn urls_use_public_url() {
        let public: Url = "https://faststeer.example.com".parse().unwrap();
        let id = SessionId::parse("k3vq7m2h5xw4n6p7r2t5y7z3ab").unwrap();
        let t = SessionToken::generate();
        let u = SessionUrls::for_cdp(&public, &id, &t);
        assert_eq!(
            u.cdp_web_socket,
            format!(
                "wss://faststeer.example.com/cdp/{id}/t/{}/devtools/browser",
                t.expose()
            )
        );
        assert_eq!(
            u.cdp_http,
            format!("https://faststeer.example.com/cdp/{id}/t/{}", t.expose())
        );
        assert_eq!(
            u.cdp_web_socket_header_auth,
            format!("wss://faststeer.example.com/cdp/{id}/devtools/browser")
        );
        assert_eq!(
            u.view,
            format!("https://faststeer.example.com/sessions/{id}")
        );
        let plain: Url = "http://198.51.100.7:8080/".parse().unwrap();
        assert_eq!(
            cdp_ws_base(&plain, &id, None),
            format!("ws://198.51.100.7:8080/cdp/{id}")
        );
    }
}
