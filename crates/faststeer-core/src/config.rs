//! The configuration file (`FASTSTEER_CONFIG`, default `/etc/faststeer/config.yaml`), its
//! environment overrides and its validation. Unknown keys are rejected; every error names the YAML
//! path or the environment variable it comes from, such as
//! `teams[2].egress.allow[0].cidr: invalid CIDR`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::ids::{TeamName, is_label_like};
use crate::labels;
use crate::limits;
use crate::model::{BrowserName, PlaywrightMinor, Quantity, Resources, SessionKind};
use crate::playwright::ImageMap;
use crate::policy::{QueuePolicy, TeamPolicy, TtlPolicy};

/// Default path of the configuration file.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/faststeer/config.yaml";
/// Largest configuration, access or static tokens file, in bytes.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Environment variable names read by FastSteer.
pub mod env {
    /// Path of the configuration file.
    pub const CONFIG: &str = "FASTSTEER_CONFIG";
    /// Overrides `server.listen`.
    pub const LISTEN: &str = "FASTSTEER_LISTEN";
    /// Overrides `server.metricsListen`.
    pub const METRICS_LISTEN: &str = "FASTSTEER_METRICS_LISTEN";
    /// Overrides `server.publicUrl`.
    pub const PUBLIC_URL: &str = "FASTSTEER_PUBLIC_URL";
    /// Overrides `server.logFormat`.
    pub const LOG_FORMAT: &str = "FASTSTEER_LOG_FORMAT";
    /// Overrides `sessions.namespace`.
    pub const SESSIONS_NAMESPACE: &str = "FASTSTEER_SESSIONS_NAMESPACE";
    /// Overrides `platform.accessFile`.
    pub const ACCESS_FILE: &str = "FASTSTEER_ACCESS_FILE";
    /// Overrides `platform.staticTokensFile`.
    pub const STATIC_TOKENS_FILE: &str = "FASTSTEER_STATIC_TOKENS_FILE";
    /// Overrides `platform.store`.
    pub const PLATFORM_STORE: &str = "FASTSTEER_PLATFORM_STORE";
    /// PostgreSQL URL for the platform store; implies `platform.store: postgres`. Read by the
    /// server, never stored in [`super::Config`].
    pub const DATABASE_URL: &str = "FASTSTEER_DATABASE_URL";
    /// Overrides `fastproof.tokenFile`.
    pub const FASTPROOF_TOKEN_FILE: &str = "FASTSTEER_FASTPROOF_TOKEN_FILE";
    /// The session seal key itself (at least 32 bytes); wins over `sessions.sealKeyFile`. Read
    /// by the server, never stored in [`super::Config`].
    pub const SESSION_SEAL_KEY: &str = "FASTSTEER_SESSION_SEAL_KEY";
    /// Overrides `sessions.sealKeyFile`.
    pub const SESSION_SEAL_KEY_FILE: &str = "FASTSTEER_SESSION_SEAL_KEY_FILE";
    /// Overrides `egress.probeControl` (comma-separated `host:port`).
    pub const EGRESS_PROBE_CONTROL: &str = "FASTSTEER_EGRESS_PROBE_CONTROL";
    /// Whether a user name belongs to the identity that signed in with it first (default `true`).
    /// Read by the server.
    pub const OIDC_BIND_IDENTITY: &str = "FASTSTEER_OIDC_BIND_IDENTITY";
    /// Whether the identity provider gives one person another subject per client (default
    /// `false`). Read by the server.
    pub const OIDC_PAIRWISE_SUBJECTS: &str = "FASTSTEER_OIDC_PAIRWISE_SUBJECTS";
    /// Prefix of the OIDC variables read by `franshub_oidc::OidcConfig::from_env`.
    pub const OIDC_PREFIX: &str = "FASTSTEER_";
    /// Broker pod name (downward API).
    pub const POD_NAME: &str = "POD_NAME";
    /// Broker pod UID (downward API).
    pub const POD_UID: &str = "POD_UID";
    /// Broker namespace (downward API).
    pub const POD_NAMESPACE: &str = "POD_NAMESPACE";
}

/// A configuration error, naming the YAML path, file or environment variable.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("{path}: {message}")]
    Read {
        /// File path.
        path: String,
        /// What went wrong.
        message: String,
    },
    /// The YAML does not match the schema (the message starts with the YAML path).
    #[error("{0}")]
    Parse(String),
    /// A value is invalid.
    #[error("{path}: {message}")]
    Invalid {
        /// YAML path or environment variable.
        path: String,
        /// What is wrong.
        message: String,
    },
}

fn invalid(path: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        path: path.into(),
        message: message.into(),
    }
}

/// Log line format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line.
    #[default]
    Json,
    /// Human-readable text.
    Text,
}

/// What the CDP proxy writes to the audit log for navigations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NavigationAudit {
    /// No navigation events.
    Off,
    /// The origin only.
    #[default]
    Origin,
    /// Origin and path, never query or fragment.
    Path,
}

/// What happens when the egress probe finds reachable targets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressVerify {
    /// New sessions are refused with `egress_not_enforced`.
    #[default]
    Required,
    /// Only reported.
    Warn,
    /// No probe.
    Off,
}

/// Where the platform keeps managed tokens, sign-in sessions and (with PostgreSQL) audit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreKind {
    /// Kubernetes Secrets (`KubeSecretStore`).
    #[default]
    Kube,
    /// In memory, per replica.
    Memory,
    /// PostgreSQL (`FASTSTEER_DATABASE_URL`).
    Postgres,
}

impl FromStr for StoreKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "kube" => Ok(StoreKind::Kube),
            "memory" => Ok(StoreKind::Memory),
            "postgres" => Ok(StoreKind::Postgres),
            _ => Err("must be kube, memory or postgres".into()),
        }
    }
}

/// The whole configuration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Config {
    /// Listeners, public URL, host and origin checks, TLS, shutdown, logs.
    pub server: ServerConfig,
    /// Where and how session pods run.
    pub sessions: SessionsConfig,
    /// Playwright image map and options.
    pub playwright: PlaywrightConfig,
    /// CDP image and options.
    pub cdp: CdpConfig,
    /// Team policy applied when a team omits a field.
    pub defaults: TeamSettings,
    /// Teams.
    pub teams: Vec<TeamSettings>,
    /// Live view limits.
    pub live_view: LiveViewConfig,
    /// Egress enforcement check.
    pub egress: EgressCheckConfig,
    /// Audit sinks.
    pub audit: AuditConfig,
    /// Rate limits and list size.
    pub limits: LimitsConfig,
    /// Optional FastProof signals.
    pub fastproof: FastproofConfig,
    /// Platform files and store.
    pub platform: PlatformConfig,
}

/// `server`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ServerConfig {
    /// API, UI and proxy listener.
    pub listen: SocketAddr,
    /// Metrics and health listener.
    pub metrics_listen: SocketAddr,
    /// Base of every URL the broker hands out; scheme and host only (required).
    pub public_url: Option<Url>,
    /// `Host` header allow-list; empty means the host of `publicUrl` only.
    pub allowed_hosts: Vec<String>,
    /// Extra browser origins for the API.
    pub allowed_origins: Vec<String>,
    /// TLS files.
    pub tls: TlsConfig,
    /// How long proxied connections may finish after SIGTERM.
    pub shutdown_grace_seconds: u64,
    /// Log format.
    pub log_format: LogFormat,
    /// Proxies (CIDRs) whose `X-Forwarded-For` names the client address: the ingress or load
    /// balancer in front of the broker. Empty means the TCP peer is the client, so behind an
    /// ingress every client shares one address for the failure and sign-in limits.
    pub trusted_proxies: Vec<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            metrics_listen: SocketAddr::from(([0, 0, 0, 0], 9090)),
            public_url: None,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            tls: TlsConfig::default(),
            shutdown_grace_seconds: 300,
            log_format: LogFormat::Json,
            trusted_proxies: Vec::new(),
        }
    }
}

/// `server.tls`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TlsConfig {
    /// PEM certificate chain.
    pub cert_file: Option<PathBuf>,
    /// PEM private key.
    pub key_file: Option<PathBuf>,
    /// PEM CA bundle for client certificates.
    pub client_ca_file: Option<PathBuf>,
}

/// A Kubernetes toleration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Toleration {
    /// Taint key.
    pub key: Option<String>,
    /// `Equal` or `Exists`.
    pub operator: Option<String>,
    /// Taint value.
    pub value: Option<String>,
    /// `NoSchedule`, `PreferNoSchedule` or `NoExecute`.
    pub effect: Option<String>,
    /// For `NoExecute`.
    pub toleration_seconds: Option<i64>,
}

/// `sessions.emptyDir`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct EmptyDirConfig {
    /// Size limit of `/tmp`.
    pub tmp_size_limit: Quantity,
    /// Size limit of `/dev/shm`.
    pub shm_size_limit: Quantity,
}

impl Default for EmptyDirConfig {
    fn default() -> Self {
        Self {
            tmp_size_limit: Quantity::parse("512Mi").unwrap_or_else(|_| unreachable!()),
            shm_size_limit: Quantity::parse("256Mi").unwrap_or_else(|_| unreachable!()),
        }
    }
}

/// `sessions`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct SessionsConfig {
    /// Namespace of session pods; empty means the broker's namespace.
    pub namespace: String,
    /// Value of the `instance` label separating installations.
    pub instance: String,
    /// ServiceAccount of session pods.
    pub service_account_name: String,
    /// Time a pod has to become Ready.
    pub startup_timeout_seconds: u64,
    /// Soft global limit of sessions; 0 means none.
    pub max_total: u32,
    /// PriorityClass of session pods.
    pub priority_class_name: Option<String>,
    /// Node selector of session pods.
    pub node_selector: BTreeMap<String, String>,
    /// Tolerations of session pods.
    pub tolerations: Vec<Toleration>,
    /// Pod termination grace period.
    pub termination_grace_period_seconds: u32,
    /// Sizes of the `/tmp` and `/dev/shm` volumes.
    pub empty_dir: EmptyDirConfig,
    /// File that holds the session seal key (K-04: an HMAC key of at least 32 bytes, the same
    /// on every replica). Session pods are sealed at create and only sealed pods count as
    /// sessions. Without a key (and without `FASTSTEER_SESSION_SEAL_KEY`) pods are recognised by
    /// name and labels only.
    pub seal_key_file: Option<PathBuf>,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            namespace: "faststeer-sessions".into(),
            instance: "faststeer".into(),
            service_account_name: "faststeer-session".into(),
            startup_timeout_seconds: 60,
            max_total: 0,
            priority_class_name: None,
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
            termination_grace_period_seconds: 3,
            empty_dir: EmptyDirConfig::default(),
            seal_key_file: None,
        }
    }
}

impl SessionsConfig {
    /// The startup timeout as a duration.
    pub fn startup_timeout(&self) -> Duration {
        Duration::from_secs(self.startup_timeout_seconds)
    }
}

/// `playwright`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PlaywrightConfig {
    /// Live view of Chromium Playwright sessions through the browsers-path wrapper.
    pub live_view: bool,
    /// Whether `x-playwright-proxy` (exposeNetwork) is allowed unless a team says otherwise
    /// (default no: it routes the browser's traffic through the client and so around the
    /// team's egress rules).
    pub allow_expose_network: bool,
    /// One entry per supported minor.
    pub versions: Vec<PlaywrightVersionConfig>,
}

impl Default for PlaywrightConfig {
    fn default() -> Self {
        Self {
            live_view: true,
            allow_expose_network: false,
            versions: Vec::new(),
        }
    }
}

fn default_browsers() -> Vec<BrowserName> {
    BrowserName::ALL.to_vec()
}

fn default_playwright_uid() -> i64 {
    1001
}

/// `playwright.versions[]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlaywrightVersionConfig {
    /// The minor, such as `"1.65"`.
    pub minor: PlaywrightMinor,
    /// Upstream Playwright image, pinned by digest.
    pub image: String,
    /// `faststeer-playwright-server` init image of the same version.
    pub server_image: String,
    /// Browsers the image provides.
    #[serde(default = "default_browsers")]
    pub browsers: Vec<BrowserName>,
    /// Launch channels the image provides.
    #[serde(default)]
    pub channels: Vec<String>,
    /// UID of the browser container.
    #[serde(default = "default_playwright_uid")]
    pub run_as_user: i64,
}

/// `cdp`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct CdpConfig {
    /// Headless Chromium image, pinned by digest.
    pub image: String,
    /// UID of the browser container.
    pub run_as_user: i64,
    /// Extra Chrome flags (admin only). The switches of
    /// [`crate::model::FORBIDDEN_CDP_SWITCHES`] (`--explicitly-allowed-ports`,
    /// `--remote-debugging-port`, `--remote-debugging-address`, `--remote-debugging-pipe`,
    /// `--remote-allow-origins`; one or two dashes, any case) are rejected.
    pub args: Vec<String>,
    /// Control connections per session.
    pub max_control_connections: u32,
    /// Largest client-to-browser message.
    pub max_client_message_bytes: u64,
    /// Largest browser-to-client message.
    pub max_browser_message_bytes: u64,
    /// Navigation audit detail.
    pub navigation_audit: NavigationAudit,
    /// Run CDP sessions on the headless shell of this Playwright minor's image instead of
    /// `image` (for clusters that allow only the Playwright registry).
    pub from_playwright: Option<PlaywrightMinor>,
}

impl Default for CdpConfig {
    fn default() -> Self {
        Self {
            image: String::new(),
            run_as_user: 65534,
            args: Vec::new(),
            max_control_connections: limits::CDP_CONTROL_CONNECTIONS.default as u32,
            max_client_message_bytes: limits::CDP_CLIENT_MESSAGE.default,
            max_browser_message_bytes: limits::CDP_BROWSER_MESSAGE.default,
            navigation_audit: NavigationAudit::Origin,
            from_playwright: None,
        }
    }
}

/// `queue` of a team.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct QueueSettings {
    /// Waiting requests per team and replica.
    pub max_length: Option<u32>,
    /// Longest wait for a slot.
    pub max_wait_seconds: Option<u64>,
}

/// `ttl` of a team.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TtlSettings {
    /// Idle TTL when the client asks for none.
    pub idle_default_seconds: Option<u64>,
    /// Largest idle TTL a client may ask for.
    pub idle_max_seconds: Option<u64>,
    /// Max TTL when the client asks for none.
    pub max_default_seconds: Option<u64>,
    /// Largest max TTL a client may ask for.
    pub max_max_seconds: Option<u64>,
}

/// `resources.requests` of a team.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RequestSettings {
    /// CPU request.
    pub cpu: Option<Quantity>,
    /// Memory request.
    pub memory: Option<Quantity>,
}

/// `resources.limits` of a team.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LimitSettings {
    /// CPU limit.
    pub cpu: Option<Quantity>,
    /// Memory limit.
    pub memory: Option<Quantity>,
    /// Ephemeral storage limit.
    pub ephemeral_storage: Option<Quantity>,
}

/// `resources` of a team.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ResourceSettings {
    /// Requests.
    pub requests: RequestSettings,
    /// Limits.
    pub limits: LimitSettings,
}

/// One egress allow rule of a team: exactly one of `cidr`, `fqdn` (Cilium only) or `namespace`
/// (with an optional `podSelector`), plus ports (empty = every port).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct EgressRule {
    /// Destination CIDR, such as `198.51.100.0/24`.
    pub cidr: Option<String>,
    /// Destination host name (CiliumNetworkPolicy `toFQDNs`), such as `api.example.com`.
    pub fqdn: Option<String>,
    /// In-cluster destination namespace.
    pub namespace: Option<String>,
    /// In-cluster destination pod labels.
    pub pod_selector: Option<BTreeMap<String, String>>,
    /// Destination ports.
    pub ports: Vec<u16>,
}

/// `egress` of a team; rendered into NetworkPolicy by the chart, displayed by the broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct EgressConfig {
    /// Public internet allowed (private, cluster and metadata ranges are always denied).
    pub internet: bool,
    /// Extra allowed destinations.
    pub allow: Vec<EgressRule>,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            internet: true,
            allow: Vec::new(),
        }
    }
}

/// Team policy settings: `defaults` and each entry of `teams`. Every field is optional; a team
/// takes what it omits from `defaults`, and `defaults` from the built-in values. `name` and
/// `egress` are allowed only in teams, `warmPool` only in `defaults` (warm pods carry no team).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TeamSettings {
    /// Team name (teams only).
    pub name: Option<String>,
    /// Hard limit of concurrent sessions.
    pub max_sessions: Option<u32>,
    /// Soft limit per user.
    pub max_sessions_per_user: Option<u32>,
    /// Queue.
    pub queue: QueueSettings,
    /// TTLs.
    pub ttl: TtlSettings,
    /// Allowed session kinds.
    pub kinds: Option<Vec<SessionKind>>,
    /// Allowed browsers.
    pub browsers: Option<Vec<BrowserName>>,
    /// Browser container resources.
    pub resources: ResourceSettings,
    /// Whether clients may set a proxy (launch option, CDP browser context).
    pub allow_client_proxy: Option<bool>,
    /// Whether Playwright clients may use exposeNetwork; defaults to
    /// `playwright.allowExposeNetwork`.
    pub allow_expose_network: Option<bool>,
    /// exposeNetwork rules clients may ask for when exposeNetwork is allowed (default
    /// `["<loopback>"]`; `*` and host patterns only when listed here).
    pub expose_network_patterns: Option<Vec<String>>,
    /// Keys clients may use for session labels.
    pub user_labels: Option<Vec<String>>,
    /// RuntimeClass of session pods.
    pub runtime_class_name: Option<String>,
    /// PriorityClass of session pods; defaults to `sessions.priorityClassName`.
    pub priority_class_name: Option<String>,
    /// Node selector of session pods; defaults to `sessions.nodeSelector`.
    pub node_selector: Option<BTreeMap<String, String>>,
    /// Tolerations of session pods; defaults to `sessions.tolerations`.
    pub tolerations: Option<Vec<Toleration>>,
    /// Image key -> number of warm pods (`defaults` only).
    pub warm_pool: Option<BTreeMap<String, u32>>,
    /// FastProof project key for signals.
    pub fastproof_project: Option<String>,
    /// Egress rules (teams only).
    pub egress: Option<EgressConfig>,
}

/// `liveView`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LiveViewConfig {
    /// Frames per second.
    pub max_fps: u32,
    /// JPEG quality (1-100).
    pub quality: u32,
    /// Largest frame width.
    pub max_width: u32,
    /// Largest frame height.
    pub max_height: u32,
    /// Viewers per session.
    pub max_viewers_per_session: u32,
    /// Viewers per user.
    pub max_viewers_per_user: u32,
}

impl Default for LiveViewConfig {
    fn default() -> Self {
        Self {
            max_fps: limits::LIVE_VIEW_FPS.default as u32,
            quality: 60,
            max_width: limits::LIVE_VIEW_WIDTH.default as u32,
            max_height: limits::LIVE_VIEW_HEIGHT.default as u32,
            max_viewers_per_session: limits::VIEWERS_PER_SESSION.default as u32,
            max_viewers_per_user: limits::VIEWERS_PER_USER.default as u32,
        }
    }
}

/// `egress` (the enforcement check).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct EgressCheckConfig {
    /// What a failed probe does.
    pub verify: EgressVerify,
    /// Probe interval.
    pub probe_interval_seconds: u64,
    /// Extra `host:port` targets that must be unreachable.
    pub probe_targets: Vec<String>,
    /// `host:port` targets session pods must reach (K-12): the probe's control check, which
    /// tells "the policy blocks everything" from "the probe could not run". Empty means the
    /// resolver of the probe pod on port 53; set it when that resolver is a node-local DNS
    /// cache the session policy does not open.
    pub probe_control: Vec<String>,
}

impl Default for EgressCheckConfig {
    fn default() -> Self {
        Self {
            verify: EgressVerify::Required,
            probe_interval_seconds: 21600,
            probe_targets: Vec::new(),
            probe_control: Vec::new(),
        }
    }
}

/// `audit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct AuditConfig {
    /// Write audit events to stdout.
    pub stdout: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self { stdout: true }
    }
}

/// `limits`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// Session creates per principal per second per replica.
    pub creates_per_second: u32,
    /// Burst of session creates.
    pub creates_burst: u32,
    /// Failed checks of session tokens, and of sign-in cookies and API tokens, per client
    /// address per minute per replica.
    pub token_failures_per_minute: u32,
    /// Largest list page.
    pub list_max: u32,
    /// Active managed tokens per creator, with the tokens that those created.
    pub tokens_per_creator: u32,
    /// Active managed tokens in the installation.
    pub tokens_total: u32,
    /// Memory of a replica for messages it holds whole: CDP commands, live-view frames and
    /// `/json` answers of all sessions together.
    pub message_memory_bytes: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            creates_per_second: 10,
            creates_burst: 20,
            token_failures_per_minute: 20,
            list_max: limits::LIST_PAGE.ceiling as u32,
            tokens_per_creator: limits::TOKENS_PER_CREATOR.default as u32,
            tokens_total: limits::TOKENS_TOTAL.default as u32,
            message_memory_bytes: limits::MESSAGE_MEMORY.default,
        }
    }
}

/// `fastproof`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct FastproofConfig {
    /// FastProof base URL; signals are off without it.
    pub url: Option<Url>,
    /// File holding the FastProof API token.
    pub token_file: Option<PathBuf>,
    /// Egress rules the chart adds for the broker to reach FastProof.
    pub egress_allow: Vec<EgressRule>,
    /// Allow an `http` URL to a host other than loopback (the token then crosses the network
    /// in clear text; S2-08).
    pub allow_insecure: bool,
}

/// `platform`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PlatformConfig {
    /// Access policy file (roles and bindings).
    pub access_file: PathBuf,
    /// Static tokens file.
    pub static_tokens_file: PathBuf,
    /// Store of managed tokens and sign-in sessions.
    pub store: StoreKind,
    /// Prefix of managed API tokens.
    pub token_prefix: String,
    /// Longest lifetime of a managed token, in days.
    pub token_max_days: u32,
}

impl Default for PlatformConfig {
    fn default() -> Self {
        Self {
            access_file: PathBuf::from("/etc/faststeer/access.yaml"),
            static_tokens_file: PathBuf::from("/etc/faststeer/tokens/tokens"),
            store: StoreKind::Kube,
            token_prefix: "fst_".into(),
            token_max_days: limits::TOKEN_MAX_DAYS.default as u32,
        }
    }
}

/// The broker replica's identity from the downward API (`POD_NAME`, `POD_UID`,
/// `POD_NAMESPACE`), required by `serve`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaEnv {
    /// Pod name and UID.
    pub replica: crate::ids::ReplicaId,
    /// The broker's namespace.
    pub namespace: String,
}

impl ReplicaEnv {
    /// Reads the three variables through `lookup` (usually `std::env::var(..).ok()`).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |k: &str, field: &str| {
            lookup(k).filter(|v| !v.is_empty()).ok_or_else(|| {
                invalid(
                    k,
                    format!("required by serve; set it from the downward API ({field})"),
                )
            })
        };
        Ok(Self {
            replica: crate::ids::ReplicaId {
                pod_name: get(env::POD_NAME, "metadata.name")?,
                pod_uid: get(env::POD_UID, "metadata.uid")?,
            },
            namespace: get(env::POD_NAMESPACE, "metadata.namespace")?,
        })
    }
}

impl Config {
    /// Parses YAML (at most [`MAX_FILE_BYTES`]) without environment overrides or validation.
    pub fn from_yaml(text: &str) -> Result<Self, ConfigError> {
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err(ConfigError::Parse(format!(
                "the configuration is {} bytes; the limit is {MAX_FILE_BYTES} bytes",
                text.len()
            )));
        }
        if text.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_yaml_ng::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))
    }

    /// Reads the file named by `FASTSTEER_CONFIG` (default [`DEFAULT_CONFIG_PATH`]), applies the
    /// environment overrides and validates. `lookup` reads environment variables.
    pub fn load(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let path = lookup(env::CONFIG)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string());
        let text = read_limited(&path)?;
        let mut cfg = Self::from_yaml(&text)?;
        cfg.apply_env(&lookup)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses, applies the environment overrides and validates.
    pub fn from_yaml_with_env(
        text: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ConfigError> {
        let mut cfg = Self::from_yaml(text)?;
        cfg.apply_env(&lookup)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Applies the `FASTSTEER_*` overrides; empty values are ignored.
    pub fn apply_env(
        &mut self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<(), ConfigError> {
        let get = |k: &str| lookup(k).filter(|v| !v.is_empty());
        if let Some(v) = get(env::LISTEN) {
            self.server.listen = parse_addr(env::LISTEN, &v)?;
        }
        if let Some(v) = get(env::METRICS_LISTEN) {
            self.server.metrics_listen = parse_addr(env::METRICS_LISTEN, &v)?;
        }
        if let Some(v) = get(env::PUBLIC_URL) {
            let url = Url::parse(&v)
                .map_err(|e| invalid(env::PUBLIC_URL, format!("invalid URL ({e})")))?;
            self.server.public_url = Some(url);
        }
        if let Some(v) = get(env::LOG_FORMAT) {
            self.server.log_format = match v.as_str() {
                "json" => LogFormat::Json,
                "text" => LogFormat::Text,
                _ => return Err(invalid(env::LOG_FORMAT, "must be json or text")),
            };
        }
        if let Some(v) = get(env::SESSIONS_NAMESPACE) {
            self.sessions.namespace = v;
        }
        if let Some(v) = get(env::ACCESS_FILE) {
            self.platform.access_file = PathBuf::from(v);
        }
        if let Some(v) = get(env::STATIC_TOKENS_FILE) {
            self.platform.static_tokens_file = PathBuf::from(v);
        }
        let store_env = get(env::PLATFORM_STORE);
        if let Some(v) = &store_env {
            self.platform.store = v
                .parse()
                .map_err(|m: String| invalid(env::PLATFORM_STORE, m))?;
        }
        if get(env::DATABASE_URL).is_some() {
            if store_env.is_some() && self.platform.store != StoreKind::Postgres {
                return Err(invalid(
                    env::PLATFORM_STORE,
                    "must be postgres (or unset) when FASTSTEER_DATABASE_URL is set",
                ));
            }
            self.platform.store = StoreKind::Postgres;
        }
        if let Some(v) = get(env::FASTPROOF_TOKEN_FILE) {
            self.fastproof.token_file = Some(PathBuf::from(v));
        }
        if let Some(v) = get(env::SESSION_SEAL_KEY_FILE) {
            let p = PathBuf::from(v);
            if !p.is_absolute() {
                return Err(invalid(
                    env::SESSION_SEAL_KEY_FILE,
                    "must be an absolute path, such as /etc/faststeer/seal/seal-key",
                ));
            }
            self.sessions.seal_key_file = Some(p);
        }
        if let Some(v) = get(env::EGRESS_PROBE_CONTROL) {
            let list: Vec<String> = v
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(String::from)
                .collect();
            if let Some(i) = list.iter().position(|t| !is_probe_target(t)) {
                return Err(invalid(
                    env::EGRESS_PROBE_CONTROL,
                    format!(
                        "entry {} must be host:port, such as 169.254.20.10:53",
                        i + 1
                    ),
                ));
            }
            self.egress.probe_control = list;
        }
        Ok(())
    }

    /// Checks every value; returns the first error.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_server()?;
        self.validate_sessions()?;
        self.validate_playwright()?;
        self.validate_cdp()?;
        self.validate_teams()?;
        self.validate_rest()
    }

    fn validate_server(&self) -> Result<(), ConfigError> {
        let s = &self.server;
        let url = s.public_url.as_ref().ok_or_else(|| {
            invalid(
                "server.publicUrl",
                "required, such as https://faststeer.example.com",
            )
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(invalid(
                "server.publicUrl",
                "must start with https:// or http://",
            ));
        }
        if url.host_str().is_none() {
            return Err(invalid("server.publicUrl", "must name a host"));
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(invalid(
                "server.publicUrl",
                "must be scheme and host only, without a path, query or fragment",
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("server.publicUrl", "must not contain credentials"));
        }
        for (i, h) in s.allowed_hosts.iter().enumerate() {
            if !valid_host_port(h) {
                return Err(invalid(
                    format!("server.allowedHosts[{i}]"),
                    "must be a host name with an optional port, such as faststeer.example.com",
                ));
            }
        }
        for (i, o) in s.allowed_origins.iter().enumerate() {
            if !valid_origin(o) {
                return Err(invalid(
                    format!("server.allowedOrigins[{i}]"),
                    "must be an origin such as https://app.example.com (scheme, host, optional port)",
                ));
            }
        }
        if s.tls.cert_file.is_some() != s.tls.key_file.is_some() {
            return Err(invalid(
                "server.tls",
                "certFile and keyFile must be set together",
            ));
        }
        if s.tls.client_ca_file.is_some() && s.tls.cert_file.is_none() {
            return Err(invalid(
                "server.tls.clientCaFile",
                "requires certFile and keyFile",
            ));
        }
        if s.shutdown_grace_seconds > 3600 {
            return Err(invalid(
                "server.shutdownGraceSeconds",
                "must be at most 3600",
            ));
        }
        if s.listen == s.metrics_listen {
            return Err(invalid(
                "server.metricsListen",
                "must differ from server.listen",
            ));
        }
        if s.trusted_proxies.len() > limits::ALLOW_LIST_ENTRIES.ceiling as usize {
            return Err(invalid(
                "server.trustedProxies",
                format!("at most {} entries", limits::ALLOW_LIST_ENTRIES.ceiling),
            ));
        }
        for (i, c) in s.trusted_proxies.iter().enumerate() {
            let why = match c.parse::<ipnet::IpNet>() {
                Err(_) => "must be a CIDR such as 10.0.0.0/8 or fd00::/8",
                Ok(n) if n.prefix_len() == 0 => {
                    "must hold your proxies only, not every address: clients could then choose their own address"
                }
                Ok(_) => continue,
            };
            return Err(invalid(format!("server.trustedProxies[{i}]"), why));
        }
        Ok(())
    }

    fn validate_sessions(&self) -> Result<(), ConfigError> {
        let s = &self.sessions;
        if !s.namespace.is_empty() && !is_dns_label(&s.namespace, 63) {
            return Err(invalid(
                "sessions.namespace",
                "must be a DNS label (a-z, 0-9, '-', at most 63)",
            ));
        }
        if !labels::is_label_value(&s.instance) || s.instance.is_empty() {
            return Err(invalid(
                "sessions.instance",
                "must be 1-63 characters of A-Z, a-z, 0-9, '.', '_' and '-', starting and ending with a letter or digit",
            ));
        }
        if !is_dns_subdomain(&s.service_account_name) {
            return Err(invalid(
                "sessions.serviceAccountName",
                "must be a DNS subdomain name",
            ));
        }
        if let Some(f) = &s.seal_key_file
            && !f.is_absolute()
        {
            return Err(invalid(
                "sessions.sealKeyFile",
                "must be an absolute path, such as /etc/faststeer/seal/seal-key",
            ));
        }
        check_range(
            "sessions.startupTimeoutSeconds",
            s.startup_timeout_seconds,
            limits::STARTUP_TIMEOUT.min,
            limits::STARTUP_TIMEOUT.ceiling,
        )?;
        if let Some(p) = &s.priority_class_name
            && !is_dns_subdomain(p)
        {
            return Err(invalid(
                "sessions.priorityClassName",
                "must be a DNS subdomain name",
            ));
        }
        check_node_selector("sessions.nodeSelector", &s.node_selector)?;
        check_tolerations("sessions.tolerations", &s.tolerations)?;
        if s.termination_grace_period_seconds > 60 {
            return Err(invalid(
                "sessions.terminationGracePeriodSeconds",
                "must be at most 60",
            ));
        }
        Ok(())
    }

    fn validate_playwright(&self) -> Result<(), ConfigError> {
        let p = &self.playwright;
        if p.versions.len() > limits::PLAYWRIGHT_MINORS.ceiling as usize {
            return Err(invalid(
                "playwright.versions",
                format!("at most {} entries", limits::PLAYWRIGHT_MINORS.ceiling),
            ));
        }
        let mut seen = BTreeSet::new();
        for (i, v) in p.versions.iter().enumerate() {
            let at = |f: &str| format!("playwright.versions[{i}].{f}");
            if !seen.insert(v.minor) {
                return Err(invalid(at("minor"), format!("{} is listed twice", v.minor)));
            }
            check_image(&at("image"), &v.image, true)?;
            check_image(&at("serverImage"), &v.server_image, false)?;
            if v.browsers.is_empty() {
                return Err(invalid(at("browsers"), "must list at least one browser"));
            }
            check_unique(&at("browsers"), &v.browsers)?;
            for (j, c) in v.channels.iter().enumerate() {
                if !is_label_like(c, 63) {
                    return Err(invalid(
                        format!("playwright.versions[{i}].channels[{j}]"),
                        "must be 1-63 characters of A-Z, a-z, 0-9, '.', '_' and '-'",
                    ));
                }
            }
            check_uid(&at("runAsUser"), v.run_as_user)?;
        }
        Ok(())
    }

    fn validate_cdp(&self) -> Result<(), ConfigError> {
        let c = &self.cdp;
        match c.from_playwright {
            Some(m) => {
                if !self.playwright.versions.iter().any(|v| v.minor == m) {
                    return Err(invalid(
                        "cdp.fromPlaywright",
                        format!("{m} is not in playwright.versions"),
                    ));
                }
                if !c.image.is_empty() {
                    check_image("cdp.image", &c.image, true)?;
                }
            }
            None => check_image("cdp.image", &c.image, true)?,
        }
        check_uid("cdp.runAsUser", c.run_as_user)?;
        for (i, a) in c.args.iter().enumerate() {
            if let Some(f) = crate::model::forbidden_cdp_switch(a) {
                let why = match f {
                    "remote-allow-origins" => {
                        "it would let web pages open the browser's DevTools socket"
                    }
                    "explicitly-allowed-ports" => {
                        "it would let pages in the browser reach restricted ports such as the DevTools port"
                    }
                    _ => "FastSteer sets the DevTools listener itself",
                };
                return Err(invalid(
                    format!("cdp.args[{i}]"),
                    format!("--{f} is not allowed: {why}"),
                ));
            }
            if a.is_empty() || a.chars().any(char::is_control) {
                return Err(invalid(
                    format!("cdp.args[{i}]"),
                    "must be a non-empty flag without control characters",
                ));
            }
        }
        check_range(
            "cdp.maxControlConnections",
            c.max_control_connections as u64,
            1,
            limits::CDP_CONTROL_CONNECTIONS.ceiling,
        )?;
        check_range(
            "cdp.maxClientMessageBytes",
            c.max_client_message_bytes,
            1024,
            limits::CDP_CLIENT_MESSAGE.ceiling,
        )?;
        check_range(
            "cdp.maxBrowserMessageBytes",
            c.max_browser_message_bytes,
            1024,
            limits::CDP_BROWSER_MESSAGE.ceiling,
        )
    }

    fn validate_teams(&self) -> Result<(), ConfigError> {
        let d = &self.defaults;
        if d.name.is_some() {
            return Err(invalid("defaults.name", "is not allowed in defaults"));
        }
        if d.egress.is_some() {
            return Err(invalid(
                "defaults.egress",
                "is not allowed in defaults; set egress per team",
            ));
        }
        if let Some(w) = &d.warm_pool {
            let keys = ImageMap::from_config(self).keys();
            for (k, n) in w {
                if !keys.contains(k) {
                    return Err(invalid(
                        format!("defaults.warmPool.{k}"),
                        format!("unknown image key; known keys: {}", keys.join(", ")),
                    ));
                }
                check_range(&format!("defaults.warmPool.{k}"), *n as u64, 0, 50)?;
            }
        }
        let defaults = self.defaults_policy();
        check_policy("defaults", d, &defaults)?;
        if self.teams.len() > limits::TEAMS.ceiling as usize {
            return Err(invalid(
                "teams",
                format!("at most {} teams", limits::TEAMS.ceiling),
            ));
        }
        let mut names = BTreeSet::new();
        for (i, t) in self.teams.iter().enumerate() {
            let at = format!("teams[{i}]");
            let name = t
                .name
                .as_deref()
                .ok_or_else(|| invalid(format!("{at}.name"), "required"))?;
            let name =
                TeamName::parse(name).map_err(|e| invalid(format!("{at}.name"), e.to_string()))?;
            if !names.insert(name.clone()) {
                return Err(invalid(
                    format!("{at}.name"),
                    format!("team {name} is listed twice"),
                ));
            }
            if t.warm_pool.is_some() {
                return Err(invalid(
                    format!("{at}.warmPool"),
                    "warm pods carry no team; set warmPool under defaults",
                ));
            }
            let mut base = defaults.clone();
            base.name = name;
            let policy = self.merge(&base, t);
            check_policy(&at, t, &policy)?;
            if let Some(e) = &t.egress {
                check_egress(&format!("{at}.egress.allow"), &e.allow)?;
            }
        }
        Ok(())
    }

    fn validate_rest(&self) -> Result<(), ConfigError> {
        let l = &self.live_view;
        check_range(
            "liveView.maxFps",
            l.max_fps as u64,
            1,
            limits::LIVE_VIEW_FPS.ceiling,
        )?;
        check_range("liveView.quality", l.quality as u64, 1, 100)?;
        check_range(
            "liveView.maxWidth",
            l.max_width as u64,
            64,
            limits::LIVE_VIEW_WIDTH.ceiling,
        )?;
        check_range(
            "liveView.maxHeight",
            l.max_height as u64,
            64,
            limits::LIVE_VIEW_HEIGHT.ceiling,
        )?;
        check_range(
            "liveView.maxViewersPerSession",
            l.max_viewers_per_session as u64,
            1,
            limits::VIEWERS_PER_SESSION.ceiling,
        )?;
        check_range(
            "liveView.maxViewersPerUser",
            l.max_viewers_per_user as u64,
            1,
            limits::VIEWERS_PER_USER.ceiling,
        )?;
        check_range(
            "egress.probeIntervalSeconds",
            self.egress.probe_interval_seconds,
            60,
            7 * 86400,
        )?;
        for (i, t) in self.egress.probe_targets.iter().enumerate() {
            if !is_probe_target(t) {
                return Err(invalid(
                    format!("egress.probeTargets[{i}]"),
                    "must be host:port, such as 198.51.100.10:443",
                ));
            }
        }
        if self.egress.probe_control.len() > PROBE_CONTROL_MAX {
            return Err(invalid(
                "egress.probeControl",
                format!("at most {PROBE_CONTROL_MAX} targets"),
            ));
        }
        for (i, t) in self.egress.probe_control.iter().enumerate() {
            if !is_probe_target(t) {
                return Err(invalid(
                    format!("egress.probeControl[{i}]"),
                    "must be host:port, such as 169.254.20.10:53",
                ));
            }
        }
        let lim = &self.limits;
        check_range(
            "limits.createsPerSecond",
            lim.creates_per_second as u64,
            1,
            10_000,
        )?;
        check_range("limits.createsBurst", lim.creates_burst as u64, 1, 10_000)?;
        check_range(
            "limits.tokenFailuresPerMinute",
            lim.token_failures_per_minute as u64,
            1,
            10_000,
        )?;
        check_range(
            "limits.listMax",
            lim.list_max as u64,
            1,
            limits::LIST_PAGE.ceiling,
        )?;
        for (path, value, limit) in [
            (
                "limits.tokensPerCreator",
                lim.tokens_per_creator,
                limits::TOKENS_PER_CREATOR,
            ),
            ("limits.tokensTotal", lim.tokens_total, limits::TOKENS_TOTAL),
            (
                "platform.tokenMaxDays",
                self.platform.token_max_days,
                limits::TOKEN_MAX_DAYS,
            ),
        ] {
            check_range(path, u64::from(value), limit.min, limit.ceiling)?;
        }
        check_range(
            "limits.messageMemoryBytes",
            lim.message_memory_bytes,
            limits::MESSAGE_MEMORY.min,
            limits::MESSAGE_MEMORY.ceiling,
        )?;
        if lim.message_memory_bytes < 2 * self.cdp.max_client_message_bytes {
            return Err(invalid(
                "limits.messageMemoryBytes",
                format!(
                    "must be at least twice cdp.maxClientMessageBytes ({})",
                    self.cdp.max_client_message_bytes
                ),
            ));
        }
        if let Some(u) = &self.fastproof.url {
            if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
                return Err(invalid(
                    "fastproof.url",
                    "must be an http or https URL with a host",
                ));
            }
            let loopback = match u.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if u.scheme() == "http" && !loopback && !self.fastproof.allow_insecure {
                return Err(invalid(
                    "fastproof.url",
                    "must use https (the FastProof token is sent with every signal); set fastproof.allowInsecure to accept http",
                ));
            }
        }
        check_egress("fastproof.egressAllow", &self.fastproof.egress_allow)?;
        let prefix = &self.platform.token_prefix;
        if prefix.is_empty()
            || prefix.len() > 16
            || prefix == crate::ids::SESSION_TOKEN_PREFIX
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(invalid(
                "platform.tokenPrefix",
                "must be 1-16 characters of A-Z, a-z, 0-9 and '_', and differ from the session token prefix fss_",
            ));
        }
        Ok(())
    }

    /// The `Host` header allow-list: `server.allowedHosts`, or the host (and non-default port)
    /// of `server.publicUrl` when the list is empty. Lowercase.
    pub fn effective_allowed_hosts(&self) -> Vec<String> {
        if !self.server.allowed_hosts.is_empty() {
            return self
                .server
                .allowed_hosts
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
        }
        self.server
            .public_url
            .as_ref()
            .and_then(|u| {
                let host = u.host_str()?.to_ascii_lowercase();
                Some(match u.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host,
                })
            })
            .into_iter()
            .collect()
    }

    /// The origin of `server.publicUrl` followed by `server.allowedOrigins`.
    pub fn effective_allowed_origins(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .server
            .public_url
            .iter()
            .map(|u| u.origin().ascii_serialization())
            .collect();
        v.extend(
            self.server
                .allowed_origins
                .iter()
                .map(|o| o.trim_end_matches('/').to_string()),
        );
        v
    }

    /// The image map.
    pub fn image_map(&self) -> ImageMap {
        ImageMap::from_config(self)
    }

    /// Warm pool size per image key.
    pub fn warm_pool(&self) -> BTreeMap<String, u32> {
        self.defaults.warm_pool.clone().unwrap_or_default()
    }

    /// The resolved `defaults` (built-in values overridden by `defaults`), named `defaults`.
    pub fn defaults_policy(&self) -> TeamPolicy {
        let builtin =
            TeamPolicy::builtin(TeamName::parse("defaults").unwrap_or_else(|_| unreachable!()));
        self.merge(&builtin, &self.defaults)
    }

    /// The resolved policy of every team, in configuration order. Teams with an invalid name are
    /// skipped ([`Config::validate`] reports them).
    pub fn team_policies(&self) -> Vec<TeamPolicy> {
        let defaults = self.defaults_policy();
        self.teams
            .iter()
            .filter_map(|t| {
                let name = TeamName::parse(t.name.as_deref()?).ok()?;
                let mut base = defaults.clone();
                base.name = name;
                Some(self.merge(&base, t))
            })
            .collect()
    }

    /// The resolved policy of one team.
    pub fn team_policy(&self, name: &TeamName) -> Option<TeamPolicy> {
        self.team_policies().into_iter().find(|p| &p.name == name)
    }

    /// The team names.
    pub fn team_names(&self) -> Vec<TeamName> {
        self.team_policies().into_iter().map(|p| p.name).collect()
    }

    fn merge(&self, base: &TeamPolicy, s: &TeamSettings) -> TeamPolicy {
        let secs = Duration::from_secs;
        let r = &s.resources;
        let mut resources: Resources = base.resources.clone();
        if let Some(q) = &r.requests.cpu {
            resources.requests.cpu = q.clone();
        }
        if let Some(q) = &r.requests.memory {
            resources.requests.memory = q.clone();
        }
        if let Some(q) = &r.limits.cpu {
            resources.limits.cpu = q.clone();
        }
        if let Some(q) = &r.limits.memory {
            resources.limits.memory = q.clone();
        }
        if let Some(q) = &r.limits.ephemeral_storage {
            resources.limits.ephemeral_storage = q.clone();
        }
        TeamPolicy {
            name: base.name.clone(),
            max_sessions: s.max_sessions.unwrap_or(base.max_sessions),
            max_sessions_per_user: s
                .max_sessions_per_user
                .unwrap_or(base.max_sessions_per_user),
            queue: QueuePolicy {
                max_length: s.queue.max_length.unwrap_or(base.queue.max_length),
                max_wait: s
                    .queue
                    .max_wait_seconds
                    .map(secs)
                    .unwrap_or(base.queue.max_wait),
            },
            ttl: TtlPolicy {
                idle_default: s
                    .ttl
                    .idle_default_seconds
                    .map(secs)
                    .unwrap_or(base.ttl.idle_default),
                idle_max: s
                    .ttl
                    .idle_max_seconds
                    .map(secs)
                    .unwrap_or(base.ttl.idle_max),
                max_default: s
                    .ttl
                    .max_default_seconds
                    .map(secs)
                    .unwrap_or(base.ttl.max_default),
                max_max: s.ttl.max_max_seconds.map(secs).unwrap_or(base.ttl.max_max),
            },
            kinds: s.kinds.clone().unwrap_or_else(|| base.kinds.clone()),
            browsers: s.browsers.clone().unwrap_or_else(|| base.browsers.clone()),
            resources,
            allow_client_proxy: s.allow_client_proxy.unwrap_or(base.allow_client_proxy),
            allow_expose_network: s
                .allow_expose_network
                .or(self.defaults.allow_expose_network)
                .unwrap_or(self.playwright.allow_expose_network),
            expose_network_patterns: s
                .expose_network_patterns
                .clone()
                .unwrap_or_else(|| base.expose_network_patterns.clone()),
            user_labels: s
                .user_labels
                .clone()
                .unwrap_or_else(|| base.user_labels.clone()),
            runtime_class_name: s
                .runtime_class_name
                .clone()
                .or_else(|| base.runtime_class_name.clone()),
            priority_class_name: s
                .priority_class_name
                .clone()
                .or_else(|| base.priority_class_name.clone())
                .or_else(|| self.sessions.priority_class_name.clone()),
            node_selector: s
                .node_selector
                .clone()
                .or_else(|| (!base.node_selector.is_empty()).then(|| base.node_selector.clone()))
                .unwrap_or_else(|| self.sessions.node_selector.clone()),
            tolerations: s
                .tolerations
                .clone()
                .or_else(|| (!base.tolerations.is_empty()).then(|| base.tolerations.clone()))
                .unwrap_or_else(|| self.sessions.tolerations.clone()),
            fastproof_project: s
                .fastproof_project
                .clone()
                .or_else(|| base.fastproof_project.clone()),
            egress: s.egress.clone().unwrap_or_default(),
        }
    }
}

fn read_limited(path: &str) -> Result<String, ConfigError> {
    use std::io::Read;
    let err = |m: String| ConfigError::Read {
        path: path.to_string(),
        message: m,
    };
    let f = std::fs::File::open(path)
        .map_err(|e| err(format!("cannot open the configuration file ({e})")))?;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| err(format!("cannot read the configuration file ({e})")))?;
    if buf.len() as u64 > MAX_FILE_BYTES {
        return Err(err(format!(
            "the file is larger than the limit of {MAX_FILE_BYTES} bytes"
        )));
    }
    String::from_utf8(buf).map_err(|_| err("the file is not valid UTF-8".into()))
}

fn parse_addr(var: &str, v: &str) -> Result<SocketAddr, ConfigError> {
    v.parse()
        .map_err(|_| invalid(var, "must be an address and port, such as 0.0.0.0:8080"))
}

fn check_range(path: &str, v: u64, min: u64, max: u64) -> Result<(), ConfigError> {
    if v < min || v > max {
        return Err(invalid(
            path,
            format!("must be between {min} and {max}, got {v}"),
        ));
    }
    Ok(())
}

fn check_uid(path: &str, uid: i64) -> Result<(), ConfigError> {
    if uid <= 0 || uid > i64::from(u32::MAX) {
        return Err(invalid(path, "must be a non-root user id (1 or more)"));
    }
    Ok(())
}

fn check_unique<T: Ord + Clone + std::fmt::Display>(
    path: &str,
    items: &[T],
) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for it in items {
        if !seen.insert(it.clone()) {
            return Err(invalid(path, format!("{it} is listed twice")));
        }
    }
    Ok(())
}

/// Whether `s` is a lowercase SHA-256 image digest suffix `@sha256:<64 hex>`.
fn has_digest(s: &str) -> bool {
    s.rsplit_once("@sha256:")
        .is_some_and(|(_, d)| crate::ids::is_sha256_hex(d))
}

/// Checks an image reference: no whitespace or control characters, at most 512 bytes, and either
/// a digest (`require_digest`) or at least a tag or digest.
fn check_image(path: &str, s: &str, require_digest: bool) -> Result<(), ConfigError> {
    if s.is_empty() {
        return Err(invalid(path, "required"));
    }
    if s.len() > 512 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid(
            path,
            "must be an image reference without spaces, at most 512 bytes",
        ));
    }
    if require_digest {
        if !has_digest(s) {
            return Err(invalid(
                path,
                "must be pinned by digest, such as registry.example.com/browser:1.0@sha256:<64 hex characters>",
            ));
        }
    } else {
        let last = s.rsplit('/').next().unwrap_or(s);
        if !has_digest(s) && !last.contains(':') {
            return Err(invalid(path, "must carry a tag or a digest"));
        }
    }
    Ok(())
}

fn is_dns_label(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= max
        && inner(&b[0])
        && inner(&b[b.len() - 1])
        && b.iter().all(|c| inner(c) || *c == b'-')
}

fn is_dns_subdomain(s: &str) -> bool {
    s.len() <= 253 && s.split('.').all(|l| is_dns_label(l, 63))
}

fn is_hostname(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b[0].is_ascii_alphanumeric()
                && b[b.len() - 1].is_ascii_alphanumeric()
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        })
}

/// `host` or `host:port`, where host is a name, an IPv4 address or a bracketed IPv6 address.
fn valid_host_port(s: &str) -> bool {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return a.port() != 0;
    }
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (s, None),
    };
    let port_ok = port.is_none_or(|p| p.parse::<u16>().is_ok_and(|n| n != 0));
    let host_ok = is_hostname(host)
        || host.parse::<std::net::Ipv4Addr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .is_some_and(|h| h.parse::<std::net::Ipv6Addr>().is_ok());
    port_ok && host_ok
}

/// Most `egress.probeControl` targets.
pub const PROBE_CONTROL_MAX: usize = 8;

/// A probe target: `host:port` with a port.
fn is_probe_target(t: &str) -> bool {
    valid_host_port(t) && t.contains(':')
}

fn valid_origin(s: &str) -> bool {
    let Ok(u) = Url::parse(s) else {
        return false;
    };
    matches!(u.scheme(), "http" | "https")
        && u.host_str().is_some()
        && u.path() == "/"
        && !s.trim_end_matches('/').ends_with(':')
        && u.query().is_none()
        && u.fragment().is_none()
        && u.username().is_empty()
}

fn check_node_selector(path: &str, m: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    for (k, v) in m {
        if k.is_empty() || k.len() > 253 || k.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(invalid(format!("{path}.{k}"), "invalid label key"));
        }
        if !labels::is_label_value(v) {
            return Err(invalid(format!("{path}.{k}"), "invalid label value"));
        }
    }
    Ok(())
}

fn check_tolerations(path: &str, t: &[Toleration]) -> Result<(), ConfigError> {
    for (i, tol) in t.iter().enumerate() {
        if let Some(op) = &tol.operator
            && op != "Equal"
            && op != "Exists"
        {
            return Err(invalid(
                format!("{path}[{i}].operator"),
                "must be Equal or Exists",
            ));
        }
        if let Some(e) = &tol.effect
            && !matches!(e.as_str(), "NoSchedule" | "PreferNoSchedule" | "NoExecute")
        {
            return Err(invalid(
                format!("{path}[{i}].effect"),
                "must be NoSchedule, PreferNoSchedule or NoExecute",
            ));
        }
    }
    Ok(())
}

fn check_egress(path: &str, rules: &[EgressRule]) -> Result<(), ConfigError> {
    if rules.len() > limits::ALLOW_LIST_ENTRIES.ceiling as usize {
        return Err(invalid(
            path,
            format!("at most {} entries", limits::ALLOW_LIST_ENTRIES.ceiling),
        ));
    }
    for (i, r) in rules.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let set = [r.cidr.is_some(), r.fqdn.is_some(), r.namespace.is_some()]
            .iter()
            .filter(|b| **b)
            .count();
        if set != 1 {
            return Err(invalid(&at, "set exactly one of cidr, fqdn or namespace"));
        }
        if let Some(c) = &r.cidr
            && c.parse::<ipnet::IpNet>().is_err()
        {
            return Err(invalid(format!("{at}.cidr"), "invalid CIDR"));
        }
        if let Some(f) = &r.fqdn
            && !is_hostname(f.strip_prefix("*.").unwrap_or(f))
        {
            return Err(invalid(
                format!("{at}.fqdn"),
                "must be a host name, optionally starting with *.",
            ));
        }
        if let Some(n) = &r.namespace
            && !is_dns_label(n, 63)
        {
            return Err(invalid(format!("{at}.namespace"), "must be a DNS label"));
        }
        if r.pod_selector.is_some() && r.namespace.is_none() {
            return Err(invalid(format!("{at}.podSelector"), "requires namespace"));
        }
        if let Some(sel) = &r.pod_selector {
            check_node_selector(&format!("{at}.podSelector"), sel)?;
        }
        for (j, p) in r.ports.iter().enumerate() {
            if *p == 0 {
                return Err(invalid(
                    format!("{at}.ports[{j}]"),
                    "must be between 1 and 65535",
                ));
            }
        }
    }
    Ok(())
}

/// Checks a resolved policy; paths point at `at` (`defaults` or `teams[i]`).
fn check_policy(at: &str, s: &TeamSettings, p: &TeamPolicy) -> Result<(), ConfigError> {
    let f = |k: &str| format!("{at}.{k}");
    check_range(
        &f("maxSessions"),
        p.max_sessions as u64,
        1,
        limits::TEAM_SESSIONS.ceiling,
    )?;
    check_range(
        &f("maxSessionsPerUser"),
        p.max_sessions_per_user as u64,
        1,
        limits::TEAM_SESSIONS.ceiling,
    )?;
    check_range(
        &f("queue.maxLength"),
        p.queue.max_length as u64,
        0,
        limits::QUEUE_LENGTH.ceiling,
    )?;
    check_range(
        &f("queue.maxWaitSeconds"),
        p.queue.max_wait.as_secs(),
        0,
        limits::QUEUE_WAIT.ceiling,
    )?;
    let t = &p.ttl;
    check_range(
        &f("ttl.idleMaxSeconds"),
        t.idle_max.as_secs(),
        1,
        limits::IDLE_TTL.ceiling,
    )?;
    check_range(
        &f("ttl.idleDefaultSeconds"),
        t.idle_default.as_secs(),
        1,
        t.idle_max.as_secs(),
    )?;
    check_range(
        &f("ttl.maxMaxSeconds"),
        t.max_max.as_secs(),
        1,
        limits::MAX_TTL.ceiling,
    )?;
    check_range(
        &f("ttl.maxDefaultSeconds"),
        t.max_default.as_secs(),
        1,
        t.max_max.as_secs(),
    )?;
    if p.kinds.is_empty() {
        return Err(invalid(
            f("kinds"),
            "must list at least one kind (playwright, cdp)",
        ));
    }
    check_unique(&f("kinds"), &p.kinds)?;
    if p.browsers.is_empty() {
        return Err(invalid(f("browsers"), "must list at least one browser"));
    }
    check_unique(&f("browsers"), &p.browsers)?;
    if p.user_labels.len() > limits::ALLOW_LIST_ENTRIES.ceiling as usize {
        return Err(invalid(
            f("userLabels"),
            format!("at most {} keys", limits::ALLOW_LIST_ENTRIES.ceiling),
        ));
    }
    for (i, k) in p.user_labels.iter().enumerate() {
        if let Err(m) = crate::policy::check_label_key_syntax(k) {
            return Err(invalid(format!("{at}.userLabels[{i}]"), m));
        }
    }
    if p.expose_network_patterns.len() > limits::ALLOW_LIST_ENTRIES.ceiling as usize {
        return Err(invalid(
            f("exposeNetworkPatterns"),
            format!("at most {} rules", limits::ALLOW_LIST_ENTRIES.ceiling),
        ));
    }
    for (i, r) in p.expose_network_patterns.iter().enumerate() {
        if !crate::policy::is_expose_network_rule(r) {
            return Err(invalid(
                format!("{at}.exposeNetworkPatterns[{i}]"),
                "must be <loopback>, *, localhost, a host name, *.domain or an IP address",
            ));
        }
    }
    if let Some(r) = &p.runtime_class_name
        && !is_dns_subdomain(r)
    {
        return Err(invalid(
            f("runtimeClassName"),
            "must be a DNS subdomain name",
        ));
    }
    if let Some(r) = &s.priority_class_name
        && !is_dns_subdomain(r)
    {
        return Err(invalid(
            f("priorityClassName"),
            "must be a DNS subdomain name",
        ));
    }
    if let Some(n) = &s.node_selector {
        check_node_selector(&f("nodeSelector"), n)?;
    }
    if let Some(t) = &s.tolerations {
        check_tolerations(&f("tolerations"), t)?;
    }
    if let Some(fp) = &p.fastproof_project
        && !is_label_like(fp, 64)
    {
        return Err(invalid(
            f("fastproofProject"),
            "must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' and '-'",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_proxies_are_not_every_address() {
        let m = minimal();
        for (cidr, ok) in [
            ("198.51.100.0/24", true),
            ("2001:db8::/32", true),
            ("0.0.0.0/0", false),
            ("::/0", false),
            ("198.51.100.7", false),
        ] {
            let yaml = m.replacen(
                "server:",
                &format!("server:\n  trustedProxies: [\"{cidr}\"]"),
                1,
            );
            let r = Config::from_yaml_with_env(&yaml, |_| None);
            assert_eq!(r.is_ok(), ok, "{cidr}: {:?}", r.err());
        }
    }

    #[test]
    fn fastproof_http_only_on_loopback_or_when_allowed() {
        let m = minimal();
        for url in [
            "https://fastproof.example.com",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            let yaml = format!("{m}fastproof: {{url: \"{url}\"}}\n");
            assert!(load(&yaml).is_ok(), "{url}: {:?}", load(&yaml).err());
        }
        assert!(
            err(&format!(
                "{m}fastproof: {{url: \"http://fastproof.example.com\"}}\n"
            ))
            .contains("must use https")
        );
        let allowed = format!(
            "{m}fastproof: {{url: \"http://fastproof.example.com\", allowInsecure: true}}\n"
        );
        assert!(load(&allowed).is_ok());
    }

    pub(crate) const DIGEST: &str =
        "1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579";

    fn minimal() -> String {
        format!(
            r#"
server:
  publicUrl: https://faststeer.example.com
playwright:
  versions:
    - minor: "1.65"
      image: mcr.microsoft.com/playwright:v1.65.1-noble@sha256:{DIGEST}
      serverImage: docker.io/franshub/faststeer-playwright-server:1.65.1
      channels: [chromium, chromium-headless-shell]
cdp:
  image: docker.io/chromedp/headless-shell:159.0.8154.59@sha256:{DIGEST}
teams:
  - name: web
    maxSessions: 20
"#
        )
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn load(yaml: &str) -> Result<Config, ConfigError> {
        Config::from_yaml_with_env(yaml, no_env)
    }

    fn err(yaml: &str) -> String {
        load(yaml).unwrap_err().to_string()
    }

    #[test]
    fn minimal_config_has_documented_defaults() {
        let c = load(&minimal()).unwrap();
        assert_eq!(c.server.listen.to_string(), "0.0.0.0:8080");
        assert_eq!(c.server.metrics_listen.to_string(), "0.0.0.0:9090");
        assert_eq!(c.server.shutdown_grace_seconds, 300);
        assert_eq!(c.sessions.namespace, "faststeer-sessions");
        assert_eq!(c.sessions.startup_timeout_seconds, 60);
        assert_eq!(c.sessions.empty_dir.shm_size_limit.as_str(), "256Mi");
        assert_eq!(c.cdp.max_control_connections, 4);
        assert_eq!(c.cdp.max_client_message_bytes, 16 * 1024 * 1024);
        assert_eq!(c.cdp.max_browser_message_bytes, 64 * 1024 * 1024);
        assert_eq!(c.cdp.navigation_audit, NavigationAudit::Origin);
        assert_eq!(c.live_view.max_fps, 5);
        assert_eq!(c.egress.verify, EgressVerify::Required);
        assert_eq!(c.egress.probe_interval_seconds, 21600);
        assert_eq!(c.limits.list_max, 200);
        assert_eq!(c.platform.store, StoreKind::Kube);
        assert_eq!(c.platform.token_prefix, "fst_");
        let p = c.team_policy(&TeamName::parse("web").unwrap()).unwrap();
        assert_eq!(p.max_sessions, 20);
        assert_eq!(p.max_sessions_per_user, 20);
        assert_eq!(p.queue.max_length, 100);
        assert_eq!(p.queue.max_wait, Duration::from_secs(120));
        assert_eq!(p.ttl.idle_default, Duration::from_secs(300));
        assert_eq!(p.ttl.max_max, Duration::from_secs(86400));
        assert_eq!(p.kinds, vec![SessionKind::Playwright, SessionKind::Cdp]);
        assert_eq!(p.browsers.len(), 3);
        assert!(!p.allow_client_proxy);
        assert!(!p.allow_expose_network);
        assert_eq!(p.expose_network_patterns, vec!["<loopback>"]);
        assert!(p.egress.internet);
        assert_eq!(p.resources, Resources::default());
        assert_eq!(c.effective_allowed_hosts(), vec!["faststeer.example.com"]);
        assert_eq!(
            c.effective_allowed_origins(),
            vec!["https://faststeer.example.com"]
        );
    }

    #[test]
    fn documented_example_parses() {
        let yaml = format!(
            r#"
server:
  listen: 0.0.0.0:8080
  metricsListen: 0.0.0.0:9090
  publicUrl: https://faststeer.example.com
  allowedHosts: [faststeer.example.com]
  allowedOrigins: []
  tls: {{certFile: null, keyFile: null, clientCaFile: null}}
  shutdownGraceSeconds: 300
  logFormat: json
sessions:
  namespace: faststeer-sessions
  instance: faststeer
  serviceAccountName: faststeer-session
  startupTimeoutSeconds: 60
  maxTotal: 0
  priorityClassName: null
  nodeSelector: {{}}
  tolerations: []
  terminationGracePeriodSeconds: 3
  emptyDir: {{tmpSizeLimit: 512Mi, shmSizeLimit: 256Mi}}
playwright:
  liveView: true
  allowExposeNetwork: true
  versions:
    - minor: "1.65"
      image: mcr.microsoft.com/playwright:v1.65.1-noble@sha256:{DIGEST}
      serverImage: docker.io/franshub/faststeer-playwright-server:1.65.1@sha256:{DIGEST}
      browsers: [chromium, firefox, webkit]
      channels: [chromium, chromium-headless-shell]
      runAsUser: 1001
cdp:
  image: docker.io/chromedp/headless-shell:159.0.8154.59@sha256:{DIGEST}
  runAsUser: 65534
  args: []
  maxControlConnections: 4
  maxClientMessageBytes: 16777216
  maxBrowserMessageBytes: 67108864
  navigationAudit: origin
defaults:
  maxSessions: 10
  maxSessionsPerUser: 20
  queue: {{maxLength: 100, maxWaitSeconds: 120}}
  ttl: {{idleDefaultSeconds: 300, idleMaxSeconds: 3600, maxDefaultSeconds: 3600, maxMaxSeconds: 86400}}
  kinds: [playwright, cdp]
  browsers: [chromium, firefox, webkit]
  resources: {{requests: {{cpu: 250m, memory: 384Mi}}, limits: {{cpu: "2", memory: 1Gi, ephemeralStorage: 1Gi}}}}
  allowClientProxy: false
  userLabels: []
  runtimeClassName: null
  warmPool: {{}}
  fastproofProject: null
teams:
  - name: web
    maxSessions: 20
    egress: {{internet: true, allow: [{{cidr: 198.51.100.0/24, ports: [443]}}]}}
liveView: {{maxFps: 5, quality: 60, maxWidth: 1280, maxHeight: 800, maxViewersPerSession: 5, maxViewersPerUser: 10}}
egress:
  verify: required
  probeIntervalSeconds: 21600
  probeTargets: []
audit: {{stdout: true}}
limits: {{createsPerSecond: 10, createsBurst: 20, tokenFailuresPerMinute: 20, listMax: 200, tokensPerCreator: 100, tokensTotal: 5000}}
fastproof:
  url: null
  tokenFile: null
  egressAllow: []
  allowInsecure: false
platform:
  accessFile: /etc/faststeer/access.yaml
  staticTokensFile: /etc/faststeer/tokens/tokens
  store: kube
  tokenPrefix: fst_
  tokenMaxDays: 365
"#
        );
        let c = load(&yaml).unwrap();
        assert_eq!(c.teams.len(), 1);
        let p = &c.team_policies()[0];
        assert_eq!(p.egress.allow[0].cidr.as_deref(), Some("198.51.100.0/24"));
    }

    #[test]
    fn unknown_keys_are_rejected_with_their_path() {
        let e = err(&format!("{}\n    colour: blue\n", minimal()));
        assert!(e.starts_with("teams[0]: unknown field `colour`"), "{e}");
        let e = err(&minimal().replace("  publicUrl:", "  publicURL:"));
        assert!(e.starts_with("server: unknown field `publicURL`"), "{e}");
        let e = err(&format!("{}\nextra: 1\n", minimal()));
        assert!(e.contains("unknown field `extra`"), "{e}");
    }

    #[test]
    fn type_errors_name_the_path() {
        let e = err(&minimal().replace("maxSessions: 20", "maxSessions: many"));
        assert!(e.starts_with("teams[0].maxSessions: invalid type"), "{e}");
        let e = err(&minimal().replace("minor: \"1.65\"", "minor: \"1.65.1\""));
        assert!(
            e.starts_with("playwright.versions[0].minor: Playwright version must look like 1.65"),
            "{e}"
        );
    }

    #[test]
    fn quantity_errors_name_the_path() {
        let e = err(&minimal().replace("maxSessions: 20", "resources: {limits: {memory: lots}}"));
        assert!(
            e.starts_with("teams[0].resources.limits.memory: invalid quantity"),
            "{e}"
        );
    }

    #[test]
    fn egress_cidr_error_matches_the_documented_wording() {
        let yaml = format!(
            "{}  - name: a\n  - name: b\n  - name: c\n    egress: {{allow: [{{cidr: 198.51.100.0/33}}]}}\n",
            minimal()
        );
        assert_eq!(err(&yaml), "teams[3].egress.allow[0].cidr: invalid CIDR");
    }

    #[test]
    fn validation_errors() {
        let m = minimal();
        let cases: Vec<(String, &str)> = vec![
            (
                m.replace("  publicUrl: https://faststeer.example.com\n", ""),
                "server.publicUrl: required",
            ),
            (
                m.replace(
                    "https://faststeer.example.com",
                    "https://faststeer.example.com/broker",
                ),
                "server.publicUrl: must be scheme and host only",
            ),
            (
                m.replace(
                    "https://faststeer.example.com",
                    "ftp://faststeer.example.com",
                ),
                "server.publicUrl: must start with",
            ),
            (
                m.replace(
                    &format!("@sha256:{DIGEST}\n      serverImage"),
                    "\n      serverImage",
                ),
                "playwright.versions[0].image: must be pinned by digest",
            ),
            (
                m.replace(
                    "faststeer-playwright-server:1.65.1",
                    "faststeer-playwright-server",
                ),
                "playwright.versions[0].serverImage: must carry a tag or a digest",
            ),
            (
                m.replace(&format!("159.0.8154.59@sha256:{DIGEST}"), "latest"),
                "cdp.image: must be pinned by digest",
            ),
            (
                m.replace("cdp:\n", "cdp:\n  args: [\"--remote-allow-origins=*\"]\n"),
                "cdp.args[0]: --remote-allow-origins is not allowed",
            ),
            (
                m.replace("cdp:\n", "cdp:\n  args: [\"-Remote-Allow-Origins\"]\n"),
                "cdp.args[0]: --remote-allow-origins is not allowed",
            ),
            (
                m.replace(
                    "cdp:\n",
                    "cdp:\n  args: [\"--lang=en-US\", \"--Explicitly-Allowed-Ports=6000\"]\n",
                ),
                "cdp.args[1]: --explicitly-allowed-ports is not allowed",
            ),
            (
                m.replace(
                    "cdp:\n",
                    "cdp:\n  args: [\"-remote-debugging-port=9222\"]\n",
                ),
                "cdp.args[0]: --remote-debugging-port is not allowed",
            ),
            (
                m.replace(
                    "cdp:\n",
                    "cdp:\n  args: [\"--REMOTE-DEBUGGING-ADDRESS=127.0.0.1\"]\n",
                ),
                "cdp.args[0]: --remote-debugging-address is not allowed",
            ),
            (
                m.replace("cdp:\n", "cdp:\n  args: [\"--remote-debugging-pipe\"]\n"),
                "cdp.args[0]: --remote-debugging-pipe is not allowed",
            ),
            (
                m.replace("cdp:\n", "cdp:\n  maxControlConnections: 17\n"),
                "cdp.maxControlConnections: must be between 1 and 16, got 17",
            ),
            (
                m.replace("cdp:\n", "cdp:\n  runAsUser: 0\n"),
                "cdp.runAsUser: must be a non-root user id",
            ),
            (
                m.replace("name: web", "name: Web"),
                "teams[0].name: team name must be",
            ),
            (
                format!("{m}  - name: web\n"),
                "teams[1].name: team web is listed twice",
            ),
            (
                format!("{m}  - maxSessions: 3\n"),
                "teams[1].name: required",
            ),
            (
                m.replace("maxSessions: 20", "maxSessions: 0"),
                "teams[0].maxSessions: must be between 1 and",
            ),
            (
                m.replace("maxSessions: 20", "ttl: {idleDefaultSeconds: 4000}"),
                "teams[0].ttl.idleDefaultSeconds: must be between 1 and 3600, got 4000",
            ),
            (
                m.replace("maxSessions: 20", "ttl: {maxMaxSeconds: 90000}"),
                "teams[0].ttl.maxMaxSeconds: must be between 1 and 86400",
            ),
            (
                m.replace("maxSessions: 20", "queue: {maxWaitSeconds: 601}"),
                "teams[0].queue.maxWaitSeconds: must be between 0 and 600",
            ),
            (
                m.replace("maxSessions: 20", "kinds: []"),
                "teams[0].kinds: must list at least one kind",
            ),
            (
                m.replace("maxSessions: 20", "browsers: [chromium, chromium]"),
                "teams[0].browsers: chromium is listed twice",
            ),
            (
                m.replace("maxSessions: 20", "userLabels: [team]"),
                "teams[0].userLabels[0]: label key team is reserved",
            ),
            (
                m.replace(
                    "maxSessions: 20",
                    "userLabels: [\"faststeer.franshub.io/x\"]",
                ),
                "teams[0].userLabels[0]: label key faststeer.franshub.io/x is reserved",
            ),
            (
                m.replace("maxSessions: 20", "warmPool: {cdp-chromium: 1}"),
                "teams[0].warmPool: warm pods carry no team",
            ),
            (
                m.replace(
                    "maxSessions: 20",
                    "egress: {allow: [{cidr: 198.51.100.0/24, fqdn: api.example.com}]}",
                ),
                "teams[0].egress.allow[0]: set exactly one of cidr, fqdn or namespace",
            ),
            (
                m.replace("maxSessions: 20", "egress: {allow: [{fqdn: \"bad host\"}]}"),
                "teams[0].egress.allow[0].fqdn: must be a host name",
            ),
            (
                m.replace(
                    "maxSessions: 20",
                    "egress: {allow: [{cidr: 198.51.100.0/24, podSelector: {app: x}}]}",
                ),
                "teams[0].egress.allow[0].podSelector: requires namespace",
            ),
            (
                m.replace(
                    "maxSessions: 20",
                    "egress: {allow: [{namespace: mocks, ports: [0]}]}",
                ),
                "teams[0].egress.allow[0].ports[0]: must be between 1 and 65535",
            ),
            (
                format!("{m}defaults:\n  name: x\n"),
                "defaults.name: is not allowed in defaults",
            ),
            (
                format!("{m}defaults:\n  warmPool: {{playwright-1.64: 1}}\n"),
                "defaults.warmPool.playwright-1.64: unknown image key",
            ),
            (
                format!("{m}limits: {{messageMemoryBytes: 1048576}}\n"),
                "limits.messageMemoryBytes: must be between 33554432 and 17179869184, got 1048576",
            ),
            (
                m.replace(
                    "cdp:\n",
                    "limits: {messageMemoryBytes: 50331648}\ncdp:\n  maxClientMessageBytes: 33554432\n",
                ),
                "limits.messageMemoryBytes: must be at least twice cdp.maxClientMessageBytes",
            ),
            (
                format!("{m}liveView: {{maxFps: 16}}\n"),
                "liveView.maxFps: must be between 1 and 15, got 16",
            ),
            (
                format!("{m}egress: {{probeTargets: [\"198.51.100.10\"]}}\n"),
                "egress.probeTargets[0]: must be host:port",
            ),
            (
                format!("{m}fastproof: {{url: \"http://fastproof.example.com\"}}\n"),
                "fastproof.url: must use https",
            ),
            (
                format!("{m}egress: {{probeControl: [\"169.254.20.10:53\", \"dns\"]}}\n"),
                "egress.probeControl[1]: must be host:port",
            ),
            (
                format!(
                    "{m}egress: {{probeControl: [{}]}}\n",
                    ["\"198.51.100.1:53\""; 9].join(", ")
                ),
                "egress.probeControl: at most 8 targets",
            ),
            (
                format!("{m}sessions: {{sealKeyFile: seal-key}}\n"),
                "sessions.sealKeyFile: must be an absolute path",
            ),
            (
                format!("{m}platform: {{tokenPrefix: fss_}}\n"),
                "platform.tokenPrefix: must be",
            ),
            (
                format!("{m}limits: {{listMax: 500}}\n"),
                "limits.listMax: must be between 1 and 200, got 500",
            ),
        ];
        for (yaml, expected) in cases {
            let e = err(&yaml);
            assert!(
                e.starts_with(expected) || e.contains(expected),
                "expected {expected:?}, got {e:?}"
            );
        }
    }

    #[test]
    fn origins_and_hosts() {
        let m = minimal().replace(
            "  publicUrl: https://faststeer.example.com\n",
            "  publicUrl: https://faststeer.example.com:8443\n  allowedOrigins: [\"https://app.example.com\"]\n",
        );
        let c = load(&m).unwrap();
        assert_eq!(
            c.effective_allowed_hosts(),
            vec!["faststeer.example.com:8443"]
        );
        assert_eq!(
            c.effective_allowed_origins(),
            vec![
                "https://faststeer.example.com:8443",
                "https://app.example.com"
            ]
        );
        let bad = minimal().replace(
            "  publicUrl: https://faststeer.example.com\n",
            "  publicUrl: https://faststeer.example.com\n  allowedOrigins: [\"https://app.example.com/x\"]\n",
        );
        assert!(err(&bad).starts_with("server.allowedOrigins[0]: must be an origin"));
        let bad = minimal().replace(
            "  publicUrl: https://faststeer.example.com\n",
            "  publicUrl: https://faststeer.example.com\n  allowedHosts: [\"https://faststeer.example.com\"]\n",
        );
        assert!(err(&bad).starts_with("server.allowedHosts[0]: must be a host name"));
        let ok = minimal().replace(
            "  publicUrl: https://faststeer.example.com\n",
            "  publicUrl: https://faststeer.example.com\n  allowedHosts: [\"FastSteer.example.com:443\", \"198.51.100.7\", \"[2001:db8::1]:8080\"]\n",
        );
        assert_eq!(
            load(&ok).unwrap().effective_allowed_hosts(),
            vec![
                "faststeer.example.com:443",
                "198.51.100.7",
                "[2001:db8::1]:8080"
            ]
        );
    }

    #[test]
    fn team_inherits_defaults_field_by_field() {
        let yaml = format!(
            "{}defaults:\n  maxSessions: 5\n  ttl: {{idleDefaultSeconds: 60}}\n  resources: {{limits: {{memory: 2Gi}}}}\n  allowExposeNetwork: false\n  userLabels: [pipeline]\n  priorityClassName: low\n  nodeSelector: {{pool: browsers}}\n  warmPool: {{playwright-1.65: 2}}\n",
            minimal().replace(
                "    maxSessions: 20\n",
                "    ttl: {maxMaxSeconds: 7200}\n    resources: {requests: {cpu: 500m}}\n    allowClientProxy: true\n  - name: other\n    maxSessions: 1\n    userLabels: []\n    allowExposeNetwork: true\n    nodeSelector: {pool: special}\n",
            )
        );
        let c = load(&yaml).unwrap();
        let web = c.team_policy(&TeamName::parse("web").unwrap()).unwrap();
        assert_eq!(web.max_sessions, 5);
        assert_eq!(web.ttl.idle_default, Duration::from_secs(60));
        assert_eq!(web.ttl.max_max, Duration::from_secs(7200));
        assert_eq!(web.ttl.max_default, Duration::from_secs(3600));
        assert_eq!(web.resources.requests.cpu.as_str(), "500m");
        assert_eq!(web.resources.requests.memory.as_str(), "384Mi");
        assert_eq!(web.resources.limits.memory.as_str(), "2Gi");
        assert!(web.allow_client_proxy);
        assert!(!web.allow_expose_network);
        assert_eq!(web.user_labels, vec!["pipeline"]);
        assert_eq!(web.priority_class_name.as_deref(), Some("low"));
        assert_eq!(
            web.node_selector.get("pool").map(String::as_str),
            Some("browsers")
        );
        let other = c.team_policy(&TeamName::parse("other").unwrap()).unwrap();
        assert_eq!(other.max_sessions, 1);
        assert!(other.user_labels.is_empty());
        assert!(other.allow_expose_network);
        assert_eq!(
            other.node_selector.get("pool").map(String::as_str),
            Some("special")
        );
        assert_eq!(c.warm_pool().get("playwright-1.65"), Some(&2));
        assert_eq!(c.team_names().len(), 2);
    }

    #[test]
    fn sessions_level_scheduling_applies_when_teams_say_nothing() {
        let yaml = format!(
            "{}sessions:\n  priorityClassName: browsers\n  tolerations: [{{key: dedicated, operator: Equal, value: browsers, effect: NoSchedule}}]\n",
            minimal()
        );
        let c = load(&yaml).unwrap();
        let web = &c.team_policies()[0];
        assert_eq!(web.priority_class_name.as_deref(), Some("browsers"));
        assert_eq!(web.tolerations.len(), 1);
        let bad = format!(
            "{}sessions:\n  tolerations: [{{effect: Sometimes}}]\n",
            minimal()
        );
        assert!(err(&bad).starts_with("sessions.tolerations[0].effect"));
    }

    #[test]
    fn cdp_from_playwright() {
        let m = minimal().replace(
            &format!(
                "cdp:\n  image: docker.io/chromedp/headless-shell:159.0.8154.59@sha256:{DIGEST}\n"
            ),
            "cdp:\n  fromPlaywright: \"1.65\"\n",
        );
        let c = load(&m).unwrap();
        assert_eq!(c.cdp.from_playwright.unwrap().to_string(), "1.65");
        let bad = m.replace("fromPlaywright: \"1.65\"", "fromPlaywright: \"1.64\"");
        assert_eq!(
            err(&bad),
            "cdp.fromPlaywright: 1.64 is not in playwright.versions"
        );
    }

    #[test]
    fn env_overrides() {
        let vars = |k: &str| -> Option<String> {
            match k {
                env::LISTEN => Some("127.0.0.1:18080".into()),
                env::METRICS_LISTEN => Some("127.0.0.1:19090".into()),
                env::PUBLIC_URL => Some("https://browsers.example.com".into()),
                env::LOG_FORMAT => Some("text".into()),
                env::SESSIONS_NAMESPACE => Some("browsers".into()),
                env::ACCESS_FILE => Some("/config/access.yaml".into()),
                env::STATIC_TOKENS_FILE => Some("/config/tokens".into()),
                env::DATABASE_URL => Some("postgres://db.example.com/faststeer".into()),
                env::FASTPROOF_TOKEN_FILE => Some("/config/fastproof".into()),
                env::SESSION_SEAL_KEY_FILE => Some("/etc/faststeer/seal/seal-key".into()),
                env::EGRESS_PROBE_CONTROL => Some(" 169.254.20.10:53, ,[fd00::a]:53".into()),
                env::PLATFORM_STORE => Some(String::new()),
                _ => None,
            }
        };
        let c = Config::from_yaml_with_env(&minimal(), vars).unwrap();
        assert_eq!(c.server.listen.to_string(), "127.0.0.1:18080");
        assert_eq!(c.server.metrics_listen.to_string(), "127.0.0.1:19090");
        assert_eq!(
            c.server.public_url.as_ref().unwrap().as_str(),
            "https://browsers.example.com/"
        );
        assert_eq!(c.server.log_format, LogFormat::Text);
        assert_eq!(c.sessions.namespace, "browsers");
        assert_eq!(c.platform.access_file, PathBuf::from("/config/access.yaml"));
        assert_eq!(
            c.platform.static_tokens_file,
            PathBuf::from("/config/tokens")
        );
        assert_eq!(c.platform.store, StoreKind::Postgres);
        assert_eq!(
            c.fastproof.token_file,
            Some(PathBuf::from("/config/fastproof"))
        );
        assert_eq!(
            c.sessions.seal_key_file,
            Some(PathBuf::from("/etc/faststeer/seal/seal-key"))
        );
        assert_eq!(
            c.egress.probe_control,
            vec!["169.254.20.10:53", "[fd00::a]:53"]
        );

        let bad = |k: &'static str, v: &'static str| move |q: &str| (q == k).then(|| v.to_string());
        assert_eq!(
            Config::from_yaml_with_env(&minimal(), bad(env::LISTEN, "8080"))
                .unwrap_err()
                .to_string(),
            "FASTSTEER_LISTEN: must be an address and port, such as 0.0.0.0:8080"
        );
        assert_eq!(
            Config::from_yaml_with_env(&minimal(), bad(env::LOG_FORMAT, "xml"))
                .unwrap_err()
                .to_string(),
            "FASTSTEER_LOG_FORMAT: must be json or text"
        );
        assert_eq!(
            Config::from_yaml_with_env(&minimal(), bad(env::PLATFORM_STORE, "redis"))
                .unwrap_err()
                .to_string(),
            "FASTSTEER_PLATFORM_STORE: must be kube, memory or postgres"
        );
        assert_eq!(
            Config::from_yaml_with_env(
                &minimal(),
                bad(env::EGRESS_PROBE_CONTROL, "169.254.20.10:53,dns")
            )
            .unwrap_err()
            .to_string(),
            "FASTSTEER_EGRESS_PROBE_CONTROL: entry 2 must be host:port, such as 169.254.20.10:53"
        );
        assert_eq!(
            Config::from_yaml_with_env(&minimal(), bad(env::SESSION_SEAL_KEY_FILE, "seal"))
                .unwrap_err()
                .to_string(),
            "FASTSTEER_SESSION_SEAL_KEY_FILE: must be an absolute path, such as /etc/faststeer/seal/seal-key"
        );
        let conflict = |k: &str| match k {
            env::PLATFORM_STORE => Some("memory".to_string()),
            env::DATABASE_URL => Some("postgres://db.example.com/x".to_string()),
            _ => None,
        };
        assert!(
            Config::from_yaml_with_env(&minimal(), conflict)
                .unwrap_err()
                .to_string()
                .starts_with("FASTSTEER_PLATFORM_STORE: must be postgres")
        );
    }

    #[test]
    fn replica_env() {
        let all = |k: &str| match k {
            env::POD_NAME => Some("faststeer-0".to_string()),
            env::POD_UID => Some("6f1c1f3e-8a5b-4b6c-9d2e-0a1b2c3d4e5f".to_string()),
            env::POD_NAMESPACE => Some("faststeer".to_string()),
            _ => None,
        };
        let r = ReplicaEnv::from_lookup(all).unwrap();
        assert_eq!(r.replica.pod_name, "faststeer-0");
        assert_eq!(r.namespace, "faststeer");
        let e =
            ReplicaEnv::from_lookup(|k| if k == env::POD_UID { None } else { all(k) }).unwrap_err();
        assert_eq!(
            e.to_string(),
            "POD_UID: required by serve; set it from the downward API (metadata.uid)"
        );
    }

    #[test]
    fn load_reads_the_file_and_limits_its_size() {
        let dir = std::env::temp_dir().join(format!("faststeer-core-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        std::fs::write(&path, minimal()).unwrap();
        let p = path.to_string_lossy().to_string();
        let c = Config::load(|k| (k == env::CONFIG).then(|| p.clone())).unwrap();
        assert_eq!(c.teams.len(), 1);
        std::fs::write(&path, " ".repeat(MAX_FILE_BYTES as usize + 1)).unwrap();
        let e = Config::load(|k| (k == env::CONFIG).then(|| p.clone())).unwrap_err();
        assert!(
            e.to_string()
                .ends_with("the file is larger than the limit of 1048576 bytes"),
            "{e}"
        );
        let missing = dir.join("missing.yaml").to_string_lossy().to_string();
        let e = Config::load(|k| (k == env::CONFIG).then(|| missing.clone())).unwrap_err();
        assert!(
            e.to_string().contains("cannot open the configuration file"),
            "{e}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(Config::from_yaml(&" ".repeat(MAX_FILE_BYTES as usize + 1)).is_err());
    }

    #[test]
    fn yaml_bombs_are_refused() {
        let bomb = "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]\nd: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]\ne: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]\nf: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e]\ng: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f]\nh: &h [*g, *g, *g, *g, *g, *g, *g, *g, *g]\n";
        assert!(Config::from_yaml(bomb).is_err());
        let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert!(Config::from_yaml(&deep).is_err());
    }
}
