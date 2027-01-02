//! Limits on every input (`20-requirements.md` §9): default, smallest allowed and ceiling, with
//! the unit used in error messages. Exceeding a limit answers an error that names the limit and
//! its unit ([`Limit::check`]).

use std::fmt;

/// Unit of a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Bytes.
    Bytes,
    /// A count of items.
    Items,
    /// Seconds.
    Seconds,
    /// Days.
    Days,
    /// Milliseconds.
    Milliseconds,
    /// Per second.
    PerSecond,
    /// Per minute.
    PerMinute,
    /// Levels of nesting.
    Levels,
    /// Pixels.
    Pixels,
    /// Frames per second.
    FramesPerSecond,
}

impl Unit {
    /// Plural unit name for messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Unit::Bytes => "bytes",
            Unit::Items => "items",
            Unit::Seconds => "seconds",
            Unit::Days => "days",
            Unit::Milliseconds => "milliseconds",
            Unit::PerSecond => "per second",
            Unit::PerMinute => "per minute",
            Unit::Levels => "levels",
            Unit::Pixels => "pixels",
            Unit::FramesPerSecond => "frames per second",
        }
    }
}

/// One limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    /// What is limited, as it appears in messages (`launch options`).
    pub name: &'static str,
    /// Default value.
    pub default: u64,
    /// Smallest configurable value.
    pub min: u64,
    /// Largest configurable value; equals `default` for fixed limits.
    pub ceiling: u64,
    /// Unit.
    pub unit: Unit,
}

/// A value over its limit.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{name} is {actual} {unit}; the limit is {limit} {unit}")]
pub struct LimitExceeded {
    /// The limit's name.
    pub name: &'static str,
    /// The value seen (may be a lower bound when reading stopped early).
    pub actual: u64,
    /// The limit applied.
    pub limit: u64,
    /// Unit name.
    pub unit: &'static str,
}

impl Limit {
    /// Clamps a configured value into `min..=ceiling`.
    pub fn clamp(&self, configured: u64) -> u64 {
        configured.clamp(self.min, self.ceiling)
    }

    /// Checks `actual` against `limit` (usually the configured value or [`Limit::default`]).
    pub fn check_against(&self, actual: u64, limit: u64) -> Result<(), LimitExceeded> {
        if actual > limit {
            Err(LimitExceeded {
                name: self.name,
                actual,
                limit,
                unit: self.unit.as_str(),
            })
        } else {
            Ok(())
        }
    }

    /// Checks `actual` against the default.
    pub fn check(&self, actual: u64) -> Result<(), LimitExceeded> {
        self.check_against(actual, self.default)
    }
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} {}", self.name, self.default, self.unit.as_str())
    }
}

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

const fn limit(name: &'static str, default: u64, min: u64, ceiling: u64, unit: Unit) -> Limit {
    Limit {
        name,
        default,
        min,
        ceiling,
        unit,
    }
}

/// Request headers, total size.
pub const HEADERS_BYTES: Limit = limit("request headers", 16 * KIB, 4 * KIB, 64 * KIB, Unit::Bytes);
/// Request headers, count.
pub const HEADERS_COUNT: Limit = limit("request header count", 100, 10, 100, Unit::Items);
/// Bytes of `User-Agent` that are parsed (fixed).
pub const USER_AGENT_PARSED: Limit = limit("parsed User-Agent", 256, 256, 256, Unit::Bytes);
/// `POST /api/v1/sessions` body.
pub const CREATE_BODY: Limit = limit("session request body", 16 * KIB, KIB, 64 * KIB, Unit::Bytes);
/// `/mcp` body.
pub const MCP_BODY: Limit = limit("MCP request body", 256 * KIB, KIB, MIB, Unit::Bytes);
/// JSON nesting depth of any body or header JSON.
pub const JSON_DEPTH: Limit = limit("JSON nesting depth", 16, 4, 32, Unit::Levels);
/// Playwright launch options (header or query).
pub const LAUNCH_OPTIONS: Limit = limit("launch options", 4 * KIB, KIB, 16 * KIB, Unit::Bytes);
/// Playwright launch option `timeout` (fixed).
pub const LAUNCH_TIMEOUT: Limit = limit(
    "launch option timeout",
    60_000,
    0,
    60_000,
    Unit::Milliseconds,
);
/// Playwright launch option `slowMo` (fixed).
pub const LAUNCH_SLOW_MO: Limit =
    limit("launch option slowMo", 2_000, 0, 2_000, Unit::Milliseconds);
/// Client ref length (fixed).
pub const REF_LENGTH: Limit = limit("ref", 64, 1, 64, Unit::Bytes);
/// User labels per session.
pub const USER_LABELS: Limit = limit("labels", 8, 0, 16, Unit::Items);
/// User label value length (fixed).
pub const USER_LABEL_VALUE: Limit = limit("label value", 63, 1, 63, Unit::Bytes);
/// Team name length (fixed).
pub const TEAM_NAME: Limit = limit("team name", 30, 1, 30, Unit::Bytes);
/// `/json/new?url` (fixed).
pub const JSON_NEW_URL: Limit = limit("URL of /json/new", 8 * KIB, 8 * KIB, 8 * KIB, Unit::Bytes);
/// CDP client-to-browser message.
pub const CDP_CLIENT_MESSAGE: Limit =
    limit("CDP client message", 16 * MIB, KIB, 64 * MIB, Unit::Bytes);
/// CDP browser-to-client message.
pub const CDP_BROWSER_MESSAGE: Limit =
    limit("CDP browser message", 64 * MIB, KIB, 256 * MIB, Unit::Bytes);
/// Memory of a replica for messages it holds whole.
pub const MESSAGE_MEMORY: Limit = limit(
    "message memory",
    192 * MIB,
    32 * MIB,
    16 * 1024 * MIB,
    Unit::Bytes,
);
/// Body of a `/json/list` answer of a browser (fixed).
pub const JSON_LIST_BODY: Limit = limit("/json/list answer", MIB, MIB, MIB, Unit::Bytes);
/// Entries of a `/json/list` answer (fixed).
pub const JSON_LIST_ENTRIES: Limit = limit("/json/list entries", 1024, 1024, 1024, Unit::Items);
/// Params of a CDP command that the broker rewrites (fixed).
pub const CDP_REWRITTEN_PARAMS: Limit = limit(
    "rewritten CDP params",
    64 * KIB,
    64 * KIB,
    64 * KIB,
    Unit::Bytes,
);
/// CDP messages per second per connection (delayed, never dropped).
pub const CDP_MESSAGE_RATE: Limit = limit("CDP messages", 2_000, 1, 20_000, Unit::PerSecond);
/// Control connections per CDP session.
pub const CDP_CONTROL_CONNECTIONS: Limit = limit("control connections", 4, 1, 16, Unit::Items);
/// Live-view viewers per session.
pub const VIEWERS_PER_SESSION: Limit = limit("viewers per session", 5, 1, 20, Unit::Items);
/// Live-view viewers per user.
pub const VIEWERS_PER_USER: Limit = limit("viewers per user", 10, 1, 50, Unit::Items);
/// Live-view frame rate.
pub const LIVE_VIEW_FPS: Limit = limit("live view frame rate", 5, 1, 15, Unit::FramesPerSecond);
/// Live-view frame width.
pub const LIVE_VIEW_WIDTH: Limit = limit("live view width", 1280, 64, 1920, Unit::Pixels);
/// Live-view frame height.
pub const LIVE_VIEW_HEIGHT: Limit = limit("live view height", 800, 64, 1080, Unit::Pixels);
/// Frames buffered per viewer (older ones are dropped).
pub const LIVE_VIEW_BUFFER: Limit = limit("buffered frames", 2, 2, 2, Unit::Items);
/// Live-view socket client message (fixed).
pub const LIVE_VIEW_CLIENT_MESSAGE: Limit = limit("live view message", KIB, KIB, KIB, Unit::Bytes);
/// Queue length per team.
pub const QUEUE_LENGTH: Limit = limit("queue length", 100, 0, 1000, Unit::Items);
/// Queue wait per team.
pub const QUEUE_WAIT: Limit = limit("queue wait", 120, 0, 600, Unit::Seconds);
/// Session creates per principal per replica.
pub const CREATES_PER_SECOND: Limit = limit("session creates", 10, 1, 10_000, Unit::PerSecond);
/// Burst of session creates.
pub const CREATES_BURST: Limit = limit("session create burst", 20, 1, 10_000, Unit::Items);
/// Session-token failures per client address.
pub const TOKEN_FAILURES: Limit = limit("session token failures", 20, 1, 10_000, Unit::PerMinute);
/// Active managed tokens per creator, with the tokens that those created.
pub const TOKENS_PER_CREATOR: Limit = limit("API tokens per creator", 100, 1, 1_000, Unit::Items);
/// Active managed tokens in the installation.
pub const TOKENS_TOTAL: Limit = limit("API tokens", 5_000, 1, 10_000, Unit::Items);
/// Longest lifetime of a managed token.
pub const TOKEN_MAX_DAYS: Limit = limit("API token lifetime", 365, 1, 3_650, Unit::Days);
/// Idle TTL.
pub const IDLE_TTL: Limit = limit("idle TTL", 300, 1, 3600, Unit::Seconds);
/// Max TTL.
pub const MAX_TTL: Limit = limit("max TTL", 3600, 1, 86_400, Unit::Seconds);
/// Startup timeout.
pub const STARTUP_TIMEOUT: Limit = limit("startup timeout", 60, 1, 600, Unit::Seconds);
/// List page size.
pub const LIST_PAGE: Limit = limit("page size", 50, 1, 200, Unit::Items);
/// Upstream error body passed to a Playwright client (truncated, fixed).
pub const UPSTREAM_ERROR_BODY: Limit = limit(
    "upstream error body",
    16 * KIB,
    16 * KIB,
    16 * KIB,
    Unit::Bytes,
);
/// Configuration, access and static tokens files (fixed).
pub const CONFIG_FILE: Limit = limit("configuration file", MIB, MIB, MIB, Unit::Bytes);
/// Teams (fixed).
pub const TEAMS: Limit = limit("teams", 500, 0, 500, Unit::Items);
/// Allow-list entries per team (fixed).
pub const ALLOW_LIST_ENTRIES: Limit = limit("allow-list entries", 64, 0, 64, Unit::Items);
/// Playwright minors in the image map (fixed).
pub const PLAYWRIGHT_MINORS: Limit = limit("Playwright versions", 12, 0, 12, Unit::Items);
/// Sessions per team (`maxSessions`, `maxSessionsPerUser`).
pub const TEAM_SESSIONS: Limit = limit("sessions per team", 10, 1, 10_000, Unit::Items);
/// Total size of a session pod's annotations (fixed).
pub const ANNOTATIONS_BYTES: Limit = limit("annotations", 8 * KIB, 8 * KIB, 8 * KIB, Unit::Bytes);
/// FastProof signal `detail` (fixed).
pub const FASTPROOF_DETAIL: Limit = limit(
    "FastProof signal detail",
    4 * KIB,
    4 * KIB,
    4 * KIB,
    Unit::Bytes,
);
/// FastProof signal retries (fixed, spread over 60 s).
pub const FASTPROOF_RETRIES: Limit = limit("FastProof signal retries", 3, 3, 3, Unit::Items);

/// Every limit, for documentation and tests.
pub const ALL: &[Limit] = &[
    HEADERS_BYTES,
    HEADERS_COUNT,
    USER_AGENT_PARSED,
    CREATE_BODY,
    MCP_BODY,
    JSON_DEPTH,
    LAUNCH_OPTIONS,
    LAUNCH_TIMEOUT,
    LAUNCH_SLOW_MO,
    REF_LENGTH,
    USER_LABELS,
    USER_LABEL_VALUE,
    TEAM_NAME,
    JSON_NEW_URL,
    CDP_CLIENT_MESSAGE,
    CDP_BROWSER_MESSAGE,
    MESSAGE_MEMORY,
    JSON_LIST_BODY,
    JSON_LIST_ENTRIES,
    CDP_REWRITTEN_PARAMS,
    CDP_MESSAGE_RATE,
    CDP_CONTROL_CONNECTIONS,
    VIEWERS_PER_SESSION,
    VIEWERS_PER_USER,
    LIVE_VIEW_FPS,
    LIVE_VIEW_WIDTH,
    LIVE_VIEW_HEIGHT,
    LIVE_VIEW_BUFFER,
    LIVE_VIEW_CLIENT_MESSAGE,
    QUEUE_LENGTH,
    QUEUE_WAIT,
    CREATES_PER_SECOND,
    CREATES_BURST,
    TOKEN_FAILURES,
    TOKENS_PER_CREATOR,
    TOKENS_TOTAL,
    TOKEN_MAX_DAYS,
    IDLE_TTL,
    MAX_TTL,
    STARTUP_TIMEOUT,
    LIST_PAGE,
    UPSTREAM_ERROR_BODY,
    CONFIG_FILE,
    TEAMS,
    ALLOW_LIST_ENTRIES,
    PLAYWRIGHT_MINORS,
    TEAM_SESSIONS,
    ANNOTATIONS_BYTES,
    FASTPROOF_DETAIL,
    FASTPROOF_RETRIES,
];

/// Depth of a JSON value: 0 for a scalar, 1 for a flat array or object. Iterative, so hostile
/// input cannot overflow the stack.
pub fn json_depth(v: &serde_json::Value) -> usize {
    use serde_json::Value;
    let mut max = 0;
    let mut stack = vec![(v, 0usize)];
    while let Some((v, d)) = stack.pop() {
        match v {
            Value::Array(a) => {
                max = max.max(d + 1);
                stack.extend(a.iter().map(|x| (x, d + 1)));
            }
            Value::Object(o) => {
                max = max.max(d + 1);
                stack.extend(o.values().map(|x| (x, d + 1)));
            }
            _ => {}
        }
    }
    max
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn table_is_consistent() {
        for l in ALL {
            assert!(l.min <= l.default, "{}", l.name);
            assert!(l.default <= l.ceiling, "{}", l.name);
            assert!(!l.name.is_empty());
        }
        let mut names: Vec<_> = ALL.iter().map(|l| l.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL.len());
    }

    #[test]
    fn documented_values() {
        assert_eq!(CREATE_BODY.default, 16 * 1024);
        assert_eq!(CREATE_BODY.ceiling, 64 * 1024);
        assert_eq!(MCP_BODY.ceiling, 1024 * 1024);
        assert_eq!(JSON_DEPTH.default, 16);
        assert_eq!(JSON_DEPTH.ceiling, 32);
        assert_eq!(LAUNCH_OPTIONS.default, 4096);
        assert_eq!(CDP_CLIENT_MESSAGE.default, 16 * 1024 * 1024);
        assert_eq!(CDP_BROWSER_MESSAGE.ceiling, 256 * 1024 * 1024);
        assert_eq!(CDP_CONTROL_CONNECTIONS.ceiling, 16);
        assert_eq!(VIEWERS_PER_USER.ceiling, 50);
        assert_eq!(QUEUE_WAIT.ceiling, 600);
        assert_eq!(IDLE_TTL.ceiling, 3600);
        assert_eq!(MAX_TTL.ceiling, 86_400);
        assert_eq!(STARTUP_TIMEOUT.ceiling, 600);
        assert_eq!(LIST_PAGE.default, 50);
        assert_eq!(LIST_PAGE.ceiling, 200);
        assert_eq!(TEAMS.ceiling, 500);
        assert_eq!(PLAYWRIGHT_MINORS.ceiling, 12);
    }

    #[test]
    fn messages_name_the_limit_and_unit() {
        assert_eq!(
            LAUNCH_OPTIONS.check(5000).unwrap_err().to_string(),
            "launch options is 5000 bytes; the limit is 4096 bytes"
        );
        assert!(LAUNCH_OPTIONS.check(4096).is_ok());
        assert_eq!(
            CREATE_BODY
                .check_against(70_000, 65_536)
                .unwrap_err()
                .to_string(),
            "session request body is 70000 bytes; the limit is 65536 bytes"
        );
        assert_eq!(QUEUE_WAIT.clamp(900), 600);
        assert_eq!(CDP_CONTROL_CONNECTIONS.clamp(0), 1);
        assert_eq!(LAUNCH_OPTIONS.to_string(), "launch options: 4096 bytes");
    }

    #[test]
    fn depth() {
        assert_eq!(json_depth(&json!(1)), 0);
        assert_eq!(json_depth(&json!({})), 1);
        assert_eq!(json_depth(&json!({"a": [1, {"b": []}]})), 4);
        let mut v = json!(0);
        for _ in 0..1000 {
            v = json!([v]);
        }
        assert_eq!(json_depth(&v), 1000);
    }
}
