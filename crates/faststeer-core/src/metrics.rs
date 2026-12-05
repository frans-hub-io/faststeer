//! Prometheus metric names and label keys (`30-interfaces.md` §7). Labels are bounded: never a
//! user, session id, ref or URL.

/// Metric type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricKind {
    /// Counter.
    Counter,
    /// Gauge.
    Gauge,
    /// Histogram.
    Histogram,
}

/// One metric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetricDef {
    /// Name.
    pub name: &'static str,
    /// Type.
    pub kind: MetricKind,
    /// Label keys.
    pub labels: &'static [&'static str],
    /// Help text.
    pub help: &'static str,
}

/// Label keys.
pub mod label {
    /// Team name (from configuration).
    pub const TEAM: &str = "team";
    /// Session kind.
    pub const KIND: &str = "kind";
    /// Browser.
    pub const BROWSER: &str = "browser";
    /// Playwright minor or Chrome major.
    pub const VERSION: &str = "version";
    /// `starting` or `ready`.
    pub const STATE: &str = "state";
    /// End reason, refusal reason or reaper reason.
    pub const REASON: &str = "reason";
    /// Outcome.
    pub const RESULT: &str = "result";
    /// `to_browser` or `to_client`.
    pub const DIRECTION: &str = "direction";
    /// CDP method of the filter table.
    pub const METHOD: &str = "method";
    /// `true` or `false`.
    pub const WARM: &str = "warm";
    /// `cdp` or `api`.
    pub const ROUTE: &str = "route";
    /// Kubernetes verb.
    pub const VERB: &str = "verb";
    /// Kubernetes resource.
    pub const RESOURCE: &str = "resource";
    /// Image map key.
    pub const IMAGE: &str = "image";
}

/// Values of the `kind` label of proxy metrics.
pub mod proxy_kind {
    /// Playwright pass-through.
    pub const PLAYWRIGHT: &str = "playwright";
    /// CDP browser socket.
    pub const CDP_BROWSER: &str = "cdp_browser";
    /// CDP page socket.
    pub const CDP_PAGE: &str = "cdp_page";
    /// Live view.
    pub const LIVE_VIEW: &str = "live_view";
}

/// Values of the `direction` label.
pub mod direction {
    /// Client to browser.
    pub const TO_BROWSER: &str = "to_browser";
    /// Browser to client.
    pub const TO_CLIENT: &str = "to_client";
}

/// Values of the `result` label of `faststeer_queue_wait_seconds`.
pub mod queue_result {
    /// Got a slot.
    pub const ADMITTED: &str = "admitted";
    /// Waited `maxWait`.
    pub const TIMEOUT: &str = "timeout";
    /// Client left.
    pub const CANCELLED: &str = "cancelled";
}

macro_rules! metrics {
    ($( $(#[$m:meta])* $const:ident = $name:literal, $kind:ident, [$($l:expr),*], $help:literal; )+) => {
        $( $(#[$m])* pub const $const: &str = $name; )+
        /// Every metric.
        pub const ALL: &[MetricDef] = &[
            $( MetricDef { name: $name, kind: MetricKind::$kind, labels: &[$($l),*], help: $help } ),+
        ];
    };
}

use label::*;

metrics! {
    /// Sessions with a pod.
    SESSIONS_ACTIVE = "faststeer_sessions_active", Gauge, [TEAM, KIND, BROWSER, VERSION, STATE], "Sessions that have a pod, by state";
    /// Sessions that became Ready.
    SESSIONS_STARTED_TOTAL = "faststeer_sessions_started_total", Counter, [TEAM, KIND, BROWSER, VERSION], "Sessions that became ready";
    /// Sessions that ended.
    SESSIONS_ENDED_TOTAL = "faststeer_sessions_ended_total", Counter, [TEAM, KIND, REASON], "Sessions that ended, by reason";
    /// Create to Ready.
    SESSION_START_SECONDS = "faststeer_session_start_seconds", Histogram, [KIND, VERSION, WARM], "Time from create to ready";
    /// Session lifetime (long-duration buckets).
    SESSION_DURATION_SECONDS = "faststeer_session_duration_seconds", Histogram, [TEAM, KIND], "Session lifetime";
    /// Waiting requests on this replica.
    QUEUE_LENGTH = "faststeer_queue_length", Gauge, [TEAM], "Requests waiting for a slot on this replica";
    /// Time in the queue.
    QUEUE_WAIT_SECONDS = "faststeer_queue_wait_seconds", Histogram, [TEAM, RESULT], "Time requests waited for a slot";
    /// Refused new sessions.
    ADMISSION_REFUSED_TOTAL = "faststeer_admission_refused_total", Counter, [TEAM, REASON], "Session requests refused before a pod was created";
    /// Playwright connects.
    PLAYWRIGHT_REQUESTS_TOTAL = "faststeer_playwright_requests_total", Counter, [VERSION, RESULT], "Playwright connect requests by client version";
    /// Open proxied connections.
    PROXY_CONNECTIONS_ACTIVE = "faststeer_proxy_connections_active", Gauge, [KIND], "Open proxied connections";
    /// Proxied bytes.
    PROXY_BYTES_TOTAL = "faststeer_proxy_bytes_total", Counter, [KIND, DIRECTION], "Bytes proxied between clients and browsers";
    /// Blocked CDP commands.
    CDP_BLOCKED_TOTAL = "faststeer_cdp_blocked_total", Counter, [METHOD], "CDP commands blocked by policy";
    /// Session-token failures.
    SESSION_TOKEN_FAILURES_TOTAL = "faststeer_session_token_failures_total", Counter, [ROUTE], "Failed session token checks";
    /// Live-view viewers.
    LIVE_VIEW_VIEWERS = "faststeer_live_view_viewers", Gauge, [], "Open live views on this replica";
    /// Kubernetes API calls.
    KUBE_REQUESTS_TOTAL = "faststeer_kube_requests_total", Counter, [VERB, RESOURCE, RESULT], "Kubernetes API requests";
    /// Reaper deletions.
    REAPER_ACTIONS_TOTAL = "faststeer_reaper_actions_total", Counter, [REASON], "Sessions and leases cleaned up by the reaper";
    /// Held slot Leases.
    SLOTS_IN_USE = "faststeer_slots_in_use", Gauge, [TEAM], "Slot leases held per team";
    /// Team limit.
    TEAM_LIMIT = "faststeer_team_limit", Gauge, [TEAM], "Configured session limit per team";
    /// Egress probe result.
    EGRESS_ENFORCED = "faststeer_egress_enforced", Gauge, [], "Egress probe result: 1 enforced, 0 not enforced, -1 unknown";
    /// Pre-pull readiness.
    PREPULL_NODES_READY = "faststeer_prepull_nodes_ready", Gauge, [IMAGE], "Nodes where the image is pre-pulled";
    /// Warm pods.
    WARM_PODS = "faststeer_warm_pods", Gauge, [IMAGE, STATE], "Warm pods by state";
    /// FastProof signals.
    FASTPROOF_SIGNALS_TOTAL = "faststeer_fastproof_signals_total", Counter, [RESULT], "Signals pushed to FastProof";
    /// Build info.
    BUILD_INFO = "faststeer_build_info", Gauge, [VERSION], "Always 1; the version label carries the FastSteer version";
}

/// Metrics that use the platform's long-duration buckets (`franshub_observe::LONG_DURATION_BUCKETS`)
/// instead of the latency buckets.
pub const LONG_DURATION_HISTOGRAMS: &[&str] = &[SESSION_DURATION_SECONDS];

/// Label keys that must never be used: they are unbounded or personal.
pub const FORBIDDEN_LABELS: &[&str] = &[
    "user",
    "owner",
    "session",
    "session_id",
    "ref",
    "url",
    "token",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry() {
        assert_eq!(ALL.len(), 23);
        let mut names: Vec<_> = ALL.iter().map(|m| m.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL.len());
        for m in ALL {
            assert!(m.name.starts_with("faststeer_"));
            assert!(m.name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            match m.kind {
                MetricKind::Counter => assert!(m.name.ends_with("_total"), "{}", m.name),
                MetricKind::Histogram => assert!(m.name.ends_with("_seconds"), "{}", m.name),
                MetricKind::Gauge => assert!(!m.name.ends_with("_total"), "{}", m.name),
            }
            for l in m.labels {
                assert!(!FORBIDDEN_LABELS.contains(l), "{} uses {l}", m.name);
            }
            assert!(!m.help.is_empty());
        }
        assert_eq!(SESSIONS_ENDED_TOTAL, "faststeer_sessions_ended_total");
    }
}
