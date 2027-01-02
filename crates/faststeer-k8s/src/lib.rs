//! Kubernetes backend of FastSteer: implements [`faststeer_core::SessionBackend`] on session pods
//! and slot Leases (`30-interfaces.md` §5, §6, §10).
//!
//! This build covers the Playwright and CDP session pods (with the live-view wiring of FS-R36),
//! the watch cache, slot claims, the warm pool (FS-R11: replenish and compare-and-swap claims),
//! readiness (CDP: `/json/version` through the pod address), ending, `attach`/`detach`, the
//! replica Lease, the reaper, the egress probe, the pre-pull status with its image gate and
//! [`KubeSecretStore`].

mod backend;
mod cache;
mod cdp;
pub mod egress;
mod pod;
pub mod prepull;
pub mod reaper;
mod record;
mod release;
pub mod seal;
mod store;
pub mod warm;

pub use backend::{
    KubeBackend, MAX_SLOT_ATTEMPTS, PREPULL_INTERVAL, PodHook, REPLICA_LABEL,
    REPLICA_LEASE_SECONDS, REPLICA_RENEW, StartOptions, WARM_CLAIM_SETTLE, WARM_INTERVAL,
    free_slots,
};
pub use cache::{parse_slot_lease_name, slot_lease_name};
pub use cdp::json_version_answers;
pub use egress::{build_probe_pod, probe_egress_main};
pub use faststeer_core::SessionBackend;
pub use pod::{
    ACTIVE_DEADLINE_SLACK_SECONDS, BROWSER_CONTAINER, BROWSERS_PATH_INIT_CONTAINER,
    BROWSERS_PATH_SCRIPT, CDP_PORT_NAME, CDP_VERSION_PATH, DEFAULT_BROKER_IMAGE,
    DEVTOOLS_FORWARD_ENV, DEVTOOLS_FORWARDER_ENV, DEVTOOLS_POD_UID_ENV, DEVTOOLS_PORT,
    DEVTOOLS_PUBKEY_ENV, FORBIDDEN_CDP_SWITCHES, FORWARDER_ARGS, FORWARDER_BINARY, FORWARDER_DIR,
    FORWARDER_INIT_CONTAINER, ForwarderSpec, KUBERNETES_SERVICE_ENV, LIVE_VIEW_BROWSERS_PATH,
    PLAYWRIGHT_IMAGE_BROWSERS, PLAYWRIGHT_PORT_NAME, PodBuildError, SERVER_INIT_CONTAINER,
    WARM_MAX_AGE_SECONDS, build_session_pod, build_session_pod_with, build_warm_pod,
    build_warm_pod_from, build_warm_pod_from_with, build_warm_pod_with, devtools_public_key_of,
    forbidden_cdp_switch, has_ephemeral_containers, live_view_enabled, process_devtools_signer,
    warm_deadline_seconds, warm_template,
};
pub use record::{pod_failure, record_from_pod, timeout_failure, try_record_from_pod};
pub use release::end_sessions_of;
pub use seal::SealKey;
pub use store::{
    DEFAULT_MAX_LOGINS, EXPIRES_AT, KubeSecretStore, MAX_RECORD_BYTES, NEGATIVE_CAPACITY,
    NEGATIVE_TTL,
};

#[cfg(test)]
pub(crate) mod test_support {
    use faststeer_core::config::TeamSettings;
    use faststeer_core::{Config, SessionSpec};

    use serde_json::{Value, json};

    /// Canonical form of a quantity as the API server writes it back for the cases the broker's
    /// values hit: `1000m` -> `1`, `0.5` -> `500m`, `1024Mi` -> `1Gi`.
    pub fn canonical_quantity(q: &str) -> String {
        if let Some(m) = q.strip_suffix('m')
            && let Ok(n) = m.parse::<u64>()
            && n % 1000 == 0
        {
            return (n / 1000).to_string();
        }
        if q.contains('.')
            && let Ok(f) = q.parse::<f64>()
        {
            return format!("{}m", (f * 1000.0).round() as u64);
        }
        for (small, big) in [("Ki", "Mi"), ("Mi", "Gi"), ("Gi", "Ti")] {
            if let Some(n) = q.strip_suffix(small).and_then(|n| n.parse::<u64>().ok())
                && n % 1024 == 0
                && n > 0
            {
                return canonical_quantity(&format!("{}{big}", n / 1024));
            }
        }
        q.to_string()
    }

    fn set_default(v: &mut Value, key: &str, d: Value) {
        if v.get(key).is_none_or(Value::is_null) {
            v[key] = d;
        }
    }

    fn quantities(v: &mut Value) {
        if let Some(m) = v.as_object_mut() {
            for q in m.values_mut() {
                if let Some(s) = q.as_str() {
                    *q = json!(canonical_quantity(s));
                }
            }
        }
    }

    /// Go's `omitempty`: string fields that are empty are not written back (an env var with
    /// value `""` comes back as `{"name": ...}`).
    fn drop_empty_strings(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.retain(|_, x| x.as_str() != Some(""));
                m.values_mut().for_each(drop_empty_strings);
            }
            Value::Array(a) => a.iter_mut().for_each(drop_empty_strings),
            _ => {}
        }
    }

    fn probe_defaults(p: &mut Value) {
        if !p.is_object() {
            return;
        }
        set_default(p, "timeoutSeconds", json!(1));
        set_default(p, "periodSeconds", json!(10));
        set_default(p, "successThreshold", json!(1));
        set_default(p, "failureThreshold", json!(3));
        if p["httpGet"].is_object() {
            set_default(&mut p["httpGet"], "scheme", json!("HTTP"));
        }
    }

    /// What a Kubernetes 1.36 API server (default feature gates and admission plugins) adds to
    /// a pod the broker creates: empty strings dropped (`omitempty`), scheduling and DNS
    /// defaults, the deprecated `serviceAccount`,
    /// the `DefaultTolerationSeconds` tolerations, per-container termination message, pull
    /// policy, probe and port defaults, `procMount: Default` (ProcMountType),
    /// `supplementalGroupsPolicy: Merge` (SupplementalGroupsPolicy), canonical quantities.
    pub fn api_server_defaults(pod: &mut Value) {
        drop_empty_strings(pod);
        let spec = &mut pod["spec"];
        set_default(spec, "restartPolicy", json!("Always"));
        set_default(spec, "terminationGracePeriodSeconds", json!(30));
        set_default(spec, "dnsPolicy", json!("ClusterFirst"));
        set_default(spec, "schedulerName", json!("default-scheduler"));
        set_default(spec, "enableServiceLinks", json!(true));
        set_default(spec, "priority", json!(0));
        set_default(spec, "preemptionPolicy", json!("PreemptLowerPriority"));
        set_default(spec, "securityContext", json!({}));
        set_default(
            &mut spec["securityContext"],
            "supplementalGroupsPolicy",
            json!("Merge"),
        );
        if let Some(sa) = spec["serviceAccountName"].as_str() {
            spec["serviceAccount"] = json!(sa);
        }
        set_default(spec, "tolerations", json!([]));
        for t in [
            "node.kubernetes.io/not-ready",
            "node.kubernetes.io/unreachable",
        ] {
            spec["tolerations"].as_array_mut().unwrap().push(json!({
                "key": t, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300
            }));
        }
        for list in ["initContainers", "containers"] {
            for c in spec[list].as_array_mut().into_iter().flatten() {
                let latest = c["image"].as_str().is_some_and(|i| {
                    !i.contains('@')
                        && (i.ends_with(":latest")
                            || !i.rsplit('/').next().unwrap_or(i).contains(':'))
                });
                set_default(
                    c,
                    "imagePullPolicy",
                    json!(if latest { "Always" } else { "IfNotPresent" }),
                );
                set_default(c, "terminationMessagePath", json!("/dev/termination-log"));
                set_default(c, "terminationMessagePolicy", json!("File"));
                for p in c["ports"].as_array_mut().into_iter().flatten() {
                    set_default(p, "protocol", json!("TCP"));
                }
                for probe in ["startupProbe", "readinessProbe", "livenessProbe"] {
                    probe_defaults(&mut c[probe]);
                }
                if c["securityContext"].is_object() {
                    set_default(&mut c["securityContext"], "procMount", json!("Default"));
                }
                quantities(&mut c["resources"]["requests"]);
                quantities(&mut c["resources"]["limits"]);
            }
        }
        for v in spec["volumes"].as_array_mut().into_iter().flatten() {
            if let Some(s) = v["emptyDir"]["sizeLimit"].as_str() {
                v["emptyDir"]["sizeLimit"] = json!(canonical_quantity(s));
            }
        }
    }

    #[test]
    fn quantities_are_canonical() {
        assert_eq!(canonical_quantity("1000m"), "1");
        assert_eq!(canonical_quantity("250m"), "250m");
        assert_eq!(canonical_quantity("0.5"), "500m");
        assert_eq!(canonical_quantity("1024Mi"), "1Gi");
        assert_eq!(canonical_quantity("512Mi"), "512Mi");
        assert_eq!(canonical_quantity("2"), "2");
    }

    /// Default configuration with one team `web` of two sessions.
    pub fn config() -> Config {
        Config {
            teams: vec![TeamSettings {
                name: Some("web".into()),
                max_sessions: Some(2),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    /// An implicit Chromium Playwright 1.65 session of `team` with the server init image and the
    /// live-view DevTools port, as the image map resolves it with `playwright.liveView` (the
    /// default).
    pub fn playwright_spec(team: &str) -> SessionSpec {
        let mut s = faststeer_core::testing::fixtures::playwright_spec(team, "alice@example.com");
        s.image.server_image = Some("docker.io/franshub/faststeer-playwright-server:1.65.1".into());
        s.image.cdp_port = Some(faststeer_core::model::CDP_PORT);
        s
    }
}
