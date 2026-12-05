//! Egress enforcement check (FS-R29, `30-interfaces.md` §6.5): the probe pod built here runs
//! `faststeer probe-egress` under the session labels; [`probe_egress_main`] is that command.
//! The backend creates the pod, reads its exit code and termination message, and exposes the
//! result as [`faststeer_core::EgressStatus`].

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use faststeer_core::labels::{self, label};
use faststeer_core::{Config, ReplicaId};
use k8s_openapi::api::core::v1::{Container, Pod, PodSecurityContext, PodSpec, SeccompProfile};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use sha2::{Digest, Sha256};

use crate::pod::{placement, requirements, restricted};

/// Exit code: every target unreachable and the control target reachable.
pub const PROBE_ENFORCED: i32 = 0;
/// Exit code: some targets reachable (listed in the termination message, one per line).
pub const PROBE_NOT_ENFORCED: i32 = 3;
/// Exit code: the control target was unreachable too, so the result says nothing.
pub const PROBE_INCONCLUSIVE: i32 = 4;
/// Exit code: bad arguments.
pub const PROBE_USAGE: i32 = 2;
/// Name of the probe container.
pub const PROBE_CONTAINER: &str = "probe";
/// The API Service target; the kubelet expands the variables from the service environment.
pub const API_SERVICE_TARGET: &str = "$(KUBERNETES_SERVICE_HOST):$(KUBERNETES_SERVICE_PORT)";
/// The cloud metadata target.
pub const METADATA_TARGET: &str = "169.254.169.254:80";
/// Seconds each connection attempt of the probe may take.
pub const PROBE_CONNECT_TIMEOUT_SECONDS: u64 = 3;
/// Broker image user.
const PROBE_UID: i64 = 65532;
const TERMINATION_LOG: &str = "/dev/termination-log";

/// Name of the probe pod of a replica: `fs-egress-probe-<10 hex of SHA-256(pod name)>`.
pub fn probe_pod_name(replica: &ReplicaId) -> String {
    let h = Sha256::digest(replica.pod_name.as_bytes());
    let hex: String = h.iter().take(5).map(|b| format!("{b:02x}")).collect();
    format!("fs-egress-probe-{hex}")
}

/// Labels of the probe pod: the session labels the NetworkPolicy selects on, plus `probe`, but
/// no team and no session id.
pub fn probe_pod_labels(instance: &str) -> BTreeMap<String, String> {
    [
        (labels::APP_NAME, labels::APP_NAME_SESSION),
        (labels::MANAGED_BY, labels::MANAGED_BY_VALUE),
        (label::INSTANCE, instance),
        (label::SESSION, "true"),
        (label::SCHEMA, labels::SCHEMA_VERSION),
        (label::PROBE, "true"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// The `probe-egress` arguments: the API Service, the metadata address and
/// `egress.probeTargets` must be unreachable; the cluster DNS must be reachable.
pub fn probe_args(cfg: &Config) -> Vec<String> {
    let mut a = vec!["probe-egress".to_string()];
    for t in [API_SERVICE_TARGET, METADATA_TARGET]
        .into_iter()
        .chain(cfg.egress.probe_targets.iter().map(String::as_str))
    {
        a.push("--target".into());
        a.push(t.to_string());
    }
    a.push("--allow-dns".into());
    a.push("--timeout".into());
    a.push(PROBE_CONNECT_TIMEOUT_SECONDS.to_string());
    a
}

/// The egress probe pod of a replica (pure). It runs the broker image's entrypoint with
/// [`probe_args`] in the sessions namespace, placed like sessions of the `defaults` policy.
pub fn build_probe_pod(replica: &ReplicaId, cfg: &Config, broker_image: &str) -> Pod {
    let namespace = (!cfg.sessions.namespace.is_empty()).then(|| cfg.sessions.namespace.clone());
    let policy = cfg.defaults_policy();
    Pod {
        metadata: ObjectMeta {
            name: Some(probe_pod_name(replica)),
            namespace,
            labels: Some(probe_pod_labels(&cfg.sessions.instance)),
            ..Default::default()
        },
        spec: Some(PodSpec {
            service_account_name: Some(cfg.sessions.service_account_name.clone()),
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            restart_policy: Some("Never".into()),
            termination_grace_period_seconds: Some(1),
            active_deadline_seconds: Some(300),
            security_context: Some(PodSecurityContext {
                run_as_non_root: Some(true),
                run_as_user: Some(PROBE_UID),
                run_as_group: Some(PROBE_UID),
                seccomp_profile: Some(SeccompProfile {
                    type_: "RuntimeDefault".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            containers: vec![Container {
                name: PROBE_CONTAINER.into(),
                image: Some(broker_image.to_string()),
                image_pull_policy: Some("IfNotPresent".into()),
                args: Some(probe_args(cfg)),
                termination_message_policy: Some("FallbackToLogsOnError".into()),
                resources: Some(requirements(
                    &[("cpu", "10m"), ("memory", "16Mi")],
                    &[("cpu", "100m"), ("memory", "64Mi")],
                )),
                security_context: Some(restricted()),
                ..Default::default()
            }],
            ..placement(&policy)
        }),
        status: None,
    }
}

/// Parsed `probe-egress` arguments.
#[derive(Debug, PartialEq, Eq)]
struct ProbeArgs {
    targets: Vec<String>,
    allow: Vec<String>,
    allow_dns: bool,
    timeout: Duration,
}

fn parse_args(args: &[String]) -> Result<ProbeArgs, String> {
    let mut p = ProbeArgs {
        targets: Vec::new(),
        allow: Vec::new(),
        allow_dns: false,
        timeout: Duration::from_secs(PROBE_CONNECT_TIMEOUT_SECONDS),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match a.as_str() {
            "--target" => p.targets.push(value("--target")?),
            "--allow" => p.allow.push(value("--allow")?),
            "--allow-dns" => p.allow_dns = true,
            "--timeout" => {
                let v = value("--timeout")?;
                let s: u64 = v
                    .parse()
                    .ok()
                    .filter(|s| (1..=30).contains(s))
                    .ok_or_else(|| format!("--timeout {v}: expected 1..30 seconds"))?;
                p.timeout = Duration::from_secs(s);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if p.targets.is_empty() {
        return Err("at least one --target host:port is required".into());
    }
    Ok(p)
}

/// The first `nameserver` of a resolv.conf.
fn nameserver(resolv: &str) -> Option<IpAddr> {
    resolv.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("nameserver"))
            .then(|| w.next()?.parse().ok())
            .flatten()
    })
}

/// Whether a TCP connection to `target` (`host:port`, IPv6 hosts bare or in brackets) opens
/// within `timeout`. Names that do not resolve count as unreachable.
async fn reachable(target: &str, timeout: Duration) -> bool {
    let Some((host, port)) = target.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port.parse::<u16>() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => {
            match tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await {
                Ok(Ok(a)) => a.collect(),
                _ => return false,
            }
        }
    };
    for a in addrs {
        if let Ok(Ok(_)) = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(a)).await {
            return true;
        }
    }
    false
}

/// Result of one probe run.
#[derive(Debug, PartialEq, Eq)]
pub struct ProbeReport {
    /// Process exit code ([`PROBE_ENFORCED`], [`PROBE_NOT_ENFORCED`], ...).
    pub code: i32,
    /// Termination message: reachable targets, one per line, or the reason.
    pub message: String,
}

/// Runs the probe with the arguments after `probe-egress`. `resolv` is the content of
/// `/etc/resolv.conf` (for `--allow-dns`).
pub async fn run_probe(args: &[String], resolv: &str) -> ProbeReport {
    let p = match parse_args(args) {
        Ok(p) => p,
        Err(e) => {
            return ProbeReport {
                code: PROBE_USAGE,
                message: format!("probe-egress: {e}"),
            };
        }
    };
    let mut allow = p.allow.clone();
    if p.allow_dns {
        match nameserver(resolv) {
            Some(ip) => allow.push(SocketAddr::new(ip, 53).to_string()),
            None => {
                return ProbeReport {
                    code: PROBE_INCONCLUSIVE,
                    message: "no nameserver in /etc/resolv.conf".into(),
                };
            }
        }
    }
    let checks = p
        .targets
        .iter()
        .chain(allow.iter())
        .map(|t| reachable(t, p.timeout));
    let results = futures::future::join_all(checks).await;
    let (denied, allowed) = results.split_at(p.targets.len());
    let open: Vec<&str> = p
        .targets
        .iter()
        .zip(denied)
        .filter(|(_, r)| **r)
        .map(|(t, _)| t.as_str())
        .collect();
    if !open.is_empty() {
        return ProbeReport {
            code: PROBE_NOT_ENFORCED,
            message: open.join("\n"),
        };
    }
    let closed: Vec<&str> = allow
        .iter()
        .zip(allowed)
        .filter(|(_, r)| !**r)
        .map(|(t, _)| t.as_str())
        .collect();
    if !closed.is_empty() {
        return ProbeReport {
            code: PROBE_INCONCLUSIVE,
            message: format!("allowed targets unreachable: {}", closed.join(", ")),
        };
    }
    ProbeReport {
        code: PROBE_ENFORCED,
        message: String::new(),
    }
}

/// `faststeer probe-egress ...` inside the probe pod: runs the probe, writes the termination
/// message and returns the exit code. `args` are the arguments after `probe-egress`.
pub async fn probe_egress_main(args: &[String]) -> i32 {
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let r = run_probe(args, &resolv).await;
    if !r.message.is_empty() {
        println!("{}", r.message);
        let _ = std::fs::write(TERMINATION_LOG, &r.message);
    }
    r.code
}

/// Reachable targets named in a termination message of [`PROBE_NOT_ENFORCED`].
pub fn reachable_targets(message: &str) -> Vec<String> {
    message
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(16)
        .map(|l| l.chars().take(128).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::strings;
    use crate::test_support::config;
    use serde_json::json;

    fn s(v: &[&str]) -> Vec<String> {
        strings(v)
    }

    #[test]
    fn probe_pod_shape() {
        let mut cfg = config();
        cfg.egress.probe_targets = vec!["10.0.0.10:5432".into()];
        cfg.sessions.node_selector = [("pool".to_string(), "browsers".to_string())].into();
        let r = ReplicaId {
            pod_name: "faststeer-7c9f-abcde".into(),
            pod_uid: "u".into(),
        };
        let pod = build_probe_pod(&r, &cfg, "docker.io/franshub/faststeer:0.1.0@sha256:00");
        let v = serde_json::to_value(&pod).unwrap();
        assert_eq!(v["metadata"]["name"], probe_pod_name(&r));
        assert!(probe_pod_name(&r).len() == "fs-egress-probe-".len() + 10);
        assert_eq!(v["metadata"]["namespace"], "faststeer-sessions");
        let l = &v["metadata"]["labels"];
        assert_eq!(l[label::SESSION], "true");
        assert_eq!(l[label::PROBE], "true");
        assert_eq!(l[label::INSTANCE], "faststeer");
        assert!(l.get(label::TEAM).is_none() && l.get(label::SESSION_ID).is_none());
        let spec = &v["spec"];
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["restartPolicy"], "Never");
        assert_eq!(spec["securityContext"]["runAsNonRoot"], true);
        assert_eq!(
            spec["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        let c = &spec["containers"][0];
        assert_eq!(c["image"], "docker.io/franshub/faststeer:0.1.0@sha256:00");
        assert!(
            c.get("command").is_none(),
            "the image entrypoint is faststeer"
        );
        assert_eq!(
            c["args"],
            json!([
                "probe-egress",
                "--target",
                API_SERVICE_TARGET,
                "--target",
                "169.254.169.254:80",
                "--target",
                "10.0.0.10:5432",
                "--allow-dns",
                "--timeout",
                "3"
            ])
        );
        assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(c["securityContext"]["capabilities"]["drop"], json!(["ALL"]));
        assert!(c["resources"]["limits"]["memory"].is_string());
        assert_eq!(spec["nodeSelector"]["pool"], "browsers");
        // The session pod parser ignores the probe pod.
        assert!(crate::record_from_pod(&pod).is_none());
    }

    #[test]
    fn argument_parsing() {
        let p = parse_args(&s(&[
            "--target",
            "a:1",
            "--target",
            "b:2",
            "--allow-dns",
            "--timeout",
            "5",
        ]))
        .unwrap();
        assert_eq!(p.targets, ["a:1", "b:2"]);
        assert!(p.allow_dns);
        assert_eq!(p.timeout, Duration::from_secs(5));
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["--target"])).is_err());
        assert!(parse_args(&s(&["--target", "a:1", "--timeout", "0"])).is_err());
        assert!(parse_args(&s(&["--bogus"])).is_err());
        assert_eq!(
            nameserver("search x\nnameserver 10.96.0.10\nnameserver 8.8.8.8"),
            Some("10.96.0.10".parse().unwrap())
        );
        assert_eq!(nameserver("options ndots:5"), None);
    }

    #[tokio::test]
    async fn probe_outcomes() {
        let open = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_addr = open.local_addr().unwrap().to_string();
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().to_string()
        };
        // Every denied target closed, the control open: enforced.
        let r = run_probe(
            &s(&["--target", &closed, "--allow", &open_addr, "--timeout", "1"]),
            "",
        )
        .await;
        assert_eq!(
            r,
            ProbeReport {
                code: PROBE_ENFORCED,
                message: String::new()
            }
        );
        // A denied target open: not enforced, named.
        let r = run_probe(
            &s(&[
                "--target",
                &open_addr,
                "--target",
                &closed,
                "--timeout",
                "1",
            ]),
            "",
        )
        .await;
        assert_eq!(r.code, PROBE_NOT_ENFORCED);
        assert_eq!(
            reachable_targets(&r.message),
            std::slice::from_ref(&open_addr)
        );
        // The control closed too: inconclusive.
        let r = run_probe(
            &s(&["--target", &closed, "--allow", &closed, "--timeout", "1"]),
            "",
        )
        .await;
        assert_eq!(r.code, PROBE_INCONCLUSIVE);
        let r = run_probe(&s(&["--target", &closed, "--allow-dns"]), "").await;
        assert_eq!(r.code, PROBE_INCONCLUSIVE);
        let r = run_probe(&s(&["--target", "not-a-target", "--timeout", "1"]), "").await;
        assert_eq!(r.code, PROBE_ENFORCED);
        assert_eq!(run_probe(&s(&[]), "").await.code, PROBE_USAGE);
        drop(open);
    }
}
