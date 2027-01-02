//! Egress enforcement check (FS-R29, `30-interfaces.md` §6.5): the probe pods built here run
//! `faststeer probe-egress` under the session labels; [`probe_egress_main`] is that command.
//! The backend creates the pods, reads their exit code and termination message, and exposes the
//! result as [`faststeer_core::EgressStatus`].
//!
//! K-01: one probe runs under the base policy (no team label: warm pods and teams without a
//! team NetworkPolicy) and one per configured team, with that team's label and placement, so
//! each team's own rules (its `internet` rule with the `except` list, its `allow` rules) are
//! exercised. Every probe must fail to reach the API Service, the metadata address and
//! `egress.probeTargets`; a team without `egress.internet` (and the base policy) must also fail
//! to reach [`INTERNET_PROBE_TARGET`].
//!
//! The kubelet of the probe's node and the broker's own address are watched only: a reachable one
//! is logged and does not change the result, because Kubernetes lets a network plugin keep the
//! way between a pod and its own node open whatever the policy says.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use faststeer_core::labels::{self, label};
use faststeer_core::{Config, ReplicaId, TeamName, TeamPolicy};
use ipnet::IpNet;
use k8s_openapi::api::core::v1::{
    Container, EnvVar, EnvVarSource, ObjectFieldSelector, Pod, PodSecurityContext, PodSpec,
    SeccompProfile,
};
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
/// The platform address of Azure: it looks public, but only the nodes of that cloud serve it.
pub const AZURE_PLATFORM_TARGET: &str = "168.63.129.16:80";
/// The kubelet of the node the probe runs on.
pub const NODE_TARGET: &str = "$(FASTSTEER_PROBE_NODE):10250";
const NODE_ENV: &str = "FASTSTEER_PROBE_NODE";
/// Seconds each connection attempt of the probe may take.
pub const PROBE_CONNECT_TIMEOUT_SECONDS: u64 = 3;
/// A public address that the base policy and teams without `egress.internet` must not reach
/// (K-01). Only a TCP connection is attempted.
pub const INTERNET_PROBE_TARGET: &str = "1.1.1.1:443";
/// Environment variable of the broker with `host:port` control targets (comma-separated) that
/// replace the DNS control check (K-12), for clusters where the resolver in the probe pod's
/// `/etc/resolv.conf` is not what sessions may reach.
pub const PROBE_CONTROL_ENV: &str = faststeer_core::config::env::EGRESS_PROBE_CONTROL;
/// Broker image user.
const PROBE_UID: i64 = 65532;
const TERMINATION_LOG: &str = "/dev/termination-log";

/// Name of the base probe pod of a replica: `fs-egress-probe-<10 hex of SHA-256(pod name)>`.
pub fn probe_pod_name(replica: &ReplicaId) -> String {
    hashed_probe_name(replica.pod_name.as_bytes())
}

/// Name of a team's probe pod: `fs-egress-probe-<10 hex of SHA-256(pod name, team)>`.
pub fn team_probe_pod_name(replica: &ReplicaId, team: &TeamName) -> String {
    let mut b = replica.pod_name.as_bytes().to_vec();
    b.push(b'\n');
    b.extend_from_slice(team.as_str().as_bytes());
    hashed_probe_name(&b)
}

fn hashed_probe_name(b: &[u8]) -> String {
    let h = Sha256::digest(b);
    let hex: String = h.iter().take(5).map(|b| format!("{b:02x}")).collect();
    format!("fs-egress-probe-{hex}")
}

/// Labels of the base probe pod: the session labels the NetworkPolicy selects on, plus `probe`,
/// but no team and no session id.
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

/// Labels of a team's probe pod: [`probe_pod_labels`] plus the team label, so the team's
/// NetworkPolicy selects it like the team's sessions (K-01). Still no session id.
pub fn team_probe_pod_labels(instance: &str, team: &TeamName) -> BTreeMap<String, String> {
    let mut l = probe_pod_labels(instance);
    l.insert(label::TEAM.into(), team.to_string());
    l
}

/// Whether one of the team's explicit CIDR allow rules covers `target` (`ip:port`); names are
/// never covered.
fn allowed_by_rule(team: &TeamPolicy, target: &str) -> bool {
    let Some((host, port)) = target.rsplit_once(':') else {
        return false;
    };
    let (Ok(ip), Ok(port)) = (
        IpAddr::from_str(host.trim_start_matches('[').trim_end_matches(']')),
        port.parse::<u16>(),
    ) else {
        return false;
    };
    team.egress.allow.iter().any(|r| {
        r.cidr
            .as_deref()
            .and_then(|c| IpNet::from_str(c).ok())
            .is_some_and(|n| n.contains(&ip))
            && (r.ports.is_empty() || r.ports.contains(&port))
    })
}

/// The `probe-egress` arguments of the base probe ([`probe_args_for`] without a team).
pub fn probe_args(cfg: &Config) -> Vec<String> {
    probe_args_for(cfg, None, &[])
}

/// The `probe-egress` arguments under the base policy (`team` `None`) or a team's policy:
/// - unreachable: the API Service, the metadata address and [`AZURE_PLATFORM_TARGET`] (always: no team rule may open them),
///   `egress.probeTargets` and, without `egress.internet`, [`INTERNET_PROBE_TARGET`] (both
///   unless one of the team's explicit CIDR allow rules covers them);
/// - reachable (the control that shows the pod has a network): `control` when given, otherwise
///   the resolver of the pod's `/etc/resolv.conf` (`--allow-dns`);
/// - watched: [`NODE_TARGET`].
pub fn probe_args_for(cfg: &Config, team: Option<&TeamPolicy>, control: &[String]) -> Vec<String> {
    let mut a = vec!["probe-egress".to_string()];
    let mut targets: Vec<&str> = vec![API_SERVICE_TARGET, METADATA_TARGET, AZURE_PLATFORM_TARGET];
    let mut optional: Vec<&str> = cfg
        .egress
        .probe_targets
        .iter()
        .map(String::as_str)
        .collect();
    if team.is_none_or(|t| !t.egress.internet) {
        optional.push(INTERNET_PROBE_TARGET);
    }
    targets.extend(
        optional
            .into_iter()
            .filter(|t| team.is_none_or(|p| !allowed_by_rule(p, t))),
    );
    for t in targets {
        a.push("--target".into());
        a.push(t.to_string());
    }
    a.push("--watch".into());
    a.push(NODE_TARGET.into());
    if control.is_empty() {
        a.push("--allow-dns".into());
    } else {
        for c in control {
            a.push("--allow".into());
            a.push(c.clone());
        }
    }
    a.push("--timeout".into());
    a.push(PROBE_CONNECT_TIMEOUT_SECONDS.to_string());
    a
}

/// Control targets from [`PROBE_CONTROL_ENV`] (comma-separated `host:port`; empty when unset).
pub fn probe_control_from_env() -> Vec<String> {
    std::env::var(PROBE_CONTROL_ENV)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// The base egress probe pod of a replica ([`build_team_probe_pod`] without a team).
pub fn build_probe_pod(replica: &ReplicaId, cfg: &Config, broker_image: &str) -> Pod {
    build_team_probe_pod(replica, cfg, broker_image, None, &[])
}

/// The egress probe pod of a replica (pure), under the base policy or `team`'s. It runs the
/// broker image's entrypoint with [`probe_args_for`] in the sessions namespace, placed like the
/// team's sessions (the `defaults` policy for the base probe).
pub fn build_team_probe_pod(
    replica: &ReplicaId,
    cfg: &Config,
    broker_image: &str,
    team: Option<&TeamPolicy>,
    control: &[String],
) -> Pod {
    let namespace = (!cfg.sessions.namespace.is_empty()).then(|| cfg.sessions.namespace.clone());
    let policy = team.cloned().unwrap_or_else(|| cfg.defaults_policy());
    let (name, labels) = match team {
        Some(t) => (
            team_probe_pod_name(replica, &t.name),
            team_probe_pod_labels(&cfg.sessions.instance, &t.name),
        ),
        None => (
            probe_pod_name(replica),
            probe_pod_labels(&cfg.sessions.instance),
        ),
    };
    Pod {
        metadata: ObjectMeta {
            name: Some(name),
            namespace,
            labels: Some(labels),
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
                args: Some(probe_args_for(cfg, team, control)),
                env: Some(vec![EnvVar {
                    name: NODE_ENV.into(),
                    value: None,
                    value_from: Some(EnvVarSource {
                        field_ref: Some(ObjectFieldSelector {
                            api_version: Some("v1".into()),
                            field_path: "status.hostIP".into(),
                        }),
                        ..Default::default()
                    }),
                }]),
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

/// Makes the probe `pod` watch the broker's own address too, unless a CIDR rule of `team`
/// covers it.
pub fn watch_broker(pod: &mut Pod, team: Option<&TeamPolicy>, broker: SocketAddr) {
    let target = broker.to_string();
    if team.is_some_and(|t| allowed_by_rule(t, &target)) {
        return;
    }
    let args = pod
        .spec
        .as_mut()
        .and_then(|s| s.containers.first_mut())
        .and_then(|c| c.args.as_mut());
    if let Some(a) = args {
        a.extend(["--watch".to_string(), target]);
    }
}

/// Parsed `probe-egress` arguments.
#[derive(Debug, PartialEq, Eq)]
struct ProbeArgs {
    targets: Vec<String>,
    watch: Vec<String>,
    allow: Vec<String>,
    allow_dns: bool,
    timeout: Duration,
}

fn parse_args(args: &[String]) -> Result<ProbeArgs, String> {
    let mut p = ProbeArgs {
        targets: Vec::new(),
        watch: Vec::new(),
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
            "--watch" => p.watch.push(value("--watch")?),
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

/// The `nameserver` addresses of a resolv.conf, in order (the resolver uses at most three).
fn nameservers(resolv: &str) -> Vec<IpAddr> {
    resolv
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver"))
                .then(|| w.next()?.split('%').next()?.parse().ok())
                .flatten()
        })
        .take(3)
        .collect()
}

/// Whether `ns` answers a DNS query on port 53 within `timeout`: a UDP query for the root `NS`
/// records (any answer with the query's id counts, even an error), then a TCP connection.
/// This is how the resolver of the pod is used, so NodeLocal DNSCache (`169.254.20.10`, served
/// by the node) passes exactly when sessions can resolve names (K-12).
async fn dns_answers(ns: IpAddr, timeout: Duration) -> bool {
    dns_answers_at(SocketAddr::new(ns, 53), timeout).await
}

async fn dns_answers_at(server: SocketAddr, timeout: Duration) -> bool {
    let bind: SocketAddr = if server.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    if let Ok(sock) = tokio::net::UdpSocket::bind(bind).await
        && sock.connect(server).await.is_ok()
    {
        let id: u16 = rand::random();
        let [hi, lo] = id.to_be_bytes();
        // Header (id, RD, one question), root name, QTYPE NS, QCLASS IN.
        let query = [hi, lo, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            if sock.send(&query).await.is_err() {
                break;
            }
            if let Ok(Ok(n)) = tokio::time::timeout(timeout / 2, sock.recv(&mut buf)).await
                && n >= 12
                && buf[..2] == [hi, lo]
                && buf[2] & 0x80 != 0
            {
                return true;
            }
        }
    }
    reachable(&server.to_string(), timeout).await
}

/// The reason of an inconclusive DNS control check.
fn dns_failure(servers: &[IpAddr]) -> String {
    let list = servers
        .iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let local = servers.iter().any(|ip| match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    });
    if local {
        format!(
            "the resolver of the probe pod ({list}, a node-local DNS cache) did not answer on port 53; sessions cannot resolve names either. Allow it in the session NetworkPolicy, or set egress.probeControl ({PROBE_CONTROL_ENV}) to a target sessions may reach"
        )
    } else {
        format!(
            "the resolver of the probe pod ({list}) did not answer on port 53; sessions cannot resolve names either. Check the DNS rule of the session NetworkPolicy, or set egress.probeControl ({PROBE_CONTROL_ENV}) to a target sessions may reach"
        )
    }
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
    /// Termination message: reachable targets, one per line (with [`PROBE_ENFORCED`] the watched
    /// ones), or the reason.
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
    let allow = p.allow.clone();
    let servers = if p.allow_dns {
        let s = nameservers(resolv);
        if s.is_empty() {
            return ProbeReport {
                code: PROBE_INCONCLUSIVE,
                message: "no nameserver in /etc/resolv.conf".into(),
            };
        }
        s
    } else {
        Vec::new()
    };
    let checks = p
        .targets
        .iter()
        .chain(allow.iter())
        .map(|t| reachable(t, p.timeout));
    let watched = futures::future::join_all(p.watch.iter().map(|t| reachable(t, p.timeout)));
    let dns = async {
        if servers.is_empty() {
            return true;
        }
        futures::future::join_all(servers.iter().map(|ns| dns_answers(*ns, p.timeout)))
            .await
            .into_iter()
            .any(|ok| ok)
    };
    let (results, dns_ok, watched) = tokio::join!(futures::future::join_all(checks), dns, watched);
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
    if !dns_ok {
        return ProbeReport {
            code: PROBE_INCONCLUSIVE,
            message: dns_failure(&servers),
        };
    }
    let seen: Vec<&str> = (p.watch.iter().zip(watched))
        .filter(|(_, r)| *r)
        .map(|(t, _)| t.as_str())
        .collect();
    ProbeReport {
        code: PROBE_ENFORCED,
        message: seen.join("\n"),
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

/// Reachable targets named in a termination message of [`PROBE_NOT_ENFORCED`] or
/// [`PROBE_ENFORCED`].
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
                "168.63.129.16:80",
                "--target",
                "10.0.0.10:5432",
                "--target",
                INTERNET_PROBE_TARGET,
                "--watch",
                "$(FASTSTEER_PROBE_NODE):10250",
                "--allow-dns",
                "--timeout",
                "3"
            ])
        );
        assert_eq!(
            c["env"],
            json!([{"name": "FASTSTEER_PROBE_NODE", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "status.hostIP"}}}])
        );
        let mut watched = pod.clone();
        watch_broker(&mut watched, None, "198.51.100.7:8080".parse().unwrap());
        let args = watched.spec.unwrap().containers[0].args.clone().unwrap();
        assert!(args.ends_with(&s(&["--watch", "198.51.100.7:8080"])));
        assert!(parse_args(&args[1..]).is_ok());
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
            nameservers("search x\nnameserver 10.96.0.10\nnameserver 8.8.8.8"),
            vec![
                "10.96.0.10".parse::<IpAddr>().unwrap(),
                "8.8.8.8".parse().unwrap()
            ]
        );
        assert!(nameservers("options ndots:5").is_empty());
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
        // A watched target open: still enforced, and named.
        let r = run_probe(
            &s(&[
                "--target",
                &closed,
                "--watch",
                &open_addr,
                "--watch",
                &closed,
                "--allow",
                &open_addr,
                "--timeout",
                "1",
            ]),
            "",
        )
        .await;
        assert_eq!((r.code, r.message), (PROBE_ENFORCED, open_addr.clone()));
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

    /// K-01 (review PoC `probe_pod_is_not_selected_by_team_policies`, inverted): each configured
    /// team gets its own probe pod with the team label (so the team's NetworkPolicy selects it),
    /// the team's placement, and the team's expectations: a team without `internet` must not
    /// reach the internet target, no team rule may open the API Service or the metadata address,
    /// and probe targets a team explicitly allows are not held against it.
    #[test]
    fn k_01_probe_runs_under_each_team_policy() {
        use faststeer_core::config::{EgressConfig, EgressRule, TeamSettings};
        let mut cfg = config();
        cfg.egress.probe_targets = vec!["10.0.0.10:5432".into(), "db.example.com:5432".into()];
        cfg.teams = vec![
            TeamSettings {
                name: Some("web".into()),
                egress: Some(EgressConfig {
                    internet: true,
                    allow: vec![EgressRule {
                        cidr: Some("10.0.0.0/8".into()),
                        ports: vec![5432],
                        ..Default::default()
                    }],
                }),
                runtime_class_name: Some("gvisor".into()),
                ..Default::default()
            },
            TeamSettings {
                name: Some("offline".into()),
                egress: Some(EgressConfig {
                    internet: false,
                    allow: vec![],
                }),
                ..Default::default()
            },
        ];
        let r = ReplicaId {
            pod_name: "faststeer-7c9f-abcde".into(),
            pod_uid: "u".into(),
        };
        let teams = cfg.team_policies();
        let (web, offline) = (&teams[0], &teams[1]);
        let pod = build_team_probe_pod(&r, &cfg, "img", Some(web), &[]);
        let l = pod.metadata.labels.as_ref().unwrap();
        assert_eq!(l[label::TEAM], "web");
        assert_eq!(l[label::PROBE], "true");
        assert_eq!(l[label::SESSION], "true");
        assert!(l.get(label::SESSION_ID).is_none());
        let name = pod.metadata.name.clone().unwrap();
        assert!(
            name.starts_with("fs-egress-probe-") && name.len() == "fs-egress-probe-".len() + 10
        );
        assert_ne!(name, probe_pod_name(&r));
        assert_ne!(name, team_probe_pod_name(&r, &offline.name));
        let spec = pod.spec.as_ref().unwrap();
        assert_eq!(spec.runtime_class_name.as_deref(), Some("gvisor"));
        let args = spec.containers[0].args.clone().unwrap();
        let targets = |a: &[String]| -> Vec<String> {
            a.windows(2)
                .filter(|w| w[0] == "--target")
                .map(|w| w[1].clone())
                .collect()
        };
        // web: internet allowed, 10.0.0.0/8:5432 allowed (its DB is not held against it); the API
        // Service and metadata stay denied whatever its rules say.
        assert_eq!(
            targets(&args),
            vec![
                API_SERVICE_TARGET,
                METADATA_TARGET,
                AZURE_PLATFORM_TARGET,
                "db.example.com:5432"
            ]
        );
        let args = probe_args_for(&cfg, Some(offline), &[]);
        assert_eq!(
            targets(&args),
            vec![
                API_SERVICE_TARGET,
                METADATA_TARGET,
                AZURE_PLATFORM_TARGET,
                "10.0.0.10:5432",
                "db.example.com:5432",
                INTERNET_PROBE_TARGET
            ]
        );
        // The base probe (no team policy selects it) must not reach the internet either.
        assert!(targets(&probe_args(&cfg)).contains(&INTERNET_PROBE_TARGET.to_string()));
        assert!(
            !build_probe_pod(&r, &cfg, "img")
                .metadata
                .labels
                .unwrap()
                .contains_key(label::TEAM)
        );
        // A configured control target replaces the DNS check (K-12).
        let args = probe_args_for(&cfg, Some(offline), &["10.96.0.10:53".into()]);
        assert!(!args.contains(&"--allow-dns".to_string()));
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--allow" && w[1] == "10.96.0.10:53")
        );
    }

    /// K-12: the DNS control check uses the resolvers of `/etc/resolv.conf` the way the pod does
    /// (a DNS query; any of up to three servers), so NodeLocal DNSCache passes when sessions can
    /// resolve; when no resolver answers the result is inconclusive with a reason that names
    /// the node-local cache and the control setting.
    #[tokio::test]
    async fn k_12_dns_control_uses_the_configured_resolver() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = udp.recv_from(&mut b).await {
                let mut r = b[..n].to_vec();
                r[2] |= 0x80;
                let _ = udp.send_to(&r, from).await;
            }
        });
        assert!(dns_answers_at(dns, Duration::from_secs(1)).await);
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(!dns_answers_at(silent.local_addr().unwrap(), Duration::from_millis(400)).await);
        assert_eq!(
            nameservers(
                "nameserver 169.254.20.10\nnameserver fe80::1%eth0\nnameserver 10.96.0.10\nnameserver 10.0.0.1"
            ),
            vec![
                "169.254.20.10".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap(),
                "10.96.0.10".parse().unwrap()
            ]
        );
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().to_string()
        };
        let msg = dns_failure(&["169.254.20.10".parse().unwrap()]);
        assert!(
            msg.contains("node-local DNS cache") && msg.contains(PROBE_CONTROL_ENV),
            "{msg}"
        );
        // A resolver that does not answer: inconclusive, never "enforced".
        let r = run_probe(
            &s(&["--target", &closed, "--allow-dns", "--timeout", "1"]),
            "nameserver 192.0.2.53\n",
        )
        .await;
        assert_eq!(r.code, PROBE_INCONCLUSIVE);
        assert!(r.message.contains("192.0.2.53"), "{}", r.message);
        // A configured control target instead of DNS.
        let open = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r = run_probe(
            &s(&[
                "--target",
                &closed,
                "--allow",
                &open.local_addr().unwrap().to_string(),
                "--timeout",
                "1",
            ]),
            "nameserver 169.254.20.10\n",
        )
        .await;
        assert_eq!(r.code, PROBE_ENFORCED);
    }
}
