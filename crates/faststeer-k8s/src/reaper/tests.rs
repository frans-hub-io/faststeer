//! Reaper decisions as a table: one row per rule and its boundaries.

use super::*;
use crate::pod::build_session_pod;
use crate::record::try_record_from_pod;
use crate::test_support::config;
use faststeer_core::SessionSpec;
use faststeer_core::testing::fixtures::{cdp_spec, playwright_spec};
use serde_json::{Value, json};

const T0: &str = "2026-12-04T10:00:00Z";

fn t(offset_secs: i64) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(T0)
        .unwrap()
        .with_timezone(&Utc)
        + chrono::Duration::seconds(offset_secs)
}

fn ts(offset_secs: i64) -> String {
    faststeer_core::labels::format_time(t(offset_secs))
}

#[derive(Clone, Copy)]
enum Kind {
    /// Explicit CDP session (idle TTL 300 s).
    Explicit,
    /// Implicit Playwright session.
    Implicit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Keep,
    End(EndReason),
    Force(EndReason),
    Finish,
}

fn ready_status(since: i64) -> Value {
    json!({"phase": "Running", "podIP": "198.51.100.4",
           "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": ts(since)}]})
}

struct Row {
    name: &'static str,
    kind: Kind,
    status: Value,
    annotations: Vec<(&'static str, String)>,
    deleting: bool,
    now: i64,
    replicas: Vec<(&'static str, Liveness)>,
    node: NodeHealth,
    ready_seen: bool,
    ending_seen: Option<i64>,
    expect: Expect,
}

fn row(name: &'static str, kind: Kind, status: Value, now: i64, expect: Expect) -> Row {
    Row {
        name,
        kind,
        status,
        annotations: vec![],
        deleting: false,
        now,
        replicas: vec![("faststeer-0", Liveness::Alive)],
        node: NodeHealth::Unknown,
        ready_seen: true,
        ending_seen: None,
        expect,
    }
}

fn pod_for(r: &Row) -> (SessionRecord, Pod) {
    let spec: SessionSpec = match r.kind {
        Kind::Explicit => cdp_spec("web", "alice@example.com"),
        Kind::Implicit => playwright_spec("web", "alice@example.com"),
    };
    let mut pod = build_session_pod(&spec, &config(), t(0)).unwrap();
    pod.metadata.uid = Some("uid-1".into());
    pod.metadata.creation_timestamp = Some(serde_json::from_value(json!(T0)).unwrap());
    if r.deleting {
        pod.metadata.deletion_timestamp =
            Some(serde_json::from_value(json!(ts(r.now - 5))).unwrap());
    }
    let a = pod.metadata.annotations.as_mut().unwrap();
    for (k, v) in &r.annotations {
        if v.is_empty() {
            a.remove(*k);
        } else {
            a.insert(k.to_string(), v.clone());
        }
    }
    pod.spec.as_mut().unwrap().node_name = Some("node-a".into());
    pod.status = Some(serde_json::from_value(r.status.clone()).unwrap());
    (try_record_from_pod(&pod).unwrap(), pod)
}

fn verdict_kind(v: &Verdict) -> Expect {
    match v {
        Verdict::Keep => Expect::Keep,
        Verdict::End(r, _) => Expect::End(*r),
        Verdict::ForceEnd(r, _) => Expect::Force(*r),
        Verdict::FinishEnd => Expect::Finish,
    }
}

fn attached(by: &str) -> Vec<(&'static str, String)> {
    vec![
        (annotation::ATTACHMENTS, format!("{{\"{by}\":1}}")),
        (annotation::IDLE_SINCE, String::new()),
    ]
}

fn dead(since: i64) -> Liveness {
    Liveness::Dead { since: t(since) }
}

fn container_terminated(name: &str, code: i32, reason: &str) -> Value {
    json!({"name": name, "image": "x", "imageID": "", "ready": false, "restartCount": 0,
           "state": {"terminated": {"exitCode": code, "reason": reason}}})
}

#[test]
fn decisions() {
    use EndReason as R;
    use Expect::*;
    use Kind::*;
    let rows = vec![
        // Idle TTL of explicit sessions counts from max(idle-since, ready).
        row(
            "explicit idle below TTL",
            Explicit,
            ready_status(5),
            304,
            Keep,
        ),
        row(
            "explicit idle at TTL",
            Explicit,
            ready_status(5),
            305,
            End(R::IdleTimeout),
        ),
        Row {
            annotations: vec![(annotation::IDLE_SINCE, ts(100))],
            ..row(
                "explicit idle since a detach",
                Explicit,
                ready_status(5),
                399,
                Keep,
            )
        },
        Row {
            annotations: vec![(annotation::IDLE_SINCE, ts(100))],
            ..row(
                "explicit idle since a detach, expired",
                Explicit,
                ready_status(5),
                400,
                End(R::IdleTimeout),
            )
        },
        Row {
            annotations: attached("faststeer-1"),
            replicas: vec![
                ("faststeer-0", Liveness::Alive),
                ("faststeer-1", Liveness::Alive),
            ],
            ..row(
                "explicit attached through a live replica",
                Explicit,
                ready_status(5),
                3000,
                Keep,
            )
        },
        Row {
            annotations: attached("faststeer-1"),
            replicas: vec![
                ("faststeer-0", Liveness::Alive),
                ("faststeer-1", dead(1000)),
            ],
            ..row(
                "explicit attached through a dead replica, idle since its death",
                Explicit,
                ready_status(5),
                1299,
                Keep,
            )
        },
        Row {
            annotations: attached("faststeer-1"),
            replicas: vec![
                ("faststeer-0", Liveness::Alive),
                ("faststeer-1", dead(1000)),
            ],
            ..row(
                "explicit attached through a dead replica, expired",
                Explicit,
                ready_status(5),
                1300,
                End(R::IdleTimeout),
            )
        },
        Row {
            annotations: attached("faststeer-9"),
            replicas: vec![("faststeer-0", Liveness::Alive)],
            ..row(
                "explicit attached through an unknown replica counts from now",
                Explicit,
                ready_status(5),
                1300,
                Keep,
            )
        },
        // Implicit sessions: orphaned 30 s after their last live connection.
        row(
            "implicit ready, not attached yet",
            Implicit,
            ready_status(50),
            79,
            Keep,
        ),
        row(
            "implicit never attached",
            Implicit,
            ready_status(50),
            80,
            End(R::Orphaned),
        ),
        Row {
            annotations: attached("faststeer-1"),
            replicas: vec![("faststeer-0", Liveness::Alive), ("faststeer-1", dead(200))],
            ..row(
                "implicit held by a dead replica, within grace",
                Implicit,
                ready_status(5),
                229,
                Keep,
            )
        },
        Row {
            annotations: attached("faststeer-1"),
            replicas: vec![("faststeer-0", Liveness::Alive), ("faststeer-1", dead(200))],
            ..row(
                "implicit held by a dead replica",
                Implicit,
                ready_status(5),
                230,
                End(R::Orphaned),
            )
        },
        Row {
            annotations: attached("faststeer-0"),
            ..row(
                "implicit held by this replica",
                Implicit,
                ready_status(5),
                3000,
                Keep,
            )
        },
        // Max TTL (3600 s) wins over attachments.
        Row {
            annotations: attached("faststeer-0"),
            ..row("max TTL", Explicit, ready_status(5), 3600, End(R::MaxTtl))
        },
        row(
            "deadline exceeded",
            Implicit,
            json!({"phase": "Failed", "reason": "DeadlineExceeded", "message": "Pod was active on the node longer than the specified deadline"}),
            3700,
            End(R::MaxTtl),
        ),
        // Crashes of running sessions.
        row(
            "browser crashed",
            Explicit,
            json!({"phase": "Failed", "containerStatuses": [container_terminated("browser", 1, "Error")]}),
            100,
            End(R::Crashed),
        ),
        row(
            "browser OOM-killed",
            Explicit,
            json!({"phase": "Failed", "containerStatuses": [container_terminated("browser", 137, "OOMKilled")]}),
            100,
            End(R::OomKilled),
        ),
        row(
            "evicted",
            Explicit,
            json!({"phase": "Failed", "reason": "Evicted", "message": "The node was low on resource: memory."}),
            100,
            End(R::Evicted),
        ),
        // Start failures are the creator's (wait_ready) unless it is gone or very late.
        Row {
            ready_seen: false,
            ..row(
                "start failure while the creator waits",
                Implicit,
                json!({"phase": "Failed", "containerStatuses": [container_terminated("browser", 1, "Error")]}),
                20,
                Keep,
            )
        },
        Row {
            ready_seen: false,
            replicas: vec![("faststeer-0", dead(5))],
            ..row(
                "start failure with the creator gone",
                Implicit,
                json!({"phase": "Failed", "containerStatuses": [container_terminated("browser", 1, "Error")]}),
                20,
                End(R::StartupFailed),
            )
        },
        Row {
            ready_seen: false,
            ..row(
                "image pull failure, late",
                Explicit,
                json!({"phase": "Pending", "containerStatuses": [{"name": "browser", "image": "x", "imageID": "",
                    "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff", "message": "x"}}}]}),
                90,
                End(R::ImagePull),
            )
        },
        // Starting sessions.
        row("starting", Explicit, json!({"phase": "Pending"}), 60, Keep),
        Row {
            replicas: vec![("faststeer-0", dead(10))],
            ..row(
                "starting, creator gone within grace",
                Explicit,
                json!({"phase": "Pending"}),
                39,
                Keep,
            )
        },
        Row {
            replicas: vec![("faststeer-0", dead(10))],
            ..row(
                "starting, creator gone",
                Explicit,
                json!({"phase": "Pending"}),
                40,
                End(R::Orphaned),
            )
        },
        Row {
            ready_seen: false,
            ..row(
                "starting far past the startup timeout",
                Explicit,
                json!({"phase": "Pending"}),
                90,
                End(R::StartupTimeout),
            )
        },
        Row {
            ready_seen: false,
            ..row(
                "unschedulable past the startup timeout",
                Explicit,
                json!({"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable", "message": "0/1 nodes are available"}]}),
                90,
                End(R::Unschedulable),
            )
        },
        row(
            "was ready, now not ready",
            Explicit,
            json!({"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}]}),
            900,
            Keep,
        ),
        // Nodes.
        Row {
            node: NodeHealth::Gone,
            ..row(
                "node gone",
                Explicit,
                ready_status(5),
                100,
                Force(R::NodeLost),
            )
        },
        Row {
            node: NodeHealth::Gone,
            deleting: true,
            ..row(
                "terminating on a gone node",
                Explicit,
                ready_status(5),
                100,
                Force(R::NodeLost),
            )
        },
        Row {
            node: NodeHealth::NotReady { since: t(100) },
            ..row(
                "node not ready, recently",
                Explicit,
                ready_status(5),
                139,
                Keep,
            )
        },
        Row {
            node: NodeHealth::NotReady { since: t(100) },
            ..row(
                "node not ready",
                Explicit,
                ready_status(5),
                140,
                End(R::NodeLost),
            )
        },
        // Sessions already ending.
        Row {
            deleting: true,
            ..row("terminating", Explicit, ready_status(5), 5000, Keep)
        },
        Row {
            annotations: vec![(annotation::END_REASON, "client_closed".into())],
            ending_seen: Some(100),
            ..row(
                "end reason without a delete, recently",
                Explicit,
                ready_status(5),
                114,
                Keep,
            )
        },
        Row {
            annotations: vec![(annotation::END_REASON, "client_closed".into())],
            ending_seen: Some(100),
            ..row(
                "end reason without a delete",
                Explicit,
                ready_status(5),
                115,
                Finish,
            )
        },
    ];
    for r in &rows {
        let (record, pod) = pod_for(r);
        let ctx = ReapContext {
            now: t(r.now),
            startup_timeout: Duration::from_secs(60),
            replicas: r
                .replicas
                .iter()
                .map(|(n, l)| (n.to_string(), *l))
                .collect(),
            node: r.node.clone(),
            ready_seen: r.ready_seen,
            ending_seen_since: r.ending_seen.map(t),
        };
        let v = decide(&record, &pod, &ctx);
        assert_eq!(verdict_kind(&v), r.expect, "{}: {v:?}", r.name);
    }
}

/// S2-12: a session whose pod gained ephemeral containers ends at the next pass, starting,
/// ready, attached or idle; a session already ending is left to finish.
#[test]
fn s2_12_pods_with_ephemeral_containers_are_ended() {
    let starting = json!({"phase": "Pending"});
    let rows = [
        row(
            "ready, attached",
            Kind::Explicit,
            ready_status(5),
            20,
            Expect::Keep,
        ),
        row(
            "ready, implicit",
            Kind::Implicit,
            ready_status(5),
            20,
            Expect::Keep,
        ),
        Row {
            ready_seen: false,
            ..row("starting", Kind::Explicit, starting, 5, Expect::Keep)
        },
    ];
    for mut r in rows {
        if r.name == "ready, attached" {
            r.annotations = attached("faststeer-0");
        }
        let (record, mut pod) = pod_for(&r);
        let ctx = ReapContext {
            now: t(r.now),
            startup_timeout: Duration::from_secs(60),
            replicas: r
                .replicas
                .iter()
                .map(|(n, l)| (n.to_string(), *l))
                .collect(),
            node: r.node.clone(),
            ready_seen: r.ready_seen,
            ending_seen_since: None,
        };
        assert_eq!(decide(&record, &pod, &ctx), Verdict::Keep, "{}", r.name);
        pod.spec.as_mut().unwrap().ephemeral_containers = Some(vec![
            serde_json::from_value(json!({"name": "debugger", "image": "busybox"})).unwrap(),
        ]);
        assert_eq!(
            decide(&record, &pod, &ctx),
            Verdict::End(EndReason::Unknown, TAMPERED_MESSAGE.into()),
            "{}",
            r.name
        );
        // Already ending: the end in progress finishes as it is.
        let mut ending = pod.clone();
        ending.metadata.deletion_timestamp =
            Some(serde_json::from_value(json!(ts(r.now - 1))).unwrap());
        assert_eq!(decide(&record, &ending, &ctx), Verdict::Keep, "{}", r.name);
    }
    // An empty list is no change.
    let r = row("empty", Kind::Explicit, ready_status(5), 20, Expect::Keep);
    let (record, mut pod) = pod_for(&r);
    pod.spec.as_mut().unwrap().ephemeral_containers = Some(vec![]);
    let ctx = ReapContext {
        now: t(20),
        startup_timeout: Duration::from_secs(60),
        replicas: [("faststeer-0".to_string(), Liveness::Alive)].into(),
        node: NodeHealth::Unknown,
        ready_seen: true,
        ending_seen_since: None,
    };
    assert_eq!(decide(&record, &pod, &ctx), Verdict::Keep);
}

#[test]
fn end_messages() {
    let r = row("idle", Kind::Explicit, ready_status(0), 400, Expect::Keep);
    let (record, pod) = pod_for(&r);
    let ctx = ReapContext {
        now: t(400),
        startup_timeout: Duration::from_secs(60),
        replicas: [("faststeer-0".to_string(), Liveness::Alive)].into(),
        node: NodeHealth::Unknown,
        ready_seen: true,
        ending_seen_since: None,
    };
    assert_eq!(
        decide(&record, &pod, &ctx),
        Verdict::End(
            EndReason::IdleTimeout,
            "no client was attached for 300 seconds (idle TTL)".into()
        )
    );
    let ctx = ReapContext {
        now: t(3600),
        ..ctx
    };
    assert_eq!(
        decide(&record, &pod, &ctx),
        Verdict::End(
            EndReason::MaxTtl,
            "the session reached its maximum lifetime of 3600 seconds".into()
        )
    );
    let ctx = ReapContext {
        node: NodeHealth::Gone,
        ..ctx
    };
    assert_eq!(
        decide(&record, &pod, &ctx),
        Verdict::ForceEnd(
            EndReason::NodeLost,
            "the node node-a no longer exists".into()
        )
    );
}

#[test]
fn attachments_by_liveness() {
    let now = t(100);
    let att: BTreeMap<String, u32> = [
        ("a".to_string(), 2),
        ("b".to_string(), 1),
        ("c".to_string(), 1),
    ]
    .into();
    let replicas: BTreeMap<String, Liveness> = [
        ("a".to_string(), Liveness::Alive),
        ("b".to_string(), dead(10)),
        ("c".to_string(), dead(50)),
    ]
    .into();
    assert_eq!(live_attachments(&att, &replicas, now), (2, Some(t(50))));
    assert_eq!(
        live_attachments(&BTreeMap::new(), &replicas, now),
        (0, None)
    );
    // Unknown replicas count as dead since now.
    let only_unknown: BTreeMap<String, u32> = [("z".to_string(), 1)].into();
    assert_eq!(
        live_attachments(&only_unknown, &replicas, now),
        (0, Some(now))
    );
}

#[test]
fn slot_leak_rule() {
    let now = t(1000);
    assert!(!slot_leaked(true, false, Some(t(0)), now), "holder alive");
    assert!(
        slot_leaked(false, true, Some(t(999)), now),
        "holder's pod known gone"
    );
    assert!(
        !slot_leaked(false, false, Some(t(941)), now),
        "young lease: the pod may be in creation"
    );
    assert!(slot_leaked(false, false, Some(t(940)), now));
    assert!(!slot_leaked(false, false, None, now));
}

/// S2-03: a pod whose seal is still pending is deleted once the seal is older than the grace
/// (its creator never bound it); never while it is being deleted.
#[test]
fn unbound_pods_are_deleted_when_left_behind() {
    let mut p = build_session_pod(
        &playwright_spec("web", "alice@example.com"),
        &config(),
        t(0),
    )
    .unwrap();
    p.metadata.creation_timestamp = Some(serde_json::from_value(json!(ts(0))).unwrap());
    let grace = PENDING_SEAL_GRACE.as_secs() as i64;
    assert!(!unbound_expired(&p, t(grace - 1)));
    assert!(unbound_expired(&p, t(grace)));
    let mut deleting = p.clone();
    deleting.metadata.deletion_timestamp = Some(serde_json::from_value(json!(ts(1))).unwrap());
    assert!(!unbound_expired(&deleting, t(3600)));
}
