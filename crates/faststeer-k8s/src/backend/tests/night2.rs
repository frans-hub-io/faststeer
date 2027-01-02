//! Attach/detach, reaper actions, replica Leases, the egress probe, the image gate and CDP
//! readiness against a stateful fake API server (pods with `resourceVersion` CAS on patches,
//! slot and replica Leases, nodes, the pre-pull DaemonSet).

use super::*;
use crate::cdp::tests::{UidCell, VERSION, fake_devtools, fake_forwarder};
use crate::reaper::Liveness;
use faststeer_core::testing::fixtures::cdp_spec;
use std::collections::BTreeMap as Map;

const BROKER_NS: &str = "faststeer";
const REPLICA_LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/faststeer/leases";
const NODES: &str = "/api/v1/nodes";
const DAEMONSETS: &str = "/apis/apps/v1/namespaces/faststeer-sessions/daemonsets";

type Hook = Arc<dyn Fn(&mut FakeState, &str, &Value) -> Option<(u16, Value)> + Send + Sync>;

#[derive(Default)]
struct FakeState {
    pods: Map<String, Value>,
    replica_leases: Map<String, Value>,
    nodes: Map<String, Value>,
    node_status: Option<u16>,
    daemonsets: Vec<Value>,
    rv: u64,
    uid: u64,
    /// Runs before the default handling; `Some` answers the call.
    hook: Option<Hook>,
}

impl FakeState {
    fn bump(&mut self) -> String {
        self.rv += 1;
        self.rv.to_string()
    }

    /// JSON merge patch (RFC 7386) of a stored pod with the `resourceVersion` precondition of
    /// the API server; bumps its version.
    fn patch_pod(&mut self, name: &str, body: &Value) -> (u16, Value) {
        let rv = self.bump();
        let Some(p) = self.pods.get_mut(name) else {
            return status(404, "NotFound", "pods not found");
        };
        if let Some(want) = body["metadata"]["resourceVersion"].as_str()
            && p["metadata"]["resourceVersion"] != want
        {
            return status(409, "Conflict", "the object has been modified");
        }
        if let Some(want) = body["metadata"]["uid"].as_str()
            && p["metadata"]["uid"] != want
        {
            return status(409, "Conflict", "Precondition failed: UID in precondition");
        }
        let mut body = body.clone();
        if let Some(m) = body["metadata"].as_object_mut() {
            m.remove("resourceVersion");
        }
        merge_patch(p, &body);
        p["metadata"]["resourceVersion"] = json!(rv);
        (200, p.clone())
    }
}

/// RFC 7386 merge patch.
fn merge_patch(target: &mut Value, patch: &Value) {
    let Some(p) = patch.as_object() else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = json!({});
    }
    let t = target.as_object_mut().unwrap();
    for (k, v) in p {
        if v.is_null() {
            t.remove(k);
        } else {
            merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
        }
    }
}

type Fake = Arc<StdMutex<FakeState>>;

fn fake_responder(f: Fake) -> Responder {
    Arc::new(move |call: &str, body: &Value| {
        let mut st = f.lock().unwrap();
        if let Some(h) = st.hook.clone()
            && let Some(r) = h(&mut st, call, body)
        {
            return r;
        }
        let (method, rest) = call.split_once(' ').unwrap();
        let path = rest.split('?').next().unwrap();
        let name = |base: &str| {
            path.strip_prefix(base)
                .map(|n| n.trim_start_matches('/').to_string())
        };
        if let Some(n) = name(LEASES) {
            return match method {
                "POST" => {
                    st.uid += 1;
                    let uid = format!("lease-uid-{}", st.uid);
                    created(body, &uid)
                }
                "DELETE" if !n.is_empty() => ok_status(),
                _ => status(404, "NotFound", "not found"),
            };
        }
        if let Some(n) = name(REPLICA_LEASES) {
            return match (method, n.is_empty()) {
                ("GET", true) => {
                    let items: Vec<Value> = st.replica_leases.values().cloned().collect();
                    (
                        200,
                        json!({"apiVersion": "coordination.k8s.io/v1", "kind": "LeaseList", "metadata": {}, "items": items}),
                    )
                }
                ("PATCH", false) => match st.replica_leases.get_mut(&n) {
                    Some(l) => {
                        for (k, v) in body["spec"].as_object().unwrap() {
                            l["spec"][k] = v.clone();
                        }
                        (200, l.clone())
                    }
                    None => status(404, "NotFound", "not found"),
                },
                ("POST", true) => {
                    let r = created(body, "replica-lease-uid");
                    st.replica_leases.insert(
                        body["metadata"]["name"].as_str().unwrap().into(),
                        r.1.clone(),
                    );
                    r
                }
                _ => status(404, "NotFound", "not found"),
            };
        }
        if let Some(n) = name(NODES) {
            if let Some(code) = st.node_status {
                return status(code, "Forbidden", "nodes is forbidden");
            }
            return match st.nodes.get(&n) {
                Some(v) => (200, v.clone()),
                None => status(404, "NotFound", "nodes not found"),
            };
        }
        if name(DAEMONSETS).is_some() {
            let items = st.daemonsets.clone();
            return (
                200,
                json!({"apiVersion": "apps/v1", "kind": "DaemonSetList", "metadata": {}, "items": items}),
            );
        }
        if let Some(n) = name(PODS) {
            return match (method, n.is_empty()) {
                ("POST", true) => {
                    st.uid += 1;
                    let uid = format!("pod-uid-{}", st.uid);
                    let rv = st.bump();
                    let mut v = created(body, &uid).1;
                    crate::test_support::api_server_defaults(&mut v);
                    v["metadata"]["resourceVersion"] = json!(rv);
                    v["metadata"]["creationTimestamp"] = json!(labels::format_time(Utc::now()));
                    st.pods
                        .insert(body["metadata"]["name"].as_str().unwrap().into(), v.clone());
                    (201, v)
                }
                ("GET", true) => {
                    let items: Vec<Value> = st.pods.values().cloned().collect();
                    (
                        200,
                        json!({"apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": items}),
                    )
                }
                ("GET", false) => match st.pods.get(&n) {
                    Some(v) => (200, v.clone()),
                    None => status(404, "NotFound", "pods not found"),
                },
                ("PATCH", false) => st.patch_pod(&n, body),
                ("DELETE", false) => {
                    let Some(cur) = st.pods.get(&n) else {
                        return status(404, "NotFound", "pods not found");
                    };
                    if let Some(uid) = body["preconditions"]["uid"].as_str()
                        && cur["metadata"]["uid"] != uid
                    {
                        return status(409, "Conflict", "uid precondition failed");
                    }
                    if let Some(rv) = body["preconditions"]["resourceVersion"].as_str()
                        && cur["metadata"]["resourceVersion"] != rv
                    {
                        return status(409, "Conflict", "resourceVersion precondition failed");
                    }
                    st.pods.remove(&n);
                    ok_status()
                }
                _ => status(404, "NotFound", "not found"),
            };
        }
        status(404, "NotFound", "not found")
    })
}

async fn fake_backend(cfg: Config, opts: StartOptions) -> (Arc<KubeBackend>, Calls, Fake) {
    let fake: Fake = Arc::default();
    let (client, calls) = mock(fake_responder(fake.clone())).await;
    let opts = StartOptions {
        api_timeout: Duration::from_millis(500),
        broker_namespace: Some(BROKER_NS.into()),
        broker_image: opts
            .broker_image
            .clone()
            .or_else(|| Some(crate::pod::DEFAULT_BROKER_IMAGE.into())),
        ..opts
    };
    let b = Arc::new(KubeBackend::new(
        client,
        Arc::new(cfg),
        ReplicaId {
            pod_name: "faststeer-0".into(),
            pod_uid: "00000000-0000-4000-8000-000000000001".into(),
        },
        opts,
    ));
    {
        let mut c = b.lock();
        c.apply_pod_event(Event::Init, Utc::now());
        c.apply_pod_event(Event::InitDone, Utc::now());
        c.apply_lease_event(Event::Init);
        c.apply_lease_event(Event::InitDone);
    }
    b.set_egress(EgressStatus::Enforced {
        checked_at: Utc::now(),
    });
    (b, calls, fake)
}

/// Creates a session and makes its pod Ready (in the fake and in the cache) with `ip:port`:
/// created 120 s ago, Ready 110 s ago, idle since its creation.
async fn ready_session(
    b: &Arc<KubeBackend>,
    fake: &Fake,
    spec: &SessionSpec,
    ip: &str,
    port: Option<u16>,
) {
    assert!(matches!(
        b.create(spec).await.unwrap(),
        CreateOutcome::Created(_)
    ));
    let name = spec.id.pod_name();
    let now = Utc::now();
    let created = labels::format_time(now - chrono::Duration::seconds(120));
    let ready = labels::format_time(now - chrono::Duration::seconds(110));
    let pod = {
        let mut st = fake.lock().unwrap();
        let rv = st.bump();
        let p = st.pods.get_mut(&name).unwrap();
        p["metadata"]["creationTimestamp"] = json!(created);
        p["metadata"]["annotations"][annotation::IDLE_SINCE] = json!(created);
        p["status"] = json!({"phase": "Running", "podIP": ip,
            "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": ready}]});
        p["spec"]["nodeName"] = json!("node-a");
        if let Some(port) = port {
            p["spec"]["containers"][0]["ports"][0]["containerPort"] = json!(port);
        }
        p["metadata"]["resourceVersion"] = json!(rv);
        p.clone()
    };
    b.on_pod_event(Event::Apply(serde_json::from_value(pod).unwrap()));
}

/// Replays the fake's current pod into the cache, as the watch would.
fn sync_pod(b: &Arc<KubeBackend>, fake: &Fake, id: &SessionId) {
    let v = fake.lock().unwrap().pods.get(&id.pod_name()).cloned();
    match v {
        Some(v) => b.on_pod_event(Event::Apply(serde_json::from_value(v).unwrap())),
        None => {
            let gone: Pod = serde_json::from_value(pod_json(b, id)).unwrap();
            b.on_pod_event(Event::Delete(gone));
        }
    }
}

fn annotations(fake: &Fake, id: &SessionId) -> Value {
    fake.lock().unwrap().pods[&id.pod_name()]["metadata"]["annotations"].clone()
}

fn explicit_spec() -> SessionSpec {
    let mut s = cdp_spec("web", "alice@example.com");
    s.holder.pod_name = "faststeer-0".into();
    s
}

fn replica_lease(name: &str, renewed: DateTime<Utc>, seconds: i64) -> Value {
    json!({"metadata": {"name": format!("fs-replica-{name}"), "labels": {REPLICA_LABEL: "true"}},
           "spec": {"holderIdentity": name, "leaseDurationSeconds": seconds,
                    "renewTime": renewed.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()}})
}

use chrono::DateTime;

#[tokio::test]
async fn attach_and_detach_patch_attachments_and_idle_since() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.30", None).await;
    let rv_before =
        fake.lock().unwrap().pods[&spec.id.pod_name()]["metadata"]["resourceVersion"].clone();
    calls.lock().unwrap().clear();

    b.attach(&spec.id).await.unwrap();
    let patch = body_of(&calls, "PATCH");
    assert_eq!(
        patch["metadata"]["resourceVersion"], rv_before,
        "conditioned on the cached version"
    );
    let a = annotations(&fake, &spec.id);
    assert_eq!(a[annotation::ATTACHMENTS], r#"{"faststeer-0":1}"#);
    assert!(a.get(annotation::IDLE_SINCE).is_none());
    assert_eq!(
        b.get(&spec.id).unwrap().attachments["faststeer-0"],
        1,
        "own write applied to the cache"
    );
    assert_eq!(b.get(&spec.id).unwrap().idle_since, None);

    b.attach(&spec.id).await.unwrap();
    assert_eq!(
        annotations(&fake, &spec.id)[annotation::ATTACHMENTS],
        r#"{"faststeer-0":2}"#
    );
    b.detach(&spec.id).await.unwrap();
    assert_eq!(
        annotations(&fake, &spec.id)[annotation::ATTACHMENTS],
        r#"{"faststeer-0":1}"#
    );
    assert!(
        annotations(&fake, &spec.id)
            .get(annotation::IDLE_SINCE)
            .is_none()
    );
    let before = Utc::now() - chrono::Duration::seconds(1);
    b.detach(&spec.id).await.unwrap();
    let a = annotations(&fake, &spec.id);
    assert_eq!(a[annotation::ATTACHMENTS], "{}");
    let idle: DateTime<Utc> = a[annotation::IDLE_SINCE].as_str().unwrap().parse().unwrap();
    assert!(idle >= before);
    assert!(b.get(&spec.id).unwrap().idle_since.is_some());

    // A detach with nothing held writes nothing; so does a detach of an unknown session.
    let n = calls.lock().unwrap().len();
    b.detach(&spec.id).await.unwrap();
    b.detach(&SessionId::generate()).await.unwrap();
    assert_eq!(calls.lock().unwrap().len(), n);
    assert_eq!(
        b.attach(&SessionId::generate()).await.unwrap_err(),
        BackendError::NotFound
    );
}

#[tokio::test]
async fn attach_retries_a_conflict_on_the_fresh_pod() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.31", None).await;
    b.replicas().update(
        [(
            "faststeer-1".to_string(),
            Utc::now() + chrono::Duration::seconds(30),
        )]
        .into(),
    );
    // Another replica attaches between our read and our write.
    let name = spec.id.pod_name();
    let once = Arc::new(std::sync::atomic::AtomicBool::new(true));
    fake.lock().unwrap().hook = Some(Arc::new(
        move |st: &mut FakeState, call: &str, _: &Value| {
            if call.starts_with("PATCH ") && once.swap(false, std::sync::atomic::Ordering::SeqCst) {
                st.patch_pod(
                    &name,
                    &json!({"metadata": {"annotations": {
                annotation::ATTACHMENTS: r#"{"faststeer-1":1}"#, annotation::IDLE_SINCE: null}}}),
                );
                return Some(status(409, "Conflict", "the object has been modified"));
            }
            None
        },
    ));
    calls.lock().unwrap().clear();
    b.attach(&spec.id).await.unwrap();
    let c = calls_of(&calls);
    assert_eq!(
        c.iter().filter(|c| c.starts_with("PATCH")).count(),
        2,
        "{c:?}"
    );
    assert!(c.iter().any(|c| c.starts_with(&format!("GET {PODS}/"))));
    assert_eq!(
        annotations(&fake, &spec.id)[annotation::ATTACHMENTS],
        r#"{"faststeer-0":1,"faststeer-1":1}"#
    );
}

#[tokio::test]
async fn attach_refuses_ending_sessions_and_full_cdp_sessions() {
    let mut cfg = config();
    cfg.cdp.max_control_connections = 2;
    let (b, _, fake) = fake_backend(cfg, StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.32", None).await;
    b.attach(&spec.id).await.unwrap();
    b.attach(&spec.id).await.unwrap();
    assert_eq!(
        b.attach(&spec.id).await.unwrap_err(),
        BackendError::Conflict,
        "limit 2"
    );
    // Entries of a replica dead for over 30 s are pruned and do not count.
    {
        let mut st = fake.lock().unwrap();
        let name = spec.id.pod_name();
        st.patch_pod(&name, &json!({"metadata": {"annotations": {annotation::ATTACHMENTS: r#"{"faststeer-0":1,"faststeer-9":3}"#}}}));
    }
    sync_pod(&b, &fake, &spec.id);
    b.replicas().update(
        [(
            "faststeer-9".to_string(),
            Utc::now() - chrono::Duration::seconds(60),
        )]
        .into(),
    );
    b.attach(&spec.id).await.unwrap();
    assert_eq!(
        annotations(&fake, &spec.id)[annotation::ATTACHMENTS],
        r#"{"faststeer-0":2}"#
    );

    // The reaper (or another replica) wrote an end reason: attach is refused, detach is a no-op.
    fake.lock().unwrap().patch_pod(
        &spec.id.pod_name(),
        &json!({"metadata": {"annotations": {annotation::END_REASON: "idle_timeout"}}}),
    );
    // The cache is stale; the CAS conflict brings the end reason in.
    assert_eq!(
        b.attach(&spec.id).await.unwrap_err(),
        BackendError::Conflict
    );
    sync_pod(&b, &fake, &spec.id);
    b.detach(&spec.id).await.unwrap();
}

#[tokio::test]
async fn attach_conflicts_forever_surface_as_unavailable() {
    let (b, _, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.33", None).await;
    fake.lock().unwrap().hook = Some(Arc::new(|_: &mut FakeState, call: &str, _: &Value| {
        call.starts_with("PATCH ")
            .then(|| status(409, "Conflict", "modified"))
    }));
    assert_eq!(
        b.attach(&spec.id).await.unwrap_err(),
        BackendError::Unavailable(
            "the session's attachments kept changing concurrently; try again".into()
        )
    );
}

#[tokio::test]
async fn replica_lease_is_created_renewed_and_expired_on_shutdown() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    b.renew_replica_lease(None).await.unwrap();
    let c = calls_of(&calls);
    assert_eq!(
        c,
        vec![
            format!("PATCH {REPLICA_LEASES}/fs-replica-faststeer-0?"),
            format!("POST {REPLICA_LEASES}?"),
        ]
    );
    let lease = body_of(&calls, "POST");
    assert_eq!(lease["metadata"]["namespace"], BROKER_NS);
    assert_eq!(lease["metadata"]["labels"][REPLICA_LABEL], "true");
    assert_eq!(lease["metadata"]["labels"][label::INSTANCE], "faststeer");
    assert_eq!(
        lease["metadata"]["ownerReferences"],
        json!([{"apiVersion": "v1", "kind": "Pod", "name": "faststeer-0", "uid": "00000000-0000-4000-8000-000000000001"}])
    );
    assert_eq!(lease["spec"]["holderIdentity"], "faststeer-0");
    assert_eq!(lease["spec"]["leaseDurationSeconds"], 30);
    calls.lock().unwrap().clear();
    b.renew_replica_lease(None).await.unwrap();
    assert_eq!(calls_of(&calls).len(), 1, "renewal is one patch");
    b.renew_replica_lease(Some(1)).await.unwrap();
    assert_eq!(
        fake.lock().unwrap().replica_leases["fs-replica-faststeer-0"]["spec"]["leaseDurationSeconds"],
        1
    );

    // The list feeds the replica view; a missing replica is dead since first noticed.
    let now = Utc::now();
    fake.lock()
        .unwrap()
        .replica_leases
        .insert("a".into(), replica_lease("faststeer-1", now, 30));
    fake.lock().unwrap().replica_leases.insert(
        "b".into(),
        replica_lease("faststeer-2", now - chrono::Duration::seconds(40), 30),
    );
    assert!(b.refresh_replicas().await);
    let mut v = b.replicas();
    assert_eq!(
        v.liveness("faststeer-1", "faststeer-0", now),
        Liveness::Alive
    );
    assert!(
        matches!(v.liveness("faststeer-2", "faststeer-0", now), Liveness::Dead { since } if (now - since).num_seconds() == 10)
    );
    assert_eq!(
        v.liveness("faststeer-3", "faststeer-0", now),
        Liveness::Dead { since: now }
    );
    let later = now + chrono::Duration::seconds(5);
    assert_eq!(
        v.liveness("faststeer-3", "faststeer-0", later),
        Liveness::Dead { since: now },
        "first noticed"
    );
    assert_eq!(
        v.liveness("faststeer-0", "faststeer-0", later),
        Liveness::Alive
    );
}

#[tokio::test]
async fn reaper_ends_idle_sessions_and_releases_their_slots() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.40", None).await;
    let created = b.get(&spec.id).unwrap().created_at;
    calls.lock().unwrap().clear();
    assert!(
        b.reap_once(created + chrono::Duration::seconds(200))
            .await
            .is_empty()
    );
    let actions = b.reap_once(created + chrono::Duration::seconds(400)).await;
    assert_eq!(
        actions,
        vec![reap::Action::End(spec.id.clone(), EndReason::IdleTimeout)]
    );
    let c = calls_of(&calls);
    assert!(
        c.iter()
            .any(|c| c.starts_with(&format!("GET {REPLICA_LEASES}")))
    );
    let patch = body_of(&calls, "PATCH");
    assert_eq!(
        patch["metadata"]["annotations"][annotation::END_REASON],
        "idle_timeout"
    );
    assert_eq!(
        patch["metadata"]["annotations"][annotation::END_MESSAGE],
        "no client was attached for 300 seconds (idle TTL)"
    );
    let del = body_of(&calls, &format!("DELETE {PODS}"));
    assert_eq!(del["preconditions"]["uid"], "pod-uid-2");
    assert_eq!(del["gracePeriodSeconds"], 3);
    assert!(
        c.iter()
            .any(|c| c.starts_with(&format!("DELETE {LEASES}/fs-slot-e3fa9d0e-web-0")))
    );
    assert_eq!(
        b.get(&spec.id).unwrap().end_reason,
        Some(EndReason::IdleTimeout)
    );
    // A second pass (the pod is terminating) does nothing more.
    sync_pod(&b, &fake, &spec.id);
    calls.lock().unwrap().clear();
    assert!(
        b.reap_once(created + chrono::Duration::seconds(410))
            .await
            .is_empty()
    );
    assert!(!calls_of(&calls).iter().any(|c| c.starts_with("DELETE")));
}

/// S2-12: a live session whose pod gained ephemeral containers (`kubectl debug`) is tampered
/// with: its DevTools address gets no UID at once, and the next reaper pass ends it with its
/// UID as precondition, whatever its idle state.
#[tokio::test]
async fn s2_12_reaper_ends_sessions_whose_pod_gained_ephemeral_containers() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.42", None).await;
    let created = b.get(&spec.id).unwrap().created_at;
    let addr =
        std::net::SocketAddr::new("198.51.100.42".parse().unwrap(), crate::pod::DEVTOOLS_PORT);
    assert!(b.devtools_pod_uid(addr).is_some());
    let now = created + chrono::Duration::seconds(10);
    assert!(b.reap_once(now).await.is_empty(), "a fresh session is kept");
    {
        let mut st = fake.lock().unwrap();
        let rv = st.bump();
        let p = st.pods.get_mut(&spec.id.pod_name()).unwrap();
        p["spec"]["ephemeralContainers"] =
            json!([{"name": "debugger", "image": "busybox", "targetContainerName": "browser"}]);
        p["metadata"]["resourceVersion"] = json!(rv);
    }
    sync_pod(&b, &fake, &spec.id);
    assert_eq!(b.devtools_pod_uid(addr), None);
    calls.lock().unwrap().clear();
    let actions = b.reap_once(now).await;
    assert_eq!(
        actions,
        vec![reap::Action::End(spec.id.clone(), EndReason::Unknown)]
    );
    let patch = body_of(&calls, "PATCH");
    assert_eq!(
        patch["metadata"]["annotations"][annotation::END_MESSAGE],
        crate::reaper::TAMPERED_MESSAGE
    );
    let del = body_of(&calls, &format!("DELETE {PODS}"));
    assert!(del["preconditions"]["uid"].is_string());
}

#[tokio::test]
async fn reaper_gives_up_when_an_attach_wins_the_race() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.41", None).await;
    let created = b.get(&spec.id).unwrap().created_at;
    let now = created + chrono::Duration::seconds(400);
    fake.lock()
        .unwrap()
        .replica_leases
        .insert("x".into(), replica_lease("faststeer-1", now, 30));
    let name = spec.id.pod_name();
    let once = Arc::new(std::sync::atomic::AtomicBool::new(true));
    fake.lock().unwrap().hook = Some(Arc::new(
        move |st: &mut FakeState, call: &str, _: &Value| {
            if call.starts_with("PATCH ") && once.swap(false, std::sync::atomic::Ordering::SeqCst) {
                st.patch_pod(
                    &name,
                    &json!({"metadata": {"annotations": {
                annotation::ATTACHMENTS: r#"{"faststeer-1":1}"#, annotation::IDLE_SINCE: null}}}),
                );
                return Some(status(409, "Conflict", "the object has been modified"));
            }
            None
        },
    ));
    calls.lock().unwrap().clear();
    assert!(b.reap_once(now).await.is_empty());
    let c = calls_of(&calls);
    assert_eq!(
        c.iter().filter(|c| c.starts_with("PATCH")).count(),
        1,
        "{c:?}"
    );
    assert!(!c.iter().any(|c| c.starts_with("DELETE")), "{c:?}");
    let r = b.get(&spec.id).unwrap();
    assert_eq!(r.end_reason, None);
    assert_eq!(
        r.attachments["faststeer-1"], 1,
        "the fresh pod is in the cache"
    );
}

#[tokio::test]
async fn reaper_orphans_sessions_of_a_dead_replica() {
    let (b, _, fake) = fake_backend(config(), StartOptions::default()).await;
    let mut spec = playwright_spec("web");
    spec.image.server_image = None;
    ready_session(&b, &fake, &spec, "198.51.100.42", None).await;
    let now = Utc::now();
    fake.lock().unwrap().patch_pod(
        &spec.id.pod_name(),
        &json!({"metadata": {"annotations": {annotation::ATTACHMENTS: r#"{"faststeer-1":1}"#, annotation::IDLE_SINCE: null}}}),
    );
    sync_pod(&b, &fake, &spec.id);
    fake.lock().unwrap().replica_leases.insert(
        "x".into(),
        replica_lease("faststeer-1", now - chrono::Duration::seconds(45), 30),
    );
    assert!(b.reap_once(now).await.is_empty(), "dead for 15 s");
    let actions = b.reap_once(now + chrono::Duration::seconds(16)).await;
    assert_eq!(
        actions,
        vec![reap::Action::End(spec.id.clone(), EndReason::Orphaned)]
    );
}

#[tokio::test]
async fn reaper_does_not_orphan_when_the_replica_list_fails() {
    let (b, _, fake) = fake_backend(config(), StartOptions::default()).await;
    let mut spec = playwright_spec("web");
    spec.image.server_image = None;
    ready_session(&b, &fake, &spec, "198.51.100.43", None).await;
    fake.lock().unwrap().patch_pod(
        &spec.id.pod_name(),
        &json!({"metadata": {"annotations": {annotation::ATTACHMENTS: r#"{"faststeer-1":1}"#, annotation::IDLE_SINCE: null}}}),
    );
    sync_pod(&b, &fake, &spec.id);
    fake.lock().unwrap().hook = Some(Arc::new(|_: &mut FakeState, call: &str, _: &Value| {
        call.starts_with(&format!("GET {REPLICA_LEASES}"))
            .then(|| status(500, "InternalError", "etcd"))
    }));
    assert!(
        b.reap_once(Utc::now() + chrono::Duration::seconds(600))
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn reaper_force_ends_sessions_on_a_deleted_node_and_respects_forbidden_nodes() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.44", None).await;
    assert!(b.reap_once(Utc::now()).await.is_empty(), "seen Ready once");
    {
        let mut st = fake.lock().unwrap();
        let p = st.pods.get_mut(&spec.id.pod_name()).unwrap();
        p["status"]["conditions"] = json!([{"type": "Ready", "status": "False", "lastTransitionTime": "2026-12-04T10:00:03Z"}]);
    }
    sync_pod(&b, &fake, &spec.id);
    fake.lock().unwrap().node_status = Some(403);
    calls.lock().unwrap().clear();
    let now = Utc::now();
    assert!(b.reap_once(now).await.is_empty());
    assert!(b.reaper().nodes_forbidden);
    assert!(b.reap_once(now).await.is_empty());
    assert_eq!(
        calls_of(&calls)
            .iter()
            .filter(|c| c.starts_with(&format!("GET {NODES}")))
            .count(),
        1,
        "node reads stop after a 403"
    );
    b.reaper().nodes_forbidden = false;
    fake.lock().unwrap().node_status = None;
    calls.lock().unwrap().clear();
    let actions = b.reap_once(now).await;
    assert_eq!(
        actions,
        vec![reap::Action::End(spec.id.clone(), EndReason::NodeLost)]
    );
    let del = body_of(&calls, &format!("DELETE {PODS}"));
    assert_eq!(del["gracePeriodSeconds"], 0);
    assert_eq!(del["preconditions"]["uid"], "pod-uid-2");
}

#[tokio::test]
async fn reaper_finishes_ends_left_half_done() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "198.51.100.45", None).await;
    fake.lock().unwrap().patch_pod(
        &spec.id.pod_name(),
        &json!({"metadata": {"annotations": {annotation::END_REASON: "ended_by_user"}}}),
    );
    sync_pod(&b, &fake, &spec.id);
    calls.lock().unwrap().clear();
    let now = Utc::now();
    assert!(b.reap_once(now).await.is_empty());
    let actions = b.reap_once(now + chrono::Duration::seconds(20)).await;
    assert_eq!(actions, vec![reap::Action::Finish(spec.id.clone())]);
    let c = calls_of(&calls);
    assert!(
        !c.iter().any(|c| c.starts_with("PATCH")),
        "the first reason stays"
    );
    assert!(c.iter().any(|c| c.starts_with(&format!("DELETE {PODS}"))));
    assert!(c.iter().any(|c| c.starts_with(&format!("DELETE {LEASES}"))));
}

#[tokio::test]
async fn reaper_releases_leaked_slots() {
    let (b, calls, _) = fake_backend(config(), StartOptions::default()).await;
    let now = Utc::now();
    let mk = |n: u32, age: i64| Slot {
        team: TeamName::parse("web").unwrap(),
        n,
        holder: Some(SessionId::generate().to_string()),
        uid: format!("u{n}"),
        created: Some(now - chrono::Duration::seconds(age)),
    };
    b.lock()
        .slots
        .insert("fs-slot-e3fa9d0e-web-0".into(), mk(0, 120));
    b.lock()
        .slots
        .insert("fs-slot-e3fa9d0e-web-1".into(), mk(1, 10));
    let actions = b.reap_once(now).await;
    assert_eq!(
        actions,
        vec![reap::Action::SlotReleased("fs-slot-e3fa9d0e-web-0".into())]
    );
    assert_eq!(
        body_of(&calls, &format!("DELETE {LEASES}"))["preconditions"],
        json!({"uid": "u0"})
    );
    assert!(b.lock().slots.contains_key("fs-slot-e3fa9d0e-web-1"));
}

#[tokio::test]
async fn reaper_waits_for_the_cache() {
    let (b, calls, _) = fake_backend(config(), StartOptions::default()).await;
    b.lock().pods_watch_ok = false;
    assert!(b.reap_once(Utc::now()).await.is_empty());
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn create_refuses_sessions_until_egress_is_verified() {
    let (b, calls, _) = fake_backend(config(), StartOptions::default()).await;
    b.set_egress(EgressStatus::Unknown);
    assert_eq!(
        b.create(&explicit_spec()).await.unwrap_err(),
        BackendError::Unavailable(
            "egress enforcement for team web has not been verified yet (egress.verify: required)"
                .into()
        )
    );
    b.set_egress(EgressStatus::NotEnforced {
        checked_at: Utc::now(),
        reachable: vec!["10.96.0.1:443".into()],
    });
    assert_eq!(
        b.create(&explicit_spec()).await.unwrap_err(),
        BackendError::Unavailable(
            "the cluster does not enforce the egress policy of team web (reachable: 10.96.0.1:443); its sessions are refused while egress.verify is required".into()
        )
    );
    assert!(calls.lock().unwrap().is_empty());
    let mut cfg = config();
    cfg.egress.verify = EgressVerify::Warn;
    let (b, _, _) = fake_backend(cfg, StartOptions::default()).await;
    b.set_egress(EgressStatus::NotEnforced {
        checked_at: Utc::now(),
        reachable: vec![],
    });
    assert!(matches!(
        b.create(&explicit_spec()).await.unwrap(),
        CreateOutcome::Created(_)
    ));
}

fn probe_status(code: i32, message: &str) -> Value {
    json!({"phase": if code == 0 { "Succeeded" } else { "Failed" }, "containerStatuses": [{
        "name": "probe", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
        "state": {"terminated": {"exitCode": code, "reason": "Completed", "message": message}}}]})
}

/// A fake where the probe pod finishes with `status` on its first read.
async fn probe_backend(status: Option<Value>) -> (Arc<KubeBackend>, Calls) {
    let opts = StartOptions {
        broker_image: Some("docker.io/franshub/faststeer:0.1.0".into()),
        probe_timeout: Duration::from_millis(600),
        probe_poll: Duration::from_millis(20),
        ..Default::default()
    };
    let (b, calls, fake) = fake_backend(config(), opts).await;
    if let Some(s) = status {
        fake.lock().unwrap().hook = Some(Arc::new(
            move |st: &mut FakeState, call: &str, _: &Value| {
                if call.starts_with(&format!("GET {PODS}/fs-egress-probe-")) {
                    let name = call
                        .split('/')
                        .next_back()
                        .unwrap()
                        .split('?')
                        .next()
                        .unwrap();
                    if let Some(p) = st.pods.get_mut(name) {
                        p["status"] = s.clone();
                    }
                }
                None
            },
        ));
    }
    (b, calls)
}

#[tokio::test]
async fn egress_probe_outcomes() {
    use checks::{ProbeOutcome, next_egress_status};
    let (b, calls) = probe_backend(Some(probe_status(0, ""))).await;
    assert_eq!(b.run_egress_probe().await, ProbeOutcome::Enforced(vec![]));
    let c = calls_of(&calls);
    let name = crate::egress::probe_pod_name(&b.replica);
    assert_eq!(
        c[0],
        format!("DELETE {PODS}/{name}?"),
        "a leftover probe is removed first"
    );
    assert_eq!(c[1], format!("POST {PODS}?"));
    let pod = body_of(&calls, &format!("POST {PODS}"));
    assert_eq!(pod["metadata"]["labels"][label::PROBE], "true");
    assert_eq!(
        pod["spec"]["containers"][0]["image"],
        "docker.io/franshub/faststeer:0.1.0"
    );
    let last = calls.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last.0, format!("DELETE {PODS}/{name}?"));
    assert_eq!(last.1["preconditions"]["uid"], "pod-uid-1");
    assert_eq!(last.1["gracePeriodSeconds"], 0);

    let (b, _) = probe_backend(Some(probe_status(3, "10.96.0.1:443\n169.254.169.254:80\n"))).await;
    assert_eq!(
        b.run_egress_probe().await,
        ProbeOutcome::NotEnforced(vec!["10.96.0.1:443".into(), "169.254.169.254:80".into()])
    );
    let (b, _) = probe_backend(Some(probe_status(
        4,
        "allowed targets unreachable: 10.96.0.10:53",
    )))
    .await;
    assert!(
        matches!(b.run_egress_probe().await, ProbeOutcome::Inconclusive(m) if m.contains("code 4"))
    );
    let (b, _) = probe_backend(Some(json!({"phase": "Pending", "containerStatuses": [{
        "name": "probe", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
        "state": {"waiting": {"reason": "ErrImagePull", "message": "not found"}}}]})))
    .await;
    assert!(
        matches!(b.run_egress_probe().await, ProbeOutcome::Inconclusive(m) if m.contains("ErrImagePull"))
    );
    let (b, _) = probe_backend(None).await;
    assert_eq!(
        b.run_egress_probe().await,
        ProbeOutcome::Inconclusive("the probe pod did not finish within 0 seconds".into())
    );

    // Status transitions: definitive results replace, inconclusive ones keep the last verdict.
    let t = Utc::now();
    let enforced = EgressStatus::Enforced { checked_at: t };
    let inconclusive = ProbeOutcome::Inconclusive("x".into());
    assert_eq!(
        next_egress_status(&EgressStatus::Unknown, &inconclusive, t),
        EgressStatus::Unknown
    );
    assert_eq!(
        next_egress_status(&EgressStatus::Unknown, &ProbeOutcome::Enforced(vec![]), t),
        enforced
    );
    assert_eq!(next_egress_status(&enforced, &inconclusive, t), enforced);
    let not = next_egress_status(&enforced, &ProbeOutcome::NotEnforced(vec!["a:1".into()]), t);
    assert_eq!(
        not,
        EgressStatus::NotEnforced {
            checked_at: t,
            reachable: vec!["a:1".into()]
        }
    );
    assert_eq!(next_egress_status(&not, &inconclusive, t), not);
    assert_eq!(
        next_egress_status(&not, &ProbeOutcome::Enforced(vec![]), t),
        enforced
    );
}

/// K-01: a probe round runs the base probe and one probe per configured team with the team's
/// label; the status is kept per team, a team whose probe reached a denied target is refused
/// while other teams keep working, and the combined status names the team.
#[tokio::test]
async fn k_01_egress_is_probed_and_enforced_per_team() {
    use faststeer_core::config::{EgressConfig, TeamSettings};
    let mut cfg = config();
    cfg.teams = vec![
        TeamSettings {
            name: Some("web".into()),
            max_sessions: Some(2),
            egress: Some(EgressConfig {
                internet: true,
                allow: vec![faststeer_core::config::EgressRule {
                    cidr: Some("10.0.0.0/8".into()),
                    ports: vec![443],
                    ..Default::default()
                }],
            }),
            ..Default::default()
        },
        TeamSettings {
            name: Some("data".into()),
            max_sessions: Some(2),
            egress: Some(EgressConfig {
                internet: false,
                allow: vec![],
            }),
            ..Default::default()
        },
    ];
    let opts = StartOptions {
        broker_image: Some("docker.io/franshub/faststeer:0.1.0".into()),
        probe_timeout: Duration::from_millis(800),
        probe_poll: Duration::from_millis(20),
        probe_control: vec!["10.96.0.10:53".into()],
        ..Default::default()
    };
    let (b, calls, fake) = fake_backend(cfg, opts).await;
    b.set_egress(EgressStatus::Unknown);
    // Probe pods finish at their first read: the one labelled team=web reached the API Service
    // (its 10.0.0.0/8 rule opens it), the others found everything closed.
    fake.lock().unwrap().hook = Some(Arc::new(|st: &mut FakeState, call: &str, _: &Value| {
        if call.starts_with(&format!("GET {PODS}/fs-egress-probe-")) {
            let name = call.split('/').next_back()?.split('?').next()?.to_string();
            let p = st.pods.get_mut(&name)?;
            let team = p["metadata"]["labels"][label::TEAM]
                .as_str()
                .map(String::from);
            p["status"] = if team.as_deref() == Some("web") {
                probe_status(3, "10.96.0.1:443\n")
            } else {
                probe_status(0, "")
            };
        }
        None
    }));
    assert!(!b.egress_round().await, "no probe was inconclusive");
    let posted: Vec<Value> = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(c, _)| c.starts_with(&format!("POST {PODS}")))
        .map(|(_, v)| v.clone())
        .collect();
    let mut teams: Vec<Option<String>> = posted
        .iter()
        .map(|p| {
            p["metadata"]["labels"][label::TEAM]
                .as_str()
                .map(String::from)
        })
        .collect();
    teams.sort();
    assert_eq!(teams, vec![None, Some("data".into()), Some("web".into())]);
    for p in &posted {
        let args: Vec<&str> = p["spec"]["containers"][0]["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert!(args.contains(&"--allow") && args.contains(&"10.96.0.10:53"));
        let internet = args.contains(&crate::egress::INTERNET_PROBE_TARGET);
        let team = p["metadata"]["labels"][label::TEAM].as_str();
        assert_eq!(internet, team != Some("web"), "{team:?}: {args:?}");
    }
    let web = TeamName::parse("web").unwrap();
    let data = TeamName::parse("data").unwrap();
    assert!(matches!(
        b.egress_for_team(&web),
        EgressStatus::NotEnforced { ref reachable, .. } if reachable == &["10.96.0.1:443".to_string()]
    ));
    assert!(matches!(
        b.egress_for_team(&data),
        EgressStatus::Enforced { .. }
    ));
    assert!(matches!(
        b.egress_for_team(&TeamName::parse("other").unwrap()),
        EgressStatus::Enforced { .. }
    ));
    assert_eq!(b.egress_per_team().len(), 2);
    match b.status().egress {
        EgressStatus::NotEnforced { reachable, .. } => {
            assert_eq!(reachable, vec!["10.96.0.1:443 (team web)".to_string()])
        }
        other => panic!("{other:?}"),
    }
    let mut s = explicit_spec();
    assert!(matches!(
        b.create(&s).await.unwrap_err(),
        BackendError::Unavailable(m) if m.contains("team web")
    ));
    s.team = data;
    assert!(matches!(
        b.create(&s).await.unwrap(),
        CreateOutcome::Created(_)
    ));
}

#[tokio::test]
async fn egress_off_is_skipped_without_a_probe() {
    let mut cfg = config();
    cfg.egress.verify = EgressVerify::Off;
    let (b, calls, _) = fake_backend(cfg, StartOptions::default()).await;
    b.set_egress(EgressStatus::Unknown);
    b.clone().egress_loop(CancellationToken::new()).await;
    assert_eq!(b.status().egress, EgressStatus::Skipped);
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn prepull_status_and_image_gate() {
    let mut cfg = config();
    cfg.playwright.versions = vec![
        serde_json::from_value(json!({
            "minor": "1.65", "image": "mcr.microsoft.com/playwright:v1.65.2-noble",
            "serverImage": "docker.io/franshub/faststeer-playwright-server:1.65.2",
            "browsers": ["chromium"]
        }))
        .unwrap(),
    ];
    cfg.cdp.image = "docker.io/chromedp/headless-shell:159.0.8154.59".into();
    let (b, calls, fake) = fake_backend(cfg, StartOptions::default()).await;
    b.refresh_prepull().await;
    assert!(
        b.status().prepull.is_empty(),
        "no DaemonSet: nothing pre-pulled, no gate"
    );

    let ds = json!({
        "metadata": {"name": "faststeer-prepull", "generation": 2,
                     "labels": {label::INSTANCE: "faststeer", crate::prepull::PREPULL_LABEL: "true"}},
        "spec": {"selector": {"matchLabels": {"app.kubernetes.io/component": "prepull"}},
                 "template": {"spec": {"containers": [
                    {"name": "playwright-1-65", "image": "mcr.microsoft.com/playwright:v1.65.2-noble"},
                    {"name": "playwright-1-65-server", "image": "docker.io/franshub/faststeer-playwright-server:1.65.2"},
                    {"name": "cdp-chromium", "image": "docker.io/chromedp/headless-shell:159.0.8154.59"}]}}},
        "status": {"desiredNumberScheduled": 1, "currentNumberScheduled": 1, "numberMisscheduled": 0,
                   "numberReady": 1, "observedGeneration": 2, "updatedNumberScheduled": 0}
    });
    let old_pod = json!({"metadata": {"name": "faststeer-prepull-x", "labels": {"app.kubernetes.io/component": "prepull"}},
        "spec": {"containers": [
            {"name": "playwright-1-65", "image": "mcr.microsoft.com/playwright:v1.65.1-noble"},
            {"name": "playwright-1-65-server", "image": "docker.io/franshub/faststeer-playwright-server:1.65.1"},
            {"name": "cdp-chromium", "image": "docker.io/chromedp/headless-shell:159.0.8154.59"}]},
        "status": {"containerStatuses": [
            {"name": "playwright-1-65", "image": "x", "imageID": "", "ready": true, "restartCount": 0},
            {"name": "playwright-1-65-server", "image": "x", "imageID": "", "ready": true, "restartCount": 0},
            {"name": "cdp-chromium", "image": "x", "imageID": "", "ready": true, "restartCount": 0}]}});
    {
        let mut st = fake.lock().unwrap();
        st.daemonsets.push(ds);
        st.pods.insert("faststeer-prepull-x".into(), old_pod);
    }
    calls.lock().unwrap().clear();
    b.refresh_prepull().await;
    let c = calls_of(&calls);
    assert!(
        c[0].starts_with(&format!("GET {DAEMONSETS}?"))
            && c[0].contains("faststeer.franshub.io%2Fprepull%3Dtrue"),
        "{c:?}"
    );
    assert!(
        c[1].contains("labelSelector=app.kubernetes.io%2Fcomponent%3Dprepull"),
        "{c:?}"
    );
    let st = b.status();
    let keys: Vec<(&str, bool)> = st
        .prepull
        .iter()
        .map(|i| (i.key.as_str(), i.ready))
        .collect();
    assert_eq!(
        keys,
        [("cdp-chromium", false), ("playwright-1.65", false)],
        "update not rolled out"
    );
    assert_eq!(st.image_ready("playwright-1.65"), Some(false));

    // The new 1.65.2 image is not on the node yet; 1.65.1 is: the session uses 1.65.1.
    fake.lock().unwrap().pods.remove("faststeer-prepull-x");
    let mut spec = playwright_spec("web");
    spec.image.image = "mcr.microsoft.com/playwright:v1.65.2-noble".into();
    spec.image.server_image = Some("docker.io/franshub/faststeer-playwright-server:1.65.2".into());
    calls.lock().unwrap().clear();
    let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
        panic!("not created")
    };
    let pod = body_of(&calls, &format!("POST {PODS}"));
    assert_eq!(
        pod["spec"]["containers"][0]["image"],
        "mcr.microsoft.com/playwright:v1.65.1-noble"
    );
    assert_eq!(
        pod["spec"]["initContainers"][0]["image"],
        "docker.io/franshub/faststeer-playwright-server:1.65.1"
    );
    assert_eq!(
        rec.spec.image.image,
        "mcr.microsoft.com/playwright:v1.65.1-noble"
    );
    assert_eq!(rec.spec.image.version, "1.65");
}

#[tokio::test]
async fn cdp_sessions_are_ready_once_json_version_answers() {
    let (b, _, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    // S2-11: the check answers the forwarder's challenge for the pod's UID.
    let uid = UidCell::default();
    let addr = fake_forwarder(
        200,
        VERSION,
        Some((b.devtools_signer().public_key().clone(), uid.clone())),
    )
    .await;
    ready_session(&b, &fake, &spec, "127.0.0.1", Some(addr.port())).await;
    *uid.lock().unwrap() = fake.lock().unwrap().pods[&spec.id.pod_name()]["metadata"]["uid"]
        .as_str()
        .unwrap()
        .to_string();
    let r = b
        .wait_ready(&spec.id, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(r.upstream().unwrap().addr, addr);

    let spec = explicit_spec();
    let mut cfg = config();
    cfg.teams[0].max_sessions = Some(4);
    let (b, calls, fake) = fake_backend(cfg, StartOptions::default()).await;
    let broken = fake_devtools(503, VERSION).await;
    ready_session(&b, &fake, &spec, "127.0.0.1", Some(broken.port())).await;
    let f = b
        .wait_ready(&spec.id, Duration::from_millis(700))
        .await
        .unwrap_err();
    assert_eq!(f.reason, EndReason::StartupTimeout);
    assert_eq!(
        f.message,
        "the browser did not answer /json/version within 0 seconds"
    );
    assert!(
        calls_of(&calls)
            .iter()
            .any(|c| c.starts_with(&format!("DELETE {PODS}")))
    );

    // With the check off, Ready is enough.
    let (b, _, fake) = fake_backend(
        config(),
        StartOptions {
            verify_cdp: false,
            ..Default::default()
        },
    )
    .await;
    let spec = explicit_spec();
    ready_session(&b, &fake, &spec, "127.0.0.1", Some(broken.port())).await;
    assert!(b.wait_ready(&spec.id, Duration::from_secs(2)).await.is_ok());
}

/// Sets the status of a session's pod in the fake (created `created_ago` seconds ago) and
/// delivers it as a watch event.
fn pod_status(b: &Arc<KubeBackend>, fake: &Fake, id: &SessionId, created_ago: i64, status: Value) {
    let pod = {
        let mut st = fake.lock().unwrap();
        let rv = st.bump();
        let p = st.pods.get_mut(&id.pod_name()).unwrap();
        let created = labels::format_time(Utc::now() - chrono::Duration::seconds(created_ago));
        p["metadata"]["creationTimestamp"] = json!(created);
        p["metadata"]["annotations"][annotation::IDLE_SINCE] = json!(created);
        p["spec"]["nodeName"] = json!("node-a");
        p["status"] = status;
        p["metadata"]["resourceVersion"] = json!(rv);
        p.clone()
    };
    b.on_pod_event(Event::Apply(serde_json::from_value(pod).unwrap()));
}

fn ready_now() -> Value {
    let t = labels::format_time(Utc::now() - chrono::Duration::seconds(8));
    json!({"phase": "Running", "podIP": "198.51.100.41",
           "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": t}]})
}

/// The browser was killed (`kill -TERM 1`): the pod is Failed with exit code 143.
fn killed() -> Value {
    let t = labels::format_time(Utc::now());
    json!({"phase": "Failed", "podIP": "198.51.100.41",
           "conditions": [{"type": "Ready", "status": "False", "lastTransitionTime": t}],
           "containerStatuses": [{"name": "browser", "image": "x", "imageID": "", "ready": false,
               "restartCount": 0, "state": {"terminated": {"exitCode": 143, "reason": "Error"}}}]})
}

async fn until_gone(fake: &Fake, id: &SessionId) {
    for _ in 0..200 {
        if !fake.lock().unwrap().pods.contains_key(&id.pod_name()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the pod was not deleted");
}

/// FS-R43: a session that was Ready and whose browser dies before any reaper pass saw it Ready
/// ends at once as `crashed` on the creating replica (watch event), and within one reaper pass
/// on any other replica: readiness counts from every watch event, not from reaper samples.
#[tokio::test]
async fn ready_then_crash_between_passes_ends_as_crashed() {
    // The creating replica: ends on the watch event, no reaper pass needed.
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    assert!(matches!(
        b.create(&spec).await.unwrap(),
        CreateOutcome::Created(_)
    ));
    pod_status(&b, &fake, &spec.id, 10, ready_now());
    let mut events = b.subscribe();
    pod_status(&b, &fake, &spec.id, 10, killed());
    until_gone(&fake, &spec.id).await;
    let patch = body_of(&calls, "PATCH");
    assert_eq!(
        patch["metadata"]["annotations"][annotation::END_REASON],
        "crashed"
    );
    let ended = loop {
        match events.recv().await.unwrap() {
            SessionEvent::Upserted(r) if r.end_reason.is_some() => break r,
            _ => {}
        }
    };
    assert_eq!(ended.end_reason, Some(EndReason::Crashed));
    assert!(
        calls_of(&calls)
            .iter()
            .any(|c| c.starts_with(&format!("DELETE {LEASES}/")))
    );

    // Another replica (the creator is alive elsewhere): one reaper pass.
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    fake.lock().unwrap().replica_leases.insert(
        "fs-replica-faststeer-1".into(),
        replica_lease("faststeer-1", Utc::now(), 30),
    );
    let mut spec = explicit_spec();
    spec.holder.pod_name = "faststeer-1".into();
    assert!(matches!(
        b.create(&spec).await.unwrap(),
        CreateOutcome::Created(_)
    ));
    pod_status(&b, &fake, &spec.id, 10, ready_now());
    pod_status(&b, &fake, &spec.id, 10, killed());
    tokio::task::yield_now().await;
    assert!(
        !calls_of(&calls).iter().any(|c| c.starts_with("PATCH")),
        "only the creator ends on the event"
    );
    assert_eq!(
        b.reap_once(Utc::now()).await,
        vec![reap::Action::End(spec.id.clone(), EndReason::Crashed)]
    );
    assert!(!fake.lock().unwrap().pods.contains_key(&spec.id.pod_name()));

    // A replica that started after the pod failed sees it attached once: still `crashed`.
    let (b2, _, fake2) = fake_backend(config(), StartOptions::default()).await;
    fake2.lock().unwrap().replica_leases.insert(
        "fs-replica-faststeer-1".into(),
        replica_lease("faststeer-1", Utc::now(), 30),
    );
    assert!(matches!(
        b2.create(&spec).await.unwrap(),
        CreateOutcome::Created(_)
    ));
    let mut st = killed();
    st["phase"] = json!("Failed");
    pod_status(&b2, &fake2, &spec.id, 10, st);
    {
        let mut f = fake2.lock().unwrap();
        let p = f.pods.get_mut(&spec.id.pod_name()).unwrap();
        p["metadata"]["annotations"][annotation::IDLE_SINCE] = json!(labels::format_time(
            Utc::now() - chrono::Duration::seconds(1)
        ));
    }
    sync_pod(&b2, &fake2, &spec.id);
    assert!(!b2.lock().ever_ready.contains(&spec.id));
    assert_eq!(
        b2.reap_once(Utc::now()).await,
        vec![reap::Action::End(spec.id.clone(), EndReason::Crashed)]
    );
}

/// A pod that fails before it was ever Ready stays with the creator's `wait_ready`, which
/// ends it as a start failure; neither the watch event nor the reaper end it first.
#[tokio::test]
async fn never_ready_crash_goes_to_wait_ready() {
    let (b, calls, fake) = fake_backend(config(), StartOptions::default()).await;
    let spec = explicit_spec();
    assert!(matches!(
        b.create(&spec).await.unwrap(),
        CreateOutcome::Created(_)
    ));
    let mut st = killed();
    st["conditions"][0]["lastTransitionTime"] = json!(labels::format_time(
        Utc::now() - chrono::Duration::seconds(5)
    ));
    pod_status(&b, &fake, &spec.id, 5, st);
    tokio::task::yield_now().await;
    calls.lock().unwrap().clear();
    assert!(b.reap_once(Utc::now()).await.is_empty());
    assert!(!calls_of(&calls).iter().any(|c| c.starts_with("PATCH")));
    let f = b
        .wait_ready(&spec.id, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(f.reason, EndReason::StartupFailed);
    let patch = body_of(&calls, "PATCH");
    assert_eq!(
        patch["metadata"]["annotations"][annotation::END_REASON],
        "startup_failed"
    );
}

mod warm;
