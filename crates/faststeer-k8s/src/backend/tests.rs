//! `KubeBackend` against a fake API server (axum on 127.0.0.1): slot claims, rollbacks, ending,
//! readiness. Watches are not started; tests feed watch events directly.

use super::*;
use crate::test_support::{config, playwright_spec};
use kube::runtime::watcher::Event;
use std::sync::Mutex as StdMutex;

type Calls = Arc<StdMutex<Vec<(String, Value)>>>;
/// Answers a call `"<METHOD> <path>?<query>"` with a status and a JSON body. Status 0 hangs
/// past the API timeout.
type Responder = Arc<dyn Fn(&str, &Value) -> (u16, Value) + Send + Sync>;

const NS: &str = "faststeer-sessions";
const LEASES: &str = "/apis/coordination.k8s.io/v1/namespaces/faststeer-sessions/leases";
const PODS: &str = "/api/v1/namespaces/faststeer-sessions/pods";

async fn mock(respond: Responder) -> (Client, Calls) {
    let calls: Calls = Arc::new(StdMutex::new(vec![]));
    let log = calls.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let respond = respond.clone();
        let log = log.clone();
        async move {
            let call = format!(
                "{} {}",
                req.method(),
                req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("")
            );
            let bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                .await
                .unwrap_or_default();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let (status, v) = respond(&call, &body);
            log.lock().unwrap().push((call, body));
            if status == 0 {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            (
                axum::http::StatusCode::from_u16(status.max(200)).unwrap(),
                axum::Json(v),
            )
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client =
        Client::try_from(kube::Config::new(format!("http://{addr}").parse().unwrap())).unwrap();
    (client, calls)
}

fn status(code: u16, reason: &str, message: &str) -> (u16, Value) {
    (
        code,
        json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": message,
               "reason": reason, "code": code}),
    )
}

fn ok_status() -> (u16, Value) {
    (
        200,
        json!({"kind": "Status", "apiVersion": "v1", "status": "Success", "code": 200}),
    )
}

/// Echoes a created object with a uid, resourceVersion and creation time.
fn created(body: &Value, uid: &str) -> (u16, Value) {
    let mut v = body.clone();
    v["metadata"]["uid"] = json!(uid);
    v["metadata"]["resourceVersion"] = json!("10");
    v["metadata"]["creationTimestamp"] = json!("2026-12-04T10:00:00Z");
    (201, v)
}

async fn backend(respond: Responder) -> (Arc<KubeBackend>, Calls) {
    let (client, calls) = mock(respond).await;
    let b = Arc::new(KubeBackend::new(
        client,
        Arc::new(config()),
        ReplicaId {
            pod_name: "faststeer-0".into(),
            pod_uid: "00000000-0000-4000-8000-000000000001".into(),
        },
        StartOptions {
            pod_hook: None,
            api_timeout: Duration::from_millis(300),
            ..Default::default()
        },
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
    (b, calls)
}

fn calls_of(calls: &Calls) -> Vec<String> {
    calls
        .lock()
        .unwrap()
        .iter()
        .map(|(c, _)| c.clone())
        .collect()
}

fn body_of(calls: &Calls, prefix: &str) -> Value {
    calls
        .lock()
        .unwrap()
        .iter()
        .find(|(c, _)| c.starts_with(prefix))
        .map(|(_, b)| b.clone())
        .unwrap_or_else(|| panic!("no call {prefix}"))
}

fn slot(b: &KubeBackend, n: u32, holder: &str, uid: &str) {
    b.lock().slots.insert(
        format!("fs-slot-e3fa9d0e-web-{n}"),
        Slot {
            team: TeamName::parse("web").unwrap(),
            n,
            holder: Some(holder.into()),
            uid: uid.into(),
            created: None,
        },
    );
}

/// A responder for a healthy cluster: creates succeed, deletes succeed, patches echo a pod.
fn happy(pod: Arc<StdMutex<Option<Value>>>) -> Responder {
    Arc::new(move |call: &str, body: &Value| {
        if call.starts_with(&format!("POST {LEASES}")) {
            created(body, "lease-uid")
        } else if call.starts_with(&format!("POST {PODS}")) {
            let r = created(body, "pod-uid");
            *pod.lock().unwrap() = Some(r.1.clone());
            r
        } else if call.starts_with("PATCH ") {
            let mut p = pod.lock().unwrap().clone().unwrap_or(json!({}));
            // `metadata.uid` in a patch is a precondition.
            if body["metadata"]["uid"].is_string()
                && body["metadata"]["uid"] != p["metadata"]["uid"]
            {
                return status(409, "Conflict", "Precondition failed: UID in precondition");
            }
            if let Some(a) = body["metadata"]["annotations"].as_object() {
                for (k, v) in a {
                    if v.is_null() {
                        if let Some(m) = p["metadata"]["annotations"].as_object_mut() {
                            m.remove(k);
                        }
                    } else {
                        p["metadata"]["annotations"][k] = v.clone();
                    }
                }
            }
            let rv = p["metadata"]["resourceVersion"]
                .as_str()
                .and_then(|v| v.parse::<u64>().ok())
                .map_or(11, |v| v.max(10) + 1);
            p["metadata"]["resourceVersion"] = json!(rv.to_string());
            *pod.lock().unwrap() = Some(p.clone());
            (200, p)
        } else if call.starts_with("DELETE ") {
            ok_status()
        } else {
            status(404, "NotFound", "not found")
        }
    })
}

#[test]
fn slot_selection() {
    assert_eq!(free_slots(&[], 3, 16), vec![0, 1, 2]);
    assert_eq!(free_slots(&[0, 2], 4, 16), vec![1, 3]);
    assert_eq!(free_slots(&[0, 1], 2, 16), Vec::<u32>::new());
    assert_eq!(free_slots(&[5], 100, 3), vec![0, 1, 2]);
    assert_eq!(free_slots(&[], 0, 16), Vec::<u32>::new());
}

#[tokio::test]
async fn create_claims_the_first_free_slot_then_creates_the_pod() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, calls) = backend(happy(pod)).await;
    slot(&b, 0, "other", "u0");
    let mut events = b.subscribe();
    let spec = playwright_spec("web");
    let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    assert_eq!(rec.state, SessionState::Starting);
    assert_eq!(rec.pod_uid, "pod-uid");
    assert_eq!(
        calls_of(&calls),
        vec![format!("POST {LEASES}?"), format!("POST {PODS}?")]
    );
    let lease = body_of(&calls, "POST /apis");
    assert_eq!(lease["metadata"]["name"], "fs-slot-e3fa9d0e-web-1");
    assert_eq!(lease["spec"]["holderIdentity"], spec.id.as_str());
    assert_eq!(lease["metadata"]["labels"][label::SLOT], "true");
    assert_eq!(lease["metadata"]["labels"][label::TEAM], "web");
    assert_eq!(lease["metadata"]["labels"][label::INSTANCE], "faststeer");
    let p = body_of(&calls, "POST /api/v1");
    assert_eq!(p["metadata"]["name"], spec.id.pod_name());
    assert_eq!(p["metadata"]["namespace"], NS);
    assert_eq!(b.get(&spec.id).unwrap().pod_uid, "pod-uid");
    let ev = events.try_recv().unwrap();
    assert!(matches!(ev, SessionEvent::Upserted(r) if r.spec.id == spec.id));
    assert_eq!(b.lock().slots_of(&spec.id).len(), 1);
    let u = b.usage(&spec.team);
    assert_eq!((u.active, u.starting, u.limit), (0, 1, 2));
    assert_eq!(b.create(&spec).await.unwrap_err(), BackendError::Conflict);
}

#[tokio::test]
async fn already_existing_slot_moves_to_the_next_and_full_team_is_no_slot() {
    let (b, calls) = backend(Arc::new(|call: &str, body: &Value| {
        if call.starts_with(&format!("POST {LEASES}")) {
            if body["metadata"]["name"] == "fs-slot-e3fa9d0e-web-0" {
                status(
                    409,
                    "AlreadyExists",
                    "leases \"fs-slot-e3fa9d0e-web-0\" already exists",
                )
            } else {
                created(body, "lease-uid")
            }
        } else if call.starts_with(&format!("POST {PODS}")) {
            created(body, "pod-uid")
        } else {
            status(404, "NotFound", "not found")
        }
    }))
    .await;
    let spec = playwright_spec("web");
    assert!(matches!(
        b.create(&spec).await.unwrap(),
        CreateOutcome::Created(_)
    ));
    assert_eq!(calls.lock().unwrap().len(), 3);
    // Slot 1 is now in the cache; slot 0 still answers AlreadyExists.
    let spec2 = playwright_spec("web");
    assert_eq!(b.create(&spec2).await.unwrap(), CreateOutcome::NoSlot);
    assert_eq!(calls.lock().unwrap().len(), 4);
    // Both slots in the cache: no API call at all.
    slot(&b, 0, "other", "u0");
    assert_eq!(b.create(&spec2).await.unwrap(), CreateOutcome::NoSlot);
    assert_eq!(calls.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn quota_refusal_rolls_back_the_slot() {
    let (b, calls) = backend(Arc::new(|call: &str, body: &Value| {
        if call.starts_with(&format!("POST {LEASES}")) {
            created(body, "lease-uid")
        } else if call.starts_with(&format!("POST {PODS}")) {
            status(
                403,
                "Forbidden",
                "pods \"fs-x\" is forbidden: exceeded quota: sessions, requested: pods=1, used: pods=4, limited: pods=4",
            )
        } else if call.starts_with("DELETE ") {
            ok_status()
        } else {
            status(404, "NotFound", "not found")
        }
    }))
    .await;
    let spec = playwright_spec("web");
    let CreateOutcome::NoCapacity { message } = b.create(&spec).await.unwrap() else {
        panic!("expected NoCapacity");
    };
    assert!(message.contains("exceeded quota"));
    assert_eq!(
        calls_of(&calls)[2],
        format!("DELETE {LEASES}/fs-slot-e3fa9d0e-web-0?")
    );
    assert_eq!(
        body_of(&calls, "DELETE")["preconditions"],
        json!({"uid": "lease-uid"})
    );
    assert!(b.lock().slots.is_empty());
    assert!(b.get(&spec.id).is_none());
}

#[tokio::test]
async fn pod_errors_roll_back_and_map() {
    for (code, reason, expected) in [
        (
            403,
            "Forbidden",
            BackendError::Forbidden("pods is forbidden: violates PodSecurity".into()),
        ),
        (409, "AlreadyExists", BackendError::Conflict),
        (
            422,
            "Invalid",
            BackendError::Invalid("pods is forbidden: violates PodSecurity".into()),
        ),
        (
            500,
            "InternalError",
            BackendError::Unavailable(
                "the Kubernetes API refused the request (500 InternalError): pods is forbidden: violates PodSecurity"
                    .into(),
            ),
        ),
    ] {
        let (b, calls) = backend(Arc::new(move |call: &str, body: &Value| {
            if call.starts_with(&format!("POST {LEASES}")) {
                created(body, "lease-uid")
            } else if call.starts_with(&format!("POST {PODS}")) {
                status(code, reason, "pods is forbidden: violates PodSecurity")
            } else if call.starts_with("DELETE ") {
                ok_status()
            } else {
                status(404, "NotFound", "not found")
            }
        }))
        .await;
        let spec = playwright_spec("web");
        assert_eq!(b.create(&spec).await.unwrap_err(), expected, "{code}");
        assert_eq!(
            calls_of(&calls).last().unwrap(),
            &format!("DELETE {LEASES}/fs-slot-e3fa9d0e-web-0?")
        );
    }
}

#[tokio::test]
async fn pod_create_timeout_deletes_the_pod_and_the_slot() {
    let (b, calls) = backend(Arc::new(|call: &str, body: &Value| {
        if call.starts_with(&format!("POST {LEASES}")) {
            created(body, "lease-uid")
        } else if call.starts_with(&format!("POST {PODS}")) {
            (0, json!({}))
        } else if call.starts_with("DELETE ") {
            ok_status()
        } else {
            status(404, "NotFound", "not found")
        }
    }))
    .await;
    let spec = playwright_spec("web");
    assert_eq!(
        b.create(&spec).await.unwrap_err(),
        BackendError::Unavailable("the Kubernetes API is unreachable".into())
    );
    let c = calls_of(&calls);
    assert!(c.contains(&format!("DELETE {PODS}/{}?", spec.id.pod_name())));
    assert!(c.contains(&format!("DELETE {LEASES}/fs-slot-e3fa9d0e-web-0?")));
    let del = body_of(&calls, &format!("DELETE {PODS}"));
    assert_eq!(del["gracePeriodSeconds"], 3);
    assert!(del.get("preconditions").is_none());
}

#[tokio::test]
async fn lease_errors_surface_without_a_pod() {
    let (b, calls) = backend(Arc::new(|_: &str, _: &Value| {
        status(
            403,
            "Forbidden",
            "leases.coordination.k8s.io is forbidden: cannot create",
        )
    }))
    .await;
    let spec = playwright_spec("web");
    assert!(matches!(
        b.create(&spec).await.unwrap_err(),
        BackendError::Forbidden(_)
    ));
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn create_refuses_unknown_teams_unsynced_cache_and_max_total() {
    let (b, calls) = backend(Arc::new(|_: &str, _: &Value| status(500, "x", "x"))).await;
    let spec = playwright_spec("other");
    assert_eq!(
        b.create(&spec).await.unwrap_err(),
        BackendError::Invalid("unknown team other".into())
    );
    b.lock().slots_watch_ok = false;
    assert_eq!(
        b.create(&playwright_spec("web")).await.unwrap_err(),
        BackendError::Unavailable("the session cache is not synced with the cluster".into())
    );
    assert!(!b.status().cache_synced);
    assert!(calls.lock().unwrap().is_empty());

    let mut cfg = config();
    cfg.sessions.max_total = 1;
    let (client, _) = mock(Arc::new(|_: &str, _: &Value| status(500, "x", "x"))).await;
    let b2 = KubeBackend::new(
        client,
        Arc::new(cfg),
        b.replica.clone(),
        StartOptions::default(),
    );
    b2.set_egress(EgressStatus::Skipped);
    {
        let mut c = b2.lock();
        c.pods_synced = true;
        c.slots_synced = true;
        c.pods_watch_ok = true;
        c.slots_watch_ok = true;
        let spec = playwright_spec("web");
        let mut p = build_session_pod(&spec, &config(), Utc::now()).unwrap();
        p.metadata.uid = Some("u".into());
        c.apply_pod_event(Event::Apply(p), Utc::now());
    }
    assert_eq!(
        b2.create(&playwright_spec("web")).await.unwrap(),
        CreateOutcome::NoCapacity {
            message: "the installation is at its limit of 1 sessions (sessions.maxTotal)".into()
        }
    );
}

async fn created_session(b: &KubeBackend) -> SessionSpec {
    let spec = playwright_spec("web");
    assert!(matches!(
        b.create(&spec).await.unwrap(),
        CreateOutcome::Created(_)
    ));
    spec
}

#[tokio::test]
async fn end_patches_the_reason_deletes_with_uid_and_releases_the_slot() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, calls) = backend(happy(pod)).await;
    let spec = created_session(&b).await;
    calls.lock().unwrap().clear();
    let mut events = b.subscribe();
    let by = Owner {
        name: "alice@example.com".into(),
        kind: "user".into(),
        subject: None,
    };
    b.end(&spec.id, EndReason::EndedByUser, Some(&by))
        .await
        .unwrap();
    let name = spec.id.pod_name();
    assert_eq!(
        calls_of(&calls),
        vec![
            format!("PATCH {PODS}/{name}?"),
            format!("DELETE {PODS}/{name}?"),
            format!("DELETE {LEASES}/fs-slot-e3fa9d0e-web-0?"),
        ]
    );
    let patch = body_of(&calls, "PATCH");
    assert_eq!(patch["metadata"]["resourceVersion"], "10");
    assert_eq!(
        patch["metadata"]["annotations"],
        json!({annotation::END_REASON: "ended_by_user", annotation::ENDED_BY: "alice@example.com"})
    );
    let del = body_of(&calls, &format!("DELETE {PODS}"));
    assert_eq!(del["gracePeriodSeconds"], 3);
    assert_eq!(del["preconditions"], json!({"uid": "pod-uid"}));
    assert_eq!(
        body_of(&calls, &format!("DELETE {LEASES}"))["preconditions"],
        json!({"uid": "lease-uid"})
    );
    let r = b.get(&spec.id).unwrap();
    assert_eq!(r.state, SessionState::Ending);
    assert_eq!(r.end_reason, Some(EndReason::EndedByUser));
    assert!(
        matches!(events.try_recv().unwrap(), SessionEvent::Upserted(r) if r.state == SessionState::Ending)
    );

    // The watch sees the pod go: Ended, and end() is now a no-op.
    let gone: Pod = serde_json::from_value(pod_json(&b, &spec.id)).unwrap();
    b.on_pod_event(Event::Delete(gone));
    let ended = b.recently_ended(&SessionFilter::default());
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].state, SessionState::Ended);
    assert_eq!(ended[0].end_reason, Some(EndReason::EndedByUser));
    calls.lock().unwrap().clear();
    b.end(&spec.id, EndReason::ClientClosed, None)
        .await
        .unwrap();
    assert!(calls.lock().unwrap().is_empty());
}

fn pod_json(b: &KubeBackend, id: &SessionId) -> Value {
    serde_json::to_value(&*b.lock().live[id].pod).unwrap()
}

#[tokio::test]
async fn end_keeps_the_first_reason_after_a_conflict() {
    let first = Arc::new(StdMutex::new(true));
    let stored = Arc::new(StdMutex::new(None::<Value>));
    let s2 = stored.clone();
    let (b, calls) = backend(Arc::new(move |call: &str, body: &Value| {
        if call.starts_with(&format!("POST {LEASES}")) {
            created(body, "lease-uid")
        } else if call.starts_with(&format!("POST {PODS}")) {
            let r = created(body, "pod-uid");
            *s2.lock().unwrap() = Some(r.1.clone());
            r
        } else if call.starts_with("PATCH ") {
            let mut f = first.lock().unwrap();
            assert!(*f, "only one patch is expected");
            *f = false;
            status(409, "Conflict", "the object has been modified")
        } else if call.starts_with(&format!("GET {PODS}/")) {
            let mut p = s2.lock().unwrap().clone().unwrap();
            p["metadata"]["resourceVersion"] = json!("12");
            p["metadata"]["annotations"][annotation::END_REASON] = json!("idle_timeout");
            (200, p)
        } else if call.starts_with("DELETE ") {
            ok_status()
        } else {
            status(404, "NotFound", "not found")
        }
    }))
    .await;
    let spec = created_session(&b).await;
    b.end(&spec.id, EndReason::ClientClosed, None)
        .await
        .unwrap();
    let c = calls_of(&calls);
    assert_eq!(c.iter().filter(|c| c.starts_with("PATCH")).count(), 1);
    assert!(c.iter().any(|c| c.starts_with(&format!("DELETE {PODS}"))));
    assert!(c.iter().any(|c| c.starts_with(&format!("DELETE {LEASES}"))));
}

#[tokio::test]
async fn end_of_a_pod_already_gone_releases_the_slot_and_ends_locally() {
    let (b, calls) = backend(Arc::new(|call: &str, body: &Value| {
        if call.starts_with(&format!("POST {LEASES}")) {
            created(body, "lease-uid")
        } else if call.starts_with(&format!("POST {PODS}")) {
            created(body, "pod-uid")
        } else if call.starts_with("DELETE ") {
            ok_status()
        } else {
            status(404, "NotFound", "not found")
        }
    }))
    .await;
    let spec = created_session(&b).await;
    b.end(&spec.id, EndReason::Shutdown, None).await.unwrap();
    assert!(
        !calls_of(&calls)
            .iter()
            .any(|c| c.starts_with(&format!("DELETE {PODS}")))
    );
    assert!(
        calls_of(&calls)
            .iter()
            .any(|c| c.starts_with(&format!("DELETE {LEASES}")))
    );
    assert!(b.get(&spec.id).is_none());
    assert_eq!(
        b.recently_ended(&SessionFilter::default())[0].end_reason,
        Some(EndReason::Shutdown)
    );
}

#[tokio::test]
async fn end_of_an_unknown_session_is_not_found() {
    let (b, calls) = backend(Arc::new(|_: &str, _: &Value| {
        status(404, "NotFound", "not found")
    }))
    .await;
    let id = SessionId::generate();
    assert_eq!(
        b.end(&id, EndReason::EndedByUser, None).await.unwrap_err(),
        BackendError::NotFound
    );
    let calls = calls_of(&calls);
    assert_eq!(calls[0], format!("GET {PODS}/{}", id.pod_name()));
    // A claimed warm pod is not `fs-<id>`: the session id label is asked next.
    assert_eq!(calls.len(), 2);
    assert!(calls[1].starts_with(&format!("GET {PODS}?")));
    assert!(calls[1].contains(&format!("session-id%3D{id}")));
    assert!(
        calls
            .iter()
            .all(|c| !c.starts_with("PATCH") && !c.starts_with("DELETE"))
    );
}

fn with_status(b: &KubeBackend, id: &SessionId, status: Value) -> Pod {
    let mut v = pod_json(b, id);
    v["status"] = status;
    let rv: u64 = v["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    v["metadata"]["resourceVersion"] = json!((rv + 1).to_string());
    serde_json::from_value(v).unwrap()
}

#[tokio::test]
async fn wait_ready_returns_the_ready_record() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, _) = backend(happy(pod)).await;
    let spec = created_session(&b).await;
    let ready = with_status(
        &b,
        &spec.id,
        json!({"phase": "Running", "podIP": "198.51.100.20",
               "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-04T10:00:03Z"}]}),
    );
    let b2 = b.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        b2.on_pod_event(Event::Apply(ready));
    });
    let r = b
        .wait_ready(&spec.id, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(r.state, SessionState::Ready);
    assert_eq!(
        r.upstream().unwrap().addr,
        "198.51.100.20:3000".parse().unwrap()
    );
}

#[tokio::test]
async fn wait_ready_ends_a_session_whose_image_cannot_be_pulled() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, calls) = backend(happy(pod)).await;
    let spec = created_session(&b).await;
    let failing = with_status(
        &b,
        &spec.id,
        json!({"phase": "Pending", "containerStatuses": [{
            "name": "browser", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
            "state": {"waiting": {"reason": "ErrImagePull", "message": "manifest unknown"}}}]}),
    );
    b.on_pod_event(Event::Apply(failing));
    let f = b
        .wait_ready(&spec.id, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(f.reason, EndReason::ImagePull);
    assert_eq!(
        f.message,
        "container browser: ErrImagePull: manifest unknown"
    );
    let patch = body_of(&calls, "PATCH");
    assert_eq!(
        patch["metadata"]["annotations"],
        json!({annotation::END_REASON: "image_pull",
               annotation::END_MESSAGE: "container browser: ErrImagePull: manifest unknown"})
    );
    assert!(
        calls_of(&calls)
            .iter()
            .any(|c| c.starts_with(&format!("DELETE {LEASES}")))
    );
}

#[tokio::test]
async fn wait_ready_times_out_with_the_scheduling_reason() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, calls) = backend(happy(pod)).await;
    let spec = created_session(&b).await;
    let f = b
        .wait_ready(&spec.id, Duration::from_millis(200))
        .await
        .unwrap_err();
    assert_eq!(f.reason, EndReason::StartupTimeout);
    assert_eq!(f.message, "the pod was not ready within 0 seconds");
    assert!(
        calls_of(&calls)
            .iter()
            .any(|c| c.starts_with(&format!("DELETE {PODS}")))
    );

    let spec = created_session(&b).await;
    let unschedulable = with_status(
        &b,
        &spec.id,
        json!({"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False",
            "reason": "Unschedulable", "message": "0/1 nodes are available: 1 Insufficient memory."}]}),
    );
    b.on_pod_event(Event::Apply(unschedulable));
    let f = b
        .wait_ready(&spec.id, Duration::from_millis(200))
        .await
        .unwrap_err();
    assert_eq!(f.reason, EndReason::Unschedulable);
    assert_eq!(f.message, "0/1 nodes are available: 1 Insufficient memory.");
}

#[tokio::test]
async fn wait_ready_reports_sessions_ended_meanwhile() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, _) = backend(happy(pod)).await;
    let spec = created_session(&b).await;
    b.end(&spec.id, EndReason::ClientClosed, None)
        .await
        .unwrap();
    let f = b
        .wait_ready(&spec.id, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(f.reason, EndReason::ClientClosed);
    let f = b
        .wait_ready(&SessionId::generate(), Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_eq!(
        f,
        StartFailure {
            reason: EndReason::Unknown,
            message: "the session no longer exists".into()
        }
    );
}

#[tokio::test]
async fn deleted_pods_release_leaked_slots() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, calls) = backend(happy(pod)).await;
    let spec = created_session(&b).await;
    calls.lock().unwrap().clear();
    let gone: Pod = serde_json::from_value(pod_json(&b, &spec.id)).unwrap();
    b.on_pod_event(Event::Delete(gone));
    for _ in 0..50 {
        if !calls.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        calls_of(&calls),
        vec![format!("DELETE {LEASES}/fs-slot-e3fa9d0e-web-0?")]
    );
}

#[tokio::test]
async fn token_hash_and_attach_before_ready() {
    let pod = Arc::new(StdMutex::new(None));
    let (b, calls) = backend(happy(pod)).await;
    let spec = created_session(&b).await;
    assert!(matches!(
        b.set_token_hash(&spec.id, "abc").await.unwrap_err(),
        BackendError::Invalid(_)
    ));
    let h = faststeer_core::SessionToken::generate().sha256_hex();
    b.set_token_hash(&spec.id, &h).await.unwrap();
    assert_eq!(
        body_of(&calls, "PATCH")["metadata"]["annotations"][annotation::TOKEN_SHA256],
        h
    );
    assert_eq!(
        b.get(&spec.id).unwrap().token_sha256.as_deref(),
        Some(h.as_str())
    );
    assert_eq!(
        b.set_token_hash(&SessionId::generate(), &h)
            .await
            .unwrap_err(),
        BackendError::NotFound
    );
    let n = calls.lock().unwrap().len();
    assert_eq!(
        b.attach(&spec.id).await.unwrap_err(),
        BackendError::Conflict
    );
    b.detach(&spec.id).await.unwrap();
    assert_eq!(calls.lock().unwrap().len(), n, "no write before Ready");
    let st = b.status();
    assert!(st.cache_synced);
    assert!(st.last_api_contact.is_some());
    assert!(matches!(st.egress, EgressStatus::Enforced { .. }));
}

/// K-04: with a seal key the backend seals every pod it creates (so its own pods are sessions)
/// and re-seals on token rotation (the token hash is sealed).
#[tokio::test]
async fn k_04_created_pods_are_sealed_and_rotation_reseals() {
    let key = crate::seal::SealKey::new(&[b'k'; 48]).unwrap();
    let pod = Arc::new(StdMutex::new(None));
    let inner = happy(pod.clone());
    let stored = pod.clone();
    let respond: Responder = Arc::new(move |call: &str, body: &Value| {
        let mut r = inner(call, body);
        if call.starts_with(&format!("POST {PODS}")) {
            r.1["metadata"]["creationTimestamp"] = json!(Utc::now().to_rfc3339());
            *stored.lock().unwrap() = Some(r.1.clone());
        }
        r
    });
    let (client, calls) = mock(respond).await;
    let b = Arc::new(KubeBackend::new(
        client,
        Arc::new(config()),
        ReplicaId {
            pod_name: "faststeer-0".into(),
            pod_uid: "00000000-0000-4000-8000-000000000001".into(),
        },
        StartOptions {
            api_timeout: Duration::from_millis(300),
            seal_key: Some(key.clone()),
            ..Default::default()
        },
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
    let spec = playwright_spec("web");
    let CreateOutcome::Created(_) = b.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    // S2-03: the pod is sent with a pending seal, then the seal is bound to the UID the create
    // returned, with that UID as the patch's precondition.
    let sent: Pod = serde_json::from_value(body_of(&calls, "POST /api/v1")).unwrap();
    assert_eq!(
        crate::seal::verify_pod(&key, &sent),
        Err(crate::seal::SealError::Pending)
    );
    assert_eq!(
        calls_of(&calls),
        vec![
            format!("POST {LEASES}?"),
            format!("POST {PODS}?"),
            format!("PATCH {PODS}/{}?", spec.id.pod_name()),
        ]
    );
    let bind = body_of(&calls, "PATCH");
    assert_eq!(bind["metadata"]["uid"], "pod-uid");
    assert_eq!(
        bind["metadata"]["annotations"].as_object().unwrap().len(),
        1
    );
    let stored: Pod = serde_json::from_value(pod.lock().unwrap().clone().unwrap()).unwrap();
    assert_eq!(crate::seal::verify_pod(&key, &stored), Ok(()));
    assert!(
        b.get(&spec.id).is_some(),
        "the backend's own pod is a session"
    );
    let h = faststeer_core::SessionToken::generate().sha256_hex();
    b.set_token_hash(&spec.id, &h).await.unwrap();
    let patch = calls.lock().unwrap().last().unwrap().1.clone();
    assert!(
        patch["metadata"]["annotations"][crate::seal::SEAL_ANNOTATION].is_string(),
        "{patch}"
    );
    let stored: Pod = serde_json::from_value(pod.lock().unwrap().clone().unwrap()).unwrap();
    assert_eq!(crate::seal::verify_pod(&key, &stored), Ok(()));
    assert_eq!(
        b.get(&spec.id).unwrap().token_sha256.as_deref(),
        Some(h.as_str()),
        "the re-sealed pod with the new hash is accepted"
    );
}

/// S2-03: a created pod whose seal cannot be bound to it (the patch is refused) is never a
/// session: the create fails, the pod is deleted with its UID as precondition and the slot is
/// released.
#[tokio::test]
async fn s2_03_a_pod_whose_seal_cannot_be_bound_is_deleted() {
    let key = crate::seal::SealKey::new(&[b'k'; 48]).unwrap();
    let pod = Arc::new(StdMutex::new(None));
    let inner = happy(pod.clone());
    let respond: Responder = Arc::new(move |call: &str, body: &Value| {
        if call.starts_with("PATCH ") {
            return status(403, "Forbidden", "denied by the admission policy");
        }
        inner(call, body)
    });
    let (client, calls) = mock(respond).await;
    let b = Arc::new(KubeBackend::new(
        client,
        Arc::new(config()),
        ReplicaId {
            pod_name: "faststeer-0".into(),
            pod_uid: "00000000-0000-4000-8000-000000000001".into(),
        },
        StartOptions {
            api_timeout: Duration::from_millis(300),
            seal_key: Some(key),
            ..Default::default()
        },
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
    let spec = playwright_spec("web");
    let err = b.create(&spec).await.unwrap_err();
    assert!(
        matches!(&err, BackendError::Unavailable(m) if m.contains("seal")),
        "{err:?}"
    );
    assert!(b.get(&spec.id).is_none());
    let seen = calls_of(&calls);
    assert_eq!(
        seen,
        vec![
            format!("POST {LEASES}?"),
            format!("POST {PODS}?"),
            format!("PATCH {PODS}/{}?", spec.id.pod_name()),
            format!("DELETE {PODS}/{}?", spec.id.pod_name()),
            format!("DELETE {LEASES}/fs-slot-e3fa9d0e-web-0?"),
        ]
    );
    let del = body_of(&calls, &format!("DELETE {PODS}"));
    assert_eq!(del["preconditions"]["uid"], "pod-uid");
}

#[tokio::test]
async fn start_lists_both_watches_and_syncs() {
    let spec = playwright_spec("web");
    let mut p =
        serde_json::to_value(build_session_pod(&spec, &config(), Utc::now()).unwrap()).unwrap();
    p["metadata"]["uid"] = json!("pod-uid");
    p["metadata"]["resourceVersion"] = json!("4");
    let lease = json!({"metadata": {"name": "fs-slot-e3fa9d0e-web-1", "uid": "lease-uid", "resourceVersion": "3"},
                       "spec": {"holderIdentity": spec.id.as_str()}});
    let (client, calls) = mock(Arc::new(move |call: &str, _: &Value| {
        if call.contains("watch=true") {
            (0, json!({}))
        } else if call.starts_with(&format!("GET {PODS}?")) {
            (
                200,
                json!({"apiVersion": "v1", "kind": "PodList", "metadata": {"resourceVersion": "5"}, "items": [p.clone()]}),
            )
        } else if call.starts_with(&format!("GET {LEASES}?")) {
            (
                200,
                json!({"apiVersion": "coordination.k8s.io/v1", "kind": "LeaseList", "metadata": {"resourceVersion": "5"}, "items": [lease.clone()]}),
            )
        } else if call.starts_with("GET /version") {
            (
                200,
                json!({"major": "1", "minor": "36", "gitVersion": "v1.36.4", "gitCommit": "x", "gitTreeState": "clean",
                       "buildDate": "2026-08-01T00:00:00Z", "goVersion": "go1.25", "compiler": "gc", "platform": "linux/amd64"}),
            )
        } else {
            status(404, "NotFound", "not found")
        }
    }))
    .await;
    let shutdown = CancellationToken::new();
    let b = KubeBackend::start(
        client,
        Arc::new(config()),
        ReplicaId {
            pod_name: "faststeer-0".into(),
            pod_uid: "u".into(),
        },
        shutdown.clone(),
    )
    .await
    .unwrap();
    assert!(b.wait_synced(Duration::from_secs(5)).await);
    let st = b.status();
    assert!(st.cache_synced && st.last_api_contact.is_some());
    let r = b.get(&spec.id).unwrap();
    assert_eq!(
        (r.state, r.pod_uid.as_str()),
        (SessionState::Starting, "pod-uid")
    );
    assert_eq!(b.lock().slots_of(&spec.id).len(), 1);
    assert_eq!(b.list(&SessionFilter::default()).len(), 1);
    let c = calls_of(&calls);
    let selector = "labelSelector=faststeer.franshub.io%2Finstance%3Dfaststeer%2Cfaststeer.franshub.io%2Fsession%3Dtrue";
    assert!(
        c.iter()
            .any(|c| c.starts_with(&format!("GET {PODS}?")) && c.contains(selector)),
        "{c:?}"
    );
    assert!(c.iter().any(|c| c.starts_with(&format!("GET {LEASES}?"))
        && c.contains("faststeer.franshub.io%2Fslot%3Dtrue")));
    shutdown.cancel();
    assert!(
        KubeBackend::start(
            b.client.clone(),
            Arc::new(config()),
            ReplicaId {
                pod_name: String::new(),
                pod_uid: String::new()
            },
            CancellationToken::new()
        )
        .await
        .is_err()
    );
}

mod night2;
