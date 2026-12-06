//! Warm pool (FS-R11) against the stateful fake: replenish, claims with `resourceVersion`
//! preconditions, slot accounting, concurrent claims from two replicas, deletes that never hit a
//! pod mid-claim.

use super::*;
use crate::backend::warm::WarmAction;
use crate::seal::{SEAL_ANNOTATION, SealKey, verify_pod};
use crate::warm::{CLAIMED_AT_ANNOTATION, WARM_SHAPE_ANNOTATION, WarmDelete, warm_pod_name};
use faststeer_core::config::PlaywrightVersionConfig;
use faststeer_core::{BrowserName, WarmPoolStatus};

const KEY: &str = "playwright-1.65";

fn seal_key() -> SealKey {
    SealKey::new(&[b'w'; 40]).unwrap()
}

/// A team `web` of `max` sessions, Playwright 1.65 and `warm` warm pods of it.
fn warm_config(max: u32, warm: u32) -> Config {
    let mut c = config();
    c.teams[0].max_sessions = Some(max);
    c.playwright.versions = vec![PlaywrightVersionConfig {
        minor: "1.65".parse().unwrap(),
        image: "mcr.microsoft.com/playwright:v1.65.1-noble".into(),
        server_image: "docker.io/franshub/faststeer-playwright-server:1.65.1".into(),
        browsers: vec![BrowserName::Chromium, BrowserName::Firefox],
        channels: vec![],
        run_as_user: 1001,
    }];
    c.defaults.warm_pool = Some([(KEY.to_string(), warm)].into());
    c
}

/// A request of team `web` as the image map resolves it.
fn request(c: &Config, replica: &str) -> SessionSpec {
    let mut s = playwright_spec("web");
    s.image = c
        .image_map()
        .resolve_playwright(
            &faststeer_core::playwright::UaVersion::Missing,
            Some("1.65".parse().unwrap()),
            BrowserName::Chromium,
        )
        .unwrap();
    s.holder.pod_name = replica.into();
    s
}

type LeaseStore = Arc<StdMutex<Map<String, Value>>>;

/// A fake hook for slot Leases with real `AlreadyExists` and UID-checked deletes in `store`.
fn lease_hook(store: LeaseStore) -> Hook {
    Arc::new(move |st: &mut FakeState, call: &str, body: &Value| {
        let (method, rest) = call.split_once(' ').unwrap();
        let path = rest.split('?').next().unwrap();
        let name = path.strip_prefix(LEASES)?.trim_start_matches('/');
        let mut l = store.lock().unwrap();
        Some(match (method, name.is_empty()) {
            ("POST", true) => {
                let n = body["metadata"]["name"].as_str().unwrap().to_string();
                if let std::collections::btree_map::Entry::Vacant(e) = l.entry(n) {
                    st.uid += 1;
                    let r = created(body, &format!("lease-uid-{}", st.uid));
                    e.insert(r.1.clone());
                    r
                } else {
                    status(409, "AlreadyExists", "leases already exists")
                }
            }
            ("DELETE", false) => match l.get(name) {
                Some(cur)
                    if body["preconditions"]["uid"]
                        .as_str()
                        .is_none_or(|u| cur["metadata"]["uid"] == u) =>
                {
                    l.remove(name);
                    ok_status()
                }
                Some(_) => status(409, "Conflict", "uid precondition failed"),
                None => status(404, "NotFound", "leases not found"),
            },
            ("GET", true) => {
                let items: Vec<Value> = l.values().cloned().collect();
                (
                    200,
                    json!({"apiVersion": "coordination.k8s.io/v1", "kind": "LeaseList", "metadata": {}, "items": items}),
                )
            }
            _ => status(404, "NotFound", "not found"),
        })
    })
}

/// Slot Leases shared by every backend on the fake (see [`lease_hook`]).
fn with_lease_store(fake: &Fake) -> LeaseStore {
    let store = LeaseStore::default();
    fake.lock().unwrap().hook = Some(lease_hook(store.clone()));
    store
}

/// A synced backend of replica `replica` on `fake`.
async fn backend_on(
    fake: &Fake,
    cfg: Config,
    replica: &str,
    opts: StartOptions,
) -> (Arc<KubeBackend>, Calls) {
    let (client, calls) = mock(fake_responder(fake.clone())).await;
    let b = Arc::new(KubeBackend::new(
        client,
        Arc::new(cfg),
        ReplicaId {
            pod_name: replica.into(),
            pod_uid: "00000000-0000-4000-8000-000000000001".into(),
        },
        StartOptions {
            api_timeout: Duration::from_millis(800),
            broker_namespace: Some(BROKER_NS.into()),
            warm_claim_settle: Duration::ZERO,
            ..opts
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

fn sealed() -> StartOptions {
    StartOptions {
        seal_key: Some(seal_key()),
        ..Default::default()
    }
}

/// Makes every unclaimed pod of the fake Ready (started 20 s ago).
fn make_warm_ready(fake: &Fake) {
    let mut st = fake.lock().unwrap();
    let names: Vec<String> = st.pods.keys().cloned().collect();
    for n in names {
        let rv = st.bump();
        let p = st.pods.get_mut(&n).unwrap();
        if p["metadata"]["labels"][label::WARM] != "true" {
            continue;
        }
        let start = labels::format_time(Utc::now() - chrono::Duration::seconds(20));
        p["status"] = json!({"phase": "Running", "podIP": "198.51.100.20", "startTime": start,
            "conditions": [{"type": "PodScheduled", "status": "True", "lastTransitionTime": start},
                           {"type": "Ready", "status": "True", "lastTransitionTime": start}]});
        p["spec"]["nodeName"] = json!("node-a");
        p["metadata"]["resourceVersion"] = json!(rv);
    }
}

/// Replays every pod of the fake into the cache, as the watch would (a relist).
fn relist(b: &Arc<KubeBackend>, fake: &Fake) {
    let pods: Vec<Value> = fake.lock().unwrap().pods.values().cloned().collect();
    b.on_pod_event(Event::Init);
    for p in pods {
        b.on_pod_event(Event::InitApply(serde_json::from_value(p).unwrap()));
    }
    b.on_pod_event(Event::InitDone);
}

fn session_ids(fake: &Fake) -> Vec<(String, String)> {
    fake.lock()
        .unwrap()
        .pods
        .iter()
        .filter_map(|(n, p)| {
            p["metadata"]["labels"][label::SESSION_ID]
                .as_str()
                .map(|id| (n.clone(), id.to_string()))
        })
        .collect()
}

#[tokio::test]
async fn warm_round_replenishes_reports_and_backs_off() {
    let fake: Fake = Arc::default();
    let cfg = warm_config(4, 2);
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    let now = Utc::now();
    let names: Vec<String> = (0..2).map(|n| warm_pod_name("faststeer", KEY, n)).collect();
    assert_eq!(
        b.warm_round(now).await,
        names
            .iter()
            .cloned()
            .map(WarmAction::Created)
            .collect::<Vec<_>>()
    );
    for n in &names {
        let p: Pod = serde_json::from_value(fake.lock().unwrap().pods[n].clone()).unwrap();
        assert!(crate::warm::is_unclaimed(&p));
        assert_eq!(verify_pod(&seal_key(), &p), Ok(()));
        let a = p.metadata.annotations.as_ref().unwrap();
        assert!(a.contains_key(WARM_SHAPE_ANNOTATION));
        assert!(!a.contains_key(annotation::TOKEN_SHA256) && !a.contains_key(annotation::OWNER));
    }
    assert_eq!(b.lock().warm.len(), 2);
    // Nothing to do while they start; status counts none ready.
    calls.lock().unwrap().clear();
    assert!(b.warm_round(now).await.is_empty());
    assert!(calls_of(&calls).is_empty());
    assert_eq!(
        b.status().warm,
        vec![WarmPoolStatus {
            key: KEY.into(),
            desired: 2,
            ready: 0
        }]
    );
    // Unclaimed warm pods are not sessions.
    assert!(b.list(&SessionFilter::default()).is_empty());
    assert_eq!(b.usage(&TeamName::parse("web").unwrap()).starting, 0);

    make_warm_ready(&fake);
    relist(&b, &fake);
    b.warm_round(now).await;
    assert_eq!(b.status().warm[0].ready, 2);

    // One fails: it is deleted (UID and version preconditions) and not replaced during the
    // backoff, then replaced.
    let rv = {
        let mut st = fake.lock().unwrap();
        let rv = st.bump();
        let p = st.pods.get_mut(&names[1]).unwrap();
        p["status"]["phase"] = json!("Failed");
        p["metadata"]["resourceVersion"] = json!(rv.clone());
        rv
    };
    relist(&b, &fake);
    calls.lock().unwrap().clear();
    assert_eq!(
        b.warm_round(now).await,
        vec![WarmAction::Deleted(names[1].clone(), WarmDelete::Failed)]
    );
    let del = body_of(&calls, &format!("DELETE {PODS}/{}", names[1]));
    assert_eq!(del["preconditions"]["resourceVersion"], rv);
    assert!(del["preconditions"]["uid"].is_string());
    relist(&b, &fake);
    assert!(
        b.warm_round(now + chrono::Duration::seconds(2))
            .await
            .is_empty()
    );
    assert_eq!(
        b.warm_round(now + chrono::Duration::seconds(6)).await,
        vec![WarmAction::Created(names[1].clone())]
    );

    // The key is removed from the configuration: another replica deletes them all.
    let (b2, _) = backend_on(&fake, warm_config(4, 0), "faststeer-1", sealed()).await;
    relist(&b2, &fake);
    let mut deleted = b2.warm_round(now).await;
    deleted.sort_by_key(|a| format!("{a:?}"));
    assert_eq!(
        deleted,
        names
            .iter()
            .map(|n| WarmAction::Deleted(n.clone(), WarmDelete::Removed))
            .collect::<Vec<_>>()
    );
    assert!(b2.status().warm.is_empty());
}

/// FS-R11: a request claims a Ready warm pod after taking the team slot: one patch with the
/// pod's `resourceVersion` turns it into the session (sealed, team label, token hash), no pod
/// is created, the session is ready once the watch saw the claim, and ends like any other.
#[tokio::test]
async fn create_claims_a_ready_warm_pod_after_the_slot() {
    let fake: Fake = Arc::default();
    let leases = with_lease_store(&fake);
    let cfg = warm_config(2, 1);
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    b.warm_round(Utc::now()).await;
    make_warm_ready(&fake);
    relist(&b, &fake);
    let warm = warm_pod_name("faststeer", KEY, 0);
    let rv = fake.lock().unwrap().pods[&warm]["metadata"]["resourceVersion"].clone();

    let mut spec = request(&cfg, "faststeer-0");
    spec.token_sha256 = Some("cd".repeat(32));
    calls.lock().unwrap().clear();
    let before = Utc::now();
    let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    assert_eq!(
        calls_of(&calls),
        vec![format!("POST {LEASES}?"), format!("PATCH {PODS}/{warm}?")]
    );
    let patch = body_of(&calls, "PATCH ");
    assert_eq!(patch["metadata"]["resourceVersion"], rv);
    assert!(rec.warm);
    assert_eq!(rec.pod_name, warm);
    assert_eq!(rec.spec.id, spec.id);
    assert!(rec.created_at >= before - chrono::Duration::seconds(1));
    assert_eq!(rec.state, SessionState::Ready);
    // One slot, held by the session.
    let l = leases.lock().unwrap().clone();
    assert_eq!(l.len(), 1);
    assert_eq!(
        l.values().next().unwrap()["spec"]["holderIdentity"],
        spec.id.as_str()
    );

    let stored: Pod = serde_json::from_value(fake.lock().unwrap().pods[&warm].clone()).unwrap();
    assert_eq!(verify_pod(&seal_key(), &stored), Ok(()));
    let sl = stored.metadata.labels.as_ref().unwrap();
    assert_eq!(sl[label::TEAM], "web");
    assert!(!sl.contains_key(label::WARM));
    let sa = stored.metadata.annotations.as_ref().unwrap();
    assert_eq!(sa[annotation::TOKEN_SHA256], "cd".repeat(32));
    assert!(sa.contains_key(CLAIMED_AT_ANNOTATION) && sa.contains_key(SEAL_ANNOTATION));
    assert!(
        stored
            .spec
            .as_ref()
            .unwrap()
            .active_deadline_seconds
            .unwrap()
            <= 20 + 3600 + 60 + 2
    );
    assert!(b.lock().warm.is_empty());
    assert_eq!(b.get(&spec.id).unwrap().pod_name, warm);

    // Not ready until the watch delivered the claim.
    assert!(matches!(b.check(&spec.id), Check::Settling(_)));
    sync_named(&b, &fake, &warm);
    let ready = b
        .wait_ready(&spec.id, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(ready.warm);

    // The pool is replenished under the next free name.
    assert_eq!(
        b.warm_round(Utc::now()).await,
        vec![WarmAction::Created(warm_pod_name("faststeer", KEY, 1))]
    );

    // Attach and end address the claimed pod by its name; the slot is released.
    b.attach(&spec.id).await.unwrap();
    calls.lock().unwrap().clear();
    b.end(&spec.id, EndReason::ClientClosed, None)
        .await
        .unwrap();
    let c = calls_of(&calls);
    assert!(c[0].starts_with(&format!("PATCH {PODS}/{warm}?")), "{c:?}");
    assert!(c[1].starts_with(&format!("DELETE {PODS}/{warm}?")), "{c:?}");
    assert!(c[2].starts_with(&format!("DELETE {LEASES}/")), "{c:?}");
    assert!(leases.lock().unwrap().is_empty());
}

fn sync_named(b: &Arc<KubeBackend>, fake: &Fake, name: &str) {
    let v = fake.lock().unwrap().pods.get(name).cloned().unwrap();
    b.on_pod_event(Event::Apply(serde_json::from_value(v).unwrap()));
}

/// FS-R11: two replicas that see the same warm pods never claim the same one: the API server
/// accepts one claim per `resourceVersion`; the loser moves on or starts its own pod. Every
/// session holds exactly one slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_replicas_never_claim_the_same_warm_pod() {
    for (warm, per_replica) in [(1u32, 1usize), (1, 3), (3, 3), (2, 4)] {
        for _ in 0..5 {
            let fake: Fake = Arc::default();
            let leases = with_lease_store(&fake);
            let total = 2 * per_replica as u32;
            let cfg = warm_config(total, warm);
            let (a, _) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
            let (b, _) = backend_on(&fake, cfg.clone(), "faststeer-1", sealed()).await;
            a.warm_round(Utc::now()).await;
            make_warm_ready(&fake);
            relist(&a, &fake);
            relist(&b, &fake);
            assert_eq!(a.lock().warm.len(), warm as usize);
            assert_eq!(b.lock().warm.len(), warm as usize);

            let mut tasks = Vec::new();
            for (backend, replica) in [(a.clone(), "faststeer-0"), (b.clone(), "faststeer-1")] {
                for _ in 0..per_replica {
                    let spec = request(&cfg, replica);
                    let backend = backend.clone();
                    tasks.push(tokio::spawn(async move {
                        // A slot conflict with the other replica answers NoSlot; retry like the
                        // scheduler does.
                        for _ in 0..20 {
                            match backend.create(&spec).await.unwrap() {
                                CreateOutcome::Created(r) => return (spec.id.clone(), r),
                                _ => tokio::task::yield_now().await,
                            }
                        }
                        panic!("no slot");
                    }));
                }
            }
            let mut results = Vec::new();
            for t in tasks {
                results.push(t.await.unwrap());
            }
            let claimed: Vec<&SessionRecord> =
                results.iter().map(|(_, r)| r).filter(|r| r.warm).collect();
            assert!(claimed.len() <= warm as usize);
            assert!(!claimed.is_empty(), "some request claims a warm pod");
            let mut pods: Vec<&str> = claimed.iter().map(|r| r.pod_name.as_str()).collect();
            pods.sort();
            pods.dedup();
            assert_eq!(pods.len(), claimed.len(), "a warm pod was claimed twice");
            // The fake holds one pod per session and each pod one session.
            let ids = session_ids(&fake);
            assert_eq!(ids.len(), results.len());
            for (id, r) in &results {
                assert_eq!(
                    ids.iter()
                        .filter(|(n, i)| i == id.as_str() && *n == r.pod_name)
                        .count(),
                    1
                );
            }
            // Slots: one per session, all distinct.
            let l = leases.lock().unwrap();
            assert_eq!(l.len(), results.len());
            let mut holders: Vec<String> = l
                .values()
                .map(|v| v["spec"]["holderIdentity"].as_str().unwrap().to_string())
                .collect();
            holders.sort();
            let mut want: Vec<String> = results.iter().map(|(id, _)| id.to_string()).collect();
            want.sort();
            assert_eq!(holders, want);
        }
    }
}

/// A claim that conflicts moves to the next warm pod; when no pod can be claimed or created,
/// the slot is released; a refused claim (admission) starts a pod of its own.
#[tokio::test]
async fn claim_conflicts_refusals_and_slot_release() {
    let fake: Fake = Arc::default();
    let leases = with_lease_store(&fake);
    let cfg = warm_config(4, 2);
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    b.warm_round(Utc::now()).await;
    make_warm_ready(&fake);
    relist(&b, &fake);
    // Another replica changed the first warm pod since the cache saw it.
    let first = warm_pod_name("faststeer", KEY, 0);
    let second = warm_pod_name("faststeer", KEY, 1);
    {
        let mut st = fake.lock().unwrap();
        let rv = st.bump();
        st.pods.get_mut(&first).unwrap()["metadata"]["resourceVersion"] = json!(rv);
    }
    let spec = request(&cfg, "faststeer-0");
    calls.lock().unwrap().clear();
    let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    assert_eq!(rec.pod_name, second, "the conflicting pod is skipped");
    assert!(
        calls_of(&calls)
            .iter()
            .all(|c| !c.starts_with(&format!("POST {PODS}")))
    );

    // Every warm pod conflicts and the pod create fails: the slot is released.
    relist(&b, &fake);
    {
        let mut st = fake.lock().unwrap();
        let rv = st.bump();
        st.pods.get_mut(&first).unwrap()["metadata"]["resourceVersion"] = json!(rv);
        let inner = st.hook.clone().unwrap();
        st.hook = Some(Arc::new(
            move |st: &mut FakeState, call: &str, body: &Value| {
                if call.starts_with(&format!("POST {PODS}")) {
                    return Some(status(500, "InternalError", "etcd is unhappy"));
                }
                inner(st, call, body)
            },
        ));
    }
    let n = leases.lock().unwrap().len();
    let spec2 = request(&cfg, "faststeer-0");
    assert!(b.create(&spec2).await.is_err());
    assert_eq!(leases.lock().unwrap().len(), n, "the slot was released");

    // An admission refusal of the claim: a pod of its own.
    relist(&b, &fake);
    {
        let mut st = fake.lock().unwrap();
        let store = lease_hook(leases.clone());
        let refused = first.clone();
        st.hook = Some(Arc::new(
            move |st: &mut FakeState, call: &str, body: &Value| {
                if call.starts_with(&format!("PATCH {PODS}/{refused}")) {
                    return Some(status(422, "Invalid", "denied by the admission policy"));
                }
                store(st, call, body)
            },
        ));
    }
    calls.lock().unwrap().clear();
    let spec3 = request(&cfg, "faststeer-0");
    let CreateOutcome::Created(rec) = b.create(&spec3).await.unwrap() else {
        panic!("not created");
    };
    assert!(!rec.warm);
    assert_eq!(rec.pod_name, spec3.id.pod_name());
    let c = calls_of(&calls);
    assert_eq!(c.len(), 4, "{c:?}");
    assert!(c[1].starts_with(&format!("PATCH {PODS}/{first}")));
    assert!(c[2].starts_with(&format!("POST {PODS}")));
    // The seal of the created pod is bound to its UID.
    assert!(c[3].starts_with(&format!("PATCH {PODS}/{}", spec3.id.pod_name())));
}

/// Warm pods that are not sessions stay out of reach, and only sealed warm pods of this
/// installation are claimed: a look-alike planted with warm labels is ignored and the request
/// starts its own pod.
#[tokio::test]
async fn unclaimed_and_forged_warm_pods_are_not_sessions() {
    let fake: Fake = Arc::default();
    let cfg = warm_config(2, 1);
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    // A pod built like a warm pod, but by someone without the key.
    let name = warm_pod_name("faststeer", KEY, 0);
    let mut forged = crate::pod::build_warm_pod(KEY, &cfg, &name, "faststeer-0").unwrap();
    let shape = crate::warm::shape_digest(&forged);
    forged
        .metadata
        .annotations
        .as_mut()
        .unwrap()
        .insert(WARM_SHAPE_ANNOTATION.into(), shape);
    forged.metadata.namespace = Some(NS.into());
    {
        let mut st = fake.lock().unwrap();
        let mut v = serde_json::to_value(&forged).unwrap();
        v["metadata"]["uid"] = json!("forged-uid");
        v["metadata"]["resourceVersion"] = json!("1");
        v["metadata"]["creationTimestamp"] = json!(labels::format_time(Utc::now()));
        st.pods.insert(name.clone(), v);
    }
    make_warm_ready(&fake);
    relist(&b, &fake);
    assert!(b.lock().warm.is_empty(), "the forged warm pod is ignored");
    let spec = request(&cfg, "faststeer-0");
    calls.lock().unwrap().clear();
    let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    assert!(!rec.warm);
    assert!(
        calls_of(&calls)
            .iter()
            .all(|c| !c.starts_with(&format!("PATCH {PODS}/{name}"))),
        "the forged warm pod is never patched"
    );

    // A real warm pod is not a session: no record, no attach, no token rotation.
    let (b2, _) = backend_on(&fake, cfg.clone(), "faststeer-1", StartOptions::default()).await;
    relist(&b2, &fake);
    assert_eq!(
        b2.lock().warm.len(),
        1,
        "without a key it is accepted by name and labels"
    );
    assert_eq!(
        b2.list(&SessionFilter::default()).len(),
        1,
        "only the created session"
    );
    let fake_id = SessionId::generate();
    assert_eq!(b2.attach(&fake_id).await, Err(BackendError::NotFound));
    assert_eq!(
        b2.set_token_hash(&fake_id, &"ab".repeat(32)).await,
        Err(BackendError::NotFound)
    );
}

/// The replenish loop never deletes a pod that another replica claimed meanwhile: its deletes
/// carry the version it decided on.
#[tokio::test]
async fn warm_deletes_never_hit_a_pod_mid_claim() {
    let fake: Fake = Arc::default();
    let _leases = with_lease_store(&fake);
    let cfg = warm_config(2, 1);
    let (a, _) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    a.warm_round(Utc::now()).await;
    make_warm_ready(&fake);
    // Replica b runs a configuration without the key and still sees the pod unclaimed.
    let (b, calls) = backend_on(&fake, warm_config(2, 0), "faststeer-1", sealed()).await;
    relist(&b, &fake);
    relist(&a, &fake);
    let spec = request(&cfg, "faststeer-0");
    let CreateOutcome::Created(rec) = a.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    assert!(rec.warm);
    assert!(b.warm_round(Utc::now()).await.is_empty());
    assert!(
        calls_of(&calls)
            .iter()
            .any(|c| c.starts_with(&format!("DELETE {PODS}/{}", rec.pod_name)))
    );
    assert!(fake.lock().unwrap().pods.contains_key(&rec.pod_name));
    // Once b's watch shows the claim, the pod is a session there too, not a warm pod.
    relist(&b, &fake);
    assert!(b.lock().warm.is_empty());
    assert_eq!(b.get(&spec.id).unwrap().pod_name, rec.pod_name);
}

/// A shadow pod with the id of a claimed session (another name, created later) never replaces
/// it, live or on a relist (K-04).
#[tokio::test]
async fn a_shadow_of_a_claimed_session_is_ignored() {
    let fake: Fake = Arc::default();
    let _leases = with_lease_store(&fake);
    let cfg = warm_config(2, 1);
    let (b, _) = backend_on(&fake, cfg.clone(), "faststeer-0", StartOptions::default()).await;
    b.warm_round(Utc::now()).await;
    make_warm_ready(&fake);
    relist(&b, &fake);
    let spec = request(&cfg, "faststeer-0");
    let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    assert!(rec.warm);
    sync_named(&b, &fake, &rec.pod_name);
    // Someone copies the claimed pod under the session's own `fs-<id>` name.
    let mut shadow = fake.lock().unwrap().pods[&rec.pod_name].clone();
    shadow["metadata"]["name"] = json!(spec.id.pod_name());
    shadow["metadata"]["uid"] = json!("shadow-uid");
    shadow["metadata"]["creationTimestamp"] = json!(labels::format_time(Utc::now()));
    shadow["status"]["podIP"] = json!("203.0.113.66");
    fake.lock()
        .unwrap()
        .pods
        .insert(spec.id.pod_name(), shadow.clone());
    b.on_pod_event(Event::Apply(serde_json::from_value(shadow).unwrap()));
    assert_eq!(b.get(&spec.id).unwrap().pod_name, rec.pod_name);
    relist(&b, &fake);
    assert_eq!(b.get(&spec.id).unwrap().pod_name, rec.pod_name);
    assert_eq!(
        b.get(&spec.id).unwrap().pod_ip,
        Some("198.51.100.20".parse().unwrap())
    );
}

/// S2-03: a warm pod whose seal cannot be bound (the cluster refuses the re-seal) is deleted
/// at once and the key backs off; one that a mutating admission changed at create (here: a
/// node chosen at create) is deleted without being sealed. Neither is ever a warm pod.
#[tokio::test]
async fn s2_03_warm_pods_are_sealed_with_their_uid_or_deleted() {
    let fake: Fake = Arc::default();
    let cfg = warm_config(2, 1);
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    let name = warm_pod_name("faststeer", KEY, 0);
    let now = Utc::now();
    assert_eq!(
        b.warm_round(now).await,
        vec![WarmAction::Created(name.clone())]
    );
    let c = calls_of(&calls);
    assert_eq!(
        c,
        vec![format!("POST {PODS}?"), format!("PATCH {PODS}/{name}?")]
    );
    let sent: Pod = serde_json::from_value(body_of(&calls, "POST ")).unwrap();
    assert_eq!(
        verify_pod(&seal_key(), &sent),
        Err(crate::seal::SealError::Pending)
    );
    let bind = body_of(&calls, "PATCH ");
    let stored = fake.lock().unwrap().pods[&name].clone();
    assert_eq!(bind["metadata"]["uid"], stored["metadata"]["uid"]);
    assert!(
        bind.get("spec").is_none(),
        "the re-seal changes only the seal"
    );
    assert_eq!(
        bind["metadata"]["annotations"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec![SEAL_ANNOTATION]
    );
    let stored: Pod = serde_json::from_value(stored).unwrap();
    assert_eq!(verify_pod(&seal_key(), &stored), Ok(()));
    assert_eq!(b.lock().warm.len(), 1);

    // The re-seal is refused (an admission policy without the re-seal rule).
    let fake: Fake = Arc::default();
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    fake.lock().unwrap().hook = Some(Arc::new(|_: &mut FakeState, call: &str, _: &Value| {
        call.starts_with("PATCH ")
            .then(|| status(422, "Invalid", "denied by the admission policy"))
    }));
    assert!(b.warm_round(now).await.is_empty());
    assert_eq!(
        calls_of(&calls),
        vec![
            format!("POST {PODS}?"),
            format!("PATCH {PODS}/{name}?"),
            format!("DELETE {PODS}/{name}?"),
        ]
    );
    assert!(fake.lock().unwrap().pods.is_empty());
    assert!(b.lock().warm.is_empty());
    calls.lock().unwrap().clear();
    assert!(
        b.warm_round(now + chrono::Duration::seconds(1))
            .await
            .is_empty()
    );
    assert!(calls_of(&calls).is_empty(), "the key backs off");

    // A node chosen at create: deleted, never sealed.
    let fake: Fake = Arc::default();
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    fake.lock().unwrap().hook = Some(Arc::new(|st: &mut FakeState, call: &str, body: &Value| {
        if !call.starts_with(&format!("POST {PODS}")) {
            return None;
        }
        let mut body = body.clone();
        body["spec"]["nodeName"] = json!("node-the-attacker-controls");
        st.hook = None;
        let r = fake_responder_once(st, call, &body);
        Some(r)
    }));
    assert!(b.warm_round(now).await.is_empty());
    assert_eq!(
        calls_of(&calls),
        vec![format!("POST {PODS}?"), format!("DELETE {PODS}/{name}?")]
    );
    assert!(b.lock().warm.is_empty());
}

/// Creates a pod in the fake as its POST handler does (for hooks that change the request).
fn fake_responder_once(st: &mut FakeState, _call: &str, body: &Value) -> (u16, Value) {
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

/// S2-03, rolling update: a warm pod sealed by an earlier release is never claimed by a replica
/// with a key; it counts as stale, so the plan deletes it once its creator is gone.
#[tokio::test]
async fn s2_03_warm_pods_of_an_earlier_release_are_not_claimed() {
    let fake: Fake = Arc::default();
    let _leases = with_lease_store(&fake);
    let cfg = warm_config(2, 1);
    let (old, _) = backend_on(&fake, cfg.clone(), "faststeer-old", StartOptions::default()).await;
    let name = warm_pod_name("faststeer", KEY, 0);
    old.warm_round(Utc::now()).await;
    {
        // What the earlier release wrote: a `v1` seal, issued at the creation.
        let mut st = fake.lock().unwrap();
        let p = st.pods.get_mut(&name).unwrap();
        let mut pod: Pod = serde_json::from_value(p.clone()).unwrap();
        let created = crate::record::to_chrono(pod.metadata.creation_timestamp.as_ref().unwrap());
        crate::seal::legacy_seal(&seal_key(), &mut pod, created);
        *p = serde_json::to_value(&pod).unwrap();
    }
    make_warm_ready(&fake);
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    b.lock().legacy_before = Some(Utc::now() + chrono::Duration::seconds(5));
    relist(&b, &fake);
    assert_eq!(
        b.lock().warm.len(),
        1,
        "accepted: it existed before the start"
    );
    let spec = request(&cfg, "faststeer-0");
    assert_eq!(
        b.warm_candidates(&spec),
        vec![(name.clone(), Err("sealed by an earlier release".into()))]
    );
    calls.lock().unwrap().clear();
    let CreateOutcome::Created(rec) = b.create(&spec).await.unwrap() else {
        panic!("not created");
    };
    assert!(!rec.warm);
    assert!(
        calls_of(&calls)
            .iter()
            .all(|c| !c.starts_with(&format!("PATCH {PODS}/{name}")))
    );
    // While its creator may be alive it is kept and not counted: a bound one is created.
    assert_eq!(
        b.warm_round(Utc::now()).await,
        vec![WarmAction::Created(warm_pod_name("faststeer", KEY, 1))]
    );
    // Its creator is not a live replica: deleted as stale.
    assert!(b.refresh_replicas().await);
    let actions = b.warm_round(Utc::now()).await;
    assert!(
        actions.contains(&WarmAction::Deleted(name.clone(), WarmDelete::Stale)),
        "{actions:?}"
    );
}

/// S2-03: a pod left with a pending seal (its creator died between the create and the re-seal)
/// is deleted by any replica's reaper after the grace, with its UID as precondition; a fresh one
/// is left to its creator.
#[tokio::test]
async fn s2_03_the_reaper_deletes_pods_left_with_a_pending_seal() {
    let fake: Fake = Arc::default();
    let cfg = warm_config(2, 0);
    let (b, calls) = backend_on(&fake, cfg.clone(), "faststeer-0", sealed()).await;
    let put = |uid: &str, age: i64| -> String {
        let spec = request(&cfg, "faststeer-gone");
        let mut pod = crate::pod::build_session_pod(&spec, &cfg, Utc::now()).unwrap();
        let created = Utc::now() - chrono::Duration::seconds(age);
        crate::seal::seal_pod(&seal_key(), &mut pod, created);
        let name = spec.id.pod_name();
        let mut v = serde_json::to_value(&pod).unwrap();
        v["metadata"]["uid"] = json!(uid);
        v["metadata"]["resourceVersion"] = json!("1");
        v["metadata"]["creationTimestamp"] = json!(labels::format_time(created));
        fake.lock().unwrap().pods.insert(name.clone(), v);
        name
    };
    let left = put("uid-left", 120);
    let fresh = put("uid-fresh", 5);
    relist(&b, &fake);
    assert!(b.list(&SessionFilter::default()).is_empty());
    assert_eq!(b.lock().unbound.len(), 2);
    calls.lock().unwrap().clear();
    let actions = b.reap_once(Utc::now()).await;
    assert!(
        actions.contains(&crate::backend::reap::Action::UnboundDeleted(left.clone())),
        "{actions:?}"
    );
    let del = body_of(&calls, &format!("DELETE {PODS}/{left}"));
    assert_eq!(del["preconditions"]["uid"], "uid-left");
    assert!(
        calls_of(&calls)
            .iter()
            .all(|c| !c.starts_with(&format!("DELETE {PODS}/{fresh}")))
    );
}

/// Cluster test regression (night 4): a claimed warm session and a session another replica
/// started end at the same time; every replica announces both ends, whatever order the pods go
/// away in, with seals bound to the pods' UIDs (the claim re-seals, the end patch adds only
/// unsealed annotations).
#[tokio::test]
async fn both_replicas_announce_the_end_of_a_claimed_and_a_cold_session() {
    let fake: Fake = Arc::default();
    let leases = with_lease_store(&fake);
    let deleted: Arc<StdMutex<Vec<Value>>> = Arc::default();
    {
        let store = lease_hook(leases.clone());
        let seen = deleted.clone();
        fake.lock().unwrap().hook = Some(Arc::new(
            move |st: &mut FakeState, call: &str, body: &Value| {
                if let Some(n) = call
                    .strip_prefix(&format!("DELETE {PODS}/"))
                    .and_then(|r| r.split('?').next())
                    && let Some(p) = st.pods.get(n)
                {
                    seen.lock().unwrap().push(p.clone());
                }
                store(st, call, body)
            },
        ));
    }
    let cfg = warm_config(2, 1);
    let (a, _) = backend_on(&fake, cfg.clone(), "faststeer-wa", sealed()).await;
    let (b, _) = backend_on(&fake, cfg.clone(), "faststeer-wb", sealed()).await;
    a.warm_round(Utc::now()).await;
    make_warm_ready(&fake);
    relist(&a, &fake);
    relist(&b, &fake);
    let mut events_a = a.subscribe();
    let mut events_b = b.subscribe();
    let sb = request(&cfg, "faststeer-wb");
    let CreateOutcome::Created(claimed) = b.create(&sb).await.unwrap() else {
        panic!("not created");
    };
    assert!(claimed.warm);
    let sa = request(&cfg, "faststeer-wa");
    let CreateOutcome::Created(cold) = a.create(&sa).await.unwrap() else {
        panic!("not created");
    };
    assert!(!cold.warm);
    relist(&a, &fake);
    relist(&b, &fake);
    for r in [&a, &b] {
        assert!(r.get(&sa.id).is_some() && r.get(&sb.id).is_some());
    }
    b.end(&sb.id, EndReason::ClientClosed, None).await.unwrap();
    a.end(&sa.id, EndReason::ClientClosed, None).await.unwrap();
    // The watch delivers the deletions, the cold pod first.
    let gone = deleted.lock().unwrap().clone();
    assert_eq!(gone.len(), 2);
    for p in gone.iter().rev() {
        for r in [&a, &b] {
            r.on_pod_event(Event::Delete(serde_json::from_value(p.clone()).unwrap()));
        }
    }
    for events in [&mut events_a, &mut events_b] {
        let mut ended = Vec::new();
        while let Ok(e) = events.try_recv() {
            if let SessionEvent::Ended(r) = e {
                ended.push(r.spec.id.clone());
            }
        }
        ended.sort();
        ended.dedup();
        let mut want = vec![sa.id.clone(), sb.id.clone()];
        want.sort();
        assert_eq!(ended, want);
    }
    assert!(a.get(&sb.id).is_none() && b.get(&sa.id).is_none());
}
