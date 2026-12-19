//! Gated integration tests against a real cluster (kind in CI): create -> ready -> end, the team
//! limit, a start failure; attach/detach with idle reaping; a CDP session on the pinned
//! `chromedp/headless-shell`; the warm pool (two replicas replenish one pool, concurrent claims,
//! slot accounting, replenish after a claim); optionally the egress probe. Run only with
//! `FASTSTEER_TEST_KUBECONFIG` (path to a kubeconfig); `FASTSTEER_TEST_NAMESPACE` picks the
//! namespace (default `default`). A stand-in HTTP server (`agnhost netexec` on port 3000)
//! replaces the Playwright server so no Playwright image is needed.
//!
//! - `FASTSTEER_TEST_POD_NETWORK=1`: the test process can reach pod IPs (for example a route to
//!   the kind pod CIDR), so CDP readiness is checked through the pod address as in the broker;
//!   otherwise `/json/version` is read through the API server's pod proxy.
//! - `FASTSTEER_TEST_BROKER_IMAGE`: the broker image (loaded into the cluster) for the egress
//!   probe test and the DevTools forwarder of CDP pods; without it the probe test is skipped
//!   and the CDP session must be refused at create.

use std::sync::Arc;
use std::time::Duration;

use faststeer_core::config::{
    EgressCheckConfig, EgressVerify, PlaywrightVersionConfig, TeamSettings,
};
use faststeer_core::labels::annotation;
use faststeer_core::testing::fixtures::{cdp_spec, playwright_spec};
use faststeer_core::{
    Config, CreateOutcome, EndReason, ReplicaId, SessionBackend, SessionEvent, SessionId,
    SessionSpec, SessionState,
};
use faststeer_k8s::{BROWSER_CONTAINER, KubeBackend, StartOptions};
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::Pod;
use kube::Client;
use kube::api::{Api, DeleteParams, ListParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use tokio_util::sync::CancellationToken;

const AGNHOST: &str = "registry.k8s.io/e2e-test-images/agnhost:2.53";
const MISSING_IMAGE: &str = "registry.invalid/faststeer/missing:1";
/// The CDP image pin of the chart (`config.cdp.image`) and of `tests/kind/lib.sh` (`CDP_IMAGE`).
const HEADLESS_SHELL: &str = "docker.io/chromedp/headless-shell:159.0.8154.59@sha256:61b560cea3966a0a935563cc1c4a17b92541bde7b75901301aef75576644d496";

fn cluster_env() -> Option<(String, String)> {
    let path = std::env::var("FASTSTEER_TEST_KUBECONFIG")
        .ok()
        .filter(|s| !s.is_empty())?;
    let ns = std::env::var("FASTSTEER_TEST_NAMESPACE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".into());
    Some((path, ns))
}

async fn client(path: &str) -> Client {
    let kc = Kubeconfig::read_from(path)
        .expect("FASTSTEER_TEST_KUBECONFIG is not a readable kubeconfig");
    let config = kube::Config::from_custom_kubeconfig(kc, &KubeConfigOptions::default())
        .await
        .expect("kubeconfig");
    Client::try_from(config).expect("Kubernetes client")
}

fn spec(image: &str) -> SessionSpec {
    let mut s = playwright_spec("it", "alice@example.com");
    s.image.image = image.into();
    s.image.server_image = None;
    s.holder = ReplicaId {
        pod_name: "faststeer-it".into(),
        pod_uid: "00000000-0000-4000-8000-000000000000".into(),
    };
    s
}

fn test_config(ns: &str, instance: &str, max_sessions: u32) -> Config {
    Config {
        sessions: faststeer_core::config::SessionsConfig {
            namespace: ns.to_string(),
            instance: instance.to_string(),
            service_account_name: "default".into(),
            ..Default::default()
        },
        teams: vec![TeamSettings {
            name: Some("it".into()),
            max_sessions: Some(max_sessions),
            ..Default::default()
        }],
        egress: EgressCheckConfig {
            verify: EgressVerify::Off,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Replaces the Playwright server of Playwright pods by `agnhost netexec` on port 3000; CDP pods
/// stay as built.
fn agnhost_hook() -> faststeer_k8s::PodHook {
    Arc::new(|pod: &mut Pod| {
        let spec = pod.spec.as_mut().expect("pod spec");
        let playwright = spec.containers.iter().any(|c| {
            c.ports
                .iter()
                .flatten()
                .any(|p| p.name.as_deref() == Some(faststeer_k8s::PLAYWRIGHT_PORT_NAME))
        });
        if !playwright {
            return;
        }
        spec.init_containers = None;
        for c in &mut spec.containers {
            if c.name == BROWSER_CONTAINER {
                c.command = None;
                c.args = Some(vec!["netexec".into(), "--http-port=3000".into()]);
            }
        }
    })
}

async fn cleanup(client: Client, ns: &str, instance: &str) {
    let selector = format!("faststeer.franshub.io/instance={instance}");
    let lp = ListParams::default().labels(&selector);
    let dp = DeleteParams {
        grace_period_seconds: Some(0),
        ..Default::default()
    };
    let _ = Api::<Pod>::namespaced(client.clone(), ns)
        .delete_collection(&dp, &lp)
        .await;
    let _ = Api::<Lease>::namespaced(client, ns)
        .delete_collection(&dp, &lp)
        .await;
}

/// Writes the broker's own log lines (`faststeer_k8s`, debug and above) to the test output, so a
/// failure in CI shows why the broker skipped, deleted or refused something.
struct BrokerLog;

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0.insert_str(0, &format!("{value:?} "));
        } else {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }
    }
}

impl tracing::Subscriber for BrokerLog {
    fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
        m.target().starts_with("faststeer_k8s") && *m.level() <= tracing::Level::DEBUG
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut f = Fields(String::new());
        e.record(&mut f);
        eprintln!(
            "[broker {} {}] {}",
            e.metadata().level(),
            e.metadata().target(),
            f.0.trim_end()
        );
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

async fn run_gated<F, Fut>(name: &str, f: F)
where
    F: FnOnce(Client, String, String) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Some((path, ns)) = cluster_env() else {
        eprintln!(
            "skipped {name}: set FASTSTEER_TEST_KUBECONFIG to a kubeconfig (and optionally FASTSTEER_TEST_NAMESPACE) to run the cluster tests"
        );
        return;
    };
    let _ = tracing::subscriber::set_global_default(BrokerLog);
    let client = client(&path).await;
    let instance = format!("fs-it-{}", &SessionId::generate().as_str()[..8]);
    let run = tokio::spawn(f(client.clone(), ns.clone(), instance.clone())).await;
    cleanup(client, &ns, &instance).await;
    if let Err(e) = run {
        std::panic::resume_unwind(e.into_panic());
    }
}

async fn wait_for_end(
    events: &mut tokio::sync::broadcast::Receiver<SessionEvent>,
    id: &SessionId,
) -> Arc<faststeer_core::SessionRecord> {
    match wait_for_ends(events, std::slice::from_ref(id)).await {
        Ok(mut ended) => ended.remove(id).expect("ended"),
        Err(_) => panic!("session {id}: its pod did not disappear within 90 seconds"),
    }
}

/// Waits for the `Ended` events of all `ids`, in any order (the pods of sessions ended together
/// go away in any order, and an event read while waiting for another session must count).
/// `Err` with the ids still missing after 90 seconds.
async fn wait_for_ends(
    events: &mut tokio::sync::broadcast::Receiver<SessionEvent>,
    ids: &[SessionId],
) -> Result<std::collections::BTreeMap<SessionId, Arc<faststeer_core::SessionRecord>>, Vec<SessionId>>
{
    let mut ended = std::collections::BTreeMap::new();
    let _ = tokio::time::timeout(Duration::from_secs(90), async {
        while ended.len() < ids.len() {
            match events.recv().await {
                Ok(SessionEvent::Ended(r)) if ids.contains(&r.spec.id) => {
                    ended.insert(r.spec.id.clone(), r);
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    eprintln!("the event stream skipped {n} events");
                }
                Err(e) => panic!("event stream closed: {e}"),
            }
        }
    })
    .await;
    let missing: Vec<SessionId> = ids
        .iter()
        .filter(|id| !ended.contains_key(*id))
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(ended)
    } else {
        Err(missing)
    }
}

/// What the replicas and the cluster say about sessions whose end was not announced.
async fn end_diagnostics(replicas: &[&KubeBackend], pods: &Api<Pod>, ids: &[SessionId]) -> String {
    let mut out = String::new();
    for id in ids {
        out.push_str(&format!("session {id}:\n"));
        for r in replicas {
            let rec = r.get(id);
            out.push_str(&format!(
                "  replica {}: {:?}\n",
                r.replica().pod_name,
                rec.as_ref().map(|r| (
                    r.state,
                    r.pod_name.clone(),
                    r.pod_uid.clone(),
                    r.end_reason
                ))
            ));
        }
        let lp = ListParams::default().labels(&format!("faststeer.franshub.io/session-id={id}"));
        match pods.list(&lp).await {
            Ok(l) if l.items.is_empty() => out.push_str("  pods: none\n"),
            Ok(l) => {
                for p in l.items {
                    out.push_str(&format!(
                        "  pod {} uid={:?} deleting={} phase={:?} annotations={:?}\n",
                        p.metadata.name.as_deref().unwrap_or_default(),
                        p.metadata.uid,
                        p.metadata.deletion_timestamp.is_some(),
                        p.status.as_ref().and_then(|s| s.phase.clone()),
                        annotations(&p).keys().collect::<Vec<_>>()
                    ));
                }
            }
            Err(e) => out.push_str(&format!("  pods: {e}\n")),
        }
    }
    out
}

async fn scenario(client: Client, ns: String, instance: String) {
    let cfg = test_config(&ns, &instance, 1);
    let hook = agnhost_hook();
    let shutdown = CancellationToken::new();
    let b = KubeBackend::start_with(
        client.clone(),
        Arc::new(cfg),
        ReplicaId {
            pod_name: "faststeer-it".into(),
            pod_uid: "00000000-0000-4000-8000-000000000000".into(),
        },
        shutdown.clone(),
        StartOptions {
            pod_hook: Some(hook),
            broker_namespace: Some(ns.clone()),
            ..Default::default()
        },
    )
    .await
    .expect("start");
    assert!(
        b.wait_synced(Duration::from_secs(30)).await,
        "the watch cache did not sync within 30 seconds"
    );
    let leases: Api<Lease> = Api::namespaced(client.clone(), &ns);
    let pods: Api<Pod> = Api::namespaced(client.clone(), &ns);
    let mut events = b.subscribe();
    let slot0 = faststeer_k8s::slot_lease_name(
        &instance,
        &faststeer_core::TeamName::parse("it").expect("team"),
        0,
    );

    // create -> ready -> end
    let s = spec(AGNHOST);
    let CreateOutcome::Created(rec) = b.create(&s).await.expect("create") else {
        panic!("the first session did not get a slot");
    };
    assert_eq!(rec.state, SessionState::Starting);
    let lease = leases.get(&slot0).await.expect("slot lease");
    assert_eq!(
        lease.spec.and_then(|l| l.holder_identity).as_deref(),
        Some(s.id.as_str())
    );
    assert_eq!(
        b.create(&spec(AGNHOST)).await.expect("second create"),
        CreateOutcome::NoSlot,
        "the team limit is 1"
    );
    let ready = b
        .wait_ready(&s.id, Duration::from_secs(180))
        .await
        .expect("the session did not become ready");
    assert_eq!(ready.state, SessionState::Ready);
    assert!(ready.upstream().is_some());
    assert!(ready.node.is_some());
    let live = pods.get(&s.id.pod_name()).await.expect("session pod");
    let ps = live.spec.expect("pod spec");
    assert_eq!(ps.automount_service_account_token, Some(false));
    assert_eq!(ps.enable_service_links, Some(false));
    assert_eq!(
        ps.security_context.and_then(|c| c.run_as_non_root),
        Some(true)
    );
    b.end(&s.id, EndReason::ClientClosed, None)
        .await
        .expect("end");
    assert!(
        leases.get_opt(&slot0).await.expect("get lease").is_none(),
        "the slot is released right after the delete call"
    );
    let ended = wait_for_end(&mut events, &s.id).await;
    assert_eq!(ended.end_reason, Some(EndReason::ClientClosed));
    assert!(b.get(&s.id).is_none());
    b.end(&s.id, EndReason::ClientClosed, None)
        .await
        .expect("end is idempotent");

    // A start failure ends the session and frees the slot.
    let s = spec(MISSING_IMAGE);
    let CreateOutcome::Created(_) = b.create(&s).await.expect("create") else {
        panic!("the slot was not free again");
    };
    let f = b
        .wait_ready(&s.id, Duration::from_secs(120))
        .await
        .expect_err("a missing image cannot become ready");
    assert!(
        matches!(f.reason, EndReason::ImagePull | EndReason::StartupTimeout),
        "{f:?}"
    );
    assert!(leases.get_opt(&slot0).await.expect("get lease").is_none());
    let ended = wait_for_end(&mut events, &s.id).await;
    assert_eq!(ended.end_reason, Some(f.reason));
    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_ready_end_on_a_cluster() {
    run_gated("create_ready_end_on_a_cluster", scenario).await;
}

async fn start(
    client: &Client,
    ns: &str,
    instance: &str,
    max: u32,
    broker_image: Option<String>,
    verify: EgressVerify,
) -> (Arc<KubeBackend>, CancellationToken) {
    let mut cfg = test_config(ns, instance, max);
    cfg.egress.verify = verify;
    let shutdown = CancellationToken::new();
    let b = KubeBackend::start_with(
        client.clone(),
        Arc::new(cfg),
        ReplicaId {
            pod_name: "faststeer-it2".into(),
            pod_uid: String::new(),
        },
        shutdown.clone(),
        StartOptions {
            pod_hook: Some(agnhost_hook()),
            broker_namespace: Some(ns.to_string()),
            broker_image,
            verify_cdp: std::env::var("FASTSTEER_TEST_POD_NETWORK").is_ok_and(|v| v == "1"),
            reaper_interval: Some(Duration::from_secs(3)),
            ..Default::default()
        },
    )
    .await
    .expect("start");
    assert!(
        b.wait_synced(Duration::from_secs(30)).await,
        "the watch cache did not sync within 30 seconds"
    );
    (b, shutdown)
}

fn annotations(p: &Pod) -> std::collections::BTreeMap<String, String> {
    p.metadata.annotations.clone().unwrap_or_default()
}

async fn attach_idle_and_cdp(client: Client, ns: String, instance: String) {
    let broker_image = std::env::var("FASTSTEER_TEST_BROKER_IMAGE").ok();
    let (b, shutdown) = start(
        &client,
        &ns,
        &instance,
        2,
        broker_image.clone(),
        EgressVerify::Off,
    )
    .await;
    let pods: Api<Pod> = Api::namespaced(client.clone(), &ns);
    let leases: Api<Lease> = Api::namespaced(client.clone(), &ns);
    let mut events = b.subscribe();

    let replica = leases
        .get("fs-replica-faststeer-it2")
        .await
        .expect("the replica lease exists after start");
    assert_eq!(
        replica.spec.and_then(|s| s.holder_identity).as_deref(),
        Some("faststeer-it2")
    );

    // An explicit session with an 8 s idle TTL: kept while attached, reaped once detached.
    let mut s = spec(AGNHOST);
    s.implicit = false;
    s.ttl.idle = Duration::from_secs(8);
    s.holder.pod_name = "faststeer-it2".into();
    let CreateOutcome::Created(_) = b.create(&s).await.expect("create") else {
        panic!("no slot");
    };
    b.wait_ready(&s.id, Duration::from_secs(180))
        .await
        .expect("the session did not become ready");
    b.attach(&s.id).await.expect("attach");
    let p = pods.get(&s.id.pod_name()).await.expect("pod");
    assert_eq!(
        annotations(&p)
            .get(annotation::ATTACHMENTS)
            .map(String::as_str),
        Some(r#"{"faststeer-it2":1}"#)
    );
    assert!(!annotations(&p).contains_key(annotation::IDLE_SINCE));
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(
        b.get(&s.id).is_some_and(|r| r.end_reason.is_none()),
        "an attached session is not idle"
    );
    b.detach(&s.id).await.expect("detach");
    let p = pods.get(&s.id.pod_name()).await.expect("pod");
    assert_eq!(
        annotations(&p)
            .get(annotation::ATTACHMENTS)
            .map(String::as_str),
        Some("{}")
    );
    assert!(annotations(&p).contains_key(annotation::IDLE_SINCE));
    let ended = wait_for_end(&mut events, &s.id).await;
    assert_eq!(ended.end_reason, Some(EndReason::IdleTimeout));
    assert_eq!(
        ended.end_message.as_deref(),
        Some("no client was attached for 8 seconds (idle TTL)")
    );

    // A CDP session on the pinned headless shell.
    let mut c = cdp_spec("it", "alice@example.com");
    c.image.image = HEADLESS_SHELL.into();
    c.image.version = "159".into();
    c.holder.pod_name = "faststeer-it2".into();
    if broker_image.is_none() {
        // No broker image, no forwarder: the session is refused, never started unauthenticated.
        let e = b
            .create(&c)
            .await
            .expect_err("a CDP session without the broker image");
        assert!(e.to_string().contains("DevTools forwarder"), "{e}");
        shutdown.cancel();
        return;
    }
    let CreateOutcome::Created(_) = b.create(&c).await.expect("create cdp") else {
        panic!("no slot for the CDP session");
    };
    let cdp_started = std::time::Instant::now();
    let ready = match b.wait_ready(&c.id, Duration::from_secs(240)).await {
        Ok(ready) => ready,
        Err(e) => {
            let mut logs = String::new();
            for previous in [false, true] {
                let params = kube::api::LogParams {
                    container: Some("browser".into()),
                    previous,
                    tail_lines: Some(80),
                    ..Default::default()
                };
                let text = pods
                    .logs(&c.id.pod_name(), &params)
                    .await
                    .unwrap_or_else(|err| format!("<no logs: {err}>"));
                logs.push_str(&format!("--- previous={previous}\n{text}\n"));
            }
            panic!("the CDP session did not become ready: {e:?}\n{logs}");
        }
    };
    eprintln!("CDP session ready after {:?}", cdp_started.elapsed());
    assert_eq!(ready.spec.image.port, faststeer_k8s::DEVTOOLS_PORT);
    let live = pods.get(&c.id.pod_name()).await.expect("cdp pod");
    let browser = &live.spec.as_ref().expect("spec").containers[0];
    // S2-02: the kubelet probes the forwarder's port over TCP only; the broker's authenticated
    // `/json/version` check is the readiness of CDP sessions.
    let probe = browser.readiness_probe.as_ref().expect("readiness probe");
    assert!(probe.http_get.is_none());
    assert_eq!(
        probe.tcp_socket.as_ref().map(|t| t.port.clone()),
        Some(
            k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(i32::from(
                faststeer_k8s::DEVTOOLS_PORT
            ))
        )
    );
    // S2-11: the pod carries only public data: the installation's public key and its own UID
    // through the downward API; no DevTools secret, and nothing in the stored pod (as anyone who
    // may read pods sees it) looks like the old per-pod key.
    let signer = b.devtools_signer();
    assert_eq!(
        faststeer_k8s::devtools_public_key_of(&live).as_ref(),
        Some(signer.public_key())
    );
    let env = live.spec.as_ref().unwrap().containers[0]
        .env
        .clone()
        .unwrap_or_default();
    let uid_env = env
        .iter()
        .find(|e| e.name == faststeer_k8s::DEVTOOLS_POD_UID_ENV)
        .expect("the pod UID variable");
    assert_eq!(uid_env.value, None);
    assert_eq!(
        uid_env
            .value_from
            .as_ref()
            .and_then(|v| v.field_ref.as_ref())
            .map(|f| f.field_path.as_str()),
        Some("metadata.uid")
    );
    let live_json = serde_json::to_string(&live).expect("pod json");
    assert!(!live_json.contains("FASTSTEER_DEVTOOLS_KEY"), "{live_json}");
    assert!(!live_json.contains("secretKeyRef"), "{live_json}");
    for e in &env {
        assert!(
            e.value_from.is_none() || e.name == faststeer_k8s::DEVTOOLS_POD_UID_ENV,
            "{}",
            e.name
        );
    }
    let pod_uid = live.metadata.uid.clone().expect("the pod's UID");
    let inits = live
        .spec
        .as_ref()
        .unwrap()
        .init_containers
        .clone()
        .unwrap_or_default();
    assert_eq!(
        inits
            .iter()
            .map(|i| (i.name.as_str(), i.image.as_deref()))
            .collect::<Vec<_>>(),
        [(
            faststeer_k8s::FORWARDER_INIT_CONTAINER,
            broker_image.as_deref()
        )]
    );
    // With the installation's signature for the pod's UID the forwarder relays to Chrome; with
    // another key or for another UID nothing answers. Checked first, while the session is surely
    // alive: an explicit session nobody attaches to is ended as idle after 300 s, and slow steps
    // before this check once let that happen.
    if let Some(ip) = ready.pod_ip
        && std::env::var("FASTSTEER_TEST_POD_NETWORK").is_ok_and(|v| v == "1")
    {
        let addr = std::net::SocketAddr::new(ip, faststeer_k8s::DEVTOOLS_PORT);
        let t = Duration::from_secs(5);
        if !faststeer_k8s::json_version_answers(addr, Some((&*signer, pod_uid.as_str())), t).await {
            panic!(
                "the forwarder did not relay an authenticated /json/version {:?} after the create\n{}",
                cdp_started.elapsed(),
                cdp_diagnostics(&b, &pods, &c.id, addr, &pod_uid).await
            );
        }
        let wrong = faststeer_core::devtools::DevtoolsSigner::from_seed(&[0u8; 32]);
        assert!(
            !faststeer_k8s::json_version_answers(addr, Some((&wrong, pod_uid.as_str())), t).await
        );
        let other_uid = "00000000-0000-4000-8000-000000000000";
        assert!(!faststeer_k8s::json_version_answers(addr, Some((&*signer, other_uid)), t).await);
        assert_eq!(b.devtools_pod_uid(addr).as_deref(), Some(pod_uid.as_str()));
    }
    // Unauthenticated nothing answers, not even through the API server's pod proxy. The
    // request is bounded: no answer at all is as good as a refusal.
    let path = format!(
        "/api/v1/namespaces/{ns}/pods/{}:{}/proxy/json/version",
        c.id.pod_name(),
        faststeer_k8s::DEVTOOLS_PORT
    );
    let proxy_started = std::time::Instant::now();
    let unauthenticated = tokio::time::timeout(
        Duration::from_secs(20),
        client.request_text(http::Request::get(path).body(Vec::new()).expect("request")),
    )
    .await;
    eprintln!(
        "unauthenticated /json/version through the API server proxy: {:?} after {:?}",
        unauthenticated
            .as_ref()
            .map(|r| r.as_ref().map(|b| b.len())),
        proxy_started.elapsed()
    );
    if let Ok(Ok(body)) = &unauthenticated {
        assert!(!body.contains("webSocketDebuggerUrl"), "{body}");
    }
    b.attach(&c.id).await.expect("attach cdp");
    b.detach(&c.id).await.expect("detach cdp");
    b.end(&c.id, EndReason::EndedByUser, None)
        .await
        .expect("end cdp");
    let ended = wait_for_end(&mut events, &c.id).await;
    assert_eq!(ended.end_reason, Some(EndReason::EndedByUser));
    let slots = leases
        .list(&ListParams::default().labels(&format!(
            "faststeer.franshub.io/instance={instance},faststeer.franshub.io/slot=true"
        )))
        .await
        .expect("list slots");
    assert!(slots.items.is_empty(), "every slot is released");
    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attach_idle_and_cdp_on_a_cluster() {
    run_gated("attach_idle_and_cdp_on_a_cluster", attach_idle_and_cdp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_probe_on_a_cluster() {
    let Some(image) = std::env::var("FASTSTEER_TEST_BROKER_IMAGE")
        .ok()
        .filter(|s| !s.is_empty())
    else {
        eprintln!(
            "skipped egress_probe_on_a_cluster: set FASTSTEER_TEST_BROKER_IMAGE to the broker image loaded into the cluster"
        );
        return;
    };
    run_gated(
        "egress_probe_on_a_cluster",
        move |client, ns, instance| async move {
            let (b, shutdown) =
                start(&client, &ns, &instance, 1, Some(image), EgressVerify::Warn).await;
            let status = tokio::time::timeout(Duration::from_secs(240), async {
                loop {
                    let e = b.status().egress;
                    if !matches!(e, faststeer_core::EgressStatus::Unknown) {
                        return e;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            })
            .await
            .expect("the egress probe gave no definitive result within 240 seconds");
            eprintln!("egress probe: {status:?}");
            match std::env::var("FASTSTEER_TEST_EGRESS_EXPECT").as_deref() {
                Ok("enforced") => assert!(matches!(
                    status,
                    faststeer_core::EgressStatus::Enforced { .. }
                )),
                Ok("not_enforced") => assert!(matches!(
                    status,
                    faststeer_core::EgressStatus::NotEnforced { .. }
                )),
                _ => {}
            }
            shutdown.cancel();
        },
    )
    .await;
}

/// A request of team `it` for the warm pool image, resolved like the broker does.
fn warm_request(cfg: &Config, replica: &str) -> SessionSpec {
    let mut s = spec(AGNHOST);
    s.image = cfg
        .image_map()
        .resolve_playwright(
            &faststeer_core::playwright::UaVersion::Missing,
            Some("1.65".parse().expect("minor")),
            faststeer_core::BrowserName::Chromium,
        )
        .expect("the warm pool image resolves");
    s.holder.pod_name = replica.into();
    // Explicit, so the reaper does not orphan it while the test waits for the replenish.
    s.implicit = false;
    s
}

async fn warm_ready(b: &KubeBackend, pods: &Api<Pod>, want: u32, what: &str) {
    let ok = tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            if b.status().warm.first().is_some_and(|w| w.ready >= want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
    if ok.is_err() {
        // The broker's own lines above say why it skipped or deleted warm pods; these are the
        // warm pods as the API server has them now (DevTools wiring included).
        let selector = "faststeer.franshub.io/warm=true";
        let dump: Vec<String> = pods
            .list(&ListParams::default().labels(selector))
            .await
            .map(|l| l.items)
            .unwrap_or_default()
            .iter()
            .map(|p| {
                format!(
                    "{} uid={:?} deleting={} seal={:?} status={}\nspec={}",
                    p.metadata.name.as_deref().unwrap_or_default(),
                    p.metadata.uid,
                    p.metadata.deletion_timestamp.is_some(),
                    annotations(p).get("faststeer.franshub.io/seal").map(|v| v
                        .split('.')
                        .take(2)
                        .collect::<Vec<_>>()
                        .join(".")),
                    serde_json::to_string(&p.status).unwrap_or_default(),
                    faststeer_k8s::warm::spec_for_log(p)
                )
            })
            .collect();
        panic!(
            "{what}: no Ready warm pod within 180 seconds; pool {:?}\nwarm pods in the cluster:\n{}",
            b.status().warm,
            dump.join("\n")
        );
    }
}

async fn warm_pool(client: Client, ns: String, instance: String) {
    let mut cfg = test_config(&ns, &instance, 2);
    cfg.playwright.live_view = false;
    cfg.playwright.versions = vec![PlaywrightVersionConfig {
        minor: "1.65".parse().expect("minor"),
        image: AGNHOST.into(),
        server_image: AGNHOST.into(),
        browsers: vec![faststeer_core::BrowserName::Chromium],
        channels: vec![],
        run_as_user: 1001,
    }];
    cfg.defaults.warm_pool = Some([("playwright-1.65".to_string(), 1)].into());
    let cfg = Arc::new(cfg);
    let shutdown = CancellationToken::new();
    let mut replicas = Vec::new();
    for name in ["faststeer-wa", "faststeer-wb"] {
        let b = KubeBackend::start_with(
            client.clone(),
            cfg.clone(),
            ReplicaId {
                pod_name: name.into(),
                pod_uid: String::new(),
            },
            shutdown.clone(),
            StartOptions {
                pod_hook: Some(agnhost_hook()),
                broker_namespace: Some(ns.clone()),
                warm_interval: Some(Duration::from_secs(1)),
                reaper_interval: Some(Duration::from_secs(3)),
                seal_key: Some(warm_seal_key()),
                ..Default::default()
            },
        )
        .await
        .expect("start");
        assert!(b.wait_synced(Duration::from_secs(30)).await);
        replicas.push(b);
    }
    let (a, b) = (replicas[0].clone(), replicas[1].clone());
    let pods: Api<Pod> = Api::namespaced(client.clone(), &ns);
    let leases: Api<Lease> = Api::namespaced(client.clone(), &ns);
    let warm_selector =
        format!("faststeer.franshub.io/instance={instance},faststeer.franshub.io/warm=true");
    let warm_pods = || {
        let pods = pods.clone();
        let lp = ListParams::default().labels(&warm_selector);
        async move { pods.list(&lp).await.expect("list warm pods").items }
    };

    // Both replicas replenish one pool of one pod: the names collide instead of overshooting.
    warm_ready(&a, &pods, 1, "first fill").await;
    warm_ready(&b, &pods, 1, "first fill seen by the second replica").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let warm = warm_pods().await;
    let live: Vec<&Pod> = warm
        .iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .collect();
    assert_eq!(live.len(), 1, "one warm pod for a pool of one");
    let w = live[0];
    let wl = w.metadata.labels.clone().unwrap_or_default();
    assert!(!wl.contains_key("faststeer.franshub.io/team"));
    assert!(!wl.contains_key("faststeer.franshub.io/session-id"));
    assert!(!annotations(w).contains_key(annotation::TOKEN_SHA256));
    let warm_name = w.metadata.name.clone().expect("name");
    let warm_deadline = w.spec.as_ref().and_then(|s| s.active_deadline_seconds);

    // One request on each replica at once: exactly one claims the warm pod, the other starts a
    // pod; each holds one slot.
    let mut events = a.subscribe();
    let sa = warm_request(&cfg, "faststeer-wa");
    let sb = warm_request(&cfg, "faststeer-wb");
    // The broker's own view of the candidates, printed when the claim does not happen.
    let view = format!(
        "replica faststeer-wa: {:?}\nreplica faststeer-wb: {:?}",
        a.warm_candidates(&sa),
        b.warm_candidates(&sb)
    );
    eprintln!("warm candidates before the claims:\n{view}");
    let started = std::time::Instant::now();
    let (ra, rb) = tokio::join!(a.create(&sa), b.create(&sb));
    let (CreateOutcome::Created(ra), CreateOutcome::Created(rb)) =
        (ra.expect("create a"), rb.expect("create b"))
    else {
        panic!("a request found no slot (limit 2)");
    };
    if u8::from(ra.warm) + u8::from(rb.warm) != 1 {
        let live = warm_pods().await;
        let dump: Vec<String> = live
            .iter()
            .map(|p| serde_json::to_string(p).unwrap_or_default())
            .collect();
        panic!(
            "exactly one request must claim the single warm pod, but {} did\nbefore:\n{view}\nafter:\nreplica faststeer-wa: {:?}\nreplica faststeer-wb: {:?}\nwarm pods in the cluster:\n{}",
            u8::from(ra.warm) + u8::from(rb.warm),
            a.warm_candidates(&sa),
            b.warm_candidates(&sb),
            dump.join("\n")
        );
    }
    let (claimer, claimed, cold) = if ra.warm {
        (a.clone(), sa.clone(), sb.clone())
    } else {
        (b.clone(), sb.clone(), sa.clone())
    };
    let ready = claimer
        .wait_ready(&claimed.id, Duration::from_secs(60))
        .await
        .expect("the claimed session is ready");
    eprintln!("warm claim ready after {:?}", started.elapsed());
    assert!(ready.warm);
    assert_eq!(ready.pod_name, warm_name);
    let other = if ra.warm { b.clone() } else { a.clone() };
    other
        .wait_ready(&cold.id, Duration::from_secs(180))
        .await
        .expect("the cold session is ready");
    let p = pods.get(&warm_name).await.expect("claimed pod");
    let l = p.metadata.labels.clone().unwrap_or_default();
    assert_eq!(
        l.get("faststeer.franshub.io/team").map(String::as_str),
        Some("it")
    );
    assert_eq!(
        l.get("faststeer.franshub.io/session-id")
            .map(String::as_str),
        Some(claimed.id.as_str())
    );
    assert!(!l.contains_key("faststeer.franshub.io/warm"));
    let deadline = p.spec.as_ref().and_then(|s| s.active_deadline_seconds);
    assert!(
        deadline.is_some() && deadline < warm_deadline,
        "the claim lowers the deadline ({deadline:?} < {warm_deadline:?})"
    );
    let slots = leases
        .list(&ListParams::default().labels(&format!(
            "faststeer.franshub.io/instance={instance},faststeer.franshub.io/slot=true"
        )))
        .await
        .expect("list slots");
    let mut holders: Vec<String> = slots
        .items
        .iter()
        .filter_map(|l| l.spec.as_ref().and_then(|s| s.holder_identity.clone()))
        .collect();
    holders.sort();
    let mut want = vec![sa.id.to_string(), sb.id.to_string()];
    want.sort();
    assert_eq!(holders, want, "one slot per session");
    // Both replicas see the claimed session.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        other.get(&claimed.id).map(|r| r.pod_name.clone()),
        Some(warm_name.clone())
    );

    // The pool is replenished under another name.
    warm_ready(&a, &pods, 1, "replenish").await;
    let fresh = warm_pods().await;
    assert!(
        fresh
            .iter()
            .all(|p| p.metadata.name.as_deref() != Some(warm_name.as_str()))
    );

    // Both end; every slot is released.
    claimer
        .end(&claimed.id, EndReason::ClientClosed, None)
        .await
        .expect("end claimed");
    other
        .end(&cold.id, EndReason::ClientClosed, None)
        .await
        .expect("end cold");
    let both = [claimed.id.clone(), cold.id.clone()];
    match wait_for_ends(&mut events, &both).await {
        Ok(ended) => {
            for r in ended.values() {
                assert_eq!(r.end_reason, Some(EndReason::ClientClosed));
            }
        }
        Err(missing) => panic!(
            "no end announced by replica faststeer-wa within 90 seconds for {missing:?} (claimed {}, cold {})\n{}",
            claimed.id,
            cold.id,
            end_diagnostics(&[&a, &b], &pods, &missing).await
        ),
    }
    let slots = leases
        .list(&ListParams::default().labels(&format!(
            "faststeer.franshub.io/instance={instance},faststeer.franshub.io/slot=true"
        )))
        .await
        .expect("list slots");
    assert!(slots.items.is_empty(), "every slot is released");

    // S2-03: someone who can create pods re-creates the claimed pod under its name with its
    // labels and annotations (seal included) once it is gone. A replica that starts now (an
    // empty cache, no memory of the session) does not take it for a session: the seal is
    // bound to the original pod's UID.
    let gone = tokio::time::timeout(Duration::from_secs(90), async {
        while pods
            .get_opt(&warm_name)
            .await
            .expect("get the claimed pod")
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
    assert!(gone.is_ok(), "the claimed pod is deleted");
    let mut copy = Pod::default();
    copy.metadata.name = Some(warm_name.clone());
    copy.metadata.labels = p.metadata.labels.clone();
    let mut ann = p.metadata.annotations.clone().unwrap_or_default();
    for k in [
        annotation::END_REASON,
        annotation::END_MESSAGE,
        annotation::ENDED_BY,
    ] {
        ann.remove(k);
    }
    copy.metadata.annotations = Some(ann);
    copy.spec = p.spec.clone();
    if let Some(s) = copy.spec.as_mut() {
        s.node_name = None;
    }
    pods.create(&Default::default(), &copy)
        .await
        .expect("create the copy");
    let c = KubeBackend::start_with(
        client.clone(),
        cfg.clone(),
        ReplicaId {
            pod_name: "faststeer-wc".into(),
            pod_uid: String::new(),
        },
        shutdown.clone(),
        StartOptions {
            pod_hook: Some(agnhost_hook()),
            broker_namespace: Some(ns.clone()),
            seal_key: Some(warm_seal_key()),
            ..Default::default()
        },
    )
    .await
    .expect("start");
    assert!(c.wait_synced(Duration::from_secs(30)).await);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        c.get(&claimed.id).is_none(),
        "a replayed session pod is not a session"
    );
    let _ = pods.delete(&warm_name, &DeleteParams::default()).await;
    shutdown.cancel();
}

/// What the broker and the cluster say about a CDP session whose authenticated check failed.
/// Only public data: UIDs and public keys.
async fn cdp_diagnostics(
    b: &KubeBackend,
    pods: &Api<Pod>,
    id: &SessionId,
    addr: std::net::SocketAddr,
    pod_uid: &str,
) -> String {
    let mut out = String::new();
    let rec = b.get(id);
    out.push_str(&format!(
        "record: state={:?} pod_ip={:?} end_reason={:?}\n",
        rec.as_ref().map(|r| r.state),
        rec.as_ref().and_then(|r| r.pod_ip),
        rec.as_ref().and_then(|r| r.end_reason)
    ));
    out.push_str(&format!(
        "broker UID for {addr}: {}\n",
        match b.devtools_pod_uid(addr) {
            Some(u) if u == pod_uid => "the pod's UID",
            Some(_) => "ANOTHER UID",
            None => "none",
        }
    ));
    match pods.get_opt(&id.pod_name()).await {
        Ok(Some(p)) => {
            let s = p.status.clone().unwrap_or_default();
            out.push_str(&format!(
                "pod: phase={:?} podIP={:?} deleting={} conditions={:?}\n",
                s.phase,
                s.pod_ip,
                p.metadata.deletion_timestamp.is_some(),
                s.conditions
                    .unwrap_or_default()
                    .iter()
                    .map(|c| format!("{}={}", c.type_, c.status))
                    .collect::<Vec<_>>()
            ));
            out.push_str(&format!(
                "public key in the pod: {}\n",
                if faststeer_k8s::devtools_public_key_of(&p).as_ref()
                    == Some(b.devtools_signer().public_key())
                {
                    "the broker's"
                } else {
                    "DIFFERENT"
                }
            ));
        }
        Ok(None) => out.push_str("pod: gone\n"),
        Err(e) => out.push_str(&format!("pod: {e}\n")),
    }
    let params = kube::api::LogParams {
        container: Some("browser".into()),
        tail_lines: Some(40),
        ..Default::default()
    };
    out.push_str(&format!(
        "browser log:\n{}",
        pods.logs(&id.pod_name(), &params)
            .await
            .unwrap_or_else(|e| format!("<no logs: {e}>"))
    ));
    out
}

/// The seal key of the warm pool test's replicas.
fn warm_seal_key() -> faststeer_k8s::SealKey {
    faststeer_k8s::SealKey::new(&[b's'; 40]).expect("seal key")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warm_pool_on_a_cluster() {
    run_gated("warm_pool_on_a_cluster", warm_pool).await;
}

/// Night-4 CI regression of this harness: two sessions ended together go away in any order.
/// Waiting for them one after the other dropped the second one's `Ended` event when it came
/// first, and the wait for it ran into its timeout; `wait_for_ends` counts both.
#[tokio::test]
async fn ends_of_sessions_ended_together_count_in_any_order() {
    let record = |owner: &str| {
        let s = spec(AGNHOST);
        let mut pod = faststeer_k8s::build_session_pod(
            &s,
            &test_config("fs-it", "fs-it-x", 2),
            chrono::Utc::now(),
        )
        .expect("pod");
        pod.metadata.uid = Some(format!("uid-{owner}"));
        let mut r = faststeer_k8s::record_from_pod(&pod).expect("record");
        r.state = SessionState::Ended;
        Arc::new(r)
    };
    let (claimed, cold) = (record("claimed"), record("cold"));
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    tx.send(SessionEvent::Upserted(cold.clone())).unwrap();
    tx.send(SessionEvent::Ended(cold.clone())).unwrap();
    tx.send(SessionEvent::Ended(claimed.clone())).unwrap();
    let ids = [claimed.spec.id.clone(), cold.spec.id.clone()];
    let ended = wait_for_ends(&mut rx, &ids).await.expect("both ends");
    assert_eq!(ended.len(), 2);
}
