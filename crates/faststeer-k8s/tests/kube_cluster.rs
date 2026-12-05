//! Gated integration test against a real cluster (kind in CI): create -> ready -> end, the team
//! limit, and a start failure. Runs only with `FASTSTEER_TEST_KUBECONFIG` (path to a kubeconfig);
//! `FASTSTEER_TEST_NAMESPACE` picks the namespace (default `default`). A stand-in HTTP server
//! (`agnhost netexec` on port 3000) replaces the Playwright server so no browser image is needed.

use std::sync::Arc;
use std::time::Duration;

use faststeer_core::config::TeamSettings;
use faststeer_core::testing::fixtures::playwright_spec;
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

async fn wait_for_end(
    events: &mut tokio::sync::broadcast::Receiver<SessionEvent>,
    id: &SessionId,
) -> Arc<faststeer_core::SessionRecord> {
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            match events.recv().await {
                Ok(SessionEvent::Ended(r)) if &r.spec.id == id => return r,
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("event stream closed: {e}"),
            }
        }
    })
    .await
    .expect("the session pod did not disappear within 90 seconds")
}

async fn scenario(client: Client, ns: String, instance: String) {
    let cfg = Config {
        sessions: faststeer_core::config::SessionsConfig {
            namespace: ns.clone(),
            instance,
            service_account_name: "default".into(),
            ..Default::default()
        },
        teams: vec![TeamSettings {
            name: Some("it".into()),
            max_sessions: Some(1),
            ..Default::default()
        }],
        ..Default::default()
    };
    let hook: faststeer_k8s::PodHook = Arc::new(|pod: &mut Pod| {
        let spec = pod.spec.as_mut().expect("pod spec");
        spec.init_containers = None;
        for c in &mut spec.containers {
            if c.name == BROWSER_CONTAINER {
                c.command = None;
                c.args = Some(vec!["netexec".into(), "--http-port=3000".into()]);
            }
        }
    });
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

    // create -> ready -> end
    let s = spec(AGNHOST);
    let CreateOutcome::Created(rec) = b.create(&s).await.expect("create") else {
        panic!("the first session did not get a slot");
    };
    assert_eq!(rec.state, SessionState::Starting);
    let lease = leases.get("fs-slot-it-0").await.expect("slot lease");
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
        leases
            .get_opt("fs-slot-it-0")
            .await
            .expect("get lease")
            .is_none(),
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
    assert!(
        leases
            .get_opt("fs-slot-it-0")
            .await
            .expect("get lease")
            .is_none()
    );
    let ended = wait_for_end(&mut events, &s.id).await;
    assert_eq!(ended.end_reason, Some(f.reason));
    shutdown.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_ready_end_on_a_cluster() {
    let Some((path, ns)) = cluster_env() else {
        eprintln!(
            "skipped: set FASTSTEER_TEST_KUBECONFIG to a kubeconfig (and optionally FASTSTEER_TEST_NAMESPACE) to run the cluster test"
        );
        return;
    };
    let client = client(&path).await;
    let instance = format!("fs-it-{}", &SessionId::generate().as_str()[..8]);
    let run = tokio::spawn(scenario(client.clone(), ns.clone(), instance.clone())).await;
    let selector = format!("faststeer.franshub.io/instance={instance}");
    let lp = ListParams::default().labels(&selector);
    let dp = DeleteParams {
        grace_period_seconds: Some(0),
        ..Default::default()
    };
    let _ = Api::<Pod>::namespaced(client.clone(), &ns)
        .delete_collection(&dp, &lp)
        .await;
    let _ = Api::<Lease>::namespaced(client, &ns)
        .delete_collection(&dp, &lp)
        .await;
    if let Err(e) = run {
        std::panic::resume_unwind(e.into_panic());
    }
}
