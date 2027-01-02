//! Reading session pods back: [`record_from_pod`] and the start-failure classification used by
//! `wait_ready` and for pods that disappear without an end reason.

use std::collections::BTreeMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use faststeer_core::labels::{self, MetadataError, encode_end_message};
use faststeer_core::model::{
    PLAYWRIGHT_PORT, Quantity as CoreQuantity, ResourceLimits, ResourceRequests,
};
use faststeer_core::{
    EndReason, ResolvedImage, Resources, SessionKind, SessionRecord, SessionSpecView, SessionState,
};
use k8s_openapi::api::core::v1::{Container, ContainerStatus, Pod};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

use crate::pod::{
    BROWSER_CONTAINER, CDP_PORT_NAME, DEVTOOLS_PORT, PLAYWRIGHT_PORT_NAME, SERVER_INIT_CONTAINER,
};
use crate::warm::{CLAIMED_AT_ANNOTATION, WARM_POD_PREFIX};

/// Container waiting reasons that mean the image cannot be pulled.
const PULL_ERRORS: &[&str] = &[
    "ErrImagePull",
    "ImagePullBackOff",
    "InvalidImageName",
    "ErrImageNeverPull",
];
/// Container waiting reasons that mean the container cannot be created or started.
const CREATE_ERRORS: &[&str] = &[
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
];

/// The session a pod carries, or `None` for pods that are not claimed session pods (warm pods,
/// probe pods) or whose metadata cannot be read. Pure; tolerant of schema `"1"` written by
/// older releases (see [`labels::decode_session`]).
pub fn record_from_pod(pod: &Pod) -> Option<SessionRecord> {
    try_record_from_pod(pod).ok()
}

/// [`record_from_pod`] with the reason a pod is not readable.
pub fn try_record_from_pod(pod: &Pod) -> Result<SessionRecord, MetadataError> {
    let empty = BTreeMap::new();
    let pod_labels = pod.metadata.labels.as_ref().unwrap_or(&empty);
    let pod_annotations = pod.metadata.annotations.as_ref().unwrap_or(&empty);
    let d = labels::decode_session(pod_labels, pod_annotations)?;
    // K-04: a session's pod is `fs-<id>`, or a claimed warm pod `fs-warm-...` with its claim
    // time. Another pod with the labels of a live session never shadows it: `fs-<id>` is
    // unique, and the cache keeps the first pod it saw for an id (warm pods are claimed under a
    // random id nobody knows in advance).
    let claimed_at = match pod_annotations.get(CLAIMED_AT_ANNOTATION) {
        Some(v) => Some(
            DateTime::parse_from_rfc3339(v)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| MetadataError::Invalid(CLAIMED_AT_ANNOTATION))?,
        ),
        None => None,
    };
    let name = pod.metadata.name.as_deref().unwrap_or_default();
    let warm_name = claimed_at.is_some() && name.starts_with(WARM_POD_PREFIX);
    if name != d.id.pod_name() && !warm_name {
        return Err(MetadataError::Invalid("metadata.name"));
    }
    let spec = pod.spec.as_ref();
    let status = pod.status.as_ref();
    let browser = spec.and_then(|s| s.containers.iter().find(|c| c.name == BROWSER_CONTAINER));
    let server_image = spec
        .and_then(|s| s.init_containers.as_ref())
        .and_then(|v| v.iter().find(|c| c.name == SERVER_INIT_CONTAINER))
        .and_then(|c| c.image.clone());
    let port_named = |name: &str| {
        browser
            .and_then(|c| c.ports.as_ref())
            .and_then(|ps| ps.iter().find(|p| p.name.as_deref() == Some(name)))
            .and_then(|p| u16::try_from(p.container_port).ok())
    };
    let cdp_port = port_named(CDP_PORT_NAME);
    let port = match d.kind {
        SessionKind::Playwright => port_named(PLAYWRIGHT_PORT_NAME).unwrap_or(PLAYWRIGHT_PORT),
        SessionKind::Cdp => cdp_port.unwrap_or(DEVTOOLS_PORT),
    };
    let run_as_user = spec
        .and_then(|s| s.security_context.as_ref())
        .and_then(|sc| sc.run_as_user)
        .unwrap_or_default();
    let image = ResolvedImage {
        key: d.image_key.clone(),
        image: browser.and_then(|c| c.image.clone()).unwrap_or_default(),
        server_image,
        version: d.version.clone(),
        run_as_user,
        port,
        cdp_port,
        resources: resources(browser),
        channels: Vec::new(),
    };

    let ready_condition = status
        .and_then(|s| s.conditions.as_ref())
        .and_then(|cs| cs.iter().find(|c| c.type_ == "Ready" && c.status == "True"));
    let pod_ip: Option<IpAddr> = status
        .and_then(|s| s.pod_ip.as_deref())
        .and_then(|ip| ip.parse().ok());
    let phase = status.and_then(|s| s.phase.as_deref());
    let state = if pod.metadata.deletion_timestamp.is_some()
        || d.end_reason.is_some()
        || matches!(phase, Some("Failed" | "Succeeded"))
    {
        SessionState::Ending
    } else if ready_condition.is_some() && pod_ip.is_some() {
        SessionState::Ready
    } else {
        SessionState::Starting
    };
    // A claimed warm pod's session starts at the claim: TTLs and the start time count from
    // there, and it was not ready for the session before.
    let created_at = claimed_at
        .or_else(|| pod.metadata.creation_timestamp.as_ref().map(to_chrono))
        .or(d.idle_since)
        .unwrap_or(DateTime::UNIX_EPOCH);
    let ready_at = ready_condition
        .and_then(|c| c.last_transition_time.as_ref())
        .map(to_chrono)
        .map(|t| claimed_at.map_or(t, |c| t.max(c)));

    Ok(SessionRecord {
        spec: SessionSpecView {
            id: d.id,
            kind: d.kind,
            browser: d.browser,
            team: d.team,
            owner: d.owner,
            image,
            ttl: d.ttl,
            client_ref: d.client_ref,
            user_labels: d.user_labels,
            traceparent: d.traceparent,
            client: d.client,
            implicit: d.implicit,
        },
        token_sha256: d.token_sha256,
        state,
        pod_name: pod.metadata.name.clone().unwrap_or_default(),
        pod_uid: pod.metadata.uid.clone().unwrap_or_default(),
        pod_ip,
        node: spec.and_then(|s| s.node_name.clone()),
        created_at,
        ready_at,
        ended_at: None,
        attachments: d.attachments,
        idle_since: d.idle_since,
        end_reason: d.end_reason,
        end_message: d.end_message,
        warm: d.warm || claimed_at.is_some(),
    })
}

/// A Kubernetes time as `chrono`.
pub(crate) fn to_chrono(t: &Time) -> DateTime<Utc> {
    DateTime::from_timestamp(t.0.as_second(), t.0.subsec_nanosecond().max(0) as u32)
        .unwrap_or(DateTime::UNIX_EPOCH)
}

fn resources(c: Option<&Container>) -> Resources {
    let d = Resources::default();
    let r = c.and_then(|c| c.resources.as_ref());
    let get = |m: Option<&BTreeMap<String, Quantity>>, k: &str, dflt: &CoreQuantity| {
        m.and_then(|m| m.get(k))
            .and_then(|q| CoreQuantity::parse(&q.0).ok())
            .unwrap_or_else(|| dflt.clone())
    };
    let req = r.and_then(|r| r.requests.as_ref());
    let lim = r.and_then(|r| r.limits.as_ref());
    Resources {
        requests: ResourceRequests {
            cpu: get(req, "cpu", &d.requests.cpu),
            memory: get(req, "memory", &d.requests.memory),
        },
        limits: ResourceLimits {
            cpu: get(lim, "cpu", &d.limits.cpu),
            memory: get(lim, "memory", &d.limits.memory),
            ephemeral_storage: get(lim, "ephemeral-storage", &d.limits.ephemeral_storage),
        },
    }
}

/// Why a pod failed, as far as its status tells: image pull errors, containers that cannot be
/// created, terminated init or browser containers, a failed pod phase (eviction). `None` while
/// the pod may still become (or stay) Ready. The message is at most 256 bytes.
pub fn pod_failure(pod: &Pod) -> Option<(EndReason, String)> {
    let status = pod.status.as_ref()?;
    let inits = status.init_container_statuses.iter().flatten();
    let mains = status.container_statuses.iter().flatten();
    for (init, cs) in inits.map(|c| (true, c)).chain(mains.map(|c| (false, c))) {
        if let Some(f) = container_failure(cs, init) {
            return Some(f);
        }
    }
    if status.phase.as_deref() == Some("Failed") {
        let reason = status.reason.as_deref().unwrap_or("Failed");
        let message = status.message.as_deref().unwrap_or("the pod failed");
        let r = if reason == "Evicted" {
            EndReason::Evicted
        } else {
            EndReason::Crashed
        };
        return Some((r, encode_end_message(&format!("{reason}: {message}"))));
    }
    None
}

fn container_failure(cs: &ContainerStatus, init: bool) -> Option<(EndReason, String)> {
    let state = cs.state.as_ref()?;
    if let Some(w) = &state.waiting {
        let reason = w.reason.as_deref().unwrap_or_default();
        let msg = || {
            encode_end_message(&format!(
                "container {}: {reason}: {}",
                cs.name,
                w.message.as_deref().unwrap_or_default()
            ))
        };
        if PULL_ERRORS.contains(&reason) {
            return Some((EndReason::ImagePull, msg()));
        }
        if CREATE_ERRORS.contains(&reason) {
            return Some((EndReason::StartupFailed, msg()));
        }
    }
    let t = state.terminated.as_ref()?;
    if init && t.exit_code == 0 {
        return None;
    }
    let reason = t.reason.as_deref().unwrap_or("Terminated");
    let mut message = format!(
        "container {} exited with code {} ({reason})",
        cs.name, t.exit_code
    );
    // What ran in the browser container may have written its message, unless it never started.
    let own_text =
        cs.name == BROWSER_CONTAINER && !matches!(reason, "StartError" | "ContainerCannotRun");
    if let Some(m) = t.message.as_deref().filter(|m| !m.is_empty() && !own_text) {
        message.push_str(": ");
        message.push_str(m);
    }
    let r = if reason == "OOMKilled" {
        EndReason::OomKilled
    } else if init {
        EndReason::StartupFailed
    } else {
        EndReason::Crashed
    };
    Some((r, encode_end_message(&message)))
}

/// The reason and message for a session that was not Ready within `timeout_secs`: the pod could
/// not be scheduled, its image is still not pulled, or a plain startup timeout.
pub fn timeout_failure(pod: Option<&Pod>, timeout_secs: u64) -> (EndReason, String) {
    let status = pod.and_then(|p| p.status.as_ref());
    if let Some(c) = status
        .and_then(|s| s.conditions.as_ref())
        .and_then(|cs| cs.iter().find(|c| c.type_ == "PodScheduled"))
        .filter(|c| c.status == "False" && c.reason.as_deref() == Some("Unschedulable"))
    {
        return (
            EndReason::Unschedulable,
            encode_end_message(
                c.message
                    .as_deref()
                    .unwrap_or("the pod could not be scheduled"),
            ),
        );
    }
    (
        EndReason::StartupTimeout,
        format!("the pod was not ready within {timeout_secs} seconds"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::build_session_pod;
    use crate::test_support::{config, playwright_spec};
    use faststeer_core::labels::annotation;
    use serde_json::json;

    fn built() -> (faststeer_core::SessionSpec, Pod) {
        let spec = playwright_spec("web");
        let at = DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let pod = build_session_pod(&spec, &config(), at).unwrap();
        (spec, pod)
    }

    fn with_status(mut pod: Pod, status: serde_json::Value) -> Pod {
        pod.metadata.uid = Some("uid-1".into());
        pod.metadata.creation_timestamp =
            Some(serde_json::from_value(json!("2026-12-04T10:00:00Z")).unwrap());
        pod.status = Some(serde_json::from_value(status).unwrap());
        pod
    }

    #[test]
    fn the_end_message_has_no_text_of_the_browser_container() {
        let message = |container: &str, reason: &str| {
            let cs: ContainerStatus = serde_json::from_value(json!({
                "name": container, "image": "x", "imageID": "", "ready": false, "restartCount": 0,
                "state": {"terminated": {"exitCode": 128, "reason": reason, "message": "text"}}}))
            .unwrap();
            container_failure(&cs, container != BROWSER_CONTAINER)
                .unwrap()
                .1
        };
        assert_eq!(
            message(BROWSER_CONTAINER, "Error"),
            format!("container {BROWSER_CONTAINER} exited with code 128 (Error)")
        );
        assert!(message(BROWSER_CONTAINER, "StartError").ends_with(": text"));
        assert!(message(SERVER_INIT_CONTAINER, "Error").ends_with(": text"));
    }

    #[test]
    fn round_trip_starting_and_ready() {
        let (spec, pod) = built();
        let r = record_from_pod(&pod).unwrap();
        assert_eq!(r.spec, SessionSpecView::from(&spec));
        assert_eq!(r.state, SessionState::Starting);
        assert_eq!(r.token_sha256, None);
        assert_eq!(r.pod_name, spec.id.pod_name());
        assert_eq!(r.idle_since, Some(r.created_at));
        assert!(r.attachments.is_empty() && r.end_reason.is_none() && !r.warm);

        let ready = with_status(
            pod,
            json!({"phase": "Running", "podIP": "198.51.100.7",
                   "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-04T10:00:04Z"}]}),
        );
        let r = record_from_pod(&ready).unwrap();
        assert_eq!(r.state, SessionState::Ready);
        assert_eq!(r.pod_uid, "uid-1");
        assert_eq!(
            r.upstream().unwrap().addr,
            "198.51.100.7:3000".parse().unwrap()
        );
        assert_eq!(
            r.upstream().unwrap().cdp_addr,
            Some("198.51.100.7:6665".parse().unwrap()),
            "live view (the default) exposes the DevTools forwarder"
        );
        assert_eq!(
            r.ready_at.unwrap().to_rfc3339(),
            "2026-12-04T10:00:04+00:00"
        );
    }

    #[test]
    fn cdp_round_trip() {
        let spec = faststeer_core::testing::fixtures::cdp_spec("web", "alice@example.com");
        let pod = build_session_pod(&spec, &config(), Utc::now()).unwrap();
        let r = record_from_pod(&pod).unwrap();
        let mut want = SessionSpecView::from(&spec);
        want.image.port = DEVTOOLS_PORT;
        want.image.cdp_port = Some(DEVTOOLS_PORT);
        assert_eq!(r.spec, want);
        assert_eq!(r.token_sha256, spec.token_sha256);
        assert_eq!(r.spec.image.cdp_port, Some(6665));
    }

    #[test]
    fn ending_states() {
        let (_, pod) = built();
        let mut p = pod.clone();
        p.metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(annotation::END_REASON.into(), "client_closed".into());
        let r = record_from_pod(&p).unwrap();
        assert_eq!(r.state, SessionState::Ending);
        assert_eq!(r.end_reason, Some(EndReason::ClientClosed));

        let mut p = pod.clone();
        p.metadata.deletion_timestamp =
            Some(serde_json::from_value(json!("2026-12-04T10:01:00Z")).unwrap());
        assert_eq!(record_from_pod(&p).unwrap().state, SessionState::Ending);

        let p = with_status(pod, json!({"phase": "Failed"}));
        assert_eq!(record_from_pod(&p).unwrap().state, SessionState::Ending);
    }

    /// K-04 (review PoC `foreign_pod_name_is_accepted_as_the_session`, inverted): a pod that is
    /// not named `fs-<session id>` is not read as that session, whatever labels it carries.
    #[test]
    fn k_04_foreign_pod_name_is_not_a_session() {
        let spec = faststeer_core::testing::fixtures::cdp_spec("web", "alice@example.com");
        let mut pod = build_session_pod(&spec, &config(), Utc::now()).unwrap();
        assert!(record_from_pod(&pod).is_some());
        pod.metadata.name = Some("not-a-session-pod".into());
        let a = pod.metadata.annotations.as_mut().unwrap();
        a.insert(
            faststeer_core::labels::annotation::OWNER.into(),
            "mallory@example.com".into(),
        );
        assert_eq!(
            try_record_from_pod(&pod).unwrap_err(),
            MetadataError::Invalid("metadata.name")
        );
        pod.metadata.name = None;
        assert!(record_from_pod(&pod).is_none());
    }

    #[test]
    fn non_session_pods_are_skipped() {
        let (_, mut pod) = built();
        pod.metadata
            .labels
            .as_mut()
            .unwrap()
            .remove(faststeer_core::labels::label::SESSION_ID);
        assert!(record_from_pod(&pod).is_none());
        assert!(record_from_pod(&Pod::default()).is_none());
    }

    #[test]
    fn failures_from_status() {
        let (_, pod) = built();
        let f = |status| pod_failure(&with_status(pod.clone(), status));
        assert_eq!(f(json!({"phase": "Pending"})), None);
        let (r, m) = f(json!({"phase": "Pending", "containerStatuses": [{
            "name": "browser", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
            "state": {"waiting": {"reason": "ImagePullBackOff", "message": "Back-off pulling image \"x\""}}}]}))
        .unwrap();
        assert_eq!(r, EndReason::ImagePull);
        assert_eq!(
            m,
            "container browser: ImagePullBackOff: Back-off pulling image \"x\""
        );
        let (r, m) = f(json!({"phase": "Pending", "initContainerStatuses": [{
            "name": "playwright-server", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
            "state": {"terminated": {"exitCode": 1, "reason": "Error"}}}]}))
        .unwrap();
        assert_eq!(r, EndReason::StartupFailed);
        assert_eq!(m, "container playwright-server exited with code 1 (Error)");
        assert_eq!(
            f(json!({"phase": "Pending", "initContainerStatuses": [{
            "name": "playwright-server", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
            "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}]})),
            None
        );
        let (r, _) = f(json!({"phase": "Failed", "containerStatuses": [{
            "name": "browser", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
            "state": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}}}]}))
        .unwrap();
        assert_eq!(r, EndReason::OomKilled);
        let (r, m) = f(
            json!({"phase": "Failed", "reason": "Evicted", "message": "The node was low on resource: memory."}),
        )
        .unwrap();
        assert_eq!(r, EndReason::Evicted);
        assert_eq!(m, "Evicted: The node was low on resource: memory.");
        let (r, _) = f(json!({"phase": "Pending", "containerStatuses": [{
            "name": "browser", "image": "x", "imageID": "", "ready": false, "restartCount": 0,
            "state": {"waiting": {"reason": "CreateContainerConfigError", "message": "x"}}}]}))
        .unwrap();
        assert_eq!(r, EndReason::StartupFailed);
    }

    #[test]
    fn timeout_reasons() {
        let (_, pod) = built();
        let p = with_status(
            pod.clone(),
            json!({"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False",
                "reason": "Unschedulable", "message": "0/3 nodes are available: 3 Insufficient cpu."}]}),
        );
        assert_eq!(
            timeout_failure(Some(&p), 60),
            (
                EndReason::Unschedulable,
                "0/3 nodes are available: 3 Insufficient cpu.".into()
            )
        );
        assert_eq!(
            timeout_failure(Some(&pod), 60),
            (
                EndReason::StartupTimeout,
                "the pod was not ready within 60 seconds".into()
            )
        );
    }
}
