//! The DevTools forwarder of session pods (S2-02, S2-11): the broker image that brings it, the
//! installation's signer whose public key the pods carry, and the pod UIDs the broker signs the
//! forwarder's challenges for.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use faststeer_core::devtools::DevtoolsSigner;
use faststeer_core::{BackendError, SessionId, SessionKind, SessionSpec, SessionState};

use super::KubeBackend;
use crate::cache::Entry;
use crate::pod::{
    DEVTOOLS_PORT, ForwarderSpec, devtools_public_key_of, has_ephemeral_containers,
    live_view_enabled,
};

/// Whether a live session entry is a Running pod of a session in `Starting`, `Ready` or
/// `Ending`: the pods that may hold an address now.
fn running(e: &Entry) -> bool {
    matches!(
        e.record.state,
        SessionState::Starting | SessionState::Ready | SessionState::Ending
    ) && e
        .pod
        .status
        .as_ref()
        .and_then(|s| s.phase.as_deref())
        .is_some_and(|p| p == "Running")
}

/// The pod UID of a [`running`] entry whose pod the broker may authenticate to: it has the
/// DevTools wiring and no ephemeral containers (S2-12: a pod changed after its start is not
/// trusted).
fn trusted_uid(e: &Entry) -> Option<&str> {
    if !running(e) || devtools_public_key_of(&e.pod).is_none() || has_ephemeral_containers(&e.pod) {
        return None;
    }
    e.pod
        .metadata
        .uid
        .as_deref()
        .filter(|u| faststeer_core::devtools::is_pod_uid(u))
}

impl KubeBackend {
    /// The installation's DevTools signer: derived from the session seal key, so every replica
    /// has the same one, else this process's random key ([`crate::process_devtools_signer`]).
    /// `faststeer serve` registers it for the proxy's connections.
    pub fn devtools_signer(&self) -> Arc<DevtoolsSigner> {
        self.devtools_signer.clone()
    }

    /// The forwarder of a pod built with the broker image `image`: the image and this
    /// installation's public key.
    pub(super) fn forwarder_spec<'a>(
        &'a self,
        image: Option<&'a str>,
    ) -> Option<ForwarderSpec<'a>> {
        image.map(|image| ForwarderSpec {
            image,
            public_key: self.devtools_signer.public_key(),
        })
    }

    /// The broker image of the DevTools forwarder init container, if known:
    /// [`super::StartOptions::broker_image`], else the image read from this replica's pod.
    pub(super) fn forwarder_image(&self) -> Option<&str> {
        self.opts
            .broker_image
            .as_deref()
            .or_else(|| self.forwarder_image.get().map(String::as_str))
    }

    /// [`KubeBackend::forwarder_image`], reading this replica's pod when it is not known yet
    /// (the egress probe finds its image the same way).
    pub(super) async fn resolve_forwarder_image(&self) -> Result<String, String> {
        if let Some(i) = self.forwarder_image() {
            return Ok(i.to_string());
        }
        let i = self.broker_image().await?;
        Ok(self.forwarder_image.get_or_init(|| i).clone())
    }

    /// The broker image for the pod of `spec`. CDP sessions cannot start without it (no
    /// unauthenticated DevTools port); Playwright sessions get no live view without it.
    pub(super) async fn forwarder_image_for(
        &self,
        spec: &SessionSpec,
    ) -> Result<Option<String>, BackendError> {
        if spec.kind == SessionKind::Cdp {
            return self.resolve_forwarder_image().await.map(Some).map_err(|e| {
                BackendError::Unavailable(format!(
                    "CDP sessions need the broker image, which brings the DevTools forwarder: {e}"
                ))
            });
        }
        let image = self.forwarder_image().map(String::from);
        if image.is_none() && live_view_enabled(spec, &self.cfg) {
            tracing::warn!(session_id = %spec.id, "the broker image is not known: this session gets no live view");
        }
        Ok(image)
    }

    /// The UID of the session pod at `addr` (its DevTools port), from the cache: the UID the
    /// broker signs the forwarder's challenge with. `None` for other ports, unknown addresses,
    /// pods that are not Running or were changed after their start (ephemeral containers), and
    /// an address that more than one such pod claims.
    pub fn devtools_pod_uid(&self, addr: SocketAddr) -> Option<String> {
        if addr.port() != DEVTOOLS_PORT {
            return None;
        }
        self.devtools_pod_uid_by_ip(addr.ip())
    }

    fn devtools_pod_uid_by_ip(&self, ip: IpAddr) -> Option<String> {
        let c = self.lock();
        let mut claims = c
            .live
            .values()
            .filter(|e| e.record.pod_ip == Some(ip) && running(e))
            .map(trusted_uid);
        let first = claims.next()??;
        claims.next().is_none().then(|| first.to_string())
    }

    /// The UID of session `id`'s pod in the cache, when the broker may authenticate to it (see
    /// [`KubeBackend::devtools_pod_uid`]).
    pub(super) fn session_pod_uid(&self, id: &SessionId) -> Option<String> {
        let c = self.lock();
        trusted_uid(c.live.get(id)?).map(String::from)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Utc;
    use faststeer_core::ReplicaId;
    use faststeer_core::testing::fixtures::cdp_spec;
    use k8s_openapi::api::core::v1::Pod;
    use serde_json::json;

    use super::*;
    use crate::backend::StartOptions;
    use crate::pod::build_session_pod_with;
    use crate::seal::SealKey;
    use crate::test_support::{config, playwright_spec};

    const IMAGE: &str = "docker.io/franshub/faststeer:0.1.0";

    fn backend(broker_image: Option<&str>, seal_key: Option<SealKey>) -> KubeBackend {
        let kc = kube::Config::new("http://127.0.0.1:9".parse().unwrap());
        let client = kube::Client::try_from(kc).unwrap();
        KubeBackend::new(
            client,
            Arc::new(config()),
            ReplicaId {
                pod_name: "faststeer-0".into(),
                pod_uid: "00000000-0000-4000-8000-000000000001".into(),
            },
            StartOptions {
                broker_image: broker_image.map(String::from),
                broker_namespace: Some("faststeer".into()),
                api_timeout: std::time::Duration::from_millis(500),
                seal_key,
                ..StartOptions::default()
            },
        )
    }

    fn running_pod(b: &KubeBackend, spec: &SessionSpec, ip: &str, uid: &str) -> Pod {
        let mut pod =
            build_session_pod_with(spec, &config(), Utc::now(), b.forwarder_spec(Some(IMAGE)))
                .unwrap();
        let mut v = serde_json::to_value(&pod).unwrap();
        v["metadata"]["uid"] = json!(uid);
        v["metadata"]["resourceVersion"] = json!("1");
        v["metadata"]["creationTimestamp"] = json!("2026-12-06T10:00:00Z");
        v["spec"]["nodeName"] = json!("node-a");
        v["status"] = json!({"phase": "Running", "podIP": ip,
            "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-06T10:00:05Z"}]});
        pod = serde_json::from_value(v).unwrap();
        pod
    }

    const UID_1: &str = "0b7f3c2e-1d4a-4e5b-9c6d-7e8f9a0b1c2d";
    const UID_2: &str = "0b7f3c2e-1d4a-4e5b-9c6d-7e8f9a0b1c2e";

    /// S2-02, S2-11: the broker maps a DevTools address to the pod UID it signs for, from the
    /// cache, only for the DevTools port of one running session pod.
    #[tokio::test]
    async fn uids_come_from_the_cached_pod() {
        let b = backend(Some(IMAGE), None);
        let mut s = cdp_spec("web", "alice@example.com");
        s.holder.pod_name = "faststeer-0".into();
        let pod = running_pod(&b, &s, "198.51.100.7", UID_1);
        assert!(b.lock().insert_created(pod).is_some());
        let at = |a: &str| a.parse::<SocketAddr>().unwrap();
        assert_eq!(
            b.devtools_pod_uid(at("198.51.100.7:6665")).as_deref(),
            Some(UID_1)
        );
        assert_eq!(b.session_pod_uid(&s.id).as_deref(), Some(UID_1));
        assert_eq!(b.devtools_pod_uid(at("198.51.100.7:3000")), None);
        assert_eq!(b.devtools_pod_uid(at("198.51.100.8:6665")), None);

        // Two running pods that claim the same address: no UID for either.
        let mut other = playwright_spec("web");
        other.holder.pod_name = "faststeer-0".into();
        assert!(
            b.lock()
                .insert_created(running_pod(&b, &other, "198.51.100.7", UID_2))
                .is_some()
        );
        assert_eq!(b.devtools_pod_uid(at("198.51.100.7:6665")), None);
    }

    /// S2-12: a session pod that gained ephemeral containers is not authenticated to any more.
    #[tokio::test]
    async fn s2_12_a_pod_with_ephemeral_containers_gets_no_uid() {
        let b = backend(Some(IMAGE), None);
        let mut s = cdp_spec("web", "alice@example.com");
        s.holder.pod_name = "faststeer-0".into();
        let pod = running_pod(&b, &s, "198.51.100.9", UID_1);
        let mut v = serde_json::to_value(&pod).unwrap();
        v["spec"]["ephemeralContainers"] =
            json!([{"name": "debugger", "image": "busybox", "targetContainerName": "browser"}]);
        let tampered: Pod = serde_json::from_value(v).unwrap();
        assert!(b.lock().insert_created(tampered).is_some());
        let addr: SocketAddr = "198.51.100.9:6665".parse().unwrap();
        assert_eq!(b.devtools_pod_uid(addr), None);
        assert_eq!(b.session_pod_uid(&s.id), None);
    }

    /// S2-11: the pods carry the public key of the backend's signer, which comes from the seal
    /// key: the same for every replica with that key, another for another key; without a key it
    /// is this process's own.
    #[tokio::test]
    async fn the_signer_comes_from_the_seal_key() {
        let key = SealKey::new(&[b'k'; 40]).unwrap();
        let a = backend(Some(IMAGE), Some(key.clone()));
        let b = backend(Some(IMAGE), Some(key));
        let c = backend(Some(IMAGE), Some(SealKey::new(&[b'j'; 40]).unwrap()));
        assert_eq!(
            a.devtools_signer().public_key(),
            b.devtools_signer().public_key()
        );
        assert_ne!(
            a.devtools_signer().public_key(),
            c.devtools_signer().public_key()
        );
        let none = backend(Some(IMAGE), None);
        assert_eq!(
            none.devtools_signer().public_key(),
            crate::pod::process_devtools_signer().public_key()
        );
        let mut s = cdp_spec("web", "alice@example.com");
        s.holder.pod_name = "faststeer-0".into();
        let pod = running_pod(&a, &s, "198.51.100.7", UID_1);
        assert_eq!(
            devtools_public_key_of(&pod).as_ref(),
            Some(a.devtools_signer().public_key())
        );
    }

    /// CDP sessions fail at create without the broker image; Playwright sessions lose only the
    /// live view.
    #[tokio::test]
    async fn the_broker_image_is_required_for_cdp_sessions() {
        let b = backend(Some(IMAGE), None);
        let cdp = cdp_spec("web", "alice@example.com");
        assert_eq!(
            b.forwarder_image_for(&cdp).await.unwrap().as_deref(),
            Some(IMAGE)
        );
        let b = backend(None, None);
        let e = b.forwarder_image_for(&cdp).await.unwrap_err();
        assert!(
            matches!(&e, BackendError::Unavailable(m) if m.contains("DevTools forwarder")),
            "{e:?}"
        );
        assert_eq!(
            b.forwarder_image_for(&playwright_spec("web"))
                .await
                .unwrap(),
            None
        );
        let pod =
            build_session_pod_with(&playwright_spec("web"), &config(), Utc::now(), None).unwrap();
        assert_eq!(devtools_public_key_of(&pod), None);
    }
}
