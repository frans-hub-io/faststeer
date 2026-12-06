//! The DevTools forwarder of session pods (S2-02): the broker image that brings it, and the
//! per-pod keys the broker presents to it.

use std::net::{IpAddr, SocketAddr};

use faststeer_core::{BackendError, SessionId, SessionKind, SessionSpec, SessionState};

use super::KubeBackend;
use crate::pod::{DEVTOOLS_PORT, devtools_key_of, live_view_enabled};

impl KubeBackend {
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

    /// The DevTools key of the running session pod at `addr` (its DevTools port), from the pod
    /// spec in the cache. `None` for other ports, unknown addresses and an address that more
    /// than one running pod claims.
    pub fn devtools_key(&self, addr: SocketAddr) -> Option<String> {
        if addr.port() != DEVTOOLS_PORT {
            return None;
        }
        self.devtools_key_by_ip(addr.ip())
    }

    fn devtools_key_by_ip(&self, ip: IpAddr) -> Option<String> {
        let c = self.lock();
        let mut keys = c
            .live
            .values()
            .filter(|e| {
                e.record.pod_ip == Some(ip)
                    && matches!(
                        e.record.state,
                        SessionState::Starting | SessionState::Ready | SessionState::Ending
                    )
                    && e.pod
                        .status
                        .as_ref()
                        .and_then(|s| s.phase.as_deref())
                        .is_some_and(|p| p == "Running")
            })
            .map(|e| devtools_key_of(&e.pod));
        let first = keys.next()??;
        keys.next().is_none().then(|| first.to_string())
    }

    /// The DevTools key of session `id`'s pod in the cache.
    pub(super) fn session_devtools_key(&self, id: &SessionId) -> Option<String> {
        let c = self.lock();
        devtools_key_of(&c.live.get(id)?.pod).map(String::from)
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
    use crate::pod::{build_session_pod_with, devtools_key_of};
    use crate::test_support::{config, playwright_spec};

    const IMAGE: &str = "docker.io/franshub/faststeer:0.1.0";

    fn backend(broker_image: Option<&str>) -> KubeBackend {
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
                ..StartOptions::default()
            },
        )
    }

    fn running(spec: &SessionSpec, ip: &str, uid: &str) -> Pod {
        let mut pod = build_session_pod_with(spec, &config(), Utc::now(), Some(IMAGE)).unwrap();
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

    /// S2-02: the broker finds a pod's key by its DevTools address in the cache, only for the
    /// DevTools port of one running session pod.
    #[tokio::test]
    async fn keys_come_from_the_cached_pod_spec() {
        let b = backend(Some(IMAGE));
        let mut s = cdp_spec("web", "alice@example.com");
        s.holder.pod_name = "faststeer-0".into();
        let pod = running(&s, "198.51.100.7", "uid-1");
        let key = devtools_key_of(&pod).unwrap().to_string();
        assert!(b.lock().insert_created(pod).is_some());
        let at = |a: &str| a.parse::<SocketAddr>().unwrap();
        assert_eq!(b.devtools_key(at("198.51.100.7:6665")), Some(key.clone()));
        assert_eq!(b.session_devtools_key(&s.id), Some(key.clone()));
        assert_eq!(b.devtools_key(at("198.51.100.7:3000")), None);
        assert_eq!(b.devtools_key(at("198.51.100.8:6665")), None);

        // Two running pods that claim the same address: no key for either.
        let mut other = playwright_spec("web");
        other.holder.pod_name = "faststeer-0".into();
        assert!(
            b.lock()
                .insert_created(running(&other, "198.51.100.7", "uid-2"))
                .is_some()
        );
        assert_eq!(b.devtools_key(at("198.51.100.7:6665")), None);
    }

    /// CDP sessions fail at create without the broker image; Playwright sessions lose only the
    /// live view.
    #[tokio::test]
    async fn the_broker_image_is_required_for_cdp_sessions() {
        let b = backend(Some(IMAGE));
        let cdp = cdp_spec("web", "alice@example.com");
        assert_eq!(
            b.forwarder_image_for(&cdp).await.unwrap().as_deref(),
            Some(IMAGE)
        );
        let b = backend(None);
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
        assert_eq!(devtools_key_of(&pod), None);
    }
}
