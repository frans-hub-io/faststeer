//! Pre-pull status (FS-R12, `30-interfaces.md` §6.4), read-only: the chart's DaemonSet keeps
//! one container per configured image on every session node. Readiness is counted per image
//! from the DaemonSet's pods; an image is ready when the current DaemonSet generation runs it
//! ready on every desired node.

use std::collections::{BTreeMap, BTreeSet};

use faststeer_core::ImageReadiness;
use k8s_openapi::api::apps::v1::DaemonSet;
use k8s_openapi::api::core::v1::Pod;

/// Label of the pre-pull DaemonSet (with `faststeer.franshub.io/instance`).
pub const PREPULL_LABEL: &str = "faststeer.franshub.io/prepull";

/// Container name of an image in the pre-pull DaemonSet: the image key with dots as dashes,
/// plus `-server` for the Playwright server init image (`playwright-1-65`,
/// `playwright-1-65-server`, `cdp-chromium`).
pub fn prepull_container_name(key: &str, server: bool) -> String {
    let base = key.replace('.', "-");
    if server {
        format!("{base}-server")
    } else {
        base
    }
}

/// An image of the same key that is ready everywhere while the configured one is not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fallback {
    /// Browser image.
    pub image: String,
    /// Server init image (Playwright).
    pub server_image: Option<String>,
}

/// Pre-pull state of every image key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrepullView {
    /// Per key, in key order.
    pub images: Vec<ImageReadiness>,
    /// Per key whose configured images are not ready: an older image ready on every node.
    pub fallback: BTreeMap<String, Fallback>,
}

fn live_pods(pods: &[Pod]) -> Vec<&Pod> {
    pods.iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .collect()
}

/// The image of container `name` in `pod`, when that container is ready.
fn ready_image<'a>(pod: &'a Pod, name: &str) -> Option<&'a str> {
    let spec = pod
        .spec
        .as_ref()?
        .containers
        .iter()
        .find(|c| c.name == name)?;
    let ready = pod
        .status
        .as_ref()?
        .container_statuses
        .as_ref()?
        .iter()
        .any(|s| s.name == name && s.ready);
    ready.then_some(spec.image.as_deref()?)
}

/// Nodes where some container runs `image` ready.
fn nodes_ready(pods: &[&Pod], image: &str) -> u32 {
    pods.iter()
        .filter(|p| {
            let names: Vec<&str> = p
                .spec
                .iter()
                .flat_map(|s| s.containers.iter())
                .filter(|c| c.image.as_deref() == Some(image))
                .map(|c| c.name.as_str())
                .collect();
            names.iter().any(|n| ready_image(p, n).is_some())
        })
        .count() as u32
}

/// The one image every pod runs ready in container `name`, when it differs from `configured`.
fn uniform_other(pods: &[&Pod], name: &str, configured: &str, desired: u32) -> Option<String> {
    if desired == 0 || (pods.len() as u32) < desired {
        return None;
    }
    let images: BTreeSet<Option<&str>> = pods.iter().map(|p| ready_image(p, name)).collect();
    match images.into_iter().collect::<Vec<_>>().as_slice() {
        [Some(i)] if *i != configured => Some(i.to_string()),
        _ => None,
    }
}

/// Pre-pull state from the image map (`key -> [browser image, server image?]`), the DaemonSet
/// (if any) and its pods. Without a DaemonSet nothing is pre-pulled and the list is empty.
pub fn prepull_view(
    images: &BTreeMap<String, Vec<String>>,
    ds: Option<&DaemonSet>,
    pods: &[Pod],
) -> PrepullView {
    let Some(ds) = ds else {
        return PrepullView::default();
    };
    let status = ds.status.as_ref();
    let desired = status
        .map(|s| s.desired_number_scheduled.max(0) as u32)
        .unwrap_or(0);
    let updated = status
        .and_then(|s| s.updated_number_scheduled)
        .unwrap_or(0)
        .max(0) as u32;
    let current_generation = match (
        ds.metadata.generation,
        status.and_then(|s| s.observed_generation),
    ) {
        (Some(g), Some(o)) => o >= g,
        _ => false,
    };
    let template: BTreeSet<&str> = ds
        .spec
        .as_ref()
        .and_then(|s| s.template.spec.as_ref())
        .map(|s| {
            s.containers
                .iter()
                .filter_map(|c| c.image.as_deref())
                .collect()
        })
        .unwrap_or_default();
    let pods = live_pods(pods);
    let mut view = PrepullView::default();
    for (key, refs) in images {
        let Some(image) = refs.first() else { continue };
        let server = refs.get(1).filter(|s| !s.is_empty());
        let wanted: Vec<&String> = std::iter::once(image).chain(server).collect();
        let in_template = wanted.iter().all(|i| template.contains(i.as_str()));
        let ready_nodes = wanted
            .iter()
            .map(|i| nodes_ready(&pods, i))
            .min()
            .unwrap_or(0);
        let ready = in_template
            && current_generation
            && desired > 0
            && updated >= desired
            && ready_nodes >= desired;
        view.images.push(ImageReadiness {
            key: key.clone(),
            image: image.clone(),
            nodes_ready: ready_nodes,
            nodes_desired: desired,
            ready,
        });
        if ready {
            continue;
        }
        let browser_ok = nodes_ready(&pods, image) >= desired && desired > 0;
        let browser = if browser_ok {
            Some(image.clone())
        } else {
            uniform_other(&pods, &prepull_container_name(key, false), image, desired)
        };
        let server_image = match server {
            None => Some(None),
            Some(s) if nodes_ready(&pods, s) >= desired && desired > 0 => Some(Some(s.clone())),
            Some(s) => {
                uniform_other(&pods, &prepull_container_name(key, true), s, desired).map(Some)
            }
        };
        if let (Some(b), Some(srv)) = (browser, server_image)
            && (&b != image || srv.as_ref() != server)
        {
            view.fallback.insert(
                key.clone(),
                Fallback {
                    image: b,
                    server_image: srv,
                },
            );
        }
    }
    view
}

/// Label selector of a DaemonSet's pods, from its `matchLabels`.
pub(crate) fn pod_selector(ds: &DaemonSet) -> Option<String> {
    let m = ds.spec.as_ref()?.selector.match_labels.as_ref()?;
    (!m.is_empty()).then(|| {
        m.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(",")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const PW: &str = "mcr.microsoft.com/playwright:v1.65.2-noble";
    const PW_OLD: &str = "mcr.microsoft.com/playwright:v1.65.1-noble";
    const SRV: &str = "docker.io/franshub/faststeer-playwright-server:1.65.2";
    const SRV_OLD: &str = "docker.io/franshub/faststeer-playwright-server:1.65.1";
    const CDP: &str = "docker.io/chromedp/headless-shell:159.0.8154.59";

    fn images() -> BTreeMap<String, Vec<String>> {
        [
            (
                "playwright-1.65".to_string(),
                vec![PW.to_string(), SRV.to_string()],
            ),
            ("cdp-chromium".to_string(), vec![CDP.to_string()]),
        ]
        .into()
    }

    fn ds(
        template: &[(&str, &str)],
        gen_: i64,
        observed: i64,
        desired: i32,
        updated: i32,
    ) -> DaemonSet {
        let containers: Vec<Value> = template
            .iter()
            .map(|(n, i)| json!({"name": n, "image": i}))
            .collect();
        serde_json::from_value(json!({
            "metadata": {"name": "faststeer-prepull", "generation": gen_},
            "spec": {"selector": {"matchLabels": {"app.kubernetes.io/component": "prepull", "app.kubernetes.io/instance": "fs"}},
                     "template": {"spec": {"containers": containers}}},
            "status": {"desiredNumberScheduled": desired, "currentNumberScheduled": desired, "numberMisscheduled": 0,
                       "numberReady": 0, "observedGeneration": observed, "updatedNumberScheduled": updated}
        }))
        .unwrap()
    }

    fn pod(containers: &[(&str, &str, bool)]) -> Pod {
        let spec: Vec<Value> = containers
            .iter()
            .map(|(n, i, _)| json!({"name": n, "image": i}))
            .collect();
        let st: Vec<Value> = containers
            .iter()
            .map(|(n, i, r)| json!({"name": n, "image": i, "imageID": "", "ready": r, "restartCount": 0}))
            .collect();
        serde_json::from_value(
            json!({"metadata": {"name": "p"}, "spec": {"containers": spec},
                                      "status": {"containerStatuses": st}}),
        )
        .unwrap()
    }

    fn current() -> [(&'static str, &'static str, bool); 3] {
        [
            ("playwright-1-65", PW, true),
            ("playwright-1-65-server", SRV, true),
            ("cdp-chromium", CDP, true),
        ]
    }

    #[test]
    fn container_names() {
        assert_eq!(
            prepull_container_name("playwright-1.65", false),
            "playwright-1-65"
        );
        assert_eq!(
            prepull_container_name("playwright-1.65", true),
            "playwright-1-65-server"
        );
        assert_eq!(
            prepull_container_name("cdp-chromium", false),
            "cdp-chromium"
        );
    }

    #[test]
    fn readiness_table() {
        let tpl = [
            ("playwright-1-65", PW),
            ("playwright-1-65-server", SRV),
            ("cdp-chromium", CDP),
        ];
        assert_eq!(prepull_view(&images(), None, &[]), PrepullView::default());

        // Ready on both nodes with the current generation.
        let v = prepull_view(
            &images(),
            Some(&ds(&tpl, 2, 2, 2, 2)),
            &[pod(&current()), pod(&current())],
        );
        assert!(
            v.images
                .iter()
                .all(|i| i.ready && i.nodes_ready == 2 && i.nodes_desired == 2)
        );
        assert!(v.fallback.is_empty());

        // One node still pulling the server image: Playwright not ready, CDP ready.
        let mut pulling = current();
        pulling[1].2 = false;
        let v = prepull_view(
            &images(),
            Some(&ds(&tpl, 2, 2, 2, 2)),
            &[pod(&current()), pod(&pulling)],
        );
        let pw = &v.images[1];
        assert_eq!(
            (pw.key.as_str(), pw.nodes_ready, pw.ready),
            ("playwright-1.65", 1, false)
        );
        assert!(v.images[0].ready);
        assert!(v.fallback.is_empty(), "no other image is ready everywhere");

        // The controller has not observed the new generation yet.
        let v = prepull_view(
            &images(),
            Some(&ds(&tpl, 3, 2, 2, 2)),
            &[pod(&current()), pod(&current())],
        );
        assert!(v.images.iter().all(|i| !i.ready));

        // The configured image is not in the template at all.
        let v = prepull_view(
            &images(),
            Some(&ds(&tpl[2..], 2, 2, 1, 1)),
            &[pod(&current()[2..])],
        );
        assert!(!v.images[1].ready && v.images[0].ready);

        // No node desired: nothing is ready.
        let v = prepull_view(&images(), Some(&ds(&tpl, 1, 1, 0, 0)), &[]);
        assert!(v.images.iter().all(|i| !i.ready));
    }

    #[test]
    fn older_image_of_the_same_key_is_the_fallback() {
        let tpl = [
            ("playwright-1-65", PW),
            ("playwright-1-65-server", SRV),
            ("cdp-chromium", CDP),
        ];
        let old = [
            ("playwright-1-65", PW_OLD, true),
            ("playwright-1-65-server", SRV_OLD, true),
            ("cdp-chromium", CDP, true),
        ];
        // Rollout of 1.65.2 has not reached the pods yet: both still run 1.65.1 ready.
        let v = prepull_view(
            &images(),
            Some(&ds(&tpl, 3, 3, 2, 0)),
            &[pod(&old), pod(&old)],
        );
        assert!(!v.images[1].ready);
        assert_eq!(
            v.fallback["playwright-1.65"],
            Fallback {
                image: PW_OLD.into(),
                server_image: Some(SRV_OLD.into())
            }
        );
        // Half rolled: neither image is everywhere, start cold.
        let v = prepull_view(
            &images(),
            Some(&ds(&tpl, 3, 3, 2, 1)),
            &[pod(&old), pod(&current())],
        );
        assert!(v.fallback.is_empty());
        // The server image is current everywhere, only the browser image is old.
        let mixed = [
            ("playwright-1-65", PW_OLD, true),
            ("playwright-1-65-server", SRV, true),
            ("cdp-chromium", CDP, true),
        ];
        let v = prepull_view(
            &images(),
            Some(&ds(&tpl, 3, 3, 2, 0)),
            &[pod(&mixed), pod(&mixed)],
        );
        assert_eq!(
            v.fallback["playwright-1.65"],
            Fallback {
                image: PW_OLD.into(),
                server_image: Some(SRV.into())
            }
        );
    }

    #[test]
    fn selector_of_the_daemonset_pods() {
        let d = ds(&[], 1, 1, 1, 1);
        assert_eq!(
            pod_selector(&d).unwrap(),
            "app.kubernetes.io/component=prepull,app.kubernetes.io/instance=fs"
        );
    }
}
