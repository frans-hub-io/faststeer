//! Session pod specs (`30-interfaces.md` §6). Pure: no I/O, the caller supplies the clock.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use faststeer_core::config::Toleration as CfgToleration;
use faststeer_core::devtools::{DevtoolsPublicKey, DevtoolsSigner};
use faststeer_core::labels::{self, MetadataError, annotation};
use faststeer_core::playwright::{CDP_IMAGE_KEY, UaVersion, playwright_image_key};
use faststeer_core::{
    BrowserName, Config, Owner, ReplicaId, SessionId, SessionKind, SessionSpec, TeamName,
    TeamPolicy, Ttl,
};
use k8s_openapi::api::core::v1::{
    Capabilities, Container, ContainerPort, EmptyDirVolumeSource, EnvVar, EnvVarSource,
    ObjectFieldSelector, Pod, PodSecurityContext, PodSpec, Probe, ResourceRequirements,
    SeccompProfile, SecurityContext, TCPSocketAction, Toleration, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

/// Name of the browser container.
pub const BROWSER_CONTAINER: &str = "browser";
/// Name of the init container that copies `playwright-core` into the shared volume.
pub const SERVER_INIT_CONTAINER: &str = "playwright-server";
/// Name of the init container that mirrors the Playwright image's browsers with the DevTools
/// wrapper around Chromium (live view, `playwright.liveView`).
pub const BROWSERS_PATH_INIT_CONTAINER: &str = "browsers-path";
/// The wrapper script in the shared volume, copied there from the server image
/// (`/opt/faststeer/bin/make-browsers-path.sh`) by [`SERVER_INIT_CONTAINER`].
pub const BROWSERS_PATH_SCRIPT: &str = "/faststeer/bin/make-browsers-path.sh";
/// Browsers directory of the upstream Playwright image.
pub const PLAYWRIGHT_IMAGE_BROWSERS: &str = "/ms-playwright";
/// Browsers directory the wrapper script fills, in the shared volume; the browser container's
/// `PLAYWRIGHT_BROWSERS_PATH` with live view.
pub const LIVE_VIEW_BROWSERS_PATH: &str = "/faststeer/browsers";
/// Set to `1` in the browser container with live view: the server launcher then starts the
/// DevTools forwarder ([`DEVTOOLS_FORWARDER_ENV`]) on [`DEVTOOLS_PORT`].
pub const DEVTOOLS_FORWARD_ENV: &str = "FASTSTEER_DEVTOOLS_FORWARD";
/// Path of the forwarder binary for the Playwright server launcher ([`FORWARDER_BINARY`]).
pub const DEVTOOLS_FORWARDER_ENV: &str = "FASTSTEER_DEVTOOLS_FORWARDER";
pub use faststeer_core::model::{DEVTOOLS_POD_UID_ENV, DEVTOOLS_PUBKEY_ENV};
/// Name of the init container that copies the broker's own binary (the DevTools forwarder) into
/// [`FORWARDER_DIR`]. It runs the broker image, which has no shell: its entrypoint is the
/// `faststeer` binary and `install-forwarder` copies the running executable.
pub const FORWARDER_INIT_CONTAINER: &str = "devtools-forwarder";
/// Directory of the forwarder binary: an emptyDir, read-only in the browser container.
pub const FORWARDER_DIR: &str = "/faststeer-forwarder";
/// The forwarder binary in session pods.
pub const FORWARDER_BINARY: &str = "/faststeer-forwarder/faststeer";
/// Arguments of the forwarder after the binary.
pub const FORWARDER_ARGS: &[&str] = &[
    "devtools-forward",
    "--listen",
    "0.0.0.0:6665",
    "--to",
    "127.0.0.1:6000",
];
const FORWARDER_VOLUME: &str = "forwarder";
/// Longest wait of a CDP pod's forwarder init container for the pod's network to settle.
pub const NETWORK_SETTLE_SECONDS: u64 = 10;
const FORWARDER_VOLUME_SIZE: &str = "128Mi";
/// Name of the session port of Playwright pods.
pub const PLAYWRIGHT_PORT_NAME: &str = "playwright";
/// Name of the DevTools port.
pub const CDP_PORT_NAME: &str = "cdp";
/// The DevTools port of CDP session pods on the pod's addresses:
/// [`faststeer_core::model::CDP_PORT`], on Chrome's restricted-port list (S1-03). A forwarder in
/// the browser container listens on it and connects to Chrome on
/// [`faststeer_core::model::CHROME_DEVTOOLS_PORT`] on loopback, because Chrome binds DevTools to
/// loopback only. The image's own entrypoint is replaced.
pub const DEVTOOLS_PORT: u16 = faststeer_core::model::CDP_PORT;
pub use faststeer_core::model::{FORBIDDEN_CDP_SWITCHES, forbidden_cdp_switch};
/// Variables the kubelet sets in every container for the API server's `kubernetes` Service,
/// even with `enableServiceLinks: false` (FS-N15). Session containers set them to empty values,
/// which take precedence, so nothing in the browser learns where the API server is.
pub const KUBERNETES_SERVICE_ENV: &[&str] = &[
    "KUBERNETES_SERVICE_HOST",
    "KUBERNETES_SERVICE_PORT",
    "KUBERNETES_SERVICE_PORT_HTTPS",
    "KUBERNETES_PORT",
    "KUBERNETES_PORT_443_TCP",
    "KUBERNETES_PORT_443_TCP_PROTO",
    "KUBERNETES_PORT_443_TCP_PORT",
    "KUBERNETES_PORT_443_TCP_ADDR",
];

/// `env` of a session container: `vars`, then [`KUBERNETES_SERVICE_ENV`] with empty values.
fn session_env(vars: &[(&str, &str)]) -> Vec<EnvVar> {
    vars.iter()
        .copied()
        .chain(KUBERNETES_SERVICE_ENV.iter().map(|k| (*k, "")))
        .map(|(name, value)| EnvVar {
            name: name.into(),
            value: Some(value.into()),
            ..Default::default()
        })
        .collect()
}

/// `env` of a browser container with a DevTools forwarder (S2-11): `vars`, then
/// [`DEVTOOLS_POD_UID_ENV`] from the downward API (`metadata.uid`), then
/// [`KUBERNETES_SERVICE_ENV`] with empty values. Nothing in it is secret.
fn devtools_env(vars: &[(&str, &str)]) -> Vec<EnvVar> {
    let mut env = session_env(vars);
    env.insert(
        vars.len(),
        EnvVar {
            name: DEVTOOLS_POD_UID_ENV.into(),
            value: None,
            value_from: Some(EnvVarSource {
                field_ref: Some(ObjectFieldSelector {
                    api_version: Some("v1".into()),
                    field_path: "metadata.uid".into(),
                }),
                ..Default::default()
            }),
        },
    );
    env
}

/// What a pod with a DevTools port needs from the broker: the image that brings the forwarder
/// (the broker image) and the installation's DevTools public key, which the forwarder verifies
/// the broker's answers with (S2-11). Both are public.
#[derive(Clone, Copy, Debug)]
pub struct ForwarderSpec<'a> {
    /// The broker image.
    pub image: &'a str,
    /// The public key of the broker's [`DevtoolsSigner`].
    pub public_key: &'a DevtoolsPublicKey,
}

/// DevTools HTTP endpoint that answers once the browser accepts connections.
pub const CDP_VERSION_PATH: &str = "/json/version";
/// Starts the headless shell of a Playwright image (`cdp.fromPlaywright`); the revision in the
/// directory name differs per Playwright release, so the binary is found by glob.
const _: () = assert!(
    DEVTOOLS_PORT == 6665 && faststeer_core::model::CHROME_DEVTOOLS_PORT == 6000,
    "the forwarder scripts hard-code the DevTools ports"
);
const CHROMEDP_SCRIPT: &str = "/faststeer-forwarder/faststeer devtools-forward --listen 0.0.0.0:6665 --to 127.0.0.1:6000 & exec /headless-shell/headless-shell --no-sandbox --use-gl=angle --use-angle=swiftshader \"$@\"";
const PLAYWRIGHT_HEADLESS_SHELL_SCRIPT: &str = "/faststeer-forwarder/faststeer devtools-forward --listen 0.0.0.0:6665 --to 127.0.0.1:6000 & for b in /ms-playwright/chromium_headless_shell-*/chrome-*/chrome-headless-shell /ms-playwright/chromium_headless_shell-*/chrome-*/headless_shell; do if [ -x \"$b\" ]; then exec \"$b\" \"$@\"; fi; done; echo 'no Chromium headless shell under /ms-playwright' >&2; exit 127";
/// Seconds added to the max TTL for `activeDeadlineSeconds`, so the reaper ends sessions first.
pub const ACTIVE_DEADLINE_SLACK_SECONDS: u64 = 60;

const FASTSTEER_VOLUME: &str = "faststeer";
const FASTSTEER_MOUNT: &str = "/faststeer";
const FASTSTEER_VOLUME_SIZE: &str = "64Mi";

/// A pod that cannot be built from a spec.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PodBuildError {
    /// The labels or annotations cannot be encoded (for example over the size budget).
    #[error("session metadata: {0}")]
    Metadata(#[from] MetadataError),
    /// A configuration this build does not support yet.
    #[error("{0} is not supported in this build")]
    Unsupported(&'static str),
    /// `cdp.args` sets a switch of [`FORBIDDEN_CDP_SWITCHES`].
    #[error("cdp.args must not set --{0}")]
    ForbiddenSwitch(&'static str),
    /// A warm pool key that names no configured image.
    #[error("unknown image key {0}")]
    UnknownImageKey(String),
    /// A CDP pod without the broker image, which brings the DevTools forwarder.
    #[error(
        "CDP sessions need the broker image for the DevTools forwarder, and it is not known (set it or let the broker read its own pod)"
    )]
    NoForwarderImage,
}

/// Whether a session can get the live-view wiring (FS-R36): Playwright Chromium sessions with
/// `playwright.liveView` and the server init image (which brings the wrapper script). The pod
/// gets it only when the broker image (the DevTools forwarder) is known too.
pub fn live_view_enabled(spec: &SessionSpec, cfg: &Config) -> bool {
    spec.kind == SessionKind::Playwright
        && spec.browser == BrowserName::Chromium
        && cfg.playwright.live_view
        && spec.image.server_image.is_some()
}

/// The pod of a session: §6.1 for Playwright (with the live-view init container and DevTools
/// port when [`live_view_enabled`]), §6.2 for CDP (the image's own entrypoint, or the Playwright
/// image's headless shell with `cdp.fromPlaywright`; ready once `/json/version` answers). CDP
/// pods listen on [`DEVTOOLS_PORT`] whatever `spec.image.port` says; `cdp.args` must not set a
/// switch of [`FORBIDDEN_CDP_SWITCHES`]. `now` becomes the initial `idle-since` annotation. Team
/// placement (runtime class, priority class, node selector, tolerations) comes from the team
/// policy, or from `defaults` when the team is not configured.
///
/// Without `forwarder` (the broker image, which brings the DevTools forwarder, and the DevTools
/// public key) CDP pods cannot be built and Playwright pods get no live view: the DevTools port
/// is never opened without the forwarder that authenticates it (S2-02). Every pod with a
/// DevTools port gets the public key in [`DEVTOOLS_PUBKEY_ENV`] and its own UID through the
/// downward API in [`DEVTOOLS_POD_UID_ENV`] of its browser container; no secret (S2-11).
pub fn build_session_pod_with(
    spec: &SessionSpec,
    cfg: &Config,
    now: DateTime<Utc>,
    forwarder: Option<ForwarderSpec<'_>>,
) -> Result<Pod, PodBuildError> {
    let mut meta =
        labels::encode_session(spec, &cfg.sessions.instance, &spec.holder.pod_name, now)?;
    let policy = cfg
        .team_policy(&spec.team)
        .unwrap_or_else(|| cfg.defaults_policy());
    let deadline = spec
        .ttl
        .max
        .as_secs()
        .saturating_add(ACTIVE_DEADLINE_SLACK_SECONDS);
    let mut pod = pod_shape(spec, cfg, &policy, deadline, forwarder)?;
    let digest = crate::seal::session_digest(&meta.labels, &meta.annotations);
    meta.annotations
        .insert(annotation::WARM_SHAPE.into(), digest);
    pod.metadata.name = Some(spec.id.pod_name());
    pod.metadata.labels = Some(meta.labels);
    pod.metadata.annotations = Some(meta.annotations);
    Ok(pod)
}

/// The published broker image of this version: the forwarder image of the pod builders without
/// a `_with` suffix (tests and tools). The backend always passes the image it runs, and refuses
/// CDP sessions when it does not know it.
pub const DEFAULT_BROKER_IMAGE: &str =
    concat!("docker.io/franshub/faststeer:", env!("CARGO_PKG_VERSION"));

/// This process's own random DevTools signer: the key of the pod builders without a `_with`
/// suffix, and of a backend without a session seal key. Its private half never leaves the
/// process, so pods built with it are reachable only from this process.
pub fn process_devtools_signer() -> std::sync::Arc<DevtoolsSigner> {
    static SIGNER: std::sync::OnceLock<std::sync::Arc<DevtoolsSigner>> = std::sync::OnceLock::new();
    SIGNER
        .get_or_init(|| {
            std::sync::Arc::new(
                DevtoolsSigner::generate().expect("the system random number generator works"),
            )
        })
        .clone()
}

fn default_forwarder<R>(f: impl FnOnce(Option<ForwarderSpec<'_>>) -> R) -> R {
    let signer = process_devtools_signer();
    f(Some(ForwarderSpec {
        image: DEFAULT_BROKER_IMAGE,
        public_key: signer.public_key(),
    }))
}

/// [`build_session_pod_with`] with [`DEFAULT_BROKER_IMAGE`] and the key of
/// [`process_devtools_signer`].
pub fn build_session_pod(
    spec: &SessionSpec,
    cfg: &Config,
    now: DateTime<Utc>,
) -> Result<Pod, PodBuildError> {
    default_forwarder(|f| build_session_pod_with(spec, cfg, now, f))
}

/// The spec of the session a warm pod of `key` serves: the image as a request would resolve
/// it (Chromium when the Playwright image has it), `defaults` resources, TTLs and placement.
/// The id, team and owner are placeholders that never reach the pod. `None` for an unknown key.
pub fn warm_template(cfg: &Config, key: &str) -> Option<SessionSpec> {
    let map = cfg.image_map();
    let (kind, browser, image) = if key == CDP_IMAGE_KEY {
        (SessionKind::Cdp, BrowserName::Chromium, map.resolve_cdp())
    } else {
        let v = cfg
            .playwright
            .versions
            .iter()
            .find(|v| playwright_image_key(v.minor) == key)?;
        let browser = if v.browsers.contains(&BrowserName::Chromium) {
            BrowserName::Chromium
        } else {
            *v.browsers.first()?
        };
        let image = map
            .resolve_playwright(&UaVersion::Missing, Some(v.minor), browser)
            .ok()?;
        (SessionKind::Playwright, browser, image)
    };
    let policy = cfg.defaults_policy();
    Some(SessionSpec {
        id: SessionId::generate(),
        kind,
        browser,
        team: TeamName::parse("warm").ok()?,
        owner: Owner {
            name: String::new(),
            kind: String::new(),
            subject: None,
        },
        image,
        ttl: Ttl {
            idle: policy.ttl.idle_default,
            max: policy.ttl.max_default,
        },
        token_sha256: None,
        client_ref: None,
        user_labels: BTreeMap::new(),
        traceparent: None,
        client: None,
        holder: ReplicaId {
            pod_name: String::new(),
            pod_uid: String::new(),
        },
        implicit: false,
    })
}

/// `activeDeadlineSeconds` of warm pods: the longest a warm pod waits ([`WARM_MAX_AGE_SECONDS`]),
/// plus the largest max TTL of any team, plus the slack. A claim lowers it to the session's own
/// deadline counted from the pod's start.
pub fn warm_deadline_seconds(cfg: &Config) -> u64 {
    let max_ttl = cfg
        .team_policies()
        .iter()
        .map(|p| p.ttl.max_max.as_secs())
        .chain(std::iter::once(cfg.defaults_policy().ttl.max_max.as_secs()))
        .max()
        .unwrap_or_default();
    WARM_MAX_AGE_SECONDS
        .saturating_add(max_ttl)
        .saturating_add(ACTIVE_DEADLINE_SLACK_SECONDS)
}

/// How long an unclaimed warm pod is kept before it is replaced by a fresh one.
pub const WARM_MAX_AGE_SECONDS: u64 = 3600;

/// An unclaimed warm pod (FS-R11) of `template` (see [`warm_template`]): the pod spec a session
/// of that image gets under `defaults` placement, the warm labels (no session id, no team) and
/// only the `image-key` and `created-by` annotations, so nothing in it can be attached to or
/// authenticated against before a claim. Its DevTools wiring is a session pod's
/// ([`build_session_pod_with`]): the installation's public key and the pod's own UID.
pub fn build_warm_pod_from_with(
    template: &SessionSpec,
    cfg: &Config,
    name: &str,
    created_by: &str,
    forwarder: Option<ForwarderSpec<'_>>,
) -> Result<Pod, PodBuildError> {
    let policy = cfg.defaults_policy();
    let mut pod = pod_shape(
        template,
        cfg,
        &policy,
        warm_deadline_seconds(cfg),
        forwarder,
    )?;
    pod.metadata.name = Some(name.to_string());
    pod.metadata.labels = Some(labels::warm_pod_labels(
        &cfg.sessions.instance,
        template.kind,
        template.browser,
        &template.image.version,
    ));
    pod.metadata.annotations = Some(
        [
            (annotation::IMAGE_KEY, template.image.key.as_str()),
            (annotation::CREATED_BY, created_by),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
    );
    Ok(pod)
}

/// [`build_warm_pod_from_with`] with [`DEFAULT_BROKER_IMAGE`] and the key of
/// [`process_devtools_signer`].
pub fn build_warm_pod_from(
    template: &SessionSpec,
    cfg: &Config,
    name: &str,
    created_by: &str,
) -> Result<Pod, PodBuildError> {
    default_forwarder(|f| build_warm_pod_from_with(template, cfg, name, created_by, f))
}

/// [`build_warm_pod_from_with`] for the image `key`.
pub fn build_warm_pod_with(
    key: &str,
    cfg: &Config,
    name: &str,
    created_by: &str,
    forwarder: Option<ForwarderSpec<'_>>,
) -> Result<Pod, PodBuildError> {
    let t = warm_template(cfg, key).ok_or_else(|| PodBuildError::UnknownImageKey(key.into()))?;
    build_warm_pod_from_with(&t, cfg, name, created_by, forwarder)
}

/// [`build_warm_pod_with`] with [`DEFAULT_BROKER_IMAGE`] and the key of
/// [`process_devtools_signer`].
pub fn build_warm_pod(
    key: &str,
    cfg: &Config,
    name: &str,
    created_by: &str,
) -> Result<Pod, PodBuildError> {
    default_forwarder(|f| build_warm_pod_with(key, cfg, name, created_by, f))
}

/// The DevTools public key of a pod built by [`build_session_pod_with`] or
/// [`build_warm_pod_from_with`]: the literal value of [`DEVTOOLS_PUBKEY_ENV`] in its browser
/// container, if it is a well-formed key.
pub fn devtools_public_key_of(pod: &Pod) -> Option<DevtoolsPublicKey> {
    let c = pod
        .spec
        .as_ref()?
        .containers
        .iter()
        .find(|c| c.name == BROWSER_CONTAINER)?;
    let e = c
        .env
        .iter()
        .flatten()
        .find(|e| e.name == DEVTOOLS_PUBKEY_ENV)?;
    DevtoolsPublicKey::parse_hex(e.value.as_deref()?)
}

/// Whether the pod has ephemeral containers. Session pods are built without them, so a session
/// pod with any was changed after its start (`kubectl debug`) and is not trusted (S2-12).
pub fn has_ephemeral_containers(pod: &Pod) -> bool {
    pod.spec
        .as_ref()
        .and_then(|s| s.ephemeral_containers.as_ref())
        .is_some_and(|e| !e.is_empty())
}

/// The init container that puts the forwarder binary into [`FORWARDER_DIR`]. With
/// `wait_network` (CDP pods, whose browser starts with the pod) it then waits up to
/// [`NETWORK_SETTLE_SECONDS`] for the pod's network to settle, so that Chromium does not start
/// while the kernel still changes an address: Chromium would report that change to the client's
/// first navigation as `net::ERR_NETWORK_CHANGED`.
fn forwarder_init(image: &str, wait_network: bool) -> Container {
    let mut args = strings(&["install-forwarder", FORWARDER_DIR]);
    if wait_network {
        args.push("--wait-network-seconds".into());
        args.push(NETWORK_SETTLE_SECONDS.to_string());
    }
    Container {
        name: FORWARDER_INIT_CONTAINER.into(),
        image: Some(image.to_string()),
        image_pull_policy: Some("IfNotPresent".into()),
        args: Some(args),
        resources: Some(requirements(
            &[("cpu", "10m"), ("memory", "16Mi")],
            &[("cpu", "200m"), ("memory", "128Mi")],
        )),
        security_context: Some(restricted()),
        volume_mounts: Some(vec![mount(FORWARDER_VOLUME, FORWARDER_DIR, false)]),
        env: Some(session_env(&[])),
        ..Default::default()
    }
}

/// The pod of `spec` without name, labels and annotations: everything a warm pod and a session
/// of the same image and placement share.
fn pod_shape(
    spec: &SessionSpec,
    cfg: &Config,
    policy: &TeamPolicy,
    deadline: u64,
    forwarder: Option<ForwarderSpec<'_>>,
) -> Result<Pod, PodBuildError> {
    let img = &spec.image;
    let uid = img.run_as_user;
    let live = live_view_enabled(spec, cfg) && forwarder.is_some();
    let mut init_containers = Vec::new();
    let mut volume_mounts = vec![mount("tmp", "/tmp", false), mount("shm", "/dev/shm", false)];
    let mut volumes = vec![
        empty_dir("tmp", None, cfg.sessions.empty_dir.tmp_size_limit.as_str()),
        empty_dir(
            "shm",
            Some("Memory"),
            cfg.sessions.empty_dir.shm_size_limit.as_str(),
        ),
    ];

    let browser = match spec.kind {
        SessionKind::Playwright => {
            if let Some(server_image) = &img.server_image {
                init_containers.push(Container {
                    name: SERVER_INIT_CONTAINER.into(),
                    image: Some(server_image.clone()),
                    image_pull_policy: Some("IfNotPresent".into()),
                    command: Some(strings(&[
                        "/bin/cp",
                        "-a",
                        "/opt/faststeer/.",
                        "/faststeer/",
                    ])),
                    resources: Some(requirements(
                        &[("cpu", "10m"), ("memory", "16Mi")],
                        &[("cpu", "200m"), ("memory", "64Mi")],
                    )),
                    security_context: Some(restricted()),
                    volume_mounts: Some(vec![mount(FASTSTEER_VOLUME, FASTSTEER_MOUNT, false)]),
                    env: Some(session_env(&[])),
                    ..Default::default()
                });
            }
            if live {
                // The browsers live in the Playwright image and the wrapper script in the server
                // image: the script reaches the shared volume through the first init container,
                // and this one runs it in the Playwright image, where `/ms-playwright` exists at
                // the same path as in the browser container.
                init_containers.push(Container {
                    name: BROWSERS_PATH_INIT_CONTAINER.into(),
                    image: Some(img.image.clone()),
                    image_pull_policy: Some("IfNotPresent".into()),
                    command: Some(strings(&[
                        "sh",
                        BROWSERS_PATH_SCRIPT,
                        PLAYWRIGHT_IMAGE_BROWSERS,
                        LIVE_VIEW_BROWSERS_PATH,
                    ])),
                    resources: Some(requirements(
                        &[("cpu", "10m"), ("memory", "16Mi")],
                        &[("cpu", "200m"), ("memory", "64Mi")],
                    )),
                    security_context: Some(restricted()),
                    volume_mounts: Some(vec![mount(FASTSTEER_VOLUME, FASTSTEER_MOUNT, false)]),
                    env: Some(session_env(&[])),
                    ..Default::default()
                });
            }
            volume_mounts.push(mount(FASTSTEER_VOLUME, FASTSTEER_MOUNT, true));
            volumes.push(empty_dir(FASTSTEER_VOLUME, None, FASTSTEER_VOLUME_SIZE));
            let port = img.port.to_string();
            Container {
                name: BROWSER_CONTAINER.into(),
                image: Some(img.image.clone()),
                image_pull_policy: Some("IfNotPresent".into()),
                command: Some(strings(&[
                    "node",
                    "/faststeer/bin/run-server.cjs",
                    "run-server",
                    "--port",
                    &port,
                    "--host",
                    "0.0.0.0",
                    "--path",
                    "/",
                    "--max-clients",
                    "1",
                ])),
                ports: Some(if live {
                    vec![
                        container_port(PLAYWRIGHT_PORT_NAME, img.port),
                        container_port(CDP_PORT_NAME, DEVTOOLS_PORT),
                    ]
                } else {
                    vec![container_port(PLAYWRIGHT_PORT_NAME, img.port)]
                }),
                ..Default::default()
            }
        }
        SessionKind::Cdp => {
            if let Some(f) = cfg.cdp.args.iter().find_map(|a| forbidden_cdp_switch(a)) {
                return Err(PodBuildError::ForbiddenSwitch(f));
            }
            if forwarder.is_none() {
                return Err(PodBuildError::NoForwarderImage);
            }
            let mut args = vec!["--user-data-dir=/tmp/profile".to_string()];
            args.extend(cfg.cdp.args.iter().cloned());
            args.push(format!(
                "--remote-debugging-port={}",
                faststeer_core::model::CHROME_DEVTOOLS_PORT
            ));
            let (command, args) = if cfg.cdp.from_playwright.is_some() {
                let mut a = strings(&[
                    "-c",
                    PLAYWRIGHT_HEADLESS_SHELL_SCRIPT,
                    "headless-shell",
                    "--no-sandbox",
                ]);
                a.extend(args);
                (Some(strings(&["/bin/sh"])), a)
            } else {
                let mut a = strings(&["-c", CHROMEDP_SCRIPT, "headless-shell"]);
                a.extend(args);
                (Some(strings(&["/bin/sh"])), a)
            };
            Container {
                name: BROWSER_CONTAINER.into(),
                image: Some(img.image.clone()),
                image_pull_policy: Some("IfNotPresent".into()),
                command,
                args: Some(args),
                ports: Some(vec![container_port(CDP_PORT_NAME, DEVTOOLS_PORT)]),
                ..Default::default()
            }
        }
    };
    // The kubelet cannot authenticate to the forwarder, so DevTools probes are TCP only; the
    // broker's own `/json/version` check through the forwarder decides when a CDP session is
    // ready.
    let probe_port = match spec.kind {
        SessionKind::Playwright => img.port,
        SessionKind::Cdp => DEVTOOLS_PORT,
    };
    let readiness = tcp_probe(probe_port, 1, 60);
    let devtools = live || spec.kind == SessionKind::Cdp;
    let public_key = forwarder
        .filter(|_| devtools)
        .map(|f| f.public_key.to_hex());
    if let (true, Some(f)) = (devtools, forwarder) {
        init_containers.push(forwarder_init(f.image, spec.kind == SessionKind::Cdp));
        volume_mounts.push(mount(FORWARDER_VOLUME, FORWARDER_DIR, true));
        volumes.push(empty_dir(FORWARDER_VOLUME, None, FORWARDER_VOLUME_SIZE));
    }
    let r = &img.resources;
    let mut startup = readiness.clone();
    startup.failure_threshold =
        Some(i32::try_from(cfg.sessions.startup_timeout_seconds.max(1)).unwrap_or(i32::MAX));
    let browser = Container {
        env: Some(match (&public_key, live) {
            (Some(key), true) => devtools_env(&[
                ("HOME", "/tmp"),
                ("PLAYWRIGHT_BROWSERS_PATH", LIVE_VIEW_BROWSERS_PATH),
                (DEVTOOLS_FORWARD_ENV, "1"),
                (DEVTOOLS_FORWARDER_ENV, FORWARDER_BINARY),
                (DEVTOOLS_PUBKEY_ENV, key),
            ]),
            (Some(key), false) => devtools_env(&[("HOME", "/tmp"), (DEVTOOLS_PUBKEY_ENV, key)]),
            (None, _) => session_env(&[("HOME", "/tmp")]),
        }),
        startup_probe: Some(startup),
        readiness_probe: Some(readiness),
        liveness_probe: Some(tcp_probe(probe_port, 10, 3)),
        resources: Some(requirements(
            &[
                ("cpu", r.requests.cpu.as_str()),
                ("memory", r.requests.memory.as_str()),
            ],
            &[
                ("cpu", r.limits.cpu.as_str()),
                ("memory", r.limits.memory.as_str()),
                ("ephemeral-storage", r.limits.ephemeral_storage.as_str()),
            ],
        )),
        security_context: Some(restricted()),
        volume_mounts: Some(volume_mounts),
        ..browser
    };

    let namespace = (!cfg.sessions.namespace.is_empty()).then(|| cfg.sessions.namespace.clone());
    Ok(Pod {
        metadata: ObjectMeta {
            namespace,
            ..Default::default()
        },
        spec: Some(PodSpec {
            service_account_name: Some(cfg.sessions.service_account_name.clone()),
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            restart_policy: Some("Never".into()),
            termination_grace_period_seconds: Some(i64::from(
                cfg.sessions.termination_grace_period_seconds,
            )),
            active_deadline_seconds: Some(i64::try_from(deadline).unwrap_or(i64::MAX)),
            security_context: Some(PodSecurityContext {
                run_as_non_root: Some(true),
                run_as_user: Some(uid),
                run_as_group: Some(uid),
                fs_group: Some(uid),
                seccomp_profile: Some(SeccompProfile {
                    type_: "RuntimeDefault".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            init_containers: (!init_containers.is_empty()).then_some(init_containers),
            containers: vec![browser],
            volumes: Some(volumes),
            ..placement(policy)
        }),
        status: None,
    })
}

pub(crate) fn placement(p: &TeamPolicy) -> PodSpec {
    PodSpec {
        runtime_class_name: p.runtime_class_name.clone(),
        priority_class_name: p.priority_class_name.clone(),
        node_selector: (!p.node_selector.is_empty()).then(|| p.node_selector.clone()),
        tolerations: (!p.tolerations.is_empty())
            .then(|| p.tolerations.iter().map(toleration).collect()),
        ..Default::default()
    }
}

fn toleration(t: &CfgToleration) -> Toleration {
    Toleration {
        key: t.key.clone(),
        operator: t.operator.clone(),
        value: t.value.clone(),
        effect: t.effect.clone(),
        toleration_seconds: t.toleration_seconds,
    }
}

pub(crate) fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn quantities(v: &[(&str, &str)]) -> BTreeMap<String, Quantity> {
    v.iter()
        .map(|(k, q)| (k.to_string(), Quantity(q.to_string())))
        .collect()
}

pub(crate) fn requirements(
    requests: &[(&str, &str)],
    limits: &[(&str, &str)],
) -> ResourceRequirements {
    ResourceRequirements {
        requests: Some(quantities(requests)),
        limits: Some(quantities(limits)),
        ..Default::default()
    }
}

pub(crate) fn restricted() -> SecurityContext {
    SecurityContext {
        allow_privilege_escalation: Some(false),
        read_only_root_filesystem: Some(true),
        capabilities: Some(Capabilities {
            drop: Some(vec!["ALL".into()]),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn mount(name: &str, path: &str, read_only: bool) -> VolumeMount {
    VolumeMount {
        name: name.into(),
        mount_path: path.into(),
        read_only: read_only.then_some(true),
        ..Default::default()
    }
}

pub(crate) fn empty_dir(name: &str, medium: Option<&str>, size: &str) -> Volume {
    Volume {
        name: name.into(),
        empty_dir: Some(EmptyDirVolumeSource {
            medium: medium.map(String::from),
            size_limit: Some(Quantity(size.into())),
        }),
        ..Default::default()
    }
}

fn container_port(name: &str, port: u16) -> ContainerPort {
    ContainerPort {
        name: Some(name.into()),
        container_port: i32::from(port),
        protocol: Some("TCP".into()),
        ..Default::default()
    }
}

fn tcp_probe(port: u16, period: i32, failures: i32) -> Probe {
    Probe {
        tcp_socket: Some(TCPSocketAction {
            port: IntOrString::Int(i32::from(port)),
            ..Default::default()
        }),
        period_seconds: Some(period),
        failure_threshold: Some(failures),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{config, playwright_spec};
    use faststeer_core::labels::{annotation, label};
    use faststeer_core::testing::fixtures::cdp_spec;
    use serde_json::json;

    const BROKER: &str = "docker.io/franshub/faststeer:0.1.0@sha256:0000000000000000000000000000000000000000000000000000000000000000";

    /// The DevTools public key of these tests' pods.
    static PUBLIC_KEY: std::sync::LazyLock<DevtoolsPublicKey> =
        std::sync::LazyLock::new(|| DevtoolsSigner::from_seed(&[9u8; 32]).public_key().clone());

    /// The broker image and [`PUBLIC_KEY`].
    fn fwd() -> Option<ForwarderSpec<'static>> {
        Some(ForwarderSpec {
            image: BROKER,
            public_key: &PUBLIC_KEY,
        })
    }

    /// The downward-API env var of the pod UID, as the browser container carries it.
    fn pod_uid_env() -> serde_json::Value {
        json!({"name": "FASTSTEER_POD_UID", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.uid"}}})
    }

    fn forwarder_init_json() -> serde_json::Value {
        forwarder_init_json_with(&["install-forwarder", "/faststeer-forwarder"])
    }

    fn forwarder_init_json_with(args: &[&str]) -> serde_json::Value {
        json!({
            "name": "devtools-forwarder",
            "image": BROKER,
            "imagePullPolicy": "IfNotPresent",
            "args": args,
            "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}},
            "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
            "volumeMounts": [{"name": "forwarder", "mountPath": "/faststeer-forwarder"}],
            "env": KUBERNETES_SERVICE_ENV.iter().map(|k| json!({"name": k, "value": ""})).collect::<Vec<_>>()
        })
    }

    fn at() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn playwright_pod_snapshot() {
        let mut cfg = config();
        cfg.playwright.live_view = false;
        let mut spec = playwright_spec("web");
        spec.id = faststeer_core::SessionId::parse("k3vq7m2h5xw4n6p7r2t5y7z3aa").unwrap();
        let pod = build_session_pod(&spec, &cfg, at()).unwrap();
        let mut v = serde_json::to_value(&pod).unwrap();
        let meta = v["metadata"].as_object_mut().unwrap();
        let labels = meta.remove("labels").unwrap();
        let annotations = meta.remove("annotations").unwrap();
        assert_eq!(
            v,
            json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "fs-k3vq7m2h5xw4n6p7r2t5y7z3aa", "namespace": "faststeer-sessions"},
                "spec": {
                    "serviceAccountName": "faststeer-session",
                    "automountServiceAccountToken": false,
                    "enableServiceLinks": false,
                    "restartPolicy": "Never",
                    "terminationGracePeriodSeconds": 3,
                    "activeDeadlineSeconds": 3660,
                    "securityContext": {
                        "runAsNonRoot": true, "runAsUser": 1001, "runAsGroup": 1001, "fsGroup": 1001,
                        "seccompProfile": {"type": "RuntimeDefault"}
                    },
                    "initContainers": [{
                        "name": "playwright-server",
                        "image": "docker.io/franshub/faststeer-playwright-server:1.65.1",
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["/bin/cp", "-a", "/opt/faststeer/.", "/faststeer/"],
                        "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "200m", "memory": "64Mi"}},
                        "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
                        "volumeMounts": [{"name": "faststeer", "mountPath": "/faststeer"}],
                        "env": [
                            {"name": "KUBERNETES_SERVICE_HOST", "value": ""},
                            {"name": "KUBERNETES_SERVICE_PORT", "value": ""},
                            {"name": "KUBERNETES_SERVICE_PORT_HTTPS", "value": ""},
                            {"name": "KUBERNETES_PORT", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP_PROTO", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP_PORT", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP_ADDR", "value": ""}
                        ]
                    }],
                    "containers": [{
                        "name": "browser",
                        "image": "mcr.microsoft.com/playwright:v1.65.1-noble",
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["node", "/faststeer/bin/run-server.cjs", "run-server",
                                    "--port", "3000", "--host", "0.0.0.0", "--path", "/", "--max-clients", "1"],
                        "env": [
                            {"name": "HOME", "value": "/tmp"},
                            {"name": "KUBERNETES_SERVICE_HOST", "value": ""},
                            {"name": "KUBERNETES_SERVICE_PORT", "value": ""},
                            {"name": "KUBERNETES_SERVICE_PORT_HTTPS", "value": ""},
                            {"name": "KUBERNETES_PORT", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP_PROTO", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP_PORT", "value": ""},
                            {"name": "KUBERNETES_PORT_443_TCP_ADDR", "value": ""}
                        ],
                        "ports": [{"name": "playwright", "containerPort": 3000, "protocol": "TCP"}],
                        "startupProbe": {"tcpSocket": {"port": 3000}, "periodSeconds": 1, "failureThreshold": 60},
                        "readinessProbe": {"tcpSocket": {"port": 3000}, "periodSeconds": 1, "failureThreshold": 60},
                        "livenessProbe": {"tcpSocket": {"port": 3000}, "periodSeconds": 10, "failureThreshold": 3},
                        "resources": {
                            "requests": {"cpu": "250m", "memory": "384Mi"},
                            "limits": {"cpu": "2", "memory": "1Gi", "ephemeral-storage": "1Gi"}
                        },
                        "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
                        "volumeMounts": [
                            {"name": "tmp", "mountPath": "/tmp"},
                            {"name": "shm", "mountPath": "/dev/shm"},
                            {"name": "faststeer", "mountPath": "/faststeer", "readOnly": true}
                        ]
                    }],
                    "volumes": [
                        {"name": "tmp", "emptyDir": {"sizeLimit": "512Mi"}},
                        {"name": "shm", "emptyDir": {"medium": "Memory", "sizeLimit": "256Mi"}},
                        {"name": "faststeer", "emptyDir": {"sizeLimit": "64Mi"}}
                    ]
                }
            })
        );
        assert_eq!(
            labels,
            json!({
                "app.kubernetes.io/managed-by": "faststeer",
                "app.kubernetes.io/name": "faststeer-session",
                "faststeer.franshub.io/browser": "chromium",
                "faststeer.franshub.io/instance": "faststeer",
                "faststeer.franshub.io/kind": "playwright",
                "faststeer.franshub.io/schema": "1",
                "faststeer.franshub.io/session": "true",
                "faststeer.franshub.io/session-id": "k3vq7m2h5xw4n6p7r2t5y7z3aa",
                "faststeer.franshub.io/team": "web",
                "faststeer.franshub.io/version": "1.65"
            })
        );
        assert_eq!(annotations[annotation::CREATED_BY], "faststeer-0");
        assert_eq!(annotations[annotation::IDLE_SINCE], "2026-12-04T10:00:00Z");
        assert_eq!(annotations[annotation::IMPLICIT], "true");
        assert_eq!(annotations[annotation::IMAGE_KEY], "playwright-1.65");
        assert_eq!(annotations[annotation::ATTACHMENTS], "{}");
        assert!(annotations.get(annotation::TOKEN_SHA256).is_none());
    }

    #[test]
    fn without_live_view_no_devtools_port_is_opened() {
        let mut cfg = config();
        cfg.playwright.live_view = false;
        let mut spec = playwright_spec("web");
        spec.image.cdp_port = Some(9222);
        let pod = build_session_pod(&spec, &cfg, at()).unwrap();
        let c = &pod.spec.as_ref().unwrap().containers[0];
        assert_eq!(c.ports.as_ref().unwrap().len(), 1);
        assert_eq!(
            c.env.as_ref().unwrap().len(),
            1 + KUBERNETES_SERVICE_ENV.len()
        );
        assert_eq!(
            crate::record_from_pod(&pod).unwrap().spec.image.cdp_port,
            None
        );
        assert_eq!(pod.spec.unwrap().init_containers.unwrap().len(), 1);
    }

    /// FS-R36: with `playwright.liveView`, a Chromium Playwright pod gets the `browsers-path`
    /// init container (Playwright image, the wrapper script from the shared volume, restricted
    /// like the other containers), the browsers path and forwarder switch in the browser
    /// container, and the DevTools port 6665 named `cdp`, which the record reports for the live
    /// view, behind the forwarder from the broker image (S2-02). Firefox and WebKit sessions,
    /// and pods without the server image or the broker image, get none of it.
    #[test]
    fn live_view_wiring_for_chromium_playwright_pods() {
        let cfg = config();
        assert!(cfg.playwright.live_view);
        let spec = playwright_spec("web");
        let pod = build_session_pod_with(&spec, &cfg, at(), fwd()).unwrap();
        let s = pod.spec.as_ref().unwrap();
        let inits = s.init_containers.as_ref().unwrap();
        assert_eq!(
            inits.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            [
                SERVER_INIT_CONTAINER,
                BROWSERS_PATH_INIT_CONTAINER,
                FORWARDER_INIT_CONTAINER
            ]
        );
        assert_eq!(
            serde_json::to_value(&inits[2]).unwrap(),
            forwarder_init_json()
        );
        let bp = serde_json::to_value(&inits[1]).unwrap();
        assert_eq!(
            bp,
            json!({
                "name": "browsers-path",
                "image": "mcr.microsoft.com/playwright:v1.65.1-noble",
                "imagePullPolicy": "IfNotPresent",
                "command": ["sh", "/faststeer/bin/make-browsers-path.sh", "/ms-playwright", "/faststeer/browsers"],
                "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "200m", "memory": "64Mi"}},
                "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
                "volumeMounts": [{"name": "faststeer", "mountPath": "/faststeer"}],
                "env": KUBERNETES_SERVICE_ENV.iter().map(|k| json!({"name": k, "value": ""})).collect::<Vec<_>>()
            })
        );
        let c = &s.containers[0];
        let env: Vec<serde_json::Value> = c
            .env
            .as_ref()
            .unwrap()
            .iter()
            .filter(|e| !KUBERNETES_SERVICE_ENV.contains(&e.name.as_str()))
            .map(|e| serde_json::to_value(e).unwrap())
            .collect();
        assert_eq!(
            env,
            [
                json!({"name": "HOME", "value": "/tmp"}),
                json!({"name": "PLAYWRIGHT_BROWSERS_PATH", "value": "/faststeer/browsers"}),
                json!({"name": "FASTSTEER_DEVTOOLS_FORWARD", "value": "1"}),
                json!({"name": "FASTSTEER_DEVTOOLS_FORWARDER", "value": "/faststeer-forwarder/faststeer"}),
                json!({"name": "FASTSTEER_DEVTOOLS_PUBKEY", "value": PUBLIC_KEY.to_hex()}),
                pod_uid_env(),
            ]
        );
        assert!(
            c.volume_mounts
                .as_ref()
                .unwrap()
                .iter()
                .any(|m| m.name == "forwarder"
                    && m.mount_path == FORWARDER_DIR
                    && m.read_only == Some(true))
        );
        assert_eq!(
            serde_json::to_value(c.ports.as_ref().unwrap()).unwrap(),
            json!([
                {"name": "playwright", "containerPort": 3000, "protocol": "TCP"},
                {"name": "cdp", "containerPort": 6665, "protocol": "TCP"}
            ])
        );
        // The shared volume stays read-only in the browser container; no new volume kinds.
        assert!(
            c.volume_mounts
                .as_ref()
                .unwrap()
                .iter()
                .any(|m| m.name == "faststeer" && m.read_only == Some(true))
        );
        assert!(
            s.volumes
                .as_ref()
                .unwrap()
                .iter()
                .all(|v| v.empty_dir.is_some())
        );
        // Probes stay on the Playwright port.
        assert_eq!(
            serde_json::to_value(c.readiness_probe.as_ref().unwrap()).unwrap()["tcpSocket"]["port"],
            json!(3000)
        );
        let r = crate::record_from_pod(&pod).unwrap();
        assert_eq!(r.spec.image.cdp_port, Some(DEVTOOLS_PORT));
        assert_eq!(r.spec.image.port, 3000);

        for (browser, server, broker) in [
            (BrowserName::Firefox, true, fwd()),
            (BrowserName::Webkit, true, fwd()),
            (BrowserName::Chromium, false, fwd()),
            (BrowserName::Chromium, true, None),
        ] {
            let mut spec = playwright_spec("web");
            spec.browser = browser;
            if !server {
                spec.image.server_image = None;
            }
            let pod = build_session_pod_with(&spec, &cfg, at(), broker).unwrap();
            let s = pod.spec.as_ref().unwrap();
            assert!(
                s.init_containers
                    .iter()
                    .flatten()
                    .all(|c| c.name != BROWSERS_PATH_INIT_CONTAINER
                        && c.name != FORWARDER_INIT_CONTAINER),
                "{browser:?}"
            );
            assert_eq!(devtools_public_key_of(&pod), None);
            assert!(s.volumes.iter().flatten().all(|v| v.name != "forwarder"));
            let c = &s.containers[0];
            assert_eq!(c.ports.as_ref().unwrap().len(), 1, "{browser:?}");
            assert!(
                c.env
                    .iter()
                    .flatten()
                    .all(|e| e.name != DEVTOOLS_FORWARD_ENV
                        && e.name != "PLAYWRIGHT_BROWSERS_PATH"
                        && e.name != DEVTOOLS_PUBKEY_ENV
                        && e.name != DEVTOOLS_POD_UID_ENV
                        && e.name != DEVTOOLS_FORWARDER_ENV)
            );
            assert_eq!(
                crate::record_from_pod(&pod).unwrap().spec.image.cdp_port,
                None
            );
        }
    }

    #[test]
    fn team_placement_and_ttl() {
        let mut cfg = config();
        cfg.teams[0].runtime_class_name = Some("gvisor".into());
        cfg.teams[0].node_selector = Some([("pool".to_string(), "browsers".to_string())].into());
        cfg.teams[0].tolerations = Some(vec![CfgToleration {
            key: Some("browsers".into()),
            operator: Some("Exists".into()),
            effect: Some("NoSchedule".into()),
            ..Default::default()
        }]);
        let mut spec = playwright_spec("web");
        spec.ttl.max = std::time::Duration::from_secs(900);
        let pod = build_session_pod(&spec, &cfg, at()).unwrap();
        let s = pod.spec.unwrap();
        assert_eq!(s.runtime_class_name.as_deref(), Some("gvisor"));
        assert_eq!(s.node_selector.unwrap()["pool"], "browsers");
        assert_eq!(s.tolerations.unwrap()[0].key.as_deref(), Some("browsers"));
        assert_eq!(s.active_deadline_seconds, Some(960));
        assert_eq!(s.priority_class_name, None);
    }

    #[test]
    fn cdp_pod_runs_chrome_behind_a_forwarder() {
        let mut cfg = config();
        cfg.cdp.args = vec!["--lang=en-US".into()];
        let spec = cdp_spec("web", "alice@example.com");
        let pod = build_session_pod_with(&spec, &cfg, at(), fwd()).unwrap();
        let s = pod.spec.as_ref().unwrap();
        assert_eq!(
            serde_json::to_value(s.init_containers.as_ref().unwrap()).unwrap(),
            json!([forwarder_init_json_with(&[
                "install-forwarder",
                "/faststeer-forwarder",
                "--wait-network-seconds",
                "10"
            ])])
        );
        let c = &s.containers[0];
        assert_eq!(c.command.as_deref().unwrap(), ["/bin/sh"]);
        let args = c.args.as_deref().unwrap();
        assert_eq!(args[0], "-c");
        assert!(args[1].starts_with("/faststeer-forwarder/faststeer devtools-forward --listen 0.0.0.0:6665 --to 127.0.0.1:6000 & exec /headless-shell/headless-shell "));
        assert!(!args[1].contains("socat"));
        assert_eq!(
            &args[2..],
            [
                "headless-shell",
                "--user-data-dir=/tmp/profile",
                "--lang=en-US",
                "--remote-debugging-port=6000"
            ]
        );
        assert_eq!(c.ports.as_ref().unwrap()[0].name.as_deref(), Some("cdp"));
        assert_eq!(c.ports.as_ref().unwrap()[0].container_port, 6665);
        assert_eq!(
            s.security_context.as_ref().unwrap().run_as_user,
            Some(65534)
        );
        assert_eq!(pod.metadata.labels.unwrap()[label::KIND], "cdp".to_string());
        assert!(
            pod.metadata
                .annotations
                .unwrap()
                .contains_key(annotation::TOKEN_SHA256)
        );
        assert_eq!(
            serde_json::to_value(c.readiness_probe.as_ref().unwrap()).unwrap(),
            json!({"tcpSocket": {"port": 6665}, "periodSeconds": 1, "failureThreshold": 60})
        );
        assert_eq!(
            serde_json::to_value(c.liveness_probe.as_ref().unwrap()).unwrap(),
            json!({"tcpSocket": {"port": 6665}, "periodSeconds": 10, "failureThreshold": 3})
        );
        assert!(
            s.volumes
                .as_ref()
                .unwrap()
                .iter()
                .all(|v| v.name != "faststeer")
        );
        assert_eq!(
            serde_json::to_value(s.volumes.as_ref().unwrap().last().unwrap()).unwrap(),
            json!({"name": "forwarder", "emptyDir": {"sizeLimit": "128Mi"}})
        );
    }

    /// M2 of the 0.1.0 acceptance: a CDP pod's browser starts with the pod and the client
    /// navigates as soon as it answers, so the forwarder init container (which runs before the
    /// browser container) waits for the pod's network to settle; otherwise the end of duplicate
    /// address detection on the pod's interface fails the first navigation with
    /// `net::ERR_NETWORK_CHANGED`. Playwright pods start their browser when the client connects,
    /// long after, and do not wait.
    #[test]
    fn cdp_pods_start_the_browser_on_a_settled_network() {
        let cfg = config();
        let wait = |pod: &Pod| {
            pod.spec
                .as_ref()
                .unwrap()
                .init_containers
                .iter()
                .flatten()
                .find(|c| c.name == FORWARDER_INIT_CONTAINER)
                .map(|c| {
                    let args = c.args.as_deref().unwrap();
                    args.windows(2)
                        .find(|w| w[0] == "--wait-network-seconds")
                        .map(|w| w[1].clone())
                })
        };
        let cdp = cdp_spec("web", "alice@example.com");
        let ten = Some(Some(NETWORK_SETTLE_SECONDS.to_string()));
        assert_eq!(
            wait(&build_session_pod_with(&cdp, &cfg, at(), fwd()).unwrap()),
            ten
        );
        assert_eq!(
            wait(
                &build_warm_pod_with("cdp-chromium", &cfg, "fs-warm-a-0", "faststeer-0", fwd())
                    .unwrap()
            ),
            ten
        );
        let mut from_pw = cfg.clone();
        from_pw.cdp.from_playwright = Some("1.65".parse().unwrap());
        assert_eq!(
            wait(&build_session_pod_with(&cdp, &from_pw, at(), fwd()).unwrap()),
            ten
        );
        let mut live = cfg.clone();
        live.playwright.live_view = true;
        let pw = playwright_spec("web");
        assert_eq!(
            wait(&build_session_pod_with(&pw, &live, at(), fwd()).unwrap()),
            Some(None)
        );
        let s = build_session_pod_with(&cdp, &cfg, at(), fwd()).unwrap();
        let inits = s.spec.as_ref().unwrap().init_containers.as_ref().unwrap();
        assert_eq!(
            inits.last().unwrap().name,
            FORWARDER_INIT_CONTAINER,
            "the wait runs right before the browser container"
        );
    }

    #[test]
    fn cdp_pod_from_the_playwright_image() {
        let mut cfg = config();
        cfg.cdp.from_playwright = Some("1.65".parse().unwrap());
        cfg.cdp.args = vec!["--lang=en-US".into()];
        let mut spec = cdp_spec("web", "alice@example.com");
        spec.image.image = "mcr.microsoft.com/playwright:v1.65.1-noble".into();
        spec.image.run_as_user = 1001;
        spec.image.version = "playwright-1.65".into();
        let pod = build_session_pod_with(&spec, &cfg, at(), fwd()).unwrap();
        let s = pod.spec.as_ref().unwrap();
        assert_eq!(
            s.init_containers.as_ref().unwrap()[0].name,
            FORWARDER_INIT_CONTAINER
        );
        let c = &s.containers[0];
        assert_eq!(c.command.as_deref().unwrap(), ["/bin/sh"]);
        let args = c.args.as_deref().unwrap();
        assert_eq!(args[0], "-c");
        assert!(args[1].contains("/ms-playwright/chromium_headless_shell-*/"));
        assert!(args[1].starts_with("/faststeer-forwarder/faststeer devtools-forward --listen 0.0.0.0:6665 --to 127.0.0.1:6000 & "));
        assert!(!args[1].contains("node"));
        assert_eq!(
            &args[2..],
            [
                "headless-shell",
                "--no-sandbox",
                "--user-data-dir=/tmp/profile",
                "--lang=en-US",
                "--remote-debugging-port=6000"
            ]
        );
        assert!(!args.iter().any(|a| a.starts_with("--remote-allow-origins")));
        assert_eq!(s.security_context.as_ref().unwrap().run_as_user, Some(1001));
        assert_eq!(
            pod.metadata.labels.unwrap()[label::VERSION],
            "playwright-1.65".to_string()
        );
    }

    /// S1-03: the DevTools port of CDP pods is one Chrome refuses to load (`ERR_UNSAFE_PORT`), so
    /// no page in the pod can reach `/json/new` on loopback; the image's flags are overridden
    /// (Chrome takes the last value of a switch), probes and the container port follow, and
    /// `cdp.args` cannot move the port, re-allow it or allow origins.
    #[test]
    fn s1_03_devtools_port_is_a_chrome_restricted_port() {
        // Chrome's restricted ports above 1023 (net/base/port_util.cc).
        const RESTRICTED: &[u16] = &[
            1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667,
            6668, 6669, 6697, 10080,
        ];
        assert!(RESTRICTED.contains(&DEVTOOLS_PORT));
        assert!(RESTRICTED.contains(&faststeer_core::model::CHROME_DEVTOOLS_PORT));
        for from_playwright in [false, true] {
            let mut cfg = config();
            if from_playwright {
                cfg.cdp.from_playwright = Some("1.65".parse().unwrap());
            }
            let mut spec = cdp_spec("web", "alice@example.com");
            spec.image.port = 9222;
            spec.image.cdp_port = Some(9222);
            let pod = build_session_pod(&spec, &cfg, at()).unwrap();
            let c = &pod.spec.as_ref().unwrap().containers[0];
            let args = c.args.as_deref().unwrap();
            assert_eq!(
                &args[args.len() - 1..],
                [format!(
                    "--remote-debugging-port={}",
                    faststeer_core::model::CHROME_DEVTOOLS_PORT
                )]
            );
            assert_eq!(
                args.iter()
                    .filter(|a| a.starts_with("--remote-debugging-port"))
                    .count(),
                1
            );
            assert_eq!(
                c.ports.as_ref().unwrap()[0].container_port,
                i32::from(DEVTOOLS_PORT)
            );
            let port = |p: &Option<Probe>| serde_json::to_value(p.as_ref().unwrap()).unwrap();
            assert_eq!(
                port(&c.readiness_probe)["tcpSocket"]["port"],
                json!(DEVTOOLS_PORT)
            );
            assert_eq!(
                port(&c.liveness_probe)["tcpSocket"]["port"],
                json!(DEVTOOLS_PORT)
            );
            let r = crate::record_from_pod(&pod).unwrap();
            assert_eq!(r.spec.image.port, DEVTOOLS_PORT);
            assert_eq!(r.spec.image.cdp_port, Some(DEVTOOLS_PORT));
        }
        for bad in [
            "--explicitly-allowed-ports=6000",
            "-explicitly-allowed-ports=6000",
            "--remote-debugging-port=9222",
            "--REMOTE-DEBUGGING-ADDRESS=127.0.0.1",
            "--remote-debugging-pipe",
            "--remote-allow-origins=*",
            " --remote-debugging-port=1",
        ] {
            let mut cfg = config();
            cfg.cdp.args = vec!["--lang=en-US".into(), bad.into()];
            let spec = cdp_spec("web", "alice@example.com");
            assert!(
                matches!(
                    build_session_pod(&spec, &cfg, at()),
                    Err(PodBuildError::ForbiddenSwitch(_))
                ),
                "{bad}"
            );
        }
        assert_eq!(forbidden_cdp_switch("--lang=en-US"), None);
        assert_eq!(forbidden_cdp_switch("--remote-debugging-portx"), None);
        assert_eq!(forbidden_cdp_switch("explicitly-allowed-ports"), None);
    }

    /// FS-N15: no session container learns the API server's address from the environment:
    /// service links are off, and the variables the kubelet sets anyway for the `kubernetes`
    /// Service are overridden with empty values in every container (plain values, no
    /// `valueFrom`). The browser container keeps only `HOME` otherwise, and with a DevTools
    /// port the public key and the pod UID (the one `valueFrom`, a downward-API field).
    #[test]
    fn fs_n15_session_pods_have_no_kubernetes_service_env() {
        let mut cfg = config();
        cfg.playwright.live_view = false;
        for spec in [playwright_spec("web"), cdp_spec("web", "alice@example.com")] {
            let pod = build_session_pod(&spec, &cfg, at()).unwrap();
            let ps = pod.spec.as_ref().unwrap();
            assert_eq!(ps.enable_service_links, Some(false));
            assert_eq!(ps.automount_service_account_token, Some(false));
            let all: Vec<&Container> = ps
                .containers
                .iter()
                .chain(ps.init_containers.iter().flatten())
                .collect();
            assert_eq!(all.len(), 2);
            for c in all {
                let env = c.env.as_ref().expect("env is set");
                assert!(c.env_from.is_none());
                for k in KUBERNETES_SERVICE_ENV {
                    let v: Vec<&EnvVar> = env.iter().filter(|e| e.name == *k).collect();
                    assert_eq!(v.len(), 1, "{} {k}", c.name);
                    assert_eq!(v[0].value.as_deref(), Some(""), "{} {k}", c.name);
                    assert!(v[0].value_from.is_none());
                }
                assert!(env.iter().all(|e| {
                    e.value_from.is_none() || serde_json::to_value(e).unwrap() == pod_uid_env()
                }));
                let other: Vec<&str> = env
                    .iter()
                    .map(|e| e.name.as_str())
                    .filter(|n| !KUBERNETES_SERVICE_ENV.contains(n))
                    .collect();
                let want: &[&str] = match (c.name.as_str(), spec.kind) {
                    (BROWSER_CONTAINER, SessionKind::Cdp) => {
                        &["HOME", DEVTOOLS_PUBKEY_ENV, DEVTOOLS_POD_UID_ENV]
                    }
                    (BROWSER_CONTAINER, _) => &["HOME"],
                    _ => &[],
                };
                assert_eq!(other, want, "{}", c.name);
            }
        }
        assert!(KUBERNETES_SERVICE_ENV.contains(&"KUBERNETES_SERVICE_HOST"));
        assert!(KUBERNETES_SERVICE_ENV.contains(&"KUBERNETES_PORT_443_TCP_ADDR"));
    }

    /// S2-02, S2-11: every pod with a DevTools port (CDP, Chromium Playwright with live view,
    /// warm pods of both) runs the forwarder from the broker image. Only the browser container
    /// gets the DevTools wiring: the installation's public key (the same for every pod) and the
    /// pod's own UID from the downward API. No DevTools secret is anywhere in the pod: the pod
    /// JSON has no `FASTSTEER_DEVTOOLS_KEY` and no `secretKeyRef`, and its spec no 64-hex value
    /// but the public key. The kubelet's DevTools probes are TCP only (they cannot authenticate); a CDP
    /// pod without the broker image is refused rather than built without the forwarder.
    #[test]
    fn s2_11_devtools_pods_carry_only_public_data() {
        let cfg = config();
        let cdp = cdp_spec("web", "alice@example.com");
        let pw = playwright_spec("web");
        let pods = [
            build_session_pod_with(&cdp, &cfg, at(), fwd()).unwrap(),
            build_session_pod_with(&pw, &cfg, at(), fwd()).unwrap(),
            build_warm_pod_with("cdp-chromium", &cfg, "fs-warm-a-0", "faststeer-0", fwd()).unwrap(),
            build_warm_pod_from_with(&pw, &cfg, "fs-warm-b-0", "faststeer-0", fwd()).unwrap(),
        ];
        // Runs of at least 64 lowercase hex characters in a text.
        let hex64 = |text: &str| -> Vec<String> {
            text.split(|c: char| !matches!(c, '0'..='9' | 'a'..='f'))
                .filter(|run| run.len() >= 64)
                .map(String::from)
                .collect()
        };
        for pod in &pods {
            let s = pod.spec.as_ref().unwrap();
            assert_eq!(devtools_public_key_of(pod).as_ref(), Some(&*PUBLIC_KEY));
            let text = serde_json::to_string(pod).unwrap();
            assert!(!text.contains("FASTSTEER_DEVTOOLS_KEY"), "{text}");
            assert!(!text.contains("secretKeyRef") && !text.contains("configMapKeyRef"));
            // In the spec (the metadata holds the token hash and other digests).
            let hexes: Vec<String> = hex64(&serde_json::to_string(&pod.spec).unwrap())
                .into_iter()
                .filter(|h| !BROKER.contains(h.as_str()))
                .collect();
            assert_eq!(hexes, [PUBLIC_KEY.to_hex()], "only the public key");
            let init = s
                .init_containers
                .iter()
                .flatten()
                .find(|c| c.name == FORWARDER_INIT_CONTAINER)
                .unwrap();
            assert_eq!(init.image.as_deref(), Some(BROKER));
            assert!(init.command.is_none(), "the broker image's entrypoint runs");
            for c in s
                .containers
                .iter()
                .chain(s.init_containers.iter().flatten())
            {
                let names: Vec<&str> = c.env.iter().flatten().map(|e| e.name.as_str()).collect();
                let browser = c.name == BROWSER_CONTAINER;
                assert_eq!(names.contains(&DEVTOOLS_PUBKEY_ENV), browser, "{}", c.name);
                assert_eq!(names.contains(&DEVTOOLS_POD_UID_ENV), browser, "{}", c.name);
                if browser {
                    let uid = c
                        .env
                        .iter()
                        .flatten()
                        .find(|e| e.name == DEVTOOLS_POD_UID_ENV)
                        .unwrap();
                    assert_eq!(serde_json::to_value(uid).unwrap(), pod_uid_env());
                }
                for p in [&c.readiness_probe, &c.liveness_probe, &c.startup_probe]
                    .into_iter()
                    .flatten()
                {
                    assert!(p.http_get.is_none() && p.exec.is_none() && p.grpc.is_none());
                }
            }
        }
        // The default builders use the key of this process.
        let default = build_session_pod(&cdp, &cfg, at()).unwrap();
        assert_eq!(
            devtools_public_key_of(&default).as_ref(),
            Some(process_devtools_signer().public_key())
        );
        assert_eq!(
            build_session_pod_with(&cdp, &cfg, at(), None),
            Err(PodBuildError::NoForwarderImage)
        );
        assert_eq!(
            build_warm_pod_with("cdp-chromium", &cfg, "fs-warm-a-0", "faststeer-0", None),
            Err(PodBuildError::NoForwarderImage)
        );
        // The scripts start exactly the forwarder the constants describe.
        let fwd = format!("{FORWARDER_BINARY} {} & ", FORWARDER_ARGS.join(" "));
        assert!(CHROMEDP_SCRIPT.starts_with(&fwd));
        assert!(PLAYWRIGHT_HEADLESS_SHELL_SCRIPT.starts_with(&fwd));
    }

    #[test]
    fn oversized_metadata_is_refused() {
        let cfg = config();
        let mut spec = playwright_spec("web");
        spec.client = Some("c".repeat(9000));
        assert!(matches!(
            build_session_pod(&spec, &cfg, at()),
            Err(PodBuildError::Metadata(_))
        ));
    }
}
