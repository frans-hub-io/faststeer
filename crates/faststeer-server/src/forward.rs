//! The DevTools forwarder of session pods (S2-02, S2-11): `faststeer devtools-forward` runs it in
//! the browser container, `faststeer install-forwarder` puts this binary into the pod (the broker
//! image has no shell), and [`register_kube_devtools`] lets the broker's connections to session
//! pods answer the forwarder's challenge (protocol FSDT2, [`faststeer_core::devtools`]).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use faststeer_core::devtools::{DevtoolsPublicKey, is_pod_uid};
use faststeer_core::model::{DEVTOOLS_POD_UID_ENV, DEVTOOLS_PUBKEY_ENV};
use faststeer_k8s::KubeBackend;
use faststeer_proxy::devtools::{PodUidSource, add_uid_source, set_signer};
use faststeer_proxy::devtools_forward::{ForwardConfig, ForwardStats, serve};
use tokio_util::sync::CancellationToken;

use crate::netsettle;

/// Name of the installed binary in the target directory.
pub const INSTALLED_NAME: &str = "faststeer";
/// How often the forwarder reports refused connections (one line per period at most).
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// The installation's public key ([`DEVTOOLS_PUBKEY_ENV`]) and the pod's UID
/// ([`DEVTOOLS_POD_UID_ENV`], from the downward API) from the environment, or why one is missing
/// or malformed. The messages never include the values.
pub fn auth_from_env(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<(DevtoolsPublicKey, String), String> {
    let key =
        lookup(DEVTOOLS_PUBKEY_ENV).ok_or_else(|| format!("{DEVTOOLS_PUBKEY_ENV} is not set"))?;
    let key = DevtoolsPublicKey::parse_hex(&key)
        .ok_or_else(|| format!("{DEVTOOLS_PUBKEY_ENV} is not 64 lowercase hex characters"))?;
    let uid =
        lookup(DEVTOOLS_POD_UID_ENV).ok_or_else(|| format!("{DEVTOOLS_POD_UID_ENV} is not set"))?;
    if !is_pod_uid(&uid) {
        return Err(format!("{DEVTOOLS_POD_UID_ENV} is not a pod UID"));
    }
    Ok((key, uid))
}

/// `devtools-forward`: listens on `listen` and relays authenticated connections to `to` until
/// SIGTERM or SIGINT. Exit 2 without a well-formed public key and pod UID or when the address
/// cannot be bound.
pub fn devtools_forward(listen: SocketAddr, to: SocketAddr, max_connections: usize) -> ExitCode {
    let (key, uid) = match auth_from_env(|k| std::env::var(k).ok()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("faststeer devtools-forward: {e}");
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("faststeer devtools-forward: starting the runtime: {e}");
            return ExitCode::from(2);
        }
    };
    rt.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("faststeer devtools-forward: listening on {listen}: {e}");
                return ExitCode::from(2);
            }
        };
        let mut cfg = ForwardConfig::new(to, key, uid);
        cfg.max_connections = max_connections.max(1);
        let stats = Arc::new(ForwardStats::default());
        let stop = CancellationToken::new();
        tokio::spawn(report(stats.clone(), stop.clone()));
        tokio::spawn(stop_on_signal(stop.clone()));
        eprintln!(
            "faststeer devtools-forward: relaying {listen} to {to} for connections that answer the challenge"
        );
        serve(listener, cfg, stats, stop).await;
        ExitCode::SUCCESS
    })
}

async fn stop_on_signal(stop: CancellationToken) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    stop.cancel();
}

/// One line per [`REPORT_EVERY`] when connections were refused, so a flood cannot fill the log.
/// Only counts: never a nonce or an answer.
async fn report(stats: Arc<ForwardStats>, stop: CancellationToken) {
    let mut last = (0, 0, 0);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(REPORT_EVERY) => {}
        }
        let now = (
            stats.refused.load(Ordering::Relaxed),
            stats.evicted.load(Ordering::Relaxed),
            stats.busy.load(Ordering::Relaxed),
        );
        if now != last {
            eprintln!(
                "faststeer devtools-forward: {} connections without a valid answer, {} evicted while waiting and {} over the limit closed so far",
                now.0, now.1, now.2
            );
            last = now;
        }
    }
}

/// `install-forwarder <dir>`: copies the running executable to `<dir>/faststeer`, mode 0555.
/// With `wait_network_seconds` above 0 it then waits for the pod's network to settle
/// ([`crate::netsettle`]); the browser starts after this init container, on a settled network.
/// Not settling in time is reported, not an error.
pub fn install_forwarder(dir: &Path, wait_network_seconds: u64) -> ExitCode {
    match install(dir) {
        Ok(p) => {
            eprintln!("faststeer install-forwarder: installed {}", p.display());
        }
        Err(e) => {
            eprintln!("faststeer install-forwarder: {e}");
            return ExitCode::from(1);
        }
    }
    if wait_network_seconds > 0 {
        let max = Duration::from_secs(wait_network_seconds);
        let src = netsettle::Sources::default();
        match netsettle::wait(&src, max, netsettle::QUIET, netsettle::POLL) {
            netsettle::Settle::Settled(t) => eprintln!(
                "faststeer install-forwarder: the network settled after {} ms",
                t.as_millis()
            ),
            netsettle::Settle::TimedOut(tentative) => eprintln!(
                "faststeer install-forwarder: the network did not settle within {wait_network_seconds} s (tentative: {}); starting the browser anyway",
                if tentative.is_empty() {
                    "none".to_string()
                } else {
                    tentative.join(", ")
                }
            ),
        }
    }
    ExitCode::SUCCESS
}

fn install(dir: &Path) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("finding this executable: {e}"))?;
    install_from(&exe, dir)
}

fn install_from(exe: &Path, dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let target = dir.join(INSTALLED_NAME);
    let tmp = dir.join(format!(".{INSTALLED_NAME}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(exe, &tmp).map_err(|e| format!("copying to {}: {e}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o555))
        .map_err(|e| format!("setting the mode of {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &target).map_err(|e| format!("moving to {}: {e}", target.display()))?;
    Ok(target)
}

/// The UIDs of the Kubernetes backend's session pods by DevTools address, for the proxy's
/// connections.
struct KubeUids(Arc<KubeBackend>);

impl PodUidSource for KubeUids {
    fn pod_uid(&self, addr: SocketAddr) -> Option<String> {
        self.0.devtools_pod_uid(addr)
    }
}

/// Makes every connection of this process to a session pod's DevTools port answer the
/// forwarder's challenge: with `backend`'s signer (the installation's key) and the pod UID from
/// its cache.
pub fn register_kube_devtools(backend: &Arc<KubeBackend>) {
    set_signer(backend.devtools_signer());
    add_uid_source(Arc::new(KubeUids(backend.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const UID: &str = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f";

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn the_public_key_and_uid_must_be_set_and_well_formed_and_are_never_echoed() {
        let (key, uid) = auth_from_env(env(&[
            ("FASTSTEER_DEVTOOLS_PUBKEY", KEY),
            ("FASTSTEER_POD_UID", UID),
        ]))
        .unwrap();
        assert_eq!(key.to_hex(), KEY);
        assert_eq!(uid, UID);
        let missing = auth_from_env(env(&[("FASTSTEER_POD_UID", UID)])).unwrap_err();
        assert_eq!(missing, "FASTSTEER_DEVTOOLS_PUBKEY is not set");
        let missing = auth_from_env(env(&[("FASTSTEER_DEVTOOLS_PUBKEY", KEY)])).unwrap_err();
        assert_eq!(missing, "FASTSTEER_POD_UID is not set");
        for bad in [String::new(), KEY[1..].to_string(), KEY.to_uppercase()] {
            let e = auth_from_env(env(&[
                ("FASTSTEER_DEVTOOLS_PUBKEY", &bad),
                ("FASTSTEER_POD_UID", UID),
            ]))
            .unwrap_err();
            assert!(e.contains("64 lowercase hex"), "{e}");
            assert!(bad.is_empty() || !e.contains(&bad[..8]), "{e}");
        }
        for bad in ["", "a b", "uid/../x"] {
            let e = auth_from_env(env(&[
                ("FASTSTEER_DEVTOOLS_PUBKEY", KEY),
                ("FASTSTEER_POD_UID", bad),
            ]))
            .unwrap_err();
            assert_eq!(e, "FASTSTEER_POD_UID is not a pod UID");
        }
        // The variable of the per-pod key of earlier builds counts for nothing.
        assert!(auth_from_env(env(&[("FASTSTEER_DEVTOOLS_KEY", KEY)])).is_err());
    }

    #[test]
    fn the_forwarder_refuses_to_start_without_its_public_key() {
        // Only meaningful where the variables are unset, as in CI.
        if std::env::var(DEVTOOLS_PUBKEY_ENV).is_ok() || std::env::var(DEVTOOLS_POD_UID_ENV).is_ok()
        {
            return;
        }
        let code = devtools_forward(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
            4,
        );
        assert_eq!(code, ExitCode::from(2));
    }

    #[test]
    fn install_copies_an_executable_read_only_copy() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("faststeer-install-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let src = base.join("src-bin");
        std::fs::write(&src, b"#!/bin/true\n").unwrap();
        let dir = base.join("out");
        assert!(install_from(&src, &dir).is_err(), "a missing directory");
        std::fs::create_dir_all(&dir).unwrap();
        let p = install_from(&src, &dir).unwrap();
        assert_eq!(p, dir.join("faststeer"));
        assert_eq!(std::fs::read(&p).unwrap(), b"#!/bin/true\n");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o555);
        // A second install replaces the read-only file.
        std::fs::write(&src, b"#!/bin/false\n").unwrap();
        install_from(&src, &dir).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"#!/bin/false\n");
        let _ = std::fs::remove_dir_all(&base);
    }
}
