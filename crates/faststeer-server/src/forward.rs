//! The DevTools forwarder of session pods (S2-02): `faststeer devtools-forward` runs it in the
//! browser container, `faststeer install-forwarder` puts this binary into the pod (the broker
//! image has no shell), and [`register_kube_keys`] lets the broker's connections to session pods
//! present the pod's key.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use faststeer_core::model::DEVTOOLS_KEY_ENV;
use faststeer_k8s::KubeBackend;
use faststeer_proxy::devtools::{DevtoolsKey, DevtoolsKeySource, add_key_source};
use faststeer_proxy::devtools_forward::{ForwardConfig, ForwardStats, serve};
use tokio_util::sync::CancellationToken;

/// Name of the installed binary in the target directory.
pub const INSTALLED_NAME: &str = "faststeer";
/// How often the forwarder reports refused connections (one line per period at most).
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// The key from the environment, or why it is missing. The message never includes the value.
pub fn key_from_env(lookup: impl Fn(&str) -> Option<String>) -> Result<DevtoolsKey, String> {
    let v = lookup(DEVTOOLS_KEY_ENV).ok_or_else(|| format!("{DEVTOOLS_KEY_ENV} is not set"))?;
    DevtoolsKey::parse(&v)
        .ok_or_else(|| format!("{DEVTOOLS_KEY_ENV} is not 64 lowercase hex characters"))
}

/// `devtools-forward`: listens on `listen` and relays authenticated connections to `to` until
/// SIGTERM or SIGINT. Exit 2 without a well-formed key or when the address cannot be bound.
pub fn devtools_forward(listen: SocketAddr, to: SocketAddr, max_connections: usize) -> ExitCode {
    let key = match key_from_env(|k| std::env::var(k).ok()) {
        Ok(k) => k,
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
        let mut cfg = ForwardConfig::new(to, key);
        cfg.max_connections = max_connections.max(1);
        let stats = Arc::new(ForwardStats::default());
        let stop = CancellationToken::new();
        tokio::spawn(report(stats.clone(), stop.clone()));
        tokio::spawn(stop_on_signal(stop.clone()));
        eprintln!("faststeer devtools-forward: relaying {listen} to {to} for keyed connections");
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
async fn report(stats: Arc<ForwardStats>, stop: CancellationToken) {
    let mut last = (0, 0);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(REPORT_EVERY) => {}
        }
        let now = (
            stats.refused.load(Ordering::Relaxed),
            stats.busy.load(Ordering::Relaxed),
        );
        if now != last {
            eprintln!(
                "faststeer devtools-forward: {} connections without a valid key and {} over the limit closed so far",
                now.0, now.1
            );
            last = now;
        }
    }
}

/// `install-forwarder <dir>`: copies the running executable to `<dir>/faststeer`, mode 0555.
pub fn install_forwarder(dir: &Path) -> ExitCode {
    match install(dir) {
        Ok(p) => {
            eprintln!("faststeer install-forwarder: installed {}", p.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("faststeer install-forwarder: {e}");
            ExitCode::from(1)
        }
    }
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

/// The keys of the Kubernetes backend's session pods, for the proxy's connections.
struct KubeKeys(Arc<KubeBackend>);

impl DevtoolsKeySource for KubeKeys {
    fn devtools_key(&self, addr: SocketAddr) -> Option<DevtoolsKey> {
        self.0
            .devtools_key(addr)
            .and_then(|k| DevtoolsKey::parse(&k))
    }
}

/// Makes every connection of this process to a session pod's DevTools port present the pod's
/// key from `backend`'s cache.
pub fn register_kube_keys(backend: &Arc<KubeBackend>) {
    add_key_source(Arc::new(KubeKeys(backend.clone())));
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn the_key_must_be_set_and_well_formed_and_is_never_echoed() {
        assert!(key_from_env(|_| Some(KEY.into())).is_ok());
        let missing = key_from_env(|_| None).unwrap_err();
        assert_eq!(missing, "FASTSTEER_DEVTOOLS_KEY is not set");
        for bad in [String::new(), KEY[1..].to_string(), KEY.to_uppercase()] {
            let e = key_from_env(|_| Some(bad.clone())).unwrap_err();
            assert!(e.contains("64 lowercase hex"), "{e}");
            assert!(bad.is_empty() || !e.contains(&bad[..8]), "{e}");
        }
    }

    #[test]
    fn the_forwarder_refuses_to_start_without_a_key() {
        // Only meaningful where the variable is unset, as in CI.
        if std::env::var(DEVTOOLS_KEY_ENV).is_ok() {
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
