//! The `faststeer` command line: `serve` (default), `check-config`, `openapi`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use faststeer_core::config::{Config, LogFormat, ReplicaEnv, StoreKind};
use faststeer_core::metrics as m;
use franshub_observe::{LONG_DURATION_BUCKETS, TelemetryConfig};

use anyhow::Context;
use faststeer_k8s::{KubeBackend, KubeSecretStore, StartOptions};
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditOut, LineAudit};
use crate::cdp_proxy::Cdp;
use crate::proxy::Proxy;
use crate::state::Wiring;
use crate::stores::Stores;
use crate::{app, openapi, setup};

/// Kubernetes-native browser session broker for Playwright tests and AI agents.
#[derive(Debug, Parser)]
#[command(name = "faststeer", version = crate::VERSION)]
pub struct Cli {
    /// What to run; `serve` when omitted.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the broker (reads FASTSTEER_CONFIG and the FASTSTEER_* overrides).
    Serve,
    /// Check the configuration, access and static tokens files; exit 1 with the first error.
    CheckConfig,
    /// Print the OpenAPI document.
    Openapi {
        /// Write it to this file instead of standard output.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Run the egress probe (inside the probe pod the broker starts); exit 0 enforced,
    /// 3 not enforced, 4 inconclusive, 2 invalid arguments.
    #[command(disable_help_flag = true)]
    ProbeEgress {
        /// The probe's arguments, as the broker writes them into the probe pod.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<String>,
    },
    /// Run the DevTools forwarder of a session pod: relays connections that start with the
    /// pod's key (FASTSTEER_DEVTOOLS_KEY) to Chrome's loopback DevTools port.
    DevtoolsForward {
        /// Address to listen on.
        #[arg(long)]
        listen: std::net::SocketAddr,
        /// Chrome's DevTools address.
        #[arg(long)]
        to: std::net::SocketAddr,
        /// Connections relayed at the same time.
        #[arg(long, default_value_t = faststeer_proxy::devtools_forward::DEFAULT_MAX_CONNECTIONS)]
        max_connections: usize,
    },
    /// Copy this binary to <DIR>/faststeer (the DevTools forwarder init container of session
    /// pods).
    InstallForwarder {
        /// Target directory.
        dir: PathBuf,
    },
}

/// Name of the egress probe subcommand.
pub const PROBE_EGRESS: &str = "probe-egress";

/// `probe-egress`: runs `faststeer_k8s::probe_egress_main` and exits with its code.
pub fn probe_egress(args: &[String]) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("faststeer: starting the runtime: {e}");
            return ExitCode::from(4);
        }
    };
    let code = rt.block_on(faststeer_k8s::probe_egress_main(args));
    ExitCode::from(u8::try_from(code).unwrap_or(4))
}

/// Longest wait for the first sync of the session cache at start.
pub const CACHE_SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Exit code of an invalid configuration or a failed start.
pub const EXIT_INVALID: u8 = 1;

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

/// Runs the command line.
pub fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some(PROBE_EGRESS) {
        return probe_egress(&argv[2..]);
    }
    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => serve(),
        Command::ProbeEgress { args } => probe_egress(&args),
        Command::DevtoolsForward {
            listen,
            to,
            max_connections,
        } => crate::forward::devtools_forward(listen, to, max_connections),
        Command::InstallForwarder { dir } => crate::forward::install_forwarder(&dir),
        Command::CheckConfig => match check_config(env) {
            Ok(summary) => {
                print!("{summary}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("faststeer: {e}");
                ExitCode::from(EXIT_INVALID)
            }
        },
        Command::Openapi { out } => {
            let doc = openapi::json();
            match out {
                None => {
                    print!("{doc}");
                    ExitCode::SUCCESS
                }
                Some(p) => match std::fs::write(&p, doc) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("faststeer: writing {}: {e}", p.display());
                        ExitCode::from(EXIT_INVALID)
                    }
                },
            }
        }
    }
}

/// `check-config`: the summary on success, the first error otherwise.
pub fn check_config(lookup: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let loaded = setup::load(lookup).map_err(|e| e.to_string())?;
    let file = loaded.config_file.clone();
    let teams: Vec<String> = loaded
        .cfg
        .team_names()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    let versions: Vec<String> = loaded
        .cfg
        .image_map()
        .supported_minors()
        .iter()
        .map(|v| v.to_string())
        .collect();
    let tokens = loaded.static_tokens.len();
    let store = format!("{:?}", loaded.cfg.platform.store).to_lowercase();
    let oidc = if loaded.oidc.is_some() { "on" } else { "off" };
    let seal = if loaded.seal_key.is_some() {
        "on"
    } else {
        "off"
    };
    let (built, _) = setup::platform(
        loaded,
        Arc::new(LineAudit::new(AuditOut::Off)),
        Stores::memory(),
    )
    .map_err(|e| e.to_string())?;
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join(", ")
        }
    };
    let mut out = format!(
        "{file}: the configuration is valid\n  teams: {}\n  Playwright versions: {}\n  static tokens: {tokens}\n  platform store: {store}\n  session seal key: {seal}\n  OIDC: {oidc}\n",
        list(&teams),
        list(&versions),
    );
    for n in built.notes {
        out.push_str(&format!("note: {n}\n"));
    }
    Ok(out)
}

fn serve() -> ExitCode {
    let loaded = match setup::load(env) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("faststeer: {e}");
            return ExitCode::from(EXIT_INVALID);
        }
    };
    let replica = match ReplicaEnv::from_lookup(env) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("faststeer: {e}");
            return ExitCode::from(EXIT_INVALID);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("faststeer: starting the runtime: {e}");
            return ExitCode::from(EXIT_INVALID);
        }
    };
    match rt.block_on(run(loaded, replica)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("faststeer: {e:#}");
            ExitCode::from(EXIT_INVALID)
        }
    }
}

async fn run(loaded: setup::Loaded, replica: ReplicaEnv) -> anyhow::Result<()> {
    let format = match loaded.cfg.server.log_format {
        LogFormat::Json => franshub_observe::LogFormat::Json,
        LogFormat::Text => franshub_observe::LogFormat::Text,
    };
    let mut tc = TelemetryConfig::new("faststeer", format);
    tc.default_filter = format!("{},{}", tc.default_filter, crate::mcp::LOG_DIRECTIVE);
    tc.build_info = Some((m::BUILD_INFO.to_string(), crate::VERSION.to_string()));
    tc.histogram_buckets = m::LONG_DURATION_HISTOGRAMS
        .iter()
        .map(|n| (n.to_string(), LONG_DURATION_BUCKETS.to_vec()))
        .collect();
    let telemetry = franshub_observe::init(tc)?;
    let out = if loaded.cfg.audit.stdout {
        AuditOut::Stdout
    } else {
        AuditOut::Off
    };
    let stop = CancellationToken::new();
    let client = kube::Client::try_default()
        .await
        .context("connecting to the Kubernetes API (in-cluster service account or kubeconfig)")?;
    let stores = platform_stores(&client, &replica, &loaded.cfg);
    let seal_key = loaded.seal_key.clone();
    let (built, cfg) = setup::platform(loaded, Arc::new(LineAudit::new(out)), stores.clone())?;
    for n in &built.notes {
        tracing::warn!("{n}");
    }
    if let Some(rt) = &built.oidc {
        rt.start()
            .await
            .context("FASTSTEER_OIDC_ISSUER: OIDC discovery failed")?;
    }
    stores.spawn_maintenance(stop.clone());
    spawn_token_maintenance(built.platform.clone(), stop.clone());
    let backend = KubeBackend::start_with(
        client,
        cfg.clone(),
        replica.replica.clone(),
        stop.clone(),
        StartOptions {
            broker_namespace: Some(replica.namespace.clone()),
            seal_key,
            probe_control: cfg.egress.probe_control.clone(),
            ..StartOptions::default()
        },
    )
    .await?;
    crate::forward::register_kube_keys(&backend);
    if !backend.wait_synced(CACHE_SYNC_TIMEOUT).await {
        stop.cancel();
        anyhow::bail!(
            "the session cache did not sync within {} seconds: check that namespace {} exists and that the broker's Role allows get, list and watch on pods and leases there",
            CACHE_SYNC_TIMEOUT.as_secs(),
            backend.namespace()
        );
    }
    let wiring = Wiring {
        backend,
        proxy: Arc::new(Proxy::default()),
        cdp: Arc::new(Cdp::default()),
        replica: replica.replica,
        live_view: Arc::new(crate::live_view::RealLiveView),
        fastproof: crate::fastproof::Signals::from_config(&cfg, stop.clone()),
    };
    let metrics = franshub_observe::metrics_router(telemetry.prometheus.clone());
    let result = app::serve(
        cfg,
        built.platform,
        wiring,
        Some(metrics),
        franshub_http::shutdown_signal(),
    )
    .await;
    stop.cancel();
    telemetry.shutdown();
    result
}

/// The platform stores for `platform.store`: `kube` keeps managed tokens and OIDC sign-ins in
/// Secrets of the broker's namespace (shared by every replica), `memory` in this process.
fn platform_stores(client: &kube::Client, replica: &ReplicaEnv, cfg: &Config) -> Stores {
    match cfg.platform.store {
        StoreKind::Kube => Stores::shared(Arc::new(KubeSecretStore::new(
            client.clone(),
            &replica.namespace,
            &cfg.sessions.instance,
        ))),
        StoreKind::Memory | StoreKind::Postgres => Stores::memory(),
    }
}

/// Deletes old revoked and expired managed tokens hourly (`Platform::maintain`).
fn spawn_token_maintenance(platform: Arc<franshub_auth::Platform>, stop: CancellationToken) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tick.tick() => platform.maintain().await,
            }
        }
    });
}
