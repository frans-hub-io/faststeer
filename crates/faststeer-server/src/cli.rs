//! The `faststeer` command line: `serve` (default), `check-config`, `release-user`, `openapi`.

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
use crate::cdp_proxy::{BudgetLimits, Cdp, MessageBudget};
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
    /// Give a user name free for another identity of the provider. Ends the sign-ins and browser
    /// sessions of the name and revokes the API tokens it created. The next identity that signs in
    /// with the name gets it, with the bindings of the name.
    ReleaseUser {
        /// The user name, as the access file and the audit log show it.
        name: String,
        /// The next identity is the same person (the account was created again): keep the API
        /// tokens and the browser sessions.
        #[arg(long)]
        same_person: bool,
    },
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
    /// Run the DevTools forwarder of a session pod: relays connections that answer its
    /// challenge with the broker's signature (verified with FASTSTEER_DEVTOOLS_PUBKEY for the
    /// pod's FASTSTEER_POD_UID) to Chrome's loopback DevTools port.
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
        /// Then wait up to this many seconds for the pod's network to settle (no tentative
        /// IPv6 address, no address or link change for a moment), so the browser does not start
        /// while it still changes; 0 does not wait.
        #[arg(long, default_value_t = 0)]
        wait_network_seconds: u64,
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
        Command::InstallForwarder {
            dir,
            wait_network_seconds,
        } => crate::forward::install_forwarder(&dir, wait_network_seconds),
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
        Command::ReleaseUser { name, same_person } => match release_user(&name, same_person) {
            Ok(summary) => {
                println!("{summary}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("faststeer: {e:#}");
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

/// `release-user`: runs in a broker pod, where the configuration and the service account are.
fn release_user(name: &str, same_person: bool) -> anyhow::Result<String> {
    let loaded = setup::load(env)?;
    let replica = ReplicaEnv::from_lookup(env)?;
    if loaded.cfg.platform.store != StoreKind::Kube {
        anyhow::bail!(
            "platform.store: user names are kept by the kube store only; a restart releases them here"
        );
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let client = kube::Client::try_default()
                .await
                .context("connecting to the Kubernetes API")?;
            let stores = platform_stores(&client, &replica, &loaded.cfg);
            let namespace = match loaded.cfg.sessions.namespace.as_str() {
                "" => replica.namespace.as_str(),
                n => n,
            };
            let done = end_access(&stores, &loaded.static_tokens, name, same_person).await?;
            let sessions = match same_person {
                true => 0,
                false => {
                    faststeer_k8s::end_sessions_of(
                        client,
                        namespace,
                        &loaded.cfg.sessions.instance,
                        name,
                        &done.subjects,
                    )
                    .await?
                }
            };
            // Last: from here on the name can be taken.
            let released = stores.identities.release_name(name).await? > 0;
            let mut out = format!(
                "{name}: {}; sign-ins ended: {}; API tokens revoked: {}; browser sessions ended: {sessions}",
                if released {
                    "released"
                } else {
                    "belongs to no identity"
                },
                done.sign_ins,
                done.tokens,
            );
            if same_person {
                out.push_str("\nkept for the same person: API tokens and browser sessions");
            }
            for t in &done.unclear {
                out.push_str(&format!("\nnot revoked, created by the person or by the static token with this name: API token {t}"));
            }
            Ok(out)
        })
}

/// What [`end_access`] did.
#[derive(Debug, Default)]
pub struct EndedAccess {
    /// Sign-ins ended.
    pub sign_ins: u64,
    /// API tokens revoked.
    pub tokens: u64,
    /// Owner subjects of the person's API tokens, for their browser sessions.
    pub subjects: Vec<String>,
    /// Active API tokens (`id name`) that a static token with the same name may have created.
    pub unclear: Vec<String>,
}

/// Ends the sign-ins of the person `name` and, unless the name stays with the same person, revokes
/// the API tokens the person created and those that they created.
pub async fn end_access(
    stores: &Stores,
    static_tokens: &franshub_auth::StaticTokens,
    name: &str,
    same_person: bool,
) -> anyhow::Result<EndedAccess> {
    let mut done = EndedAccess {
        sign_ins: stores.sessions.delete_sessions_of(name).await?.unwrap_or(0),
        ..EndedAccess::default()
    };
    if same_person {
        return Ok(done);
    }
    let now = franshub_auth::stored_precision(chrono::Utc::now());
    // Again until nothing is left: a token that is still valid can create another one meanwhile.
    let of = loop {
        let all = stores.tokens.list_all().await?;
        let of = franshub_auth::tokens_of_user(&all, static_tokens, name);
        let before = done.tokens;
        for t in &of.own {
            if stores.tokens.revoke(t.id, now).await? {
                done.tokens += 1;
            }
            let subject = format!("apiToken:{}", t.id);
            if !done.subjects.contains(&subject) {
                done.subjects.push(subject);
            }
        }
        if done.tokens == before {
            break of;
        }
    };
    done.unclear = of
        .unclear
        .iter()
        .filter(|t| t.status(now) == franshub_auth::TokenStatus::Active)
        .map(|t| format!("{} {}", t.id, t.name))
        .collect();
    Ok(done)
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

/// Log targets held at `warn` whatever `RUST_LOG` (the chart's `logLevel`) asks for (FS-N8,
/// S2-01): `rmcp` logs whole MCP requests and tool results at debug and trace (the result of
/// `create_session` carries a session token), and `tungstenite` and `tokio_tungstenite` print
/// WebSocket frame payloads (the CDP traffic of sessions) at trace.
pub const PINNED_LOG_TARGETS: &[&str] = &["rmcp", "tungstenite", "tokio_tungstenite"];

/// Set in the environment of the process [`pin_log_filter`] re-executes.
pub const LOG_FILTER_PINNED_ENV: &str = "FASTSTEER_LOG_FILTER_PINNED";

/// `filter` (`RUST_LOG` syntax) with [`PINNED_LOG_TARGETS`] held at `warn`, and the directives
/// removed for that. `EnvFilter` matches the most specific directive (the longest target) and,
/// among equal ones, the last; a directive with a span or field part (`[...]`) enables every
/// event inside the matching spans whatever their target. So directives whose target starts
/// with a pinned target, and every directive with a span or field part, are removed, and
/// `<target>=warn` is appended for each pinned target. Idempotent.
pub fn pinned_log_filter(filter: &str) -> (String, Vec<String>) {
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for d in filter.split(',').map(str::trim).filter(|d| !d.is_empty()) {
        let target = d.split('=').next().unwrap_or(d).trim();
        let scoped = d.contains(['[', ']', '{', '}']);
        if scoped || PINNED_LOG_TARGETS.iter().any(|t| target.starts_with(t)) {
            if !PINNED_LOG_TARGETS.iter().any(|t| d == format!("{t}=warn")) {
                dropped.push(d.to_string());
            }
        } else {
            kept.push(d.to_string());
        }
    }
    kept.extend(PINNED_LOG_TARGETS.iter().map(|t| format!("{t}=warn")));
    (kept.join(","), dropped)
}

/// Makes `RUST_LOG` hold [`PINNED_LOG_TARGETS`] at `warn` before the log filter is built. The
/// platform builds the filter from `RUST_LOG` itself, and this crate does not change its own
/// environment (no `unsafe`), so when `RUST_LOG` needs a change the process re-executes itself
/// with the pinned value (same arguments, same PID); returns only when nothing had to change.
pub fn pin_log_filter() -> Result<(), String> {
    let Ok(current) = std::env::var("RUST_LOG") else {
        // Unset or not UTF-8: the platform uses the default filter, which is pinned in `run`.
        return Ok(());
    };
    let (pinned, dropped) = pinned_log_filter(&current);
    if pinned == current {
        return Ok(());
    }
    if std::env::var_os(LOG_FILTER_PINNED_ENV).is_some() {
        return Err("RUST_LOG: the pinned log filter did not survive the restart".into());
    }
    if !dropped.is_empty() {
        eprintln!(
            "faststeer: RUST_LOG: ignoring {} (span and field filters and the targets {} could log session tokens; those stay at warn)",
            dropped.join(","),
            PINNED_LOG_TARGETS.join(", ")
        );
    }
    reexec_with_log_filter(&pinned)
}

#[cfg(unix)]
fn reexec_with_log_filter(filter: &str) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe()
        .map_err(|e| format!("RUST_LOG: finding the executable to apply the log filter: {e}"))?;
    let mut args = std::env::args_os();
    let mut cmd = std::process::Command::new(exe);
    if let Some(arg0) = args.next() {
        cmd.arg0(arg0);
    }
    let e = cmd
        .args(args)
        .env("RUST_LOG", filter)
        .env(LOG_FILTER_PINNED_ENV, "1")
        .exec();
    Err(format!("RUST_LOG: restarting to apply the log filter: {e}"))
}

#[cfg(not(unix))]
fn reexec_with_log_filter(filter: &str) -> Result<(), String> {
    Err(format!(
        "RUST_LOG must be set to `{filter}` on this platform"
    ))
}

/// The telemetry settings of `serve`: the platform defaults with [`PINNED_LOG_TARGETS`] held at
/// `warn` in the default filter (see [`pin_log_filter`] for `RUST_LOG`).
pub fn telemetry_config(format: franshub_observe::LogFormat) -> TelemetryConfig {
    let mut tc = TelemetryConfig::new("faststeer", format);
    tc.default_filter = pinned_log_filter(&tc.default_filter).0;
    tc.build_info = Some((m::BUILD_INFO.to_string(), crate::VERSION.to_string()));
    tc.histogram_buckets = m::LONG_DURATION_HISTOGRAMS
        .iter()
        .map(|n| (n.to_string(), LONG_DURATION_BUCKETS.to_vec()))
        .collect();
    tc
}

fn serve() -> ExitCode {
    if let Err(e) = pin_log_filter() {
        eprintln!("faststeer: {e}");
        return ExitCode::from(EXIT_INVALID);
    }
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
    let telemetry = franshub_observe::init(telemetry_config(format))?;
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
    crate::forward::register_kube_devtools(&backend);
    if !backend.wait_synced(CACHE_SYNC_TIMEOUT).await {
        stop.cancel();
        anyhow::bail!(
            "the session cache did not sync within {} seconds: check that namespace {} exists and that the broker's Role allows get, list and watch on pods and leases there",
            CACHE_SYNC_TIMEOUT.as_secs(),
            backend.namespace()
        );
    }
    let budget = MessageBudget::new(BudgetLimits::new(
        cfg.limits.message_memory_bytes as usize,
        cfg.cdp.max_client_message_bytes as usize,
    ));
    let wiring = Wiring {
        backend,
        proxy: Arc::new(Proxy::default()),
        cdp: Arc::new(Cdp {
            budget: budget.clone(),
            ..Cdp::default()
        }),
        replica: replica.replica,
        live_view: Arc::new(crate::live_view::RealLiveView { budget }),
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
