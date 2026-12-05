//! Start-up inputs shared by `serve` and `check-config`: the configuration, the access policy,
//! the static tokens and the [`Platform`] built from them. Every error names the file and the
//! YAML path, environment variable, access entry or token line it comes from.

use std::path::Path;
use std::sync::Arc;

use faststeer_core::access::{PERMISSIONS, PermissionScope, ROLES};
use faststeer_core::config::{self, Config, ConfigError, StoreKind};
use franshub_access::{AccessPolicy, AuditStore, Catalog};
use franshub_auth::{MemoryTokenStore, Platform, PlatformSettings, StaticScopes, StaticTokens};

/// A start-up error: one line naming its source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupError(pub String);

impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SetupError {}

/// The permission catalog of `30-interfaces.md` §3.1 with the built-in roles.
pub fn catalog() -> Result<Catalog, SetupError> {
    let mut b = Catalog::builder();
    for p in PERMISSIONS {
        b = match p.scope {
            PermissionScope::Team => b.permission(p.name, p.description),
            PermissionScope::Global => b.global_permission(p.name, p.description),
        };
    }
    for r in ROLES {
        b = b.role_described(r.name, r.description, r.permissions);
    }
    b.build()
        .map_err(|e| SetupError(format!("permission catalog: {e}")))
}

/// The configuration file path `Config::load` reads.
pub fn config_path(lookup: &impl Fn(&str) -> Option<String>) -> String {
    lookup(config::env::CONFIG)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| config::DEFAULT_CONFIG_PATH.to_string())
}

fn config_error(file: &str, e: ConfigError) -> SetupError {
    match &e {
        ConfigError::Read { .. } => SetupError(e.to_string()),
        ConfigError::Invalid { path, .. }
            if path.starts_with("FASTSTEER_") || path.starts_with("POD_") =>
        {
            SetupError(e.to_string())
        }
        _ => SetupError(format!("{file}: {e}")),
    }
}

/// Configuration, access policy and static tokens, loaded and checked.
pub struct Loaded {
    /// The configuration file path.
    pub config_file: String,
    /// The configuration after environment overrides.
    pub cfg: Arc<Config>,
    /// The access policy.
    pub policy: Arc<AccessPolicy>,
    /// Static tokens.
    pub static_tokens: StaticTokens,
}

/// Loads the configuration (`FASTSTEER_CONFIG` and the other overrides read through `lookup`),
/// the access file and the static tokens file.
pub fn load(lookup: impl Fn(&str) -> Option<String>) -> Result<Loaded, SetupError> {
    let config_file = config_path(&lookup);
    let cfg = Config::load(&lookup).map_err(|e| config_error(&config_file, e))?;
    let catalog = Arc::new(catalog()?);
    let access_file = cfg.platform.access_file.clone();
    let policy = AccessPolicy::load(catalog, &access_file)
        .map_err(|e| SetupError(format!("platform.accessFile: {e}")))?;
    let tokens_file = cfg.platform.static_tokens_file.clone();
    let static_tokens = load_static_tokens(&tokens_file, &policy)?;
    Ok(Loaded {
        config_file,
        cfg: Arc::new(cfg),
        policy: Arc::new(policy),
        static_tokens,
    })
}

fn load_static_tokens(path: &Path, policy: &AccessPolicy) -> Result<StaticTokens, SetupError> {
    if !path.exists() {
        return Err(SetupError(format!(
            "platform.staticTokensFile: {} does not exist; mount the static tokens Secret there or set FASTSTEER_STATIC_TOKENS_FILE",
            path.display()
        )));
    }
    StaticTokens::from_file(path, policy)
        .map_err(|e| SetupError(format!("platform.staticTokensFile: {e:#}")))
}

/// A [`Platform`] and remarks about settings this build does not honour yet.
pub struct BuiltPlatform {
    /// The platform.
    pub platform: Arc<Platform>,
    /// One line per remark, for the log and `check-config`.
    pub notes: Vec<String>,
}

/// Builds the platform: static tokens, managed tokens in memory, audit to `audit`, the teams
/// as scopes and the allowed origins.
pub fn platform(
    loaded: Loaded,
    audit: Arc<dyn AuditStore>,
) -> Result<(BuiltPlatform, Arc<Config>), SetupError> {
    let Loaded {
        cfg,
        policy,
        static_tokens,
        ..
    } = loaded;
    let mut notes = Vec::new();
    match cfg.platform.store {
        StoreKind::Memory => {}
        StoreKind::Kube => notes.push(
            "platform.store: kube is not wired in this build yet; managed tokens are kept in memory and lost on restart".into(),
        ),
        StoreKind::Postgres => {
            return Err(SetupError(
                "platform.store: postgres is not available in this build yet; use memory".into(),
            ));
        }
    }
    let teams: Vec<String> = cfg
        .team_names()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    let platform = Platform::builder(policy)
        .static_tokens(static_tokens)
        .managed_tokens(
            Arc::new(MemoryTokenStore::default()),
            &cfg.platform.token_prefix,
        )
        .audit(audit)
        .scopes(Arc::new(StaticScopes(teams)))
        .settings(PlatformSettings {
            allowed_origins: cfg.effective_allowed_origins(),
            ..PlatformSettings::default()
        })
        .build()
        .map_err(|e| SetupError(format!("platform: {e:#}")))?;
    Ok((
        BuiltPlatform {
            platform: Arc::new(platform),
            notes,
        },
        cfg,
    ))
}
