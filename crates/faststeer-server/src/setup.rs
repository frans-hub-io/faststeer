//! Start-up inputs shared by `serve` and `check-config`: the configuration, the access policy,
//! the static tokens and the [`Platform`] built from them. Every error names the file and the
//! YAML path, environment variable, access entry or token line it comes from.

use std::path::Path;
use std::sync::Arc;

use faststeer_core::access::{PERMISSIONS, PermissionScope, ROLES, TOKENS_MANAGE};
use faststeer_core::config::{self, Config, ConfigError, StoreKind};
use faststeer_k8s::SealKey;
use franshub_access::{AccessPolicy, AuditStore, Catalog};
use franshub_auth::{Platform, PlatformSettings, StaticScopes, StaticTokens, TokenLimits};
use franshub_oidc::{CALLBACK_PATH, Oidc, OidcConfig, OidcRuntime, OidcSettings};

use crate::stores::Stores;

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
    /// OIDC settings from `FASTSTEER_OIDC_*`, when the issuer is set.
    pub oidc: Option<OidcConfig>,
    /// Whether a user name belongs to the identity that signed in with it first.
    pub bind_identity: bool,
    /// Whether the identity provider gives one person another subject per client.
    pub pairwise_subjects: bool,
    /// The session seal key ([`seal_key`]), when one is configured.
    pub seal_key: Option<SealKey>,
}

/// The session seal key (K-04): `FASTSTEER_SESSION_SEAL_KEY` (the key itself), else the file of
/// `sessions.sealKeyFile` (or `FASTSTEER_SESSION_SEAL_KEY_FILE`, which overrides it); `None`
/// when neither is set. Errors name the variable or the YAML path.
pub fn seal_key(
    lookup: &impl Fn(&str) -> Option<String>,
    cfg: &Config,
) -> Result<Option<SealKey>, SetupError> {
    if let Some(v) = lookup(config::env::SESSION_SEAL_KEY).filter(|v| !v.is_empty()) {
        return SealKey::new(v.as_bytes())
            .map(Some)
            .map_err(|e| SetupError(format!("{}: {e}", config::env::SESSION_SEAL_KEY)));
    }
    let Some(path) = &cfg.sessions.seal_key_file else {
        return Ok(None);
    };
    let source = if lookup(config::env::SESSION_SEAL_KEY_FILE).is_some_and(|v| !v.is_empty()) {
        config::env::SESSION_SEAL_KEY_FILE
    } else {
        "sessions.sealKeyFile"
    };
    SealKey::from_file(path)
        .map(Some)
        .map_err(|e| SetupError(format!("{source}: {e}")))
}

/// Reads `FASTSTEER_OIDC_*`; the redirect URL defaults to `server.publicUrl` + `/auth/callback`.
pub fn oidc_config(
    lookup: &impl Fn(&str) -> Option<String>,
    cfg: &Config,
) -> Result<Option<OidcConfig>, SetupError> {
    let env = |k: &str| lookup(k);
    let Some(mut c) = OidcConfig::from_env(config::env::OIDC_PREFIX, &env)
        .map_err(|e| SetupError(format!("{e:#}")))?
    else {
        return Ok(None);
    };
    if c.redirect_url.is_empty() {
        let Some(base) = &cfg.server.public_url else {
            return Err(SetupError(
                "server.publicUrl: required with OIDC (FASTSTEER_OIDC_ISSUER is set)".into(),
            ));
        };
        c.redirect_url = format!("{}{CALLBACK_PATH}", base.as_str().trim_end_matches('/'));
    }
    OidcSettings::new(c.clone()).map_err(|e| SetupError(format!("FASTSTEER_OIDC_*: {e:#}")))?;
    Ok(Some(c))
}

fn env_bool(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &str,
    default: bool,
) -> Result<bool, SetupError> {
    match lookup(name).as_deref().map(str::trim) {
        None | Some("") => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(SetupError(format!("{name}: must be true or false"))),
    }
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
    let oidc = oidc_config(&lookup, &cfg)?;
    let seal_key = seal_key(&lookup, &cfg)?;
    Ok(Loaded {
        config_file,
        cfg: Arc::new(cfg),
        policy: Arc::new(policy),
        static_tokens,
        oidc,
        bind_identity: env_bool(&lookup, config::env::OIDC_BIND_IDENTITY, true)?,
        pairwise_subjects: env_bool(&lookup, config::env::OIDC_PAIRWISE_SUBJECTS, false)?,
        seal_key,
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
    /// The OIDC runtime, when OIDC is configured; `serve` starts it (discovery) before
    /// listening.
    pub oidc: Option<Arc<OidcRuntime>>,
    /// One line per remark, for the log and `check-config`.
    pub notes: Vec<String>,
}

/// Builds the platform: static tokens, managed tokens and OIDC sign-ins in `stores`, OIDC from
/// `FASTSTEER_OIDC_*`, audit to `audit`, the teams as scopes and the allowed origins. The OIDC
/// runtime is built but not started (no network here).
pub fn platform(
    loaded: Loaded,
    audit: Arc<dyn AuditStore>,
    stores: Stores,
) -> Result<(BuiltPlatform, Arc<Config>), SetupError> {
    let Loaded {
        cfg,
        policy,
        static_tokens,
        oidc,
        bind_identity,
        pairwise_subjects,
        ..
    } = loaded;
    let notes = Vec::new();
    match cfg.platform.store {
        StoreKind::Memory | StoreKind::Kube => {}
        StoreKind::Postgres => {
            return Err(SetupError(
                "platform.store: postgres is not available in this build yet; use kube or memory"
                    .into(),
            ));
        }
    }
    let teams: Vec<String> = cfg
        .team_names()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    let origins = cfg.effective_allowed_origins();
    let rt = match oidc {
        None => None,
        Some(c) => {
            let settings =
                OidcSettings::new(c).map_err(|e| SetupError(format!("FASTSTEER_OIDC_*: {e:#}")))?;
            let client =
                Oidc::new(settings).map_err(|e| SetupError(format!("FASTSTEER_OIDC_*: {e:#}")))?;
            let mut rt = OidcRuntime::new(client, stores.sessions.clone(), policy.clone())
                .with_audit(audit.clone())
                .with_allowed_origins(origins.clone())
                .with_pairwise_subjects(pairwise_subjects);
            if bind_identity {
                rt = rt.with_identities(stores.identities.clone());
            }
            Some(Arc::new(rt))
        }
    };
    let mut b = Platform::builder(policy)
        .static_tokens(static_tokens)
        .managed_tokens(stores.tokens.clone(), &cfg.platform.token_prefix)
        .audit(audit)
        .scopes(Arc::new(StaticScopes(teams)))
        .settings(PlatformSettings {
            allowed_origins: origins,
            token_max_days: cfg.platform.token_max_days,
            ..PlatformSettings::default()
        })
        .others_tokens(TOKENS_MANAGE)
        .token_limits(TokenLimits {
            per_creator: cfg.limits.tokens_per_creator,
            total: cfg.limits.tokens_total,
        });
    if let Some(rt) = &rt {
        b = b.oidc(rt.clone());
    }
    let platform = b
        .build()
        .map_err(|e| SetupError(format!("platform: {e:#}")))?;
    Ok((
        BuiltPlatform {
            platform: Arc::new(platform),
            oidc: rt,
            notes,
        },
        cfg,
    ))
}
