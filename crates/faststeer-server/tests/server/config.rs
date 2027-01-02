use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

use faststeer_core::ids::SessionId;
use faststeer_server::cli::check_config;

use crate::common::*;

struct Files {
    dir: PathBuf,
}

impl Files {
    fn new(config: &str, access: &str, tokens: Option<&str>) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("check-config-{}", SessionId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.yaml"), config).unwrap();
        std::fs::write(dir.join("access.yaml"), access).unwrap();
        if let Some(t) = tokens {
            std::fs::write(dir.join("tokens"), t).unwrap();
        }
        Self { dir }
    }

    fn valid() -> Self {
        Self::new(&config_yaml(), "bindings: []\n", Some(&tokens_file()))
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_string_lossy().into_owned()
    }

    fn env(&self) -> HashMap<String, String> {
        HashMap::from([
            ("FASTSTEER_CONFIG".to_string(), self.path("config.yaml")),
            (
                "FASTSTEER_ACCESS_FILE".to_string(),
                self.path("access.yaml"),
            ),
            (
                "FASTSTEER_STATIC_TOKENS_FILE".to_string(),
                self.path("tokens"),
            ),
        ])
    }

    fn check(&self) -> Result<String, String> {
        let env = self.env();
        check_config(|k| env.get(k).cloned())
    }

    fn check_with(&self, k: &str, v: &str) -> Result<String, String> {
        let mut env = self.env();
        env.insert(k.into(), v.into());
        check_config(|k| env.get(k).cloned())
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn with_config(yaml: &str) -> Files {
    Files::new(yaml, "bindings: []\n", Some(&tokens_file()))
}

#[test]
fn valid_configuration_is_summarised() {
    let f = Files::valid();
    let out = f.check().unwrap();
    assert_eq!(
        out,
        format!(
            "{}: the configuration is valid\n  teams: web\n  Playwright versions: 1.65\n  static tokens: 5\n  platform store: memory\n  session seal key: off\n  OIDC: off\n",
            f.path("config.yaml")
        )
    );
}

#[test]
fn kube_store_is_accepted_and_postgres_refused() {
    let f = with_config(&config_yaml().replace("store: memory", "store: kube"));
    let out = f.check().unwrap();
    assert!(
        out.ends_with("platform store: kube\n  session seal key: off\n  OIDC: off\n"),
        "{out}"
    );
    let f = with_config(&config_yaml().replace("store: memory", "store: postgres"));
    assert_eq!(
        f.check().unwrap_err(),
        "platform.store: postgres is not available in this build yet; use kube or memory"
    );
}

#[test]
fn oidc_settings_come_from_the_environment() {
    let f = Files::valid();
    let mut env = f.env();
    env.insert("FASTSTEER_OIDC_CLIENT_ID".into(), "faststeer".into());
    let err = check_config(|k| env.get(k).cloned()).unwrap_err();
    assert_eq!(
        err,
        "FASTSTEER_OIDC_CLIENT_ID is set but FASTSTEER_OIDC_ISSUER is not: OIDC needs an issuer"
    );
    env.insert(
        "FASTSTEER_OIDC_ISSUER".into(),
        "https://idp.example.com/realms/test".into(),
    );
    env.insert(
        "FASTSTEER_OIDC_CLIENT_SECRET".into(),
        "s3cret-value-0123".into(),
    );
    let out = check_config(|k| env.get(k).cloned()).unwrap();
    assert!(out.contains("  OIDC: on\n"), "{out}");
    assert!(!out.contains("s3cret"));
    for name in [
        "FASTSTEER_OIDC_BIND_IDENTITY",
        "FASTSTEER_OIDC_PAIRWISE_SUBJECTS",
    ] {
        let check = |v: &str| {
            check_config(|k| match k == name {
                true => Some(v.to_string()),
                false => env.get(k).cloned(),
            })
        };
        assert!(check("true").is_ok() && check("false").is_ok());
        assert_eq!(
            check("yes").unwrap_err(),
            format!("{name}: must be true or false")
        );
    }
}

/// K-04: the session seal key comes from `FASTSTEER_SESSION_SEAL_KEY`, else from the file of
/// `sessions.sealKeyFile` (`FASTSTEER_SESSION_SEAL_KEY_FILE` overrides the path); errors name the
/// variable or the YAML path and never the key.
#[test]
fn session_seal_key_sources() {
    let key = "k".repeat(48);
    let f = Files::valid();
    std::fs::write(f.dir.join("seal-key"), format!("{key}\n")).unwrap();
    std::fs::write(f.dir.join("short-key"), "short").unwrap();
    let with_file = |path: &str| {
        config_yaml().replace(
            "platform:\n",
            &format!("sessions:\n  sealKeyFile: {path}\nplatform:\n"),
        )
    };
    std::fs::write(f.dir.join("config.yaml"), with_file(&f.path("seal-key"))).unwrap();
    assert!(f.check().unwrap().contains("  session seal key: on\n"));

    std::fs::write(f.dir.join("config.yaml"), with_file(&f.path("missing"))).unwrap();
    let e = f.check().unwrap_err();
    assert!(
        e.starts_with("sessions.sealKeyFile: cannot read the key file "),
        "{e}"
    );
    let e = f
        .check_with("FASTSTEER_SESSION_SEAL_KEY_FILE", &f.path("short-key"))
        .unwrap_err();
    assert_eq!(
        e,
        "FASTSTEER_SESSION_SEAL_KEY_FILE: the session seal key has 5 bytes; at least 32 are required"
    );
    let out = f
        .check_with("FASTSTEER_SESSION_SEAL_KEY_FILE", &f.path("seal-key"))
        .unwrap();
    assert!(out.contains("  session seal key: on\n"), "{out}");
    let out = f.check_with("FASTSTEER_SESSION_SEAL_KEY", &key).unwrap();
    assert!(
        out.contains("  session seal key: on\n") && !out.contains(&key),
        "{out}"
    );
    let e = f
        .check_with("FASTSTEER_SESSION_SEAL_KEY", "tiny")
        .unwrap_err();
    assert!(e.starts_with("FASTSTEER_SESSION_SEAL_KEY: "), "{e}");
    assert!(!e.contains("tiny"), "{e}");

    std::fs::write(f.dir.join("config.yaml"), with_file("seal-key")).unwrap();
    assert_eq!(
        f.check().unwrap_err(),
        format!(
            "{}: sessions.sealKeyFile: must be an absolute path, such as /etc/faststeer/seal/seal-key",
            f.path("config.yaml")
        )
    );
}

/// S1-03: `cdp.args` must not move or open the DevTools listener; the error names the file and
/// the YAML path.
#[test]
fn forbidden_cdp_switches_are_refused_at_load() {
    for (arg, name) in [
        (
            "--explicitly-allowed-ports=6000",
            "explicitly-allowed-ports",
        ),
        ("-Remote-Debugging-Port=9222", "remote-debugging-port"),
        (
            "--remote-debugging-address=0.0.0.0",
            "remote-debugging-address",
        ),
        ("--REMOTE-DEBUGGING-PIPE", "remote-debugging-pipe"),
        ("-remote-allow-origins=*", "remote-allow-origins"),
    ] {
        let f = with_config(&config_yaml().replace(
            "cdp:\n",
            &format!("cdp:\n  args: [\"--lang=en-US\", \"{arg}\"]\n"),
        ));
        let e = f.check().unwrap_err();
        assert!(
            e.starts_with(&format!(
                "{}: cdp.args[1]: --{name} is not allowed",
                f.path("config.yaml")
            )),
            "{arg}: {e}"
        );
    }
}

/// K-12: `egress.probeControl` and its variable.
#[test]
fn egress_probe_control_is_checked() {
    let f = with_config(&config_yaml().replace(
        "platform:\n",
        "egress:\n  probeControl: [\"169.254.20.10:53\", \"no-port\"]\nplatform:\n",
    ));
    assert_eq!(
        f.check().unwrap_err(),
        format!(
            "{}: egress.probeControl[1]: must be host:port, such as 169.254.20.10:53",
            f.path("config.yaml")
        )
    );
    let f = Files::valid();
    assert!(
        f.check_with("FASTSTEER_EGRESS_PROBE_CONTROL", "169.254.20.10:53")
            .is_ok()
    );
    assert_eq!(
        f.check_with("FASTSTEER_EGRESS_PROBE_CONTROL", "169.254.20.10")
            .unwrap_err(),
        "FASTSTEER_EGRESS_PROBE_CONTROL: entry 1 must be host:port, such as 169.254.20.10:53"
    );
}

#[test]
fn config_errors_name_the_file_and_the_yaml_path() {
    let yaml = config_yaml().replace(
        "    userLabels: [pipeline]\n",
        "    userLabels: [pipeline]\n    egress:\n      allow:\n        - cidr: 198.51.100.0/33\n",
    );
    let f = with_config(&yaml);
    assert_eq!(
        f.check().unwrap_err(),
        format!(
            "{}: teams[0].egress.allow[0].cidr: invalid CIDR",
            f.path("config.yaml")
        )
    );

    let f = with_config(&config_yaml().replace("maxSessions: 2", "maxSessions: lots"));
    let e = f.check().unwrap_err();
    assert!(
        e.starts_with(&format!(
            "{}: teams[0].maxSessions: invalid type",
            f.path("config.yaml")
        )),
        "{e}"
    );

    let f = with_config(
        &config_yaml().replace("  listen: 127.0.0.1:18080\n", "  lisen: 127.0.0.1:18080\n"),
    );
    let e = f.check().unwrap_err();
    assert!(e.contains("server: unknown field `lisen`"), "{e}");

    let f = with_config(&config_yaml().replace("  publicUrl: https://faststeer.example.com\n", ""));
    let e = f.check().unwrap_err();
    assert_eq!(
        e,
        format!(
            "{}: server.publicUrl: required, such as https://faststeer.example.com",
            f.path("config.yaml")
        )
    );
}

#[test]
fn environment_errors_name_the_variable() {
    let f = Files::valid();
    assert_eq!(
        f.check_with("FASTSTEER_LISTEN", "everywhere").unwrap_err(),
        "FASTSTEER_LISTEN: must be an address and port, such as 0.0.0.0:8080"
    );
}

#[test]
fn missing_configuration_file_is_named() {
    let f = Files::valid();
    let missing = f.path("missing.yaml");
    let e = f.check_with("FASTSTEER_CONFIG", &missing).unwrap_err();
    assert!(
        e.starts_with(&format!("{missing}: cannot open the configuration file")),
        "{e}"
    );
}

#[test]
fn token_and_access_errors_name_the_entry() {
    let f = Files::new(
        &config_yaml(),
        "bindings: []\n",
        Some("ci:wizard:ci-secret-token-0123456789\n"),
    );
    assert_eq!(
        f.check().unwrap_err(),
        format!(
            "platform.staticTokensFile: {}: line 1 (ci): unknown role `wizard`",
            f.path("tokens")
        )
    );

    let f = Files::new(&config_yaml(), "bindings: []\n", None);
    assert_eq!(
        f.check().unwrap_err(),
        format!(
            "platform.staticTokensFile: {} does not exist; mount the static tokens Secret there or set FASTSTEER_STATIC_TOKENS_FILE",
            f.path("tokens")
        )
    );

    let f = Files::new(
        &config_yaml(),
        "bindings:\n  - subject: group:qa\n    role: wizard\n    scopes: [web]\n",
        Some(&tokens_file()),
    );
    let e = f.check().unwrap_err();
    assert_eq!(
        e,
        format!(
            "platform.accessFile: access file {}: bindings[0] (group:qa): unknown role `wizard`",
            f.path("access.yaml")
        )
    );
}

fn faststeer(args: &[&str], env: &HashMap<String, String>) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_faststeer"))
        .args(args)
        .env_clear()
        .envs(env)
        .output()
        .unwrap()
}

#[test]
fn check_config_exit_codes() {
    let f = Files::valid();
    let out = faststeer(&["check-config"], &f.env());
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("the configuration is valid"));

    let bad = with_config(&config_yaml().replace("maxSessions: 2", "maxSessions: 0"));
    let out = faststeer(&["check-config"], &bad.env());
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.starts_with(&format!(
            "faststeer: {}: teams[0].maxSessions",
            bad.path("config.yaml")
        )),
        "{err}"
    );
    assert!(out.stdout.is_empty());

    let out = faststeer(&["no-such-command"], &f.env());
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn serve_without_downward_api_env_exits_1() {
    let f = Files::valid();
    let out = faststeer(&["serve"], &f.env());
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.starts_with("faststeer: POD_NAME: required by serve"),
        "{err}"
    );
}

/// S2-01: `serve` holds the targets that could log session tokens at warn whatever `RUST_LOG`
/// says: it says what it ignores, restarts itself with the pinned filter (same arguments) and goes
/// on with the start.
#[test]
fn serve_pins_the_log_filter_and_restarts_once() {
    let f = Files::valid();
    let mut env = f.env();
    env.insert(
        "RUST_LOG".into(),
        "trace,rmcp::service=trace,[http_request]=trace".into(),
    );
    let out = faststeer(&["serve"], &env);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err}");
    assert!(
        lines[0]
            .starts_with("faststeer: RUST_LOG: ignoring rmcp::service=trace,[http_request]=trace"),
        "{err}"
    );
    assert!(
        lines[1].starts_with("faststeer: POD_NAME: required by serve"),
        "the restarted process went on: {err}"
    );
    env.insert(
        "RUST_LOG".into(),
        faststeer_server::cli::pinned_log_filter("debug").0,
    );
    let out = faststeer(&["serve"], &env);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.starts_with("faststeer: POD_NAME"),
        "no restart needed: {err}"
    );
}

/// S2-08: the FastProof token never crosses the network in clear by accident: `serve` refuses a
/// plain-http `fastproof.url` outside loopback unless `fastproof.allowInsecure` is set.
#[test]
fn serve_refuses_plain_http_fastproof_outside_loopback() {
    let insecure = with_config(&format!(
        "{}fastproof: {{url: \"http://fastproof.example.com\"}}\n",
        config_yaml()
    ));
    let out = faststeer(&["serve"], &insecure.env());
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("fastproof.url") && err.contains("must use https"),
        "{err}"
    );
    assert!(!err.contains("POD_NAME"), "refused before the start: {err}");
    assert!(insecure.check().unwrap_err().contains("fastproof.url"));
    for ok in [
        "fastproof: {url: \"https://fastproof.example.com\"}",
        "fastproof: {url: \"http://127.0.0.1:8080\"}",
        "fastproof: {url: \"http://fastproof.example.com\", allowInsecure: true}",
    ] {
        let f = with_config(&format!("{}{ok}\n", config_yaml()));
        let out = faststeer(&["serve"], &f.env());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.starts_with("faststeer: POD_NAME: required by serve"),
            "{ok}: {err}"
        );
    }
}

#[test]
fn openapi_command_prints_the_document() {
    let out = faststeer(&["openapi"], &HashMap::new());
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        faststeer_server::openapi::json()
    );
}

#[test]
fn probe_egress_runs_the_probe_and_exits_with_its_code() {
    let out = faststeer(&["probe-egress"], &HashMap::new());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("at least one --target"));
    let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open_addr = open.local_addr().unwrap().to_string();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed.local_addr().unwrap().to_string();
    drop(closed);
    let out = faststeer(
        &["probe-egress", "--target", &closed_addr, "--timeout", "1"],
        &HashMap::new(),
    );
    assert_eq!(out.status.code(), Some(0), "nothing reachable: enforced");
    let out = faststeer(
        &["probe-egress", "--target", &open_addr, "--timeout", "1"],
        &HashMap::new(),
    );
    assert_eq!(out.status.code(), Some(3), "reachable: not enforced");
    assert!(String::from_utf8_lossy(&out.stdout).contains(&open_addr));
}
