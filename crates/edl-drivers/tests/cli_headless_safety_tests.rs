//! Unattended-execution safety for agent CLIs: enforced timeouts, headless-only routing,
//! secret scrubbing, and provider name coverage across supported CLI agents.

use edl_drivers::cli::ALL_VENDOR_LLM_KEYS;
use edl_drivers::{AccountLease, CliAgentDriver, CliCommandConfig, CliProviderKind, DriverError};
use std::collections::HashMap;
use std::str::FromStr;
use std::time::Instant;

/// Supported CLI agent provider IDs checked for round-trip parsing.
const KNOWN_AGENT_IDS: &[&str] = &[
    "claude", "claude-agent-teams", "codebuddy", "openclaude", "codex", "devin", "ante", "trae",
    "muse", "dsh", "zcode", "autohand", "opencode", "opencode2", "mimo-code", "pi", "omp",
    "prime-agent", "qoder", "qoder-cn", "gemini", "antigravity", "aider", "goose", "amp", "kilo",
    "kiro", "crush", "aug", "cline", "codebuff", "freebuff", "command-code", "continue", "cursor",
    "droid", "kimi", "mistral-vibe", "qwen-code", "rovo", "hermes", "openclaw", "copilot", "grok",
    "jcode",
];

#[test]
fn every_catalog_agent_is_a_known_provider() {
    assert_eq!(KNOWN_AGENT_IDS.len(), 45);
    for id in KNOWN_AGENT_IDS {
        let kind = CliProviderKind::from_str(id).unwrap_or_else(|_| panic!("{id} does not parse"));
        assert!(!matches!(kind, CliProviderKind::Custom(_)), "{id} fell through to Custom");
    }
}

#[test]
fn only_verified_headless_providers_run_unattended() {
    for headless in [
        CliProviderKind::Agy,
        CliProviderKind::Claude,
        CliProviderKind::ClaudeTeams,
        CliProviderKind::Codex,
        CliProviderKind::OpenCode,
    ] {
        assert!(headless.supports_headless(), "{headless}");
    }
    for interactive in ["gemini", "aider", "goose", "hermes", "cursor", "copilot"] {
        let kind = CliProviderKind::from_str(interactive).expect("parses");
        assert!(!kind.supports_headless(), "{interactive} must not be routed unattended");
    }
}

#[test]
fn multi_model_tools_lose_every_vendor_key() {
    let mut env: HashMap<String, String> =
        ALL_VENDOR_LLM_KEYS.iter().map(|k| (k.to_string(), "secret".to_string())).collect();
    env.insert("PATH".to_string(), "/usr/bin".to_string());
    CliAgentDriver::scrub_environment(&CliProviderKind::Aider, &mut env);
    assert_eq!(env.keys().collect::<Vec<_>>(), vec!["PATH"]);
}

#[test]
fn control_plane_secrets_are_recognised() {
    for secret in [
        "EDSC_OIDC_SECRET",
        "EDSC_INTERNAL_MESH_KEY",
        "EDSC_STRIPE_API_KEY",
        "EDSC_COOLIFY_API_TOKEN",
        "EDSC_WEBHOOK_SECRET_STRIPE",
        "EDSC_KMS_KEK_HEX",
        "EDSC_OPENAI_API_KEY",
    ] {
        assert!(CliAgentDriver::is_control_plane_secret(secret), "{secret}");
    }
    for allowed in ["PATH", "HOME", "GITEA_ACCESS_TOKEN", "EDSC_PORT", "AGY_CLI_DISABLE_AUTO_UPDATE"] {
        assert!(!CliAgentDriver::is_control_plane_secret(allowed), "{allowed}");
    }
}

/// Writes an executable that behaves like an agent stuck waiting for input.
fn hanging_agent(dir: &std::path::Path) -> String {
    std::fs::create_dir_all(dir).expect("dir");
    #[cfg(windows)]
    {
        let path = dir.join("stuck_agent.cmd");
        std::fs::write(&path, "@echo off\r\nping -n 30 127.0.0.1 >nul\r\n").expect("write");
        path.with_extension("").to_string_lossy().to_string()
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("stuck_agent.sh");
        std::fs::write(&path, "#!/bin/sh\nsleep 30\n").expect("write");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).expect("chmod");
        path.to_string_lossy().to_string()
    }
}

fn lease() -> AccountLease {
    AccountLease {
        account_id: "test".to_string(),
        provider: CliProviderKind::Custom("stuck".to_string()),
        env_patch: HashMap::new(),
        worker_id: 1,
        leased_at_epoch_sec: 0,
    }
}

#[test]
fn stuck_agent_is_killed_at_the_timeout() {
    let dir = std::env::temp_dir().join(format!("cli_timeout_{}", std::process::id()));
    let exe = hanging_agent(&dir);
    let cfg = CliCommandConfig::new(&exe, &dir).with_timeout_ms(700);
    let start = Instant::now();
    let err = CliAgentDriver::new().execute(&cfg, &lease()).expect_err("must time out");
    assert_eq!(err, DriverError::CliTimeout(700));
    assert!(start.elapsed().as_secs() < 10, "killed promptly, took {:?}", start.elapsed());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn control_plane_secrets_never_reach_the_agent_process() {
    // This test binary owns this variable; no other test here reads it.
    std::env::set_var("EDSC_OIDC_SECRET", "must-not-leak");
    let dir = std::env::temp_dir().join(format!("cli_env_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    #[cfg(windows)]
    let exe = {
        let p = dir.join("print_env.cmd");
        std::fs::write(&p, "@echo off\r\necho SECRET=[%EDSC_OIDC_SECRET%]\r\n").expect("write");
        p.with_extension("").to_string_lossy().to_string()
    };
    #[cfg(unix)]
    let exe = {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("print_env.sh");
        std::fs::write(&p, "#!/bin/sh\necho \"SECRET=[$EDSC_OIDC_SECRET]\"\n").expect("write");
        let mut perms = std::fs::metadata(&p).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&p, perms).expect("chmod");
        p.to_string_lossy().to_string()
    };
    let res = CliAgentDriver::new()
        .execute(&CliCommandConfig::new(&exe, &dir), &lease())
        .expect("runs");
    std::env::remove_var("EDSC_OIDC_SECRET");
    assert!(!res.stdout.contains("must-not-leak"), "secret leaked: {}", res.stdout);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn drain_capped_retains_prefix_and_consumes_full_stream() {
    let data = vec![b'A'; 30_000];
    let kept = edl_drivers::cli::drain_capped(std::io::Cursor::new(&data), 1024);
    assert_eq!(kept.len(), 1024);
    assert!(kept.iter().all(|&b| b == b'A'));
}
