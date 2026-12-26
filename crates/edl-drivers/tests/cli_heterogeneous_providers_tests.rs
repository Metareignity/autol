use edl_drivers::cli::{
    AccountPool, AccountProfile, CliAgentDriver, CliCommandConfig, CliProviderKind,
    PromptInjectionMode,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;

#[test]
fn test_all_providers_catalog_roundtrip() {
    let all_providers = vec![
        ("agy", CliProviderKind::Agy),
        ("claude", CliProviderKind::Claude),
        ("claude-agent-teams", CliProviderKind::ClaudeTeams),
        ("codex", CliProviderKind::Codex),
        ("gemini", CliProviderKind::Gemini),
        ("copilot", CliProviderKind::Copilot),
        ("grok", CliProviderKind::Grok),
        ("devin", CliProviderKind::Devin),
        ("cursor", CliProviderKind::Cursor),
        ("rovo", CliProviderKind::Rovo),
        ("muse", CliProviderKind::Muse),
        ("hermes", CliProviderKind::Hermes),
        ("dsh", CliProviderKind::DeepSeek),
        ("opencode", CliProviderKind::OpenCode),
        ("opencode2", CliProviderKind::OpenCode2),
        ("openclaude", CliProviderKind::OpenClaude),
        ("openclaw", CliProviderKind::OpenClaw),
        ("aider", CliProviderKind::Aider),
        ("goose", CliProviderKind::Goose),
        ("amp", CliProviderKind::Amp),
        ("kilo", CliProviderKind::Kilo),
        ("kiro", CliProviderKind::Kiro),
        ("crush", CliProviderKind::Crush),
        ("aug", CliProviderKind::Aug),
        ("cline", CliProviderKind::Cline),
        ("codebuff", CliProviderKind::Codebuff),
        ("freebuff", CliProviderKind::Freebuff),
        ("command-code", CliProviderKind::CommandCode),
        ("continue", CliProviderKind::Continue),
        ("droid", CliProviderKind::Droid),
        ("pi", CliProviderKind::Pi),
        ("omp", CliProviderKind::Omp),
        ("prime-agent", CliProviderKind::PrimeAgent),
        ("autohand", CliProviderKind::Autohand),
        ("codebuddy", CliProviderKind::CodeBuddy),
        ("trae", CliProviderKind::Trae),
        ("ante", CliProviderKind::Ante),
        ("mimo-code", CliProviderKind::MimoCode),
        ("qoder", CliProviderKind::Qoder),
        ("qoder-cn", CliProviderKind::QoderCn),
        ("zcode", CliProviderKind::ZCode),
        ("jcode", CliProviderKind::JCode),
        ("qwen-code", CliProviderKind::Qwen),
        ("kimi", CliProviderKind::Kimi),
        ("mistral-vibe", CliProviderKind::Mistral),
        ("ollama", CliProviderKind::Ollama),
        ("custom-engine", CliProviderKind::Custom("custom-engine".to_string())),
    ];

    for (str_id, expected_kind) in all_providers {
        let parsed = CliProviderKind::from_str(str_id).unwrap();
        assert_eq!(parsed, expected_kind);
        assert_eq!(format!("{}", parsed), str_id);
        assert!(!parsed.display_name().is_empty());
    }
}

#[test]
fn test_prompt_injection_modes() {
    assert_eq!(CliProviderKind::Claude.prompt_injection_mode(), PromptInjectionMode::Argv);
    assert_eq!(CliProviderKind::Codex.prompt_injection_mode(), PromptInjectionMode::Argv);
    assert_eq!(CliProviderKind::Devin.prompt_injection_mode(), PromptInjectionMode::ArgvWithSeparator);
    assert_eq!(CliProviderKind::Grok.prompt_injection_mode(), PromptInjectionMode::ArgvWithSeparator);
    assert_eq!(CliProviderKind::Trae.prompt_injection_mode(), PromptInjectionMode::ArgvWithSeparator);
    assert_eq!(CliProviderKind::Agy.prompt_injection_mode(), PromptInjectionMode::FlagPrompt);
    assert_eq!(CliProviderKind::OpenCode.prompt_injection_mode(), PromptInjectionMode::Argv);
    assert_eq!(CliProviderKind::OpenCode2.prompt_injection_mode(), PromptInjectionMode::FlagPrompt);
    assert_eq!(CliProviderKind::Copilot.prompt_injection_mode(), PromptInjectionMode::FlagInteractive);
    assert_eq!(CliProviderKind::Gemini.prompt_injection_mode(), PromptInjectionMode::FlagInteractive);
    assert_eq!(CliProviderKind::Hermes.prompt_injection_mode(), PromptInjectionMode::HermesQuery);
    assert_eq!(CliProviderKind::Aider.prompt_injection_mode(), PromptInjectionMode::StdinAfterStart);
    assert_eq!(CliProviderKind::Kimi.prompt_injection_mode(), PromptInjectionMode::StdinAfterStart);
}

#[test]
fn test_prepare_execution_invocation_for_different_modes() {
    let cfg = CliCommandConfig::new("agent", PathBuf::from(".")).with_prompt("Write a test");

    // Argv mode
    let (args_claude, stdin_claude) =
        CliAgentDriver::prepare_execution_invocation(&CliProviderKind::Claude, &cfg);
    assert_eq!(args_claude, vec!["Write a test"]);
    assert_eq!(stdin_claude, None);

    // ArgvWithSeparator mode
    let (args_devin, stdin_devin) =
        CliAgentDriver::prepare_execution_invocation(&CliProviderKind::Devin, &cfg);
    assert_eq!(args_devin, vec!["--", "Write a test"]);
    assert_eq!(stdin_devin, None);

    // FlagPrompt mode
    let (args_opencode2, stdin_opencode2) =
        CliAgentDriver::prepare_execution_invocation(&CliProviderKind::OpenCode2, &cfg);
    assert_eq!(args_opencode2, vec!["--standalone", "--prompt", "Write a test"]);
    assert_eq!(stdin_opencode2, None);

    // FlagInteractive mode
    let (args_copilot, stdin_copilot) =
        CliAgentDriver::prepare_execution_invocation(&CliProviderKind::Copilot, &cfg);
    assert_eq!(args_copilot, vec!["-i", "Write a test"]);
    assert_eq!(stdin_copilot, None);

    // StdinAfterStart mode
    let (args_aider, stdin_aider) =
        CliAgentDriver::prepare_execution_invocation(&CliProviderKind::Aider, &cfg);
    assert!(args_aider.contains(&"--no-check-update".to_string()));
    assert_eq!(stdin_aider, Some("Write a test".to_string()));
}

#[test]
fn test_resolve_command_providers() {
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Agy), "agy");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Claude), "claude");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Codex), "codex");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Cursor), "cursor-agent");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::DeepSeek), "dsh-tui");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Devin), "devin");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Trae), "traecli");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Kiro), "kiro-cli");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Aug), "auggie");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Rovo), "acli");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Qoder), "qodercli");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::Continue), "cn");
    assert_eq!(CliAgentDriver::resolve_command(&CliProviderKind::CodeBuddy), "codebuddy");
}

#[test]
fn test_scrub_environment_comprehensive() {
    let mut env = HashMap::new();
    env.insert("GEMINI_API_KEY".to_string(), "val".to_string());
    env.insert("ANTHROPIC_API_KEY".to_string(), "val".to_string());
    env.insert("OPENAI_API_KEY".to_string(), "val".to_string());
    env.insert("HERMES_API_KEY".to_string(), "val".to_string());
    env.insert("DEEPSEEK_API_KEY".to_string(), "val".to_string());
    env.insert("GROK_API_KEY".to_string(), "val".to_string());
    env.insert("DEVIN_API_KEY".to_string(), "val".to_string());
    env.insert("COPILOT_API_KEY".to_string(), "val".to_string());
    env.insert("KIMI_API_KEY".to_string(), "val".to_string());
    env.insert("QWEN_API_KEY".to_string(), "val".to_string());
    env.insert("MISTRAL_API_KEY".to_string(), "val".to_string());
    env.insert("SAFE_VAR".to_string(), "safe".to_string());

    CliAgentDriver::scrub_environment(&CliProviderKind::Agy, &mut env);
    assert!(!env.contains_key("GEMINI_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Claude, &mut env);
    assert!(!env.contains_key("ANTHROPIC_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Codex, &mut env);
    assert!(!env.contains_key("OPENAI_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Grok, &mut env);
    assert!(!env.contains_key("GROK_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Devin, &mut env);
    assert!(!env.contains_key("DEVIN_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Copilot, &mut env);
    assert!(!env.contains_key("COPILOT_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Kimi, &mut env);
    assert!(!env.contains_key("KIMI_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Qwen, &mut env);
    assert!(!env.contains_key("QWEN_API_KEY"));

    CliAgentDriver::scrub_environment(&CliProviderKind::Mistral, &mut env);
    assert!(!env.contains_key("MISTRAL_API_KEY"));

    assert_eq!(env.get("SAFE_VAR").unwrap(), "safe");
}

#[test]
fn test_lease_account_environment_patches_for_diverse_fleet() {
    let pool = AccountPool::new(vec![
        AccountProfile::new("devin-enterprise", CliProviderKind::Devin)
            .with_config_dir(PathBuf::from("/etc/devin")),
        AccountProfile::new("grok-enterprise", CliProviderKind::Grok)
            .with_config_dir(PathBuf::from("/etc/grok")),
        AccountProfile::new("copilot-pro", CliProviderKind::Copilot)
            .with_config_dir(PathBuf::from("/etc/copilot")),
        AccountProfile::new("pi-dev", CliProviderKind::Pi)
            .with_config_dir(PathBuf::from("/etc/pi")),
        AccountProfile::new("kiro-team", CliProviderKind::Kiro)
            .with_config_dir(PathBuf::from("/etc/kiro")),
        AccountProfile::new("trae-code", CliProviderKind::Trae)
            .with_config_dir(PathBuf::from("/etc/trae")),
        AccountProfile::new("goose-ai", CliProviderKind::Goose)
            .with_config_dir(PathBuf::from("/etc/goose")),
        AccountProfile::new("cline-bot", CliProviderKind::Cline)
            .with_config_dir(PathBuf::from("/etc/cline")),
    ]);

    let lease_devin = pool.lease_account(&CliProviderKind::Devin, 1).unwrap();
    assert_eq!(
        lease_devin.env_patch.get("DEVIN_HOME").unwrap(),
        &PathBuf::from("/etc/devin").to_string_lossy().to_string()
    );

    let lease_grok = pool.lease_account(&CliProviderKind::Grok, 2).unwrap();
    assert_eq!(lease_grok.env_patch.get("GROK_DISABLE_AUTOUPDATER").unwrap(), "1");

    let lease_pi = pool.lease_account(&CliProviderKind::Pi, 3).unwrap();
    assert_eq!(lease_pi.env_patch.get("PI_SKIP_VERSION_CHECK").unwrap(), "1");

    let lease_copilot = pool.lease_account(&CliProviderKind::Copilot, 4).unwrap();
    assert_eq!(
        lease_copilot.env_patch.get("COPILOT_HOME").unwrap(),
        &PathBuf::from("/etc/copilot").to_string_lossy().to_string()
    );
}

#[test]
fn test_role_contract_and_skills_injection() {
    let cfg = CliCommandConfig::new("agy", "/workspace")
        .with_prompt("Fix the LSM compaction lock inversion")
        .with_role(
            Some("Staff Storage Architect (L6)"),
            Some("Own storage durability and zero-allocation compactor patterns"),
            &["lsm_compactor".to_string(), "aes_gcm".to_string(), "wal_fdatasync".to_string()],
        );

    let resolved = cfg.resolved_prompt();
    assert!(resolved.contains("[AUTONOMOUS AGENT ROLE IDENTITY]"));
    assert!(resolved.contains("Level: Staff Storage Architect (L6)"));
    assert!(resolved.contains("Role Contract: Own storage durability"));
    assert!(resolved.contains("Specialized Skills: lsm_compactor, aes_gcm, wal_fdatasync"));
    assert!(resolved.contains("Fix the LSM compaction lock inversion"));

    // Check preparation injection for Argv provider (Claude)
    let (args, stdin) = CliAgentDriver::prepare_execution_invocation(&CliProviderKind::Claude, &cfg);
    assert!(args.iter().any(|a| a.contains("Staff Storage Architect (L6)")));
    assert!(stdin.is_none());

    // Check preparation injection for FlagPrompt provider (Agy)
    let (args_agy, stdin_agy) =
        CliAgentDriver::prepare_execution_invocation(&CliProviderKind::Agy, &cfg);
    assert!(stdin_agy.is_none());
    assert!(args_agy.contains(&"--prompt".to_string()));
    assert!(args_agy.iter().any(|a| a.contains("Staff Storage Architect (L6)")));
}

#[test]
fn test_role_organization_and_evolution_injection() {
    let cfg = CliCommandConfig::new("agy", "/workspace")
        .with_prompt("Write unit tests for Petri Net marking transition invariants")
        .with_role(
            Some("L3_JuniorDeveloper"),
            Some("Junior Software Engineer. Focus on unit tests and bug reproduction."),
            &["rust_unit_testing".to_string(), "clippy_lints".to_string()],
        )
        .with_organization(
            Some("R&D / Core Platform"),
            &["crates/edl-kernel/tests/*".to_string(), "docs/*".to_string()],
            Some("lead_dev"),
            Some("Promote to *mid_dev at >= 95% pass rate (100 tasks). Skill synthesis active."),
        );

    let resolved = cfg.resolved_prompt();
    assert!(resolved.contains("[AUTONOMOUS AGENT ROLE IDENTITY]"));
    assert!(resolved.contains("Level: L3_JuniorDeveloper"));
    assert!(resolved.contains("Team / Department: R&D / Core Platform"));
    assert!(resolved.contains("Reports To: *lead_dev"));
    assert!(resolved.contains("Scope / Blast Radius: crates/edl-kernel/tests/*, docs/*"));
    assert!(resolved.contains("Role Contract: Junior Software Engineer."));
    assert!(resolved.contains("Specialized Skills: rust_unit_testing, clippy_lints"));
    assert!(resolved.contains("Self-Evolution Directive: Promote to *mid_dev at >= 95% pass rate"));
    assert!(resolved.contains("Write unit tests for Petri Net marking transition invariants"));
}
