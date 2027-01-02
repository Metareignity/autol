use edl_drivers::{
    AccountPool, AccountProfile, CliAgentDriver, CliCommandConfig, CliProviderKind,
};
use std::collections::HashMap;
use std::path::PathBuf;

#[test]
fn test_heterogeneous_account_pool_least_loaded_scheduling() {
    let pool = AccountPool::new(vec![
        AccountProfile::new("agy_sub_1", CliProviderKind::Agy)
            .with_config_dir("target/profiles/agy_1"),
        AccountProfile::new("agy_sub_2", CliProviderKind::Agy)
            .with_config_dir("target/profiles/agy_2"),
        AccountProfile::new("agy_sub_3", CliProviderKind::Agy)
            .with_config_dir("target/profiles/agy_3"),
        AccountProfile::new("codex_team_a", CliProviderKind::Codex)
            .with_config_dir("target/profiles/codex_a"),
        AccountProfile::new("claude_enterprise", CliProviderKind::Claude)
            .with_config_dir("target/profiles/claude_ent"),
        AccountProfile::new("http://localhost:11434", CliProviderKind::Ollama),
    ]);

    assert_eq!(pool.total_accounts(), 6);

    // 1. Concurrent leasing for Agy workers: should distribute round-robin / least-loaded
    let lease1 = pool
        .lease_account(&CliProviderKind::Agy, 1)
        .expect("lease1");
    let lease2 = pool
        .lease_account(&CliProviderKind::Agy, 2)
        .expect("lease2");
    let lease3 = pool
        .lease_account(&CliProviderKind::Agy, 3)
        .expect("lease3");

    // All three distinct agy accounts should be leased
    let mut leased_accs = vec![
        lease1.account_id.clone(),
        lease2.account_id.clone(),
        lease3.account_id.clone(),
    ];
    leased_accs.sort();
    assert_eq!(leased_accs, vec!["agy_sub_1", "agy_sub_2", "agy_sub_3"]);

    assert_eq!(pool.active_leases_for("agy_sub_1"), 1);
    assert_eq!(pool.active_leases_for("agy_sub_2"), 1);
    assert_eq!(pool.active_leases_for("agy_sub_3"), 1);

    // 2. 4th worker requests Agy: pool rotates and picks least-loaded
    let lease4 = pool
        .lease_account(&CliProviderKind::Agy, 4)
        .expect("lease4");
    assert_eq!(pool.active_leases_for(&lease4.account_id), 2);

    // 3. Worker 1 releases its lease
    pool.release_lease(&lease1);
    assert_eq!(pool.active_leases_for(&lease1.account_id), if lease4.account_id == lease1.account_id { 1 } else { 0 });

    // 4. Test Codex lease and environment variables
    let codex_lease = pool
        .lease_account(&CliProviderKind::Codex, 10)
        .expect("codex lease");
    assert_eq!(codex_lease.account_id, "codex_team_a");
    assert_eq!(
        codex_lease.env_patch.get("CODEX_HOME"),
        Some(&"target/profiles/codex_a".to_string())
    );

    // 5. Test Claude lease and environment variables
    let claude_lease = pool
        .lease_account(&CliProviderKind::Claude, 11)
        .expect("claude lease");
    assert_eq!(claude_lease.account_id, "claude_enterprise");
    assert_eq!(
        claude_lease.env_patch.get("CLAUDE_CONFIG_DIR"),
        Some(&"target/profiles/claude_ent".to_string())
    );

    // 6. Test Ollama lease
    let ollama_lease = pool
        .lease_account(&CliProviderKind::Ollama, 12)
        .expect("ollama lease");
    assert_eq!(ollama_lease.account_id, "http://localhost:11434");
    assert_eq!(
        ollama_lease.env_patch.get("OLLAMA_HOST"),
        Some(&"http://localhost:11434".to_string())
    );
}

#[test]
fn test_cli_agent_driver_mock_execution_and_proof() {
    let pool = AccountPool::new(vec![AccountProfile::new(
        "agy_prod",
        CliProviderKind::Agy,
    )
    .with_config_dir("target/profiles/agy_prod")]);

    let lease = pool.lease_account(&CliProviderKind::Agy, 1).expect("lease");
    assert_eq!(
        lease.env_patch.get("AGY_CLI_DISABLE_AUTO_UPDATE"),
        Some(&"true".to_string())
    );
    assert_eq!(lease.env_patch.get("AGY_ACCOUNT"), Some(&"agy_prod".to_string()));

    // Verify ambient environment scrubbing
    let mut ambient_env = HashMap::new();
    ambient_env.insert("GEMINI_API_KEY".to_string(), "leaked_secret".to_string());
    ambient_env.insert("GOOGLE_API_KEY".to_string(), "leaked_secret_2".to_string());
    ambient_env.insert("PATH".to_string(), "/usr/bin".to_string());

    CliAgentDriver::scrub_environment(&lease.provider, &mut ambient_env);
    assert!(!ambient_env.contains_key("GEMINI_API_KEY"));
    assert!(!ambient_env.contains_key("GOOGLE_API_KEY"));
    assert!(ambient_env.contains_key("PATH"));

    // Mock driver execution
    let driver = CliAgentDriver::new();
    let config = CliCommandConfig::new("agy", PathBuf::from("."))
        .with_arg("acp")
        .with_prompt("Refactor the database queries for performance");

    let result = driver
        .execute_mock(&config, &lease, "SUCCESS: 3 queries optimized", 0)
        .expect("mock execution");

    assert_eq!(result.exit_code, 0);
    assert_eq!(result.stdout, "SUCCESS: 3 queries optimized");
    assert!(!result.output_hash.is_empty());

    let workspace_merkle_root = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
    let proof = driver.generate_execution_proof(
        "*senior_dev",
        &lease,
        &result,
        workspace_merkle_root,
    );

    proof.verify().expect("proof should verify cleanly");

    match proof {
        edl_assurance::SingleActorProof::CliExecutionProof {
            actor_name,
            driver_name,
            execution_digest,
            workspace_merkle_root: ws_root,
            duration_ms,
            exit_code,
        } => {
            assert_eq!(actor_name, "*senior_dev");
            assert_eq!(driver_name, "agy:agy_prod");
            assert_eq!(execution_digest, result.output_hash);
            assert_eq!(ws_root, workspace_merkle_root);
            assert_eq!(duration_ms, 42);
            assert_eq!(exit_code, 0);
        }
        _ => panic!("Expected CliExecutionProof variant"),
    }
}

#[test]
fn test_cli_executable_resolution_and_batch_wrapper_execution() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("autol_cli_wrap_{}_{}", std::process::id(), nanos));
    std::fs::create_dir_all(&dir).unwrap();

    #[cfg(windows)]
    let (script_path, script_body) = (
        dir.join("mock_agent.cmd"),
        "@echo off\r\necho CLI_WRAPPER_OK %*\r\n",
    );
    #[cfg(unix)]
    let (script_path, script_body) = (
        dir.join("mock_agent.sh"),
        "#!/bin/sh\necho \"CLI_WRAPPER_OK $@\"\n",
    );

    std::fs::write(&script_path, script_body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).unwrap();
    }

    let lookup_name = if cfg!(windows) {
        script_path.with_extension("")
    } else {
        script_path.clone()
    };
    let lookup_str = lookup_name.to_string_lossy().to_string();
    assert!(CliAgentDriver::is_command_available(&lookup_str));

    let driver = CliAgentDriver::new();
    let cfg = CliCommandConfig::new(&lookup_str, &dir)
        .with_arg("exec")
        .with_prompt("verify_ok");
    let lease = edl_drivers::AccountLease {
        account_id: "test_cli".to_string(),
        provider: CliProviderKind::Codex,
        env_patch: HashMap::new(),
        worker_id: 1,
        leased_at_epoch_sec: 0,
    };
    let res = driver.execute(&cfg, &lease).expect("Execute CLI wrapper");
    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert!(res.stdout.contains("CLI_WRAPPER_OK"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_agy_standard_install_fallback_resolution_with_path_precedence() {
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    struct Guard {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(String, Option<std::ffi::OsString>)>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            for (k, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(v) => std::env::set_var(&k, v),
                    None => std::env::remove_var(&k),
                }
            }
        }
    }

    let lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let saved = ["PATH", "USERPROFILE", "HOME", "LOCALAPPDATA"]
        .into_iter()
        .map(|k| (k.to_string(), std::env::var_os(k)))
        .collect();
    let _guard = Guard { _lock: lock, saved };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("autol_agy_bin_{}_{}", std::process::id(), nanos));
    let home_dir = root.join("home");
    let gemini_bin = home_dir.join(".gemini").join("bin");
    let path_bin = root.join("custom_path");
    std::fs::create_dir_all(&gemini_bin).unwrap();
    std::fs::create_dir_all(&path_bin).unwrap();

    let agy_name = if cfg!(windows) { "agy.exe" } else { "agy" };
    let fallback_agy = gemini_bin.join(agy_name);
    let path_agy = path_bin.join(agy_name);
    std::fs::write(&fallback_agy, b"").unwrap();
    std::fs::write(&path_agy, b"").unwrap();

    std::env::set_var("USERPROFILE", &home_dir);
    std::env::set_var("HOME", &home_dir);
    std::env::set_var("LOCALAPPDATA", root.join("local"));
    std::env::set_var("PATH", "");

    // Fallback resolves ~/.gemini/bin/agy(.exe) when not on PATH
    assert_eq!(CliAgentDriver::resolve_executable_path("agy"), Some(fallback_agy));

    // Explicit PATH entry takes precedence over fallback install dir
    std::env::set_var("PATH", &path_bin);
    assert_eq!(CliAgentDriver::resolve_executable_path("agy"), Some(path_agy));

    drop(_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_agy_multi_profile_env_isolation_and_default_preservation() {
    let pool = AccountPool::new(vec![
        AccountProfile::new("host:agy-default", CliProviderKind::Agy)
            .with_config_dir(PathBuf::from("target/profiles/default_user/.gemini")),
        AccountProfile::new("host:agy-pro2", CliProviderKind::Agy)
            .with_config_dir(PathBuf::from("target/profiles/pro2")),
        AccountProfile::new("custom:agy-nested", CliProviderKind::Agy)
            .with_config_dir(PathBuf::from("target/profiles/custom_user/.gemini")),
        AccountProfile::new("host:agy-explicit", CliProviderKind::Agy)
            .with_config_dir(PathBuf::from("target/profiles/explicit"))
            .with_env_var("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "false"),
    ]);

    let lease_custom = pool.lease_account(&CliProviderKind::Agy, 1).unwrap();
    assert_eq!(lease_custom.account_id, "custom:agy-nested");
    let custom_home = PathBuf::from("target/profiles/custom_user");
    assert_eq!(
        lease_custom.env_patch.get("USERPROFILE"),
        Some(&custom_home.to_string_lossy().to_string())
    );
    assert_eq!(
        lease_custom.env_patch.get("HOME"),
        Some(&custom_home.to_string_lossy().to_string())
    );
    assert_eq!(
        lease_custom.env_patch.get("APPDATA"),
        Some(
            &custom_home
                .join("AppData")
                .join("Roaming")
                .to_string_lossy()
                .to_string()
        )
    );
    assert_eq!(
        lease_custom.env_patch.get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE"),
        Some(&"true".to_string())
    );

    let lease_default = pool.lease_account(&CliProviderKind::Agy, 2).unwrap();
    assert_eq!(lease_default.account_id, "host:agy-default");
    assert!(!lease_default.env_patch.contains_key("USERPROFILE"));
    assert!(!lease_default
        .env_patch
        .contains_key("AGY_CLI_FORCE_FILE_TOKEN_STORAGE"));

    let lease_explicit = pool.lease_account(&CliProviderKind::Agy, 3).unwrap();
    assert_eq!(lease_explicit.account_id, "host:agy-explicit");
    assert_eq!(
        lease_explicit
            .env_patch
            .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE"),
        Some(&"false".to_string())
    );

    let lease_pro2 = pool.lease_account(&CliProviderKind::Agy, 4).unwrap();
    assert_eq!(lease_pro2.account_id, "host:agy-pro2");
    let pro2_home = PathBuf::from("target/profiles/pro2");
    assert_eq!(
        lease_pro2.env_patch.get("USERPROFILE"),
        Some(&pro2_home.to_string_lossy().to_string())
    );
    assert_eq!(
        lease_pro2.env_patch.get("LOCALAPPDATA"),
        Some(
            &pro2_home
                .join("AppData")
                .join("Local")
                .to_string_lossy()
                .to_string()
        )
    );
    assert_eq!(
        lease_pro2.env_patch.get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE"),
        Some(&"true".to_string())
    );
}

#[test]
fn test_sequential_lease_release_rotates_round_robin_across_accounts() {
    let pool = AccountPool::new(vec![
        AccountProfile::new("host:agy-default", CliProviderKind::Agy)
            .with_config_dir(PathBuf::from("target/profiles/seq_default/.gemini")),
        AccountProfile::new("host:agy-pro2", CliProviderKind::Agy)
            .with_config_dir(PathBuf::from("target/profiles/seq_pro2")),
        AccountProfile::new("host:agy-pro3", CliProviderKind::Agy)
            .with_config_dir(PathBuf::from("target/profiles/seq_pro3")),
    ]);

    let mut leased_sequence = Vec::new();
    for worker_id in 1..=6u32 {
        let lease = pool.lease_account(&CliProviderKind::Agy, worker_id).unwrap();
        leased_sequence.push(lease.account_id.clone());
        pool.release_lease(&lease);
        assert_eq!(pool.active_leases_for(&lease.account_id), 0);
    }

    assert_eq!(
        leased_sequence,
        vec![
            "host:agy-default",
            "host:agy-pro2",
            "host:agy-pro3",
            "host:agy-default",
            "host:agy-pro2",
            "host:agy-pro3",
        ]
    );
}

#[test]
fn test_cooldown_skips_exhausted_account_and_fails_over() {
    let pool = AccountPool::new(vec![
        AccountProfile::new("host:agy-default", CliProviderKind::Agy),
        AccountProfile::new("host:agy-pro2", CliProviderKind::Agy),
        AccountProfile::new("host:agy-pro3", CliProviderKind::Agy),
    ]);

    pool.mark_account_cooldown("host:agy-default", 600);
    assert!(pool.is_account_in_cooldown("host:agy-default"));
    assert!(!pool.is_account_in_cooldown("host:agy-pro2"));

    let lease1 = pool.lease_account(&CliProviderKind::Agy, 1).unwrap();
    assert_eq!(lease1.account_id, "host:agy-pro2");
    pool.release_lease(&lease1);

    let lease2 = pool.lease_account(&CliProviderKind::Agy, 2).unwrap();
    assert_eq!(lease2.account_id, "host:agy-pro3");
    pool.release_lease(&lease2);

    pool.mark_account_cooldown("host:agy-pro2", 600);
    pool.mark_account_cooldown("host:agy-pro3", 600);
    assert!(pool.lease_account(&CliProviderKind::Agy, 3).is_err());
}

#[test]
fn test_parse_cli_usage_metrics_json_and_ndjson() {
    use edl_drivers::{parse_cli_usage_metrics, CliAgentDriver, CliCommandConfig};

    // 1. Claude `-p --output-format json` payload (cache + input + output + total_cost_usd)
    let claude_json = r#"{
        "type": "result",
        "subtype": "success",
        "result": "done",
        "total_cost_usd": 0.0425,
        "usage": {
            "input_tokens": 120,
            "cache_creation_input_tokens": 300,
            "cache_read_input_tokens": 580,
            "output_tokens": 250
        }
    }"#;
    let m1 = parse_cli_usage_metrics(claude_json);
    assert_eq!(m1.prompt_tokens, Some(1000));
    assert_eq!(m1.completion_tokens, Some(250));
    assert_eq!(m1.total_tokens, Some(1250));
    assert_eq!(m1.reported_cost_micros, Some(42_500));

    // 2. Gemini / Agy `stats.models` fallback
    let agy_json = r#"{
        "status": "SUCCESS",
        "response": "ok",
        "stats": {
            "models": {
                "gemini-2.5-pro": { "tokens": { "input": 400, "candidates": 150, "total": 550 } },
                "gemini-2.5-flash": { "tokens": { "input": 100, "candidates": 50, "total": 150 } }
            }
        }
    }"#;
    let m2 = parse_cli_usage_metrics(agy_json);
    assert_eq!(m2.prompt_tokens, Some(500));
    assert_eq!(m2.completion_tokens, Some(200));
    assert_eq!(m2.total_tokens, Some(700));
    assert_eq!(m2.reported_cost_micros, None);

    // 3. NDJSON stream (`turn.completed` accumulation) + execute_mock extraction
    let ndjson = "{\"type\":\"turn.started\"}\n{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":200,\"output_tokens\":40}}\n{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":100,\"output_tokens\":60}}";
    let driver = CliAgentDriver::new();
    let lease = AccountProfile::new("host:agy-default", CliProviderKind::Agy);
    let lease = AccountPool::new(vec![lease]).lease_account(&CliProviderKind::Agy, 1).unwrap();
    let cfg = CliCommandConfig::new("agy", std::env::temp_dir()).with_prompt("test");
    let res = driver.execute_mock(&cfg, &lease, ndjson, 0).expect("mock exec");
    assert_eq!(res.prompt_tokens, Some(300));
    assert_eq!(res.completion_tokens, Some(100));
    assert_eq!(res.total_tokens, Some(400));

    // 4. Plain text output returns empty metrics gracefully
    let plain = parse_cli_usage_metrics("all tests passed");
    assert_eq!(plain.total_tokens, None);
    assert_eq!(plain.reported_cost_micros, None);
}
