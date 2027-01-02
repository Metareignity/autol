#![forbid(unsafe_code)]

use ed25519_dalek::VerifyingKey;
use edl_auth::{JwksKey, JwksKeySet};
use edl_checker::check_ast;
use edl_gateway::Gateway;
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, PendingTask, TaskClaim};
use edl_telemetry::TelemetryEngine;
use edsc_cli::bootstrap::{
    bootstrap_live_enterprise, load_env_file_if_present, parse_env_pairs, run_live_preflight,
};
use edsc_cli::server::{handle_request_with_state, ServerRuntimeState};
use edsc_cli::supervisor::{ProductionDriverBackend, TaskWorkerBackend};
use edsc_cli::hex_decode;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

static ENV_MUTEX: Mutex<()> = Mutex::new(());

struct ScopedEnv {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(String, Option<String>)>,
}

impl ScopedEnv {
    fn clear_and_set(clear_keys: &[&str], set_pairs: &[(&str, &str)]) -> Self {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
        let mut saved = Vec::new();
        for &k in clear_keys {
            saved.push((k.to_string(), std::env::var(k).ok()));
            std::env::remove_var(k);
        }
        for &(k, v) in set_pairs {
            if !saved.iter().any(|(sk, _)| sk == k) {
                saved.push((k.to_string(), std::env::var(k).ok()));
            }
            std::env::set_var(k, v);
        }
        Self { _lock: lock, saved }
    }
}

impl Drop for ScopedEnv {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("autol_boot_{}_{}_{}", tag, std::process::id(), nanos))
}

fn micro_edl_path() -> PathBuf {
    let p1 = PathBuf::from("../../examples/autosaas_micro_1k.edl");
    if p1.exists() {
        p1
    } else {
        PathBuf::from("examples/autosaas_micro_1k.edl")
    }
}

#[test]
fn test_bootstrap_generates_keys_env_jwt_and_valid_genesis_payload() {
    let env_keys = [
        "EDSC_OIDC_SECRET",
        "EDSC_STEWARD_KEYS",
        "EDSC_INTERNAL_MESH_KEY",
        "EDSC_MAX_SINGLE_PAYOUT_USD",
        "EDSC_REQUIRE_LIVE_AI",
        "EDSC_WEBHOOK_SECRET_STRIPE",
        "EDSC_WEBHOOK_SECRET_LAGO",
        "EDSC_WEBHOOK_SECRET_GITEA",
        "EDSC_WEBHOOK_SECRET_CHATWOOT",
        "EDSC_WEBHOOK_SECRET_KEEP",
        "EDSC_WEBHOOK_SECRET_HUBSPOT",
    ];
    let _guard = ScopedEnv::clear_and_set(&env_keys, &[]);

    let dir = temp_dir("genesis");
    let edl = micro_edl_path();
    let art1 = bootstrap_live_enterprise(&edl, &dir, "founder-test", false)
        .expect("bootstrap_live_enterprise should succeed");
    assert!(!art1.reused_existing_keys);
    assert!(art1.founder_key_path.exists());
    assert!(art1.founder_pub_path.exists());
    assert!(art1.env_file_path.exists());
    assert!(art1.operator_jwt_path.exists());
    assert!(art1.genesis_payload_path.exists());
    assert!(art1.genesis_transition_id.is_some());

    // Running bootstrap again without --force reuses existing keypair cleanly
    let art2 = bootstrap_live_enterprise(&edl, &dir, "founder-test", false)
        .expect("idempotent bootstrap reuse");
    assert!(art2.reused_existing_keys);
    assert_eq!(art1.founder_verifying_key_hex, art2.founder_verifying_key_hex);

    // Parse & load generated live.env cleanly (including UTF-8 BOM-prefixed files from Windows tools)
    let env_content = std::fs::read_to_string(&art1.env_file_path).unwrap();
    let pairs = parse_env_pairs(&env_content).unwrap();
    let bom_pairs = parse_env_pairs(&format!("\u{FEFF}{}", env_content)).unwrap();
    assert_eq!(bom_pairs, pairs);
    let oidc_secret = pairs
        .iter()
        .find(|(k, _)| k == "EDSC_OIDC_SECRET")
        .map(|(_, v)| v.clone())
        .unwrap();
    let loaded = load_env_file_if_present(&art1.env_file_path).unwrap();
    assert!(loaded >= 5);

    // Boot production ServerRuntimeState and ratify genesis using generated JWT + signed card
    let src = std::fs::read_to_string(&edl).unwrap();
    let ast = parse_edl(&src).unwrap();
    check_ast(&ast).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let mut raw_k = LiveCloudKernel::new(net, None);
    raw_k.strict_steward_mode = true;
    raw_k.initialize_live_genesis();
    let vk_bytes = hex_decode(&art1.founder_verifying_key_hex).unwrap();
    let vk_arr: [u8; 32] = vk_bytes.try_into().unwrap();
    raw_k.register_steward_key("founder", VerifyingKey::from_bytes(&vk_arr).unwrap());

    let k_arc = Arc::new(RwLock::new(raw_k));
    let tel = Arc::new(RwLock::new(TelemetryEngine::new()));
    let mut gw = Gateway::new(k_arc.clone());
    gw.load_secrets_from_env();
    let gw_arc = Arc::new(gw);
    let mut jwks = JwksKeySet::new();
    jwks.insert_key(JwksKey::new_hmac("cli-oidc-key", oidc_secret.as_bytes(), 1000));
    let state = ServerRuntimeState::production(k_arc.clone(), tel, gw_arc, None)
        .with_isolated_jwks(jwks);

    let jwt = std::fs::read_to_string(&art1.operator_jwt_path)
        .unwrap()
        .trim()
        .to_string();
    let mut auth_h = HashMap::new();
    auth_h.insert("Authorization".to_string(), format!("Bearer {}", jwt));

    let (whoami_st, _, whoami_body) =
        handle_request_with_state("GET", "/api/v1/auth/whoami", &auth_h, &[], &state);
    assert_eq!(whoami_st, 200, "whoami response: {}", String::from_utf8_lossy(&whoami_body));

    let sign_payload_bytes = std::fs::read(&art1.genesis_payload_path).unwrap();
    let (sign_st, _, sign_body) =
        handle_request_with_state("POST", "/api/v1/decisions/sign", &auth_h, &sign_payload_bytes, &state);
    assert_eq!(sign_st, 200, "sign response: {}", String::from_utf8_lossy(&sign_body));
    let sign_val: Value = serde_json::from_slice(&sign_body).unwrap();
    assert_eq!(sign_val["status"], "RATIFIED_AND_COMMITTED");

    let k_read = k_arc.read().unwrap();
    let boot_pid = k_read.net.find_place_by_name("#EnterpriseLifecycle<BOOTSTRAPPING>").unwrap();
    match k_read.net.places[boot_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => assert_eq!(count, 1),
        _ => panic!("Expected EntityQueue"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_preflight_checks_and_require_live_ai_fail_closed_behavior() {
    let clear_keys = [
        "EDSC_OIDC_SECRET",
        "EDSC_STEWARD_KEYS",
        "EDSC_INTERNAL_MESH_KEY",
        "EDSC_LLM_API_KEY",
        "EDSC_ANTHROPIC_API_KEY",
        "ANTHROPIC_API_KEY",
        "EDSC_GEMINI_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "EDSC_OPENAI_API_KEY",
        "OPENAI_API_KEY",
        "EDSC_DEEPSEEK_API_KEY",
        "DEEPSEEK_API_KEY",
        "EDSC_ENABLE_CLI_AGENTS",
        "EDSC_CLI_FALLBACK_PROVIDER",
        "EDSC_STRICT_CLI_AGENTS",
        "EDSC_AGY_MODEL",
        "EDSC_AGY_CLAUDE_MODEL",
        "EDSC_AGY_GEMINI_MODEL",
        "EDSC_AGY_OPENAI_MODEL",
        "EDSC_REQUIRE_LIVE_AI",
        "EDSC_COOLIFY_API_TOKEN",
        "EDSC_STRIPE_API_KEY",
        "EDSC_TREASURY_PAYOUT_URL",
        "EDSC_TREASURY_API_KEY",
    ];
    let _guard = ScopedEnv::clear_and_set(&clear_keys, &[]);

    let dir = temp_dir("preflight");
    let edl = micro_edl_path();
    let _ = bootstrap_live_enterprise(&edl, &dir, "founder-preflight", false).unwrap();

    // Without any LLM API key or CLI agent override, preflight detects missing AI credentials
    let rep_missing = run_live_preflight(&edl, Some(&dir), None).unwrap();
    assert!(rep_missing.perfection_passed);
    assert_eq!(rep_missing.initial_capital_usd, 1000);
    assert!(rep_missing.oidc_secret_configured);
    assert!(rep_missing.founder_key_configured);
    assert_eq!(rep_missing.ai_actors_ready, 0);
    assert!(!rep_missing.ready_for_unattended_live);
    assert!(!rep_missing.blockers.is_empty());

    // Fail-closed live AI backend rejects AI actors without keys while allowing machine actors
    let ws = temp_dir("fail_closed_ws");
    std::fs::create_dir_all(&ws).unwrap();
    let backend = ProductionDriverBackend::new("AutoSaasMicro1K", true).with_require_live_ai(true);
    let ai_outcome = backend.execute_task(
        &PendingTask {
            task_id: 10,
            transition_id: 1,
            transition_name: "implement_micro_saas_feature".to_string(),
            actor_name: Some("builder_engineer".to_string()),
            source_place: "#ProductFeature<BACKLOG>".to_string(),
            ok_place: Some("#ProductFeature<CODED>".to_string()),
            err_place: Some("#ProductFeature<SPEC_REJECTED>".to_string()),
            spends: Vec::new(),
            requires_signature: false,
            revokes: false,
        },
        &TaskClaim {
            task_id: 10,
            transition_id: 1,
            actor_name: "builder_engineer".to_string(),
            max_spend_usd: 5,
            leased_at_sec: 0.0,
            ttl_sec: 300.0,
        },
        &ws,
        "claude",
    );
    assert!(!ai_outcome.passed, "AI actor without key must fail closed when require_live_ai is true");
    let err_msg = ai_outcome.output_payload["error"].as_str().unwrap_or("");
    assert!(err_msg.contains("CLI_HARNESS_REQUIRED"));
    assert!(err_msg.contains("LIVE_AI_CREDENTIALS_MISSING"));

    let machine_outcome = backend.execute_task(
        &PendingTask {
            task_id: 11,
            transition_id: 2,
            transition_name: "micro_saas_cluster_boot".to_string(),
            actor_name: Some("devops_fabric".to_string()),
            source_place: "#EnterpriseLifecycle<BOOTSTRAPPING>".to_string(),
            ok_place: Some("#EnterpriseLifecycle<SELF_SUSTAINED>".to_string()),
            err_place: Some("#EnterpriseLifecycle<GENESIS_DORMANT>".to_string()),
            spends: Vec::new(),
            requires_signature: false,
            revokes: false,
        },
        &TaskClaim {
            task_id: 11,
            transition_id: 2,
            actor_name: "devops_fabric".to_string(),
            max_spend_usd: 0,
            leased_at_sec: 0.0,
            ttl_sec: 300.0,
        },
        &ws,
        "machine",
    );
    assert!(machine_outcome.passed, "*machine actor should still execute cleanly");
    let _ = std::fs::remove_dir_all(&ws);

    // Setting raw LLM key + SaaS tokens without a CLI harness must NOT flip preflight to ready
    std::env::set_var("EDSC_LLM_API_KEY", "test_llm_key_ready");
    std::env::set_var("EDSC_COOLIFY_API_TOKEN", "coolify_tok");
    std::env::set_var("EDSC_STRIPE_API_KEY", "stripe_tok");
    std::env::set_var("EDSC_TREASURY_PAYOUT_URL", "https://payouts.example.com/v1/disburse");
    std::env::set_var("EDSC_TREASURY_API_KEY", "treasury_tok");

    let rep_no_harness = run_live_preflight(&edl, Some(&dir), None).unwrap();
    assert_eq!(rep_no_harness.ai_actors_ready, 0);
    assert!(!rep_no_harness.ready_for_unattended_live);
    assert!(
        rep_no_harness
            .actor_readiness
            .iter()
            .filter(|a| !a.ready)
            .all(|a| a.execution_mode.starts_with("cli_harness_required_for_api:")),
        "Expected cli_harness_required_for_api modes, got: {:?}",
        rep_no_harness.actor_readiness
    );
    assert!(
        rep_no_harness
            .actor_readiness
            .iter()
            .any(|a| a.execution_mode.starts_with("cli_harness_required_for_api:")),
        "Expected at least one AI actor requiring a CLI harness, got: {:?}",
        rep_no_harness.actor_readiness
    );

    // Attaching a headless CLI harness using that API key flips preflight to READY
    std::env::set_var("EDSC_ENABLE_CLI_AGENTS", "1");
    std::env::set_var("EDSC_CLI_EXECUTABLE", "mock-harness");
    let rep_ready = run_live_preflight(&edl, Some(&dir), None).unwrap();
    assert_eq!(rep_ready.ai_actors_ready, rep_ready.ai_actors_total);
    assert!(rep_ready.ready_for_unattended_live, "blockers: {:?}", rep_ready.blockers);
    assert!(rep_ready.blockers.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_oauth_cli_account_pool_scrubbing_and_fallback_execution() {
    use edl_assurance::{ExecutionProof, SingleActorProof};
    use edl_drivers::{AccountPool, AccountProfile, CliProviderKind};

    let root = temp_dir("oauth_cli_pool");
    let bin_dir = root.join("bin");
    let codex_home = root.join("oauth_codex_home");
    let ws = root.join("workspace");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&codex_home).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(codex_home.join("auth.json"), r#"{"auth_mode":"chatgpt"}"#).unwrap();

    #[cfg(windows)]
    {
        let script = bin_dir.join("codex.cmd");
        std::fs::write(
            &script,
            "@echo off\r\nif defined OPENAI_API_KEY (echo API_KEY_LEAKED) else (echo API_KEY_SCRUBBED)\r\necho CODEX_HOME=%CODEX_HOME%\r\necho ARGS=%*\r\n",
        )
        .unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = bin_dir.join("codex");
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ -n \"$OPENAI_API_KEY\" ]; then echo API_KEY_LEAKED; else echo API_KEY_SCRUBBED; fi\necho \"CODEX_HOME=$CODEX_HOME\"\necho \"ARGS=$*\"\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
    }

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut new_paths = vec![bin_dir.clone()];
    new_paths.extend(std::env::split_paths(&orig_path));
    let joined_path = std::env::join_paths(new_paths).unwrap();
    let joined_str = joined_path.to_string_lossy().to_string();

    let _env_guard = ScopedEnv::clear_and_set(
        &["EDSC_CLI_EXECUTABLE", "EDSC_STRICT_CLI_AGENTS"],
        &[
            ("PATH", &joined_str),
            ("EDSC_ENABLE_CLI_AGENTS", "1"),
            ("EDSC_CLI_FALLBACK_PROVIDER", "codex"),
            ("OPENAI_API_KEY", "stale_leaking_key_must_be_scrubbed"),
        ],
    );

    let pool = AccountPool::new(vec![
        AccountProfile::new("host:codex-oauth-01", CliProviderKind::Codex)
            .with_config_dir(&codex_home),
    ]);
    let backend = ProductionDriverBackend::new("AutoSaasMicro1K", true)
        .with_require_live_ai(true)
        .with_cli_account_pool(pool.clone());

    // Actor with an uninstalled harness seamlessly routes through EDSC_CLI_FALLBACK_PROVIDER=codex
    let outcome = backend.execute_task(
        &PendingTask {
            task_id: 99,
            transition_id: 5,
            transition_name: "implement_micro_saas_feature".to_string(),
            actor_name: Some("builder_engineer".to_string()),
            source_place: "#ProductFeature<BACKLOG>".to_string(),
            ok_place: Some("#ProductFeature<CODED>".to_string()),
            err_place: Some("#ProductFeature<SPEC_REJECTED>".to_string()),
            spends: Vec::new(),
            requires_signature: false,
            revokes: false,
        },
        &TaskClaim {
            task_id: 99,
            transition_id: 5,
            actor_name: "builder_engineer".to_string(),
            max_spend_usd: 5,
            leased_at_sec: 0.0,
            ttl_sec: 300.0,
        },
        &ws,
        "uninstalled_custom_harness",
    );

    assert!(outcome.passed, "Fallback OAuth CLI execution must succeed: {:?}", outcome);
    assert!(
        outcome.mitigation_notes.contains("API_KEY_SCRUBBED")
            && !outcome.mitigation_notes.contains("API_KEY_LEAKED"),
        "Ambient OPENAI_API_KEY must be scrubbed for host OAuth execution: {}",
        outcome.mitigation_notes
    );
    assert!(
        outcome.mitigation_notes.contains(&codex_home.to_string_lossy().to_string()),
        "CODEX_HOME must point to leased OAuth directory: {}",
        outcome.mitigation_notes
    );
    assert!(
        outcome.mitigation_notes.contains("exec")
            && outcome.mitigation_notes.contains("--skip-git-repo-check"),
        "Codex non-interactive exec flags must be passed: {}",
        outcome.mitigation_notes
    );
    assert_eq!(
        pool.active_leases_for("host:codex-oauth-01"),
        0,
        "Pool lease must be released immediately after CLI execution"
    );
    match outcome.proof {
        Some(ExecutionProof::Single(SingleActorProof::CliExecutionProof { driver_name, .. })) => {
            assert_eq!(driver_name, "codex:host:codex-oauth-01");
        }
        other => panic!("Expected CliExecutionProof, got {:?}", other),
    }

    drop(_env_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_agy_oauth_fallback_model_routing_and_json_envelope() {
    use edl_assurance::{ExecutionProof, SingleActorProof};
    use edl_drivers::{AccountPool, AccountProfile, CliProviderKind};

    let root = temp_dir("agy_cli_pool");
    let bin_dir = root.join("bin");
    let gemini_home = root.join("gemini_home");
    let ws = root.join("workspace");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&gemini_home).unwrap();
    std::fs::write(gemini_home.join("oauth_creds.json"), r#"{"token":"ok"}"#).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    #[cfg(windows)]
    {
        let script = bin_dir.join("agy.cmd");
        std::fs::write(
            &script,
            "@echo off\r\nif defined GEMINI_API_KEY (\r\n  echo {\"status\":\"FAILED\",\"response\":\"API_KEY_LEAKED\"}\r\n  exit /b 1\r\n)\r\nset \"ARGS=\"\r\n:loop\r\nif \"%~1\"==\"\" goto done\r\nif /I \"%~1\"==\"--prompt\" (\r\n  set \"ARGS=%ARGS% --prompt\"\r\n  goto done\r\n)\r\nif /I \"%~1\"==\"--model\" (\r\n  if \"%~2\"==\"stale-model\" (\r\n    echo {\"status\":\"ERROR\",\"error\":\"invalid model selection ^(stale-model^)\"}\r\n    exit /b 1\r\n  )\r\n)\r\nif /I not \"%~1\"==\"--add-dir\" (\r\n  set \"ARGS=%ARGS% %~1\"\r\n  shift\r\n  goto loop\r\n)\r\nshift\r\nshift\r\ngoto loop\r\n:done\r\necho {\"conversation_id\":\"conv-test-1\",\"status\":\"SUCCESS\",\"response\":\"AGY_OK AUTO_UPDATE=%AGY_CLI_DISABLE_AUTO_UPDATE% FLAGS=%ARGS%\"}\r\n",
        )
        .unwrap();
        // Unauthenticated codex binary on PATH must yield to authenticated fallback `agy`
        std::fs::write(bin_dir.join("codex.cmd"), "@echo off\r\nexit /b 1\r\n").unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = bin_dir.join("agy");
        std::fs::write(
            &script,
            "#!/bin/sh\nif [ -n \"$GEMINI_API_KEY\" ]; then\n  echo '{\"status\":\"FAILED\",\"response\":\"API_KEY_LEAKED\"}'\n  exit 1\nfi\nARGS=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --prompt)\n      ARGS=\"$ARGS --prompt\"\n      break\n      ;;\n    --model)\n      if [ \"$2\" = stale-model ]; then\n        echo '{\"status\":\"ERROR\",\"error\":\"invalid model selection (stale-model)\"}'\n        exit 1\n      fi\n      ARGS=\"$ARGS $1 $2\"\n      shift 2\n      ;;\n    --add-dir)\n      shift\n      [ $# -gt 0 ] && shift\n      ;;\n    *)\n      ARGS=\"$ARGS $1\"\n      shift\n      ;;\n  esac\ndone\nprintf '{\"conversation_id\":\"conv-test-1\",\"status\":\"SUCCESS\",\"response\":\"AGY_OK AUTO_UPDATE=%s FLAGS=%s\"}\\n' \"$AGY_CLI_DISABLE_AUTO_UPDATE\" \"$ARGS\"\n",
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
        let codex_bin = bin_dir.join("codex");
        std::fs::write(&codex_bin, "#!/bin/sh\nexit 1\n").unwrap();
        let mut cperms = std::fs::metadata(&codex_bin).unwrap().permissions();
        cperms.set_mode(0o755);
        std::fs::set_permissions(&codex_bin, cperms).unwrap();
    }

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut new_paths = vec![bin_dir.clone()];
    new_paths.extend(std::env::split_paths(&orig_path));
    let joined_str = std::env::join_paths(new_paths).unwrap().to_string_lossy().to_string();

    let _env_guard = ScopedEnv::clear_and_set(
        &[
            "EDSC_CLI_EXECUTABLE",
            "EDSC_STRICT_CLI_AGENTS",
            "EDSC_AGY_MODEL",
            "EDSC_AGY_CLAUDE_MODEL",
            "EDSC_AGY_OPENAI_MODEL",
            "EDSC_AGY_GEMINI_MODEL",
        ],
        &[
            ("PATH", &joined_str),
            ("EDSC_ENABLE_CLI_AGENTS", "1"),
            ("EDSC_CLI_FALLBACK_PROVIDER", "agy"),
            ("GEMINI_API_KEY", "stale_key_must_be_scrubbed"),
        ],
    );

    let pool = AccountPool::new(vec![
        AccountProfile::new("host:agy-default", CliProviderKind::Agy)
            .with_config_dir(&gemini_home),
    ]);
    let backend = ProductionDriverBackend::new("AutoSaasMicro1K", true)
        .with_require_live_ai(true)
        .with_cli_account_pool(pool.clone());

    let task = PendingTask {
        task_id: 201,
        transition_id: 12,
        transition_name: "implement_micro_saas_feature".to_string(),
        actor_name: Some("builder_engineer".to_string()),
        source_place: "#ProductFeature<BACKLOG>".to_string(),
        ok_place: Some("#ProductFeature<CODED>".to_string()),
        err_place: Some("#ProductFeature<SPEC_REJECTED>".to_string()),
        spends: Vec::new(),
        requires_signature: false,
        revokes: false,
    };
    let claim_claude = TaskClaim {
        task_id: 201,
        transition_id: 12,
        actor_name: "builder_engineer".to_string(),
        max_spend_usd: 5,
        leased_at_sec: 0.0,
        ttl_sec: 300.0,
    };

    let outcome = backend.execute_task(&task, &claim_claude, &ws, "claude");
    assert!(outcome.passed, "Agy fallback execution must succeed: {:?}", outcome);
    assert_eq!(outcome.output_payload["cli_status"], "SUCCESS");
    assert_eq!(outcome.output_payload["conversation_id"], "conv-test-1");
    assert!(
        !outcome.mitigation_notes.contains("--model")
            && outcome.mitigation_notes.contains("--dangerously-skip-permissions")
            && outcome.mitigation_notes.contains("--print-timeout 180s")
            && outcome.mitigation_notes.contains("--prompt")
            && outcome.mitigation_notes.contains("AUTO_UPDATE=true"),
        "Unexpected agy notes: {}",
        outcome.mitigation_notes
    );
    match outcome.proof {
        Some(ExecutionProof::Single(SingleActorProof::CliExecutionProof { driver_name, .. })) => {
            assert_eq!(driver_name, "agy:host:agy-default");
        }
        other => panic!("Expected CliExecutionProof, got {:?}", other),
    }

    assert_eq!(
        backend.resolve_cli_provider("codex"),
        Some((CliProviderKind::Agy, "agy".to_string(), true)),
        "Unauthenticated codex binary must yield to authenticated fallback agy"
    );
    assert!(
        backend.resolve_cli_provider("machine").is_none(),
        "*machine actors must remain deterministic and never hijack CLI agent fallback"
    );
    // No built-in model names: unset means agy's own default.
    assert_eq!(ProductionDriverBackend::resolve_agy_model_for_driver("codex"), None);
    std::env::set_var("EDSC_AGY_OPENAI_MODEL", "gemini-4-hydrogen-medium");
    assert_eq!(
        ProductionDriverBackend::resolve_agy_model_for_driver("codex").as_deref(),
        Some("gemini-4-hydrogen-medium")
    );
    assert_eq!(ProductionDriverBackend::resolve_agy_model_for_driver("gemini"), None);

    // A configured model agy no longer offers is retried on agy's default instead of failing.
    std::env::set_var("EDSC_AGY_MODEL", "stale-model");
    let retried = backend.execute_task(&task, &claim_claude, &ws, "claude");
    assert!(retried.passed, "stale agy model must fall back to the default: {:?}", retried);
    assert!(!retried.mitigation_notes.contains("stale-model"), "{}", retried.mitigation_notes);

    assert_eq!(pool.active_leases_for("host:agy-default"), 0);

    drop(_env_guard);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_opencode_auto_routing_and_headless_invocation() {
    use edl_drivers::{
        CliAgentDriver, CliCommandConfig, CliProviderKind, PromptInjectionMode, RawLlmConfig,
    };

    assert!(CliProviderKind::OpenCode.supports_headless());
    assert_eq!(
        CliProviderKind::OpenCode.prompt_injection_mode(),
        PromptInjectionMode::Argv
    );

    let groq_cfg = RawLlmConfig::groq("llama-3.3-70b-versatile", "gsk_test_123");
    let (groq_model, groq_envs) = ProductionDriverBackend::opencode_model_and_env(&groq_cfg);
    assert_eq!(groq_model, "groq/llama-3.3-70b-versatile");
    assert_eq!(groq_envs, vec![("GROQ_API_KEY", "gsk_test_123".to_string())]);

    let ds_cfg = RawLlmConfig::deepseek("deepseek-chat", "ds_test_456");
    let (ds_model, ds_envs) = ProductionDriverBackend::opencode_model_and_env(&ds_cfg);
    assert_eq!(ds_model, "deepseek/deepseek-chat");
    assert_eq!(ds_envs, vec![("DEEPSEEK_API_KEY", "ds_test_456".to_string())]);

    let gem_cfg = RawLlmConfig::gemini("gemini-2.5-flash", "gem_test_789");
    let (gem_model, gem_envs) = ProductionDriverBackend::opencode_model_and_env(&gem_cfg);
    assert_eq!(gem_model, "google/gemini-2.5-flash");
    assert!(gem_envs.iter().any(|(k, v)| *k == "GOOGLE_GENERATIVE_AI_API_KEY" && v == "gem_test_789"));

    let cmd_cfg = CliCommandConfig::new("opencode", ".")
        .with_arg("run")
        .with_arg("--pure")
        .with_arg("--auto")
        .with_arg("--format")
        .with_arg("json")
        .with_arg("--model")
        .with_arg(&groq_model)
        .with_prompt("Summarize status");
    let (args, stdin) =
        CliAgentDriver::prepare_execution_invocation(&CliProviderKind::OpenCode, &cmd_cfg);
    assert!(stdin.is_none());
    assert_eq!(
        args,
        vec![
            "run",
            "--pure",
            "--auto",
            "--format",
            "json",
            "--model",
            "groq/llama-3.3-70b-versatile",
            "Summarize status",
        ]
    );
}
