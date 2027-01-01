#![forbid(unsafe_code)]

use edsc_cli::{
    build_proof_card, check_draft_against_company_brain, company_brain_template,
    connect_ide_targets, inspect_daemon_status, parse_company_hard_bans, run_sandbox_replay,
    scaffold_enterprise, write_autol_workspace, AgentMcpServer, DaemonMetadata,
    EnterpriseScaffoldSpec, IdeConnectError, IdeTarget, SandboxReplayRequest,
    DAEMON_META_FILENAME,
};
use serde_json::{json, Value};
use std::path::PathBuf;

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "autol-phase0-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn connect_ide_targets_dry_run_merge_backup_and_idempotency() {
    let root = unique_dir("ide");
    let cursor_path = root.join(".cursor").join("mcp.json");
    std::fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
    std::fs::write(
        &cursor_path,
        r#"{ "mcpServers": { "other": { "command": "node", "args": ["srv.js"] } } }"#,
    )
    .unwrap();

    let codex_path = root.join(".codex").join("config.toml");
    std::fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
    std::fs::write(&codex_path, "model = \"o3\"\n").unwrap();

    let targets = IdeTarget::parse_list("cursor,claude,codex").unwrap();

    // Dry-run makes zero disk changes
    let dry = connect_ide_targets(&root, &targets, "edsc", "autol-designer", false).unwrap();
    assert_eq!(dry.mode, "dry_run");
    assert!(!root.join(".mcp.json").exists());
    assert!(dry.entries.iter().all(|e| e.changed && !e.applied));

    // Apply writes atomically with .bak backup and preserves unrelated entries
    let applied = connect_ide_targets(&root, &targets, "edsc", "autol-designer", true).unwrap();
    assert_eq!(applied.mode, "applied");
    let cursor_entry = applied.entries.iter().find(|e| e.target == "cursor").unwrap();
    assert!(cursor_entry.backup_path.as_ref().is_some_and(|p| p.exists()));
    let merged_json: Value = serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
    assert!(merged_json["mcpServers"]["other"].is_object());
    assert_eq!(
        merged_json["mcpServers"]["autol-designer"]["args"],
        json!(["agent-mcp", "--pure-designer"])
    );
    let codex_text = std::fs::read_to_string(&codex_path).unwrap();
    assert!(codex_text.contains("model = \"o3\""));
    assert!(codex_text.contains("[mcp_servers.autol-designer]"));
    assert!(codex_text.contains("--pure-designer"));

    // Second apply is strictly idempotent
    let second = connect_ide_targets(&root, &targets, "edsc", "autol-designer", true).unwrap();
    assert!(second.entries.iter().all(|e| !e.changed && !e.applied));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn connect_ide_targets_refuses_malformed_json() {
    let root = unique_dir("badjson");
    let bad = root.join(".mcp.json");
    std::fs::write(&bad, "{ not valid json").unwrap();

    let err = connect_ide_targets(&root, &[IdeTarget::Claude], "edsc", "autol-designer", true)
        .expect_err("malformed JSON must be refused");
    assert!(matches!(err, IdeConnectError::MalformedConfig { .. }));
    assert_eq!(std::fs::read_to_string(&bad).unwrap(), "{ not valid json");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn proof_card_is_deterministic_secret_free_and_exposed_in_pure_designer_mcp() {
    let mut spec = EnterpriseScaffoldSpec::new("ProofCardCorp");
    spec.preset = "micro_saas".to_string();
    let bundle = scaffold_enterprise(&spec).unwrap();
    let req = SandboxReplayRequest {
        edl_source: Some(bundle.edl_source.clone()),
        edl_path: None,
        runs: 15,
        horizon_sec: 10.0,
        seed: 42,
        mock_events: 2,
    };
    let c1 = build_proof_card(&req).unwrap();
    let c2 = build_proof_card(&req).unwrap();
    assert_eq!(c1.proof_receipt_sha256, c2.proof_receipt_sha256);
    assert!(c1.check_passed && c1.all_floors_intact);
    assert!(c1.markdown.contains("VERIFIED"));
    assert!(!c1.markdown.contains("API_KEY"));
    assert!(!c1.markdown.contains("SECRET"));

    let root = unique_dir("mcp-proof");
    let srv = AgentMcpServer::pure_designer("proof-ws", PathBuf::from("edsc"));
    let list_resp = serde_json::to_value(
        srv.handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
        })).unwrap()).unwrap()
    ).unwrap();
    let names: Vec<String> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    assert!(names.contains(&"agent_export_proof_card".to_string()));

    let call_resp = serde_json::to_value(
        srv.handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "agent_export_proof_card",
                "arguments": {
                    "edl_source": bundle.edl_source,
                    "workspace_root": root.display().to_string(),
                    "runs": 10,
                    "horizon_sec": 10.0,
                    "seed": 42,
                    "mock_events": 1
                }
            }
        })).unwrap()).unwrap()
    ).unwrap();
    let sc = &call_resp["result"]["structuredContent"];
    assert_eq!(sc["enterprise_name"], "ProofCardCorp");
    assert!(root.join(".autol").join("proof").join("proof_card.md").exists());
    assert!(root.join(".autol").join("proof").join("proof_card.json").exists());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_status_detects_stopped_and_stale_metadata() {
    let dir = unique_dir("status");
    let empty = inspect_daemon_status(&dir);
    assert_eq!(empty.status, "stopped");
    assert!(!empty.running);
    assert!(!empty.lock_held);

    let meta = DaemonMetadata {
        pid: 999_999,
        port: 19_999,
        edl_path: dir.join("enterprise.edl"),
        data_dir: dir.clone(),
        log_path: dir.join("daemon.log"),
        production: false,
        started_unix_sec: 1,
    };
    std::fs::write(dir.join(DAEMON_META_FILENAME), serde_json::to_vec(&meta).unwrap()).unwrap();
    let stale = inspect_daemon_status(&dir);
    assert_eq!(stale.status, "stopped_stale_metadata");
    assert!(!stale.running);
    assert!(!stale.lock_held);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn universal_coldstart_blueprint_company_brain_and_tax_sweep_work_end_to_end() {
    let mut spec = EnterpriseScaffoldSpec::new("AnyIdeaCo");
    spec.preset = "universal_coldstart".to_string();
    let bundle = scaffold_enterprise(&spec).expect("universal_coldstart scaffolds valid EDL");
    assert!(bundle.edl_source.contains("role: tax"));
    assert!(bundle.edl_source.contains("$ValidationBudget"));
    assert!(bundle.edl_source.contains("DemandComplianceLock"));
    assert!(bundle.edl_source.contains("deny_tools: [\"treasury:*\", \"outreach:*\"]"));

    // .autol/company.md is generated cleanly and never overwritten on re-scaffold
    let root = unique_dir("coldstart-ws");
    let paths = write_autol_workspace(&root, &bundle).unwrap();
    assert!(paths.company_brain_path.exists());
    let default_md = std::fs::read_to_string(&paths.company_brain_path).unwrap();
    assert!(default_md.contains("AnyIdeaCo"));
    let bans = parse_company_hard_bans(&default_md);
    assert!(bans.iter().any(|b| b.contains("guaranteed ROI")));
    let blocked = check_draft_against_company_brain(&default_md, "We promise guaranteed ROI today!");
    assert!(!blocked.allowed);
    assert_eq!(blocked.matched_bans, vec!["guaranteed ROI"]);
    let ok = check_draft_against_company_brain(&default_md, "Cut workflow drift with deterministic checks.");
    assert!(ok.allowed);

    std::fs::write(&paths.company_brain_path, "CUSTOM_BRAIN_KEEP").unwrap();
    let _ = write_autol_workspace(&root, &bundle).unwrap();
    assert_eq!(
        std::fs::read_to_string(&paths.company_brain_path).unwrap(),
        "CUSTOM_BRAIN_KEEP"
    );

    // Deterministic replay exercises Demand (#Lead) + Fulfillment (#WorkItem) + 75/25 TaxReserve sweep
    let req = SandboxReplayRequest {
        edl_source: Some(bundle.edl_source),
        edl_path: None,
        runs: 20,
        horizon_sec: 15.0,
        seed: 42,
        mock_events: 2,
    };
    let receipt = run_sandbox_replay(&req).expect("universal_coldstart replays deterministically");
    assert!(receipt.check_passed);
    assert!(receipt.all_floors_intact);
    assert_eq!(receipt.audit_sep_count, 2);
    assert!(receipt.transitions_executed >= 6);
    assert_eq!(receipt.ledger_balances.get("$TaxReserve").copied().unwrap_or(0), 100);
    assert_eq!(receipt.ledger_balances.get("$ValidationBudget").copied().unwrap_or(0), 92);
    assert_eq!(receipt.ledger_balances.get("$Treasury").copied().unwrap_or(0), 25_260);

    // Template helper & pure-designer MCP exposure
    assert!(company_brain_template("SolarOps").contains("SolarOps"));
    let srv = AgentMcpServer::pure_designer("cs-ws", PathBuf::from("edsc"));
    let resp = serde_json::to_value(
        srv.handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "agent_company_brain_template", "arguments": { "name": "SolarOps" } }
        })).unwrap()).unwrap()
    ).unwrap();
    assert_eq!(resp["result"]["structuredContent"]["path"], ".autol/company.md");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn foundry_funnel_blueprint_and_example_compile_and_replay_deterministically() {
    let mut spec = EnterpriseScaffoldSpec::new("MyFoundryCo");
    spec.preset = "foundry_funnel".to_string();
    let bundle = scaffold_enterprise(&spec).expect("foundry_funnel scaffolds valid EDL");
    assert!(bundle.edl_source.contains("role: escrow"));
    assert!(bundle.edl_source.contains("role: tax"));
    assert!(bundle.edl_source.contains("SignalAuditLock"));
    assert!(bundle.edl_source.contains("DemandEvalLock"));

    let req = SandboxReplayRequest {
        edl_source: Some(bundle.edl_source),
        edl_path: None,
        runs: 20,
        horizon_sec: 15.0,
        seed: 42,
        mock_events: 2,
    };
    let r1 = run_sandbox_replay(&req).expect("foundry_funnel replays cleanly");
    let r2 = run_sandbox_replay(&req).expect("deterministic replay");
    assert!(r1.check_passed && r1.all_floors_intact);
    assert_eq!(r1.audit_sep_count, 2);
    assert_eq!(r1.proof_receipt_sha256, r2.proof_receipt_sha256);
    assert!(r1.ledger_balances.get("$TaxReserve").copied().unwrap_or(0) >= 250);
    assert!(r1.ledger_balances.contains_key("$ValidationEscrow"));

    let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("examples")
        .join("foundry_funnel.edl");
    let ex_src = std::fs::read_to_string(&example_path).expect("examples/foundry_funnel.edl exists");
    let ex_rep = run_sandbox_replay(&SandboxReplayRequest {
        edl_source: Some(ex_src),
        edl_path: None,
        runs: 10,
        horizon_sec: 10.0,
        seed: 42,
        mock_events: 1,
    })
    .expect("examples/foundry_funnel.edl passes check and replay");
    assert!(ex_rep.check_passed && ex_rep.all_floors_intact);
}
