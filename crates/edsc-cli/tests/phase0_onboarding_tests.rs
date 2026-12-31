#![forbid(unsafe_code)]

use edsc_cli::{
    build_proof_card, connect_ide_targets, inspect_daemon_status, scaffold_enterprise,
    AgentMcpServer, DaemonMetadata, EnterpriseScaffoldSpec, IdeConnectError, IdeTarget,
    SandboxReplayRequest, DAEMON_META_FILENAME,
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
