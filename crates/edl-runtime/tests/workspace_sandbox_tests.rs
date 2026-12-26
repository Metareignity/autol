use edl_ast::{ActorDecl, ActorKind, DistBlock, DistSpec};
use edl_runtime::{RuntimeError, WorkspaceSandboxManager};
use std::fs;
use std::path::PathBuf;

fn create_test_actor(name: &str, workspace: Option<&str>, persistence: bool) -> ActorDecl {
    ActorDecl {
        name: name.to_string(),
        kind: ActorKind::Ai,
        driver: "antigravity-worker-1".to_string(),
        headcount: 1,
        wage_daily: 100,
        level: Some("L5".to_string()),
        shifts: 1,
        dist: DistBlock {
            latency: DistSpec::LogNormal {
                mu: 1.0,
                sigma: 0.1,
            },
            pass: DistSpec::Beta {
                alpha: 9.0,
                beta: 1.0,
            },
            cost: DistSpec::Gamma {
                shape: 5.0,
                scale: 1.0,
            },
        },
        line: 1,
        allow_tools: vec![],
        deny_tools: vec![],
        workspace: workspace.map(|s| s.to_string()),
        persistence,
        spend_cap: None,
        accounts: vec![],
        contract: None,
        skills: vec![],
        team: None,
        scope: vec![],
        reports_to: None,
        evolution: None,
        scale_policy: None,
    }
}

#[test]
fn test_workspace_durable_vs_ephemeral_lifecycle() {
    let test_root = PathBuf::from("target/test_workspaces_lifecycle");
    if test_root.exists() {
        let _ = fs::remove_dir_all(&test_root);
    }
    let manager = WorkspaceSandboxManager::new(&test_root);

    // 1. Provision durable actor workspace
    let durable_actor = create_test_actor("durable_worker", Some("custom/durable_ws"), true);
    let ws_path_durable = manager
        .provision_workspace("AcmeCorp", &durable_actor, 1)
        .expect("durable provisioning");
    assert!(ws_path_durable.exists());

    // Write a file in the durable workspace
    let state_file = ws_path_durable.join("state.txt");
    fs::write(&state_file, "persisted agent memory").unwrap();

    // Call cleanup on durable workspace -> must NOT delete
    let deleted = manager
        .cleanup_workspace(&ws_path_durable, &durable_actor)
        .expect("cleanup durable");
    assert!(!deleted, "Durable workspace must not be deleted");
    assert!(state_file.exists(), "Durable file must still exist");

    // 2. Provision ephemeral actor workspace
    let ephemeral_actor = create_test_actor("ephemeral_worker", None, false);
    let ws_path_ephemeral = manager
        .provision_workspace("AcmeCorp", &ephemeral_actor, 2)
        .expect("ephemeral provisioning");
    assert!(ws_path_ephemeral.exists());

    let temp_file = ws_path_ephemeral.join("temp.txt");
    fs::write(&temp_file, "scratchpad data").unwrap();

    // Call cleanup on ephemeral workspace -> MUST delete
    let deleted_eph = manager
        .cleanup_workspace(&ws_path_ephemeral, &ephemeral_actor)
        .expect("cleanup ephemeral");
    assert!(deleted_eph, "Ephemeral workspace must be deleted");
    assert!(!ws_path_ephemeral.exists(), "Ephemeral directory must be removed");

    // Clean up test root
    let _ = fs::remove_dir_all(&test_root);
}

#[test]
fn test_workspace_path_traversal_defense() {
    let test_root = PathBuf::from("target/test_workspaces_traversal");
    let manager = WorkspaceSandboxManager::new(&test_root);

    let evil_actor = create_test_actor("malicious_worker", Some("../../etc/shadow"), false);
    let result = manager.provision_workspace("AcmeCorp", &evil_actor, 99);

    assert!(result.is_err(), "Path traversal must be rejected");
    match result.err().unwrap() {
        RuntimeError::WorkspaceTraversalViolation(msg) => {
            assert!(msg.contains("PATH_TRAVERSAL_DETECTED"));
        }
        other => panic!("Expected WorkspaceTraversalViolation, got: {:?}", other),
    }
}

#[test]
fn test_workspace_deterministic_merkle_snapshot() {
    let test_root = PathBuf::from("target/test_workspaces_merkle");
    if test_root.exists() {
        let _ = fs::remove_dir_all(&test_root);
    }
    let manager = WorkspaceSandboxManager::new(&test_root);

    let actor = create_test_actor("audit_worker", Some("audit/dir"), true);
    let ws_path = manager
        .provision_workspace("AcmeCorp", &actor, 1)
        .expect("provision");

    // Create file A
    fs::write(ws_path.join("file_a.txt"), "hello world").unwrap();
    let hash_1 = manager.snapshot_workspace(&ws_path).expect("snapshot 1");

    // Snapshot again without modifications -> must yield identical hash
    let hash_2 = manager.snapshot_workspace(&ws_path).expect("snapshot 2");
    assert_eq!(hash_1, hash_2, "Identical workspace must produce identical hash");

    // Modify file -> hash must change
    fs::write(ws_path.join("file_a.txt"), "hello world modified").unwrap();
    let hash_3 = manager.snapshot_workspace(&ws_path).expect("snapshot 3");
    assert_ne!(hash_1, hash_3, "Content modification must change hash");

    // Clean up
    let _ = fs::remove_dir_all(&test_root);
}
