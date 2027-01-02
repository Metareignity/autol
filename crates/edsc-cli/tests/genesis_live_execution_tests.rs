use edl_ast::EnterpriseAst;
use edl_checker::check_ast;
use edl_assurance::{ExecutionProof, SingleActorProof};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, TaskSubmission, WorkspaceSandboxManager};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn load_genesis_edl() -> (EnterpriseAst, CyberneticPetriNet) {
    let edl_path = if std::path::Path::new("examples/genesis_micro_corp/genesis.edl").exists() {
        PathBuf::from("examples/genesis_micro_corp/genesis.edl")
    } else {
        PathBuf::from("../../examples/genesis_micro_corp/genesis.edl")
    };
    let edl_content = fs::read_to_string(&edl_path)
        .unwrap_or_else(|e| panic!("Must read genesis.edl from {:?}: {}", edl_path, e));
    let ast = parse_edl(&edl_content).expect("Must parse genesis.edl");
    check_ast(&ast).expect("Must check genesis.edl");
    let net = CyberneticPetriNet::link(&ast).expect("Must link genesis.edl");
    (ast, net)
}

#[test]
fn test_genesis_live_execution_loop_ground_truth() {
    let (ast, net) = load_genesis_edl();
    let mut kernel = LiveCloudKernel::new(net, None);

    // 1. Initial State Invariants:
    // Place: $Treasury = 10,000
    // Place: #BugTicket<REPORTED> = 1
    let p_treasury_idx = kernel
        .net
        .places
        .iter()
        .position(|p| p.name == "$Treasury")
        .expect("Treasury place exists");
    let p_reported_idx = kernel
        .net
        .places
        .iter()
        .position(|p| p.name.contains("REPORTED"))
        .expect("REPORTED place exists");
    let p_staged_idx = kernel
        .net
        .places
        .iter()
        .position(|p| p.name.contains("STAGED"))
        .expect("STAGED place exists");
    let p_verified_idx = kernel
        .net
        .places
        .iter()
        .position(|p| p.name.contains("VERIFIED"))
        .expect("VERIFIED place exists");

    // Inject 1 initial token into #BugTicket<REPORTED>
    if let PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[p_reported_idx].kind
    {
        *count = 1;
    }

    // Verify initial balance
    if let PlaceKind::LinearLedger { balance, .. } = kernel.net.places[p_treasury_idx].kind {
        assert_eq!(balance, 10_000);
    }

    // 2. Setup Sandbox & Workspace Manager
    let sandbox_dir = PathBuf::from("target/test_workspaces/genesis");
    let _ = fs::remove_dir_all(&sandbox_dir);
    fs::create_dir_all(&sandbox_dir).unwrap();
    let sm = WorkspaceSandboxManager::new(&sandbox_dir);

    let dev_actor = &ast.actors[0];
    let dev_ws = sm
        .provision_workspace("GenesisMicroCorp", dev_actor, 1)
        .expect("Must provision developer workspace");

    // 3. Scaffold a real Rust project inside the sandbox with a FAILING unit test
    let cargo_toml = r#"
[package]
name = "calc_service"
version = "0.1.0"
edition = "2021"

[workspace]

[lib]
path = "src/lib.rs"
"#;
    let buggy_code = r#"
pub fn compute_interest(principal: f64, rate: f64) -> f64 {
    // Deliberate BUG: subtraction instead of multiplication!
    principal - rate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_interest() {
        assert_eq!(compute_interest(100.0, 0.05), 5.0);
    }
}
"#;
    fs::write(dev_ws.join("Cargo.toml"), cargo_toml).unwrap();
    fs::create_dir_all(dev_ws.join("src")).unwrap();
    fs::write(dev_ws.join("src/lib.rs"), buggy_code).unwrap();

    // 4. Run Ground-Truth Oracle (cargo test): It MUST FAIL!
    let initial_test_status = Command::new("cargo")
        .arg("test")
        .current_dir(&dev_ws)
        .output()
        .expect("Must run cargo test in sandbox");

    assert!(
        !initial_test_status.status.success(),
        "Ground-truth oracle must reject the initial buggy code"
    );

    // 5. Agent applies the fix to src/lib.rs
    let fixed_code = r#"
pub fn compute_interest(principal: f64, rate: f64) -> f64 {
    principal * rate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_interest() {
        assert_eq!(compute_interest(100.0, 0.05), 5.0);
    }
}
"#;
    fs::write(dev_ws.join("src/lib.rs"), fixed_code).unwrap();

    // 6. Run Ground-Truth Oracle (cargo test) again: It MUST PASS!
    let fixed_test_status = Command::new("cargo")
        .arg("test")
        .current_dir(&dev_ws)
        .output()
        .expect("Must run cargo test in sandbox");

    assert!(
        fixed_test_status.status.success(),
        "Ground-truth oracle must confirm the fix passes all unit tests. stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fixed_test_status.stdout),
        String::from_utf8_lossy(&fixed_test_status.stderr)
    );

    // 7. Calculate Merkle snapshot of the fixed workspace
    let merkle_root = sm
        .snapshot_workspace(&dev_ws)
        .expect("Snapshot workspace succeeds");
    assert_ne!(merkle_root, "0".repeat(64));

    // 8. Fire Transition 0: ImplementFix (#BugTicket<REPORTED> -> #BugTicket<STAGED>)
    let claim_0 = kernel
        .claim_task(&dev_actor.name)
        .expect("Claim transition 0 succeeds");

    let submission_0 = TaskSubmission {
        task_id: claim_0.task_id,
        transition_id: claim_0.transition_id,
        actor_name: dev_actor.name.clone(),
        passed: true,
        latency_sec: 1.2,
        payload: serde_json::json!({
            "fixed_file": "src/lib.rs",
            "test_output": "test result: ok. 1 passed"
        }),
        signature_hex: None,
        proof: Some(ExecutionProof::Single(SingleActorProof::GitCiProof {
            commit_sha: "abcd1234ef567890".to_string(),
            tree_hash: merkle_root.clone(),
            ci_pipeline_id: 101,
            test_pass_count: 1,
            ci_exit_code: 0,
        })),
    };

    kernel
        .submit_task(submission_0)
        .expect("Submit transition 0 succeeds");

    // Verify token moved to STAGED and Treasury decreased by 10
    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[p_reported_idx].kind {
        assert_eq!(count, 0, "REPORTED count must be 0");
    }
    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[p_staged_idx].kind {
        assert_eq!(count, 1, "STAGED count must be 1");
    }
    if let PlaceKind::LinearLedger { balance, .. } = kernel.net.places[p_treasury_idx].kind {
        assert_eq!(balance, 9990, "Treasury must be 9990 after $10 spend");
    }

    // 9. Fire Transition 1: VerifyCode (#BugTicket<STAGED> -> #BugTicket<VERIFIED>)
    let qa_actor = &ast.actors[1];
    let claim_1 = kernel
        .claim_task(&qa_actor.name)
        .expect("Claim transition 1 succeeds");

    let submission_1 = TaskSubmission {
        task_id: claim_1.task_id,
        transition_id: claim_1.transition_id,
        actor_name: qa_actor.name.clone(),
        passed: true,
        latency_sec: 0.8,
        payload: serde_json::json!({
            "qa_verdict": "AUDIT_PASSED"
        }),
        signature_hex: None,
        proof: Some(ExecutionProof::Single(SingleActorProof::GitCiProof {
            commit_sha: "abcd1234ef567890".to_string(),
            tree_hash: merkle_root,
            ci_pipeline_id: 102,
            test_pass_count: 1,
            ci_exit_code: 0,
        })),
    };

    kernel
        .submit_task(submission_1)
        .expect("Submit transition 1 succeeds");

    // 10. Final State Invariants:
    // #BugTicket<VERIFIED> == 1
    // #BugTicket<STAGED> == 0
    // $Treasury == 9980 (Conserved!)
    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[p_staged_idx].kind {
        assert_eq!(count, 0, "STAGED count must be 0");
    }
    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[p_verified_idx].kind {
        assert_eq!(count, 1, "VERIFIED count must be 1");
    }
    if let PlaceKind::LinearLedger { balance, floor, .. } =
        kernel.net.places[p_treasury_idx].kind
    {
        assert_eq!(balance, 9980, "Treasury must be 9980 after second $10 spend");
        assert!(balance >= floor, "Treasury must remain strictly >= floor 5000");
    }

    // 11. Create Merkle checkpoint and compact WAL
    let checkpoint = kernel.create_checkpoint_and_compact_wal();
    assert_eq!(checkpoint.total_ledger_capital, 9980, "Ledger capital matches Treasury");
    assert_ne!(checkpoint.state_root_hash, "", "State root hash is generated");
}
