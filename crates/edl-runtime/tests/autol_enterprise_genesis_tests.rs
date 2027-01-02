use edl_checker::check_ast;
use edl_assurance::{ExecutionProof, SingleActorProof};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, TaskSubmission};
use serde_json::json;

const AUTOL_ENTERPRISE_EDL: &str = include_str!("../../../examples/autol_enterprise.edl");

#[test]
fn test_autol_enterprise_genesis_bootstrap_and_governance() {
    let ast = parse_edl(AUTOL_ENTERPRISE_EDL).expect("Valid AutoL enterprise EDL");
    check_ast(&ast).expect("Passes static verification");
    let net = CyberneticPetriNet::link(&ast).expect("Linker pass");
    let mut kernel = LiveCloudKernel::new(net, None);

    // 1. Verify Initial Balances
    let pid_treasury = kernel.net.find_place_by_name("$Treasury").expect("Treasury exists");
    let pid_allowance = kernel.net.find_place_by_name("$FounderAllowance").expect("Allowance exists");

    if let edl_ir::PlaceKind::LinearLedger { balance, .. } = kernel.net.places[pid_treasury.0 as usize].kind {
        assert_eq!(balance, 750_000, "Initial Treasury must be 750,000 USD");
    }
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } = kernel.net.places[pid_allowance.0 as usize].kind {
        assert_eq!(balance, 15_000, "Initial FounderAllowance must be 15,000 USD");
    }

    // 2. Genesis Bootstrap Token Injection
    kernel.inject_tokens("#InfrastructureDeployment<DORMANT>", 1)
        .expect("Inject genesis dormant token");

    let pid_dormant = kernel.net.find_place_by_name("#InfrastructureDeployment<DORMANT>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { count, .. } = kernel.net.places[pid_dormant.0 as usize].kind {
        assert_eq!(count, 101, "Dormant queue has tokens awaiting Founder passkey (100 init + 1 injected)");
    }

    // 3. Founder Claims and Ratifies Genesis Task (DORMANT -> PREVIEW_STAGED)
    let claim = kernel.claim_task("founder").expect("Founder claims Genesis task");
    assert_eq!(claim.actor_name, "founder");

    // Spend is deducted upon claim
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } = kernel.net.places[pid_allowance.0 as usize].kind {
        assert_eq!(balance, 14_900, "100 USD locked from FounderAllowance for Genesis bootstrap");
    }

    let submission = TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "founder".to_string(),
        passed: true,
        latency_sec: 1.5,
        payload: json!({ "status": "BOOTSTRAP_RATIFIED", "passkey_verified": true }),
        signature_hex: None,
        proof: Some(ExecutionProof::Single(SingleActorProof::CliExecutionProof {
            actor_name: "founder".to_string(),
            driver_name: "human".to_string(),
            execution_digest: "sha256:genesis_passkey_ratified".to_string(),
            workspace_merkle_root: "merkle:root_genesis_staged".to_string(),
            duration_ms: 1500,
            exit_code: 0,
        })),
    };

    let sub_res = kernel.submit_task(submission);
    assert!(sub_res.is_ok(), "Genesis ratification submission must succeed: {:?}", sub_res);

    // 4. Verify token advanced to PREVIEW_STAGED
    let pid_staged = kernel.net.find_place_by_name("#InfrastructureDeployment<PREVIEW_STAGED>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { count, .. } = kernel.net.places[pid_staged.0 as usize].kind {
        assert_eq!(count, 1, "Infrastructure has advanced to PREVIEW_STAGED");
    }

    // 5. Test Founder in Chains: Inhibitor Arc Check
    let pid_founder_assigned = kernel.net.find_place_by_name("#FounderGovernance<ASSIGNED>").unwrap();
    kernel.inject_tokens("#FounderGovernance<ASSIGNED>", 1).unwrap();

    // Find the transition ID for FounderGovernance<ASSIGNED> -> *founder
    let tid_founder_governance = kernel.net.transitions.iter().position(|t| {
        t.source_place == pid_founder_assigned
    }).map(|idx| idx as u32).expect("FounderGovernance transition exists");

    // Verify Founder governance task is in pending list before inhibitor
    let pending_before = kernel.list_pending_tasks();
    let governance_task_present = pending_before.iter().any(|t| t.transition_id == tid_founder_governance);
    assert!(governance_task_present, "FounderGovernance task should be pending before inhibitor");

    // Inject inhibitor token into HR investigation
    kernel.inject_tokens("#HRCompliance<INVESTIGATING>", 1).unwrap();

    // With inhibitor active, FounderGovernance task MUST be inhibited from pending list!
    let pending_after = kernel.list_pending_tasks();
    let governance_inhibited = pending_after.iter().all(|t| t.transition_id != tid_founder_governance);
    assert!(governance_inhibited, "FounderGovernance task must be physically INHIBITED from acting while under HR investigation!");
}
