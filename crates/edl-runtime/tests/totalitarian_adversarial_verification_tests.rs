use ed25519_dalek::{Signer, SigningKey};
use edl_assurance::proof::{ExecutionProof, SingleActorProof};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::kernel::{LiveCloudKernel, TaskSubmission};
use rand::rngs::OsRng;
use serde_json::json;

const TEST_EDL: &str = r#"
@enterprise TotalitarianCorp {
    $ledger Treasury<USD> { init: 100000, floor: 10000, role: operating }

    #entity Feature { id: string }
    ~fsm #Feature: [IN_DEV -> CI_BUILD -> PROD] end: [CI_BUILD, PROD]

    *machine Developer {
        driver: "ai-claude-builder"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    *machine SecurityAuditor {
        driver: "ai-gemini-redteam"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Feature<IN_DEV> -> *Developer
        spend: $Treasury => 2000
        ok: -> #Feature<CI_BUILD>
        err: ?escalate -> #Feature<IN_DEV>
}
"#;

#[test]
fn test_totalitarian_adversarial_verification_suite() {
    let ast = parse_edl(TEST_EDL).expect("Valid test EDL");
    let net = CyberneticPetriNet::link(&ast).expect("Linker pass");
    let mut kernel = LiveCloudKernel::new(net, None);
    kernel.inject_tokens("#Feature<IN_DEV>", 1).unwrap();

    // Claim task for Developer (Spend = $2,000, which mandates Dual Control > $1000)
    let claim = kernel.claim_task("Developer").expect("Claim task succeeds");

    // 1. Single actor submission on high-spend transition is REJECTED by totalitarian law
    let single_proof = ExecutionProof::Single(SingleActorProof::GitCiProof {
        commit_sha: "7a8b9c0d1e".to_string(),
        tree_hash: "tree_999".to_string(),
        ci_pipeline_id: 101,
        test_pass_count: 42,
        ci_exit_code: 0,
    });

    let bad_submission = TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "Developer".to_string(),
        passed: true,
        latency_sec: 2.0,
        payload: json!({ "pr": 42 }),
        signature_hex: None,
        proof: Some(single_proof),
    };

    let reject_res = kernel.submit_task(bad_submission);
    assert!(reject_res.is_err(), "Single actor proof must be rejected for $2000 spend");
    assert!(reject_res.unwrap_err().to_string().contains("strictly mandates Adversarial Dual-Control"));

    // 2. Collusion rejection: Maker and Checker cannot be the same actor
    let dev_proof = SingleActorProof::GitCiProof {
        commit_sha: "7a8b9c0d1e".to_string(),
        tree_hash: "tree_999".to_string(),
        ci_pipeline_id: 101,
        test_pass_count: 42,
        ci_exit_code: 0,
    };

    let colluding_proof = ExecutionProof::AdversarialDualControl {
        maker_actor: "Developer".to_string(),
        maker_proof: dev_proof.clone(),
        checker_actor: "Developer".to_string(), // Collusion!
        checker_proof: dev_proof.clone(),
        opposing_kpi_pair: ("Velocity".to_string(), "Defect_Elimination".to_string()),
    };

    let collusion_submission = TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "Developer".to_string(),
        passed: true,
        latency_sec: 2.0,
        payload: json!({ "pr": 42 }),
        signature_hex: None,
        proof: Some(colluding_proof),
    };

    let collusion_res = kernel.submit_task(collusion_submission);
    assert!(collusion_res.is_err());
    assert!(collusion_res.unwrap_err().to_string().contains("COLLUSION_REJECTED"));

    // 3. Independent Adversarial Auditor with opposing KPI and Ed25519 Passkey signature SUCCEEDS
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();
    let message = "AUDIT_PASSED_ZERO_CRITICAL_VULNERABILITIES";
    let signature = signing_key.sign(message.as_bytes());

    let auditor_proof = SingleActorProof::HumanPasskey {
        verifying_key_hex: hex_encode(verifying_key.as_bytes()),
        signature_hex: hex_encode(&signature.to_bytes()),
        signed_message: message.to_string(),
        nonce: 1001,
        timestamp_sec: 1720000000.0,
    };

    let valid_adversarial_proof = ExecutionProof::AdversarialDualControl {
        maker_actor: "Developer".to_string(),
        maker_proof: dev_proof,
        checker_actor: "SecurityAuditor".to_string(),
        checker_proof: auditor_proof,
        opposing_kpi_pair: ("Feature_Velocity".to_string(), "Zero_Security_Defects".to_string()),
    };

    let valid_submission = TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "Developer".to_string(),
        passed: true,
        latency_sec: 2.0,
        payload: json!({ "pr": 42 }),
        signature_hex: None,
        proof: Some(valid_adversarial_proof),
    };

    let submit_ok = kernel.submit_task(valid_submission);
    assert!(submit_ok.is_ok(), "Adversarial dual-control submission must succeed: {:?}", submit_ok);

    // Verify token landed in #Feature<CI_BUILD> and $2,000 was deducted
    let pid_ci = kernel.net.find_place_by_name("#Feature<CI_BUILD>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { count, .. } = kernel.net.places[pid_ci.0 as usize].kind {
        assert_eq!(count, 1, "#Feature<CI_BUILD> must receive token");
    }

    let pid_treasury = kernel.net.find_place_by_name("$Treasury").unwrap();
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } = kernel.net.places[pid_treasury.0 as usize].kind {
        assert_eq!(balance, 98000, "Treasury must be 100k - 2000 = 98000");
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[test]
fn test_strict_steward_mode_routes_failure_to_err_place_without_claim_leak() {
    let err_edl = r#"
@enterprise StrictFailCorp {
    $ledger Treasury<USD> { init: 10000, floor: 100, role: operating }
    #entity Feature { id: string }
    ~fsm #Feature: [BACKLOG -> CODED -> SPEC_REJECTED] end: [CODED, SPEC_REJECTED]
    *machine Worker {
        driver: "cli"
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    #Feature<BACKLOG> -> *Worker
        spend: $Treasury => 50
        ok: -> #Feature<CODED>
        err: ?escalate -> #Feature<SPEC_REJECTED>
}
"#;
    let ast = parse_edl(err_edl).expect("parse");
    let net = CyberneticPetriNet::link(&ast).expect("link");
    let mut kernel = LiveCloudKernel::new(net, None);
    kernel.strict_steward_mode = true;
    kernel.inject_tokens("#Feature<BACKLOG>", 1).unwrap();

    let claim = kernel.claim_task("Worker").expect("claim");

    // 1. Submitting with proof=None rejects with MISSING_PROOF_OF_EXECUTION AND preserves active_claims
    let missing_res = kernel.submit_task(TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "Worker".to_string(),
        passed: false,
        latency_sec: 0.2,
        payload: json!({ "error": "missing" }),
        signature_hex: None,
        proof: None,
    });
    assert!(missing_res.unwrap_err().to_string().contains("MISSING_PROOF_OF_EXECUTION"));
    assert_eq!(kernel.active_claims.len(), 1);

    // 2. Submitting an explicit failed execution with CliExecutionProof routes cleanly to #Feature<SPEC_REJECTED>
    let fail_proof = ExecutionProof::Single(SingleActorProof::CliExecutionProof {
        actor_name: "Worker".to_string(),
        driver_name: "cli".to_string(),
        execution_digest: "sha256:abc123".to_string(),
        workspace_merkle_root: "ws:test".to_string(),
        duration_ms: 250,
        exit_code: 1,
    });
    kernel
        .submit_task(TaskSubmission {
            task_id: claim.task_id,
            transition_id: claim.transition_id,
            actor_name: "Worker".to_string(),
            passed: false,
            latency_sec: 0.25,
            payload: json!({ "audit_passed": false, "cli_exit_code": 1 }),
            signature_hex: None,
            proof: Some(fail_proof),
        })
        .expect("Failed execution with valid evidence must settle err_place cleanly");

    assert_eq!(kernel.active_claims.len(), 0);
    let spec_rej = kernel
        .net
        .find_place_by_name("#Feature<SPEC_REJECTED>")
        .unwrap();
    if let edl_ir::PlaceKind::EntityQueue { count, .. } = kernel.net.places[spec_rej.0 as usize].kind {
        assert_eq!(count, 1);
    }

    // 3. Passing=true on strict_steward_mode with Single proof MUST still be rejected
    kernel.inject_tokens("#Feature<BACKLOG>", 1).unwrap();
    let claim2 = kernel.claim_task("Worker").expect("claim2");
    let ok_single = ExecutionProof::Single(SingleActorProof::CliExecutionProof {
        actor_name: "Worker".to_string(),
        driver_name: "cli".to_string(),
        execution_digest: "sha256:def456".to_string(),
        workspace_merkle_root: "ws:test".to_string(),
        duration_ms: 250,
        exit_code: 0,
    });
    let rej_single_pass = kernel.submit_task(TaskSubmission {
        task_id: claim2.task_id,
        transition_id: claim2.transition_id,
        actor_name: "Worker".to_string(),
        passed: true,
        latency_sec: 0.25,
        payload: json!({ "audit_passed": true }),
        signature_hex: None,
        proof: Some(ok_single),
    });
    assert!(rej_single_pass
        .unwrap_err()
        .to_string()
        .contains("TOTALITARIAN_PROOF_REJECTED"));
    kernel.abort_claim(claim2.task_id).expect("abort_claim restores token and escrow");
    assert_eq!(kernel.active_claims.len(), 0);
    let pid_treasury = kernel.net.find_place_by_name("$Treasury").unwrap();
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } = kernel.net.places[pid_treasury.0 as usize].kind {
        assert_eq!(balance, 9950, "First attempt spent $50, second aborted claim restored its $50");
    }
}
