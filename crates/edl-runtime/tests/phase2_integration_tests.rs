use ed25519_dalek::{Signer, SigningKey};
use edl_assurance::{ExecutionProof, HumanDecisionCard, HumanStewardDriver, SingleActorProof, Untrusted};
use edl_runtime::LiveActorPosterior;
use edl_wasm_guard::{WasmConstitutionEngine, WasmDecision};
use rand::rngs::OsRng;
use serde_json::json;

#[test]
fn test_wasm_constitution_engine_solvency_trap() {
    let engine = WasmConstitutionEngine::compile_laws(10_000)
        .expect("Failed to compile WASM constitution engine");

    // Case 1: Balance 10,500 with spend 1,000 -> Remaining 9,500 < 10,000 floor -> WASM_TRAP_01
    let res = engine
        .verify_pre_commit(10_500, 1_000, 1, 2)
        .expect("Execution failed");
    match res {
        WasmDecision::SolvencyFloorBreached => {} // Expected
        other => panic!(
            "Expected SolvencyFloorBreached (WASM_TRAP_01), got {:?}",
            match other {
                WasmDecision::Permit => "Permit",
                WasmDecision::SolvencyFloorBreached => "SolvencyFloorBreached",
                WasmDecision::AdversarialSeparationViolation => "AdversarialSeparationViolation",
            }
        ),
    }

    // Case 2: Balance 15,000 with spend 1,000 -> Remaining 14,000 >= 10,000 -> Permit
    let res_ok = engine
        .verify_pre_commit(15_000, 1_000, 1, 2)
        .expect("Execution failed");
    assert!(matches!(res_ok, WasmDecision::Permit), "Expected Permit");

    // Case 3: Same driver id for builder and auditor -> WASM_TRAP_02
    let res_adv = engine
        .verify_pre_commit(15_000, 1_000, 3, 3)
        .expect("Execution failed");
    assert!(
        matches!(res_adv, WasmDecision::AdversarialSeparationViolation),
        "Expected AdversarialSeparationViolation (WASM_TRAP_02)"
    );
}

#[test]
fn test_untrusted_membrane_verification() {
    // 1. Missing required field
    let payload_missing = json!({
        "id": "feat-42",
        "audit_passed": true
    });
    let untrusted_missing = Untrusted::new(payload_missing);
    let res_missing = untrusted_missing.parse_and_verify("Feature", &["id", "title"]);
    assert!(
        res_missing.is_err(),
        "Must reject when required field 'title' is missing"
    );

    // 2. audit_passed == false
    let payload_failed_audit = json!({
        "id": "feat-42",
        "title": "New Payment Flow",
        "audit_passed": false
    });
    let untrusted_failed = Untrusted::new(payload_failed_audit);
    let res_failed = untrusted_failed.parse_and_verify("Feature", &["id", "title"]);
    assert!(
        res_failed.is_err(),
        "Must reject when 'audit_passed' is false"
    );

    // 3. Valid token
    let payload_valid = json!({
        "id": "feat-42",
        "title": "New Payment Flow",
        "audit_passed": true
    });
    let untrusted_valid = Untrusted::new(payload_valid);
    let res_valid = untrusted_valid.parse_and_verify("Feature", &["id", "title"]);
    assert!(res_valid.is_ok(), "Must accept valid token");
    let token = res_valid.unwrap();
    assert_eq!(token.fields.get("id").unwrap(), "feat-42");
    assert_eq!(token.fields.get("title").unwrap(), "New Payment Flow");
    assert!(token.audit_passed);
}

#[test]
fn test_human_steward_ed25519_signature_verification() {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let driver = HumanStewardDriver::new(verifying_key);

    let card = HumanDecisionCard::new("ESC-CARD-9001", 250, true);

    let sig = signing_key.sign(&card.signing_payload());
    let sig_bytes: [u8; 64] = sig.to_bytes();

    // Verify valid signature
    let res = driver.verify_decision(&card, &sig_bytes);
    assert_eq!(res, Ok(true), "Valid signature must be verified");

    // Verify tampering card payload
    let mut tampered_card = card.clone();
    tampered_card.proposed_spend_usd = 25000;
    let res_tampered = driver.verify_decision(&tampered_card, &sig_bytes);
    assert!(
        res_tampered.is_err(),
        "Tampered card payload must fail verification"
    );

    // Verify wrong verifying key
    let other_signing_key = SigningKey::generate(&mut csprng);
    let other_driver = HumanStewardDriver::new(other_signing_key.verifying_key());
    let res_wrong_key = other_driver.verify_decision(&card, &sig_bytes);
    assert!(
        res_wrong_key.is_err(),
        "Signature verified with wrong key must fail"
    );
}

#[test]
fn test_live_actor_posterior_bayesian_calibration() {
    // Start with non-informative symmetric prior Beta(2.0, 2.0) -> mean 0.5
    let mut post = LiveActorPosterior::new("BuilderSwarm", 2.0, 2.0, 2.0, 0.5);
    assert!((post.empirical_pass_rate() - 0.5).abs() < 1e-4);

    // Feed 50 observations: 45 passes, 5 failures
    for i in 0..50 {
        let passed = i < 45;
        let latency = if passed { 1.5 } else { 4.0 };
        post.observe(latency, passed);
    }

    // New alpha = 2.0 + 45 = 47.0; beta = 2.0 + 5 = 7.0; mean = 47 / 54 ~= 0.8703
    let expected_rate = 47.0 / 54.0;
    assert!(
        (post.empirical_pass_rate() - expected_rate).abs() < 1e-4,
        "Posterior pass rate should shift accurately: expected {}, got {}",
        expected_rate,
        post.empirical_pass_rate()
    );

    // Verify online Welford updated log moments
    assert_eq!(post.welford_n, 51); // 1 prior + 50 observations
    assert!(post.log_mu() > 0.0);
    assert!(post.log_sigma() > 0.0);
}

#[test]
fn test_live_cloud_kernel_steward_signature_enforcement_and_task_claim_submit() {
    use edl_linker::CyberneticPetriNet;
    use edl_parser::parse_edl;
    use edl_runtime::{LiveCloudKernel, TaskSubmission};

    let edl = r#"
@enterprise CryptoSecCorp {
    $ledger Treasury<USD> { init: 50000, floor: 5000, role: operating }

    #entity Feature { id: string }
    ~fsm #Feature: [SUBMITTED -> APPROVED] end: [APPROVED]

    *human HumanLead {
        driver: "human-steward-chief"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(2.0, 10.0)
        }
    }

    #Feature<SUBMITTED> -> *HumanLead
        spend: $Treasury => 1000
        ok: -> #Feature<APPROVED>
        err: ?escalate -> #Feature<SUBMITTED>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let wasm_guard =
        WasmConstitutionEngine::compile_universal_guard().expect("Failed to compile wasm guard");

    let mut kernel = LiveCloudKernel::new(net, Some(wasm_guard));

    // Put 1 token into Feature<SUBMITTED>
    let sub_pid = kernel
        .net
        .find_place_by_name("#Feature<SUBMITTED>")
        .unwrap();
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[sub_pid.0 as usize].kind
    {
        *count = 1;
    }

    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    // Register steward key for HumanLead
    kernel.register_steward_key("HumanLead", verifying_key);

    let tid = edl_ir::TransitionId(0);

    // 1. Try dispatching without signed card -> MUST FAIL
    let res_no_sig = kernel.try_lock_and_dispatch(tid);
    assert!(
        res_no_sig.is_err(),
        "Must reject dispatch when missing signature for registered steward"
    );
    assert!(res_no_sig
        .unwrap_err()
        .to_string()
        .contains("CRYPTOGRAPHIC_STEWARD_REQUIRED"));

    // 2. Try dispatching with invalid signature -> MUST FAIL
    let card = HumanDecisionCard::new("DEC-101", 1000, true);
    let dummy_sig = [0u8; 64];
    let res_bad_sig = kernel.try_lock_and_dispatch_signed(tid, Some(&card), Some(&dummy_sig));
    assert!(res_bad_sig.is_err());
    assert!(res_bad_sig
        .unwrap_err()
        .to_string()
        .contains("CRYPTOGRAPHIC_SIGNATURE_FAILED"));

    // 3. Try dispatching with card approved=false -> MUST FAIL
    let mut rejected_card = card.clone();
    rejected_card.approved = false;
    let rej_sig = signing_key
        .sign(&rejected_card.signing_payload())
        .to_bytes();
    let res_rejected =
        kernel.try_lock_and_dispatch_signed(tid, Some(&rejected_card), Some(&rej_sig));
    assert!(res_rejected.is_err());
    assert!(res_rejected.unwrap_err().to_string().contains("STEWARD_REJECTED"));

    // 4. Dispatch with valid cryptographic signature -> MUST SUCCEED
    let valid_sig = signing_key.sign(&card.signing_payload()).to_bytes();
    let res_valid = kernel.try_lock_and_dispatch_signed(tid, Some(&card), Some(&valid_sig));
    assert!(
        res_valid.is_ok(),
        "Must succeed with valid cryptographic signature"
    );
    let receipt = res_valid.unwrap();

    // Verify token locked and spend deducted
    let treasury_pid = kernel.net.find_place_by_name("$Treasury").unwrap();
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } =
        kernel.net.places[treasury_pid.0 as usize].kind
    {
        assert_eq!(balance, 49000, "Treasury must be decremented by 1000 spend");
    }

    // Commit transition completion
    kernel
        .commit_transition_completion(&receipt, true, 1.2)
        .unwrap();

    let app_pid = kernel.net.find_place_by_name("#Feature<APPROVED>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { count, .. } = kernel.net.places[app_pid.0 as usize].kind
    {
        assert_eq!(count, 1, "Feature<APPROVED> must receive output token");
    }

    // 5. Test Task Claim & Submit via Untrusted Membrane
    // Unregister steward key to allow automated worker claim
    kernel.steward_keys.clear();
    // Replenish treasury and add token
    if let edl_ir::PlaceKind::LinearLedger {
        ref mut balance, ..
    } = kernel.net.places[treasury_pid.0 as usize].kind
    {
        *balance = 30000;
    }
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[sub_pid.0 as usize].kind
    {
        *count = 1;
    }

    let claim = kernel
        .claim_task("HumanLead")
        .expect("Failed to claim task");
    assert_eq!(claim.actor_name, "HumanLead");
    assert_eq!(claim.max_spend_usd, 1000);

    let submission = TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "HumanLead".to_string(),
        passed: true,
        latency_sec: 0.8,
        payload: json!({ "feature_id": "feat-100", "status": "verified" }),
        signature_hex: None,
        proof: Some(ExecutionProof::Single(SingleActorProof::CliExecutionProof {
            actor_name: "HumanLead".to_string(),
            driver_name: "human".to_string(),
            execution_digest: "sha256:feat100_lead_verification".to_string(),
            workspace_merkle_root: "merkle:root_feat100".to_string(),
            duration_ms: 800,
            exit_code: 0,
        })),
    };
    kernel
        .submit_task(submission)
        .expect("Failed to submit task");

    // 6. Verify WASM trap on spend exceeding floor
    // Put another token
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[sub_pid.0 as usize].kind
    {
        *count = 1;
    }
    // Set treasury balance down to 5500 (spend 1000 would leave 4500 < 5000 floor)
    if let edl_ir::PlaceKind::LinearLedger {
        ref mut balance, ..
    } = kernel.net.places[treasury_pid.0 as usize].kind
    {
        *balance = 5500;
    }
    let res_wasm_trap = kernel.try_lock_and_dispatch(tid);
    assert!(res_wasm_trap.is_err());
    assert!(res_wasm_trap
        .unwrap_err()
        .to_string()
        .contains("WASM_TRAP_01: Solvency Floor Breached"));
}
