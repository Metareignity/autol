use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;

use edl_ast::EnterpriseAst;
use edl_assurance::HumanDecisionCard;
use edl_ir::{PlaceKind, TransitionId, TransitionTargetKind};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, TaskSubmission};
use edl_wasm_guard::WasmConstitutionEngine;

fn load_alphabet_inc() -> (EnterpriseAst, CyberneticPetriNet) {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let edl_path = Path::new(manifest_dir).join("../../examples/alphabet_inc.edl");
    let content = fs::read_to_string(&edl_path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {}", edl_path.display(), e));
    let ast = parse_edl(&content).expect("Failed to parse alphabet_inc.edl");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link alphabet_inc.edl");
    (ast, net)
}

#[test]
fn test_alphabet_inc_unmediated_steward_action_hard_fails() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);
    kernel.strict_steward_mode = true;

    // Find the ExecutiveHiring transition targeted at FoundersExecutiveTrust
    let exec_hiring_tid = kernel
        .net
        .transitions
        .iter()
        .position(|t| {
            if let TransitionTargetKind::Actor(ref a) = t.target {
                a.name == "FoundersExecutiveTrust"
            } else {
                false
            }
        })
        .expect("FoundersExecutiveTrust transition must exist in alphabet_inc.edl");

    let tid = TransitionId(exec_hiring_tid as u32);
    let t = &kernel.net.transitions[exec_hiring_tid];
    let source_pid = t.source_place.0 as usize;

    // Seed 1 token into the source queue
    match &mut kernel.net.places[source_pid].kind {
        PlaceKind::EntityQueue { count, .. } => *count = 1,
        _ => panic!("Expected EntityQueue"),
    }

    // -------------------------------------------------------------------------
    // FAILURE SCENARIO 1: Autonomous / Unsigned invocation with strict mode
    // -------------------------------------------------------------------------
    let res_unsigned = kernel.try_lock_and_dispatch(tid);
    assert!(res_unsigned.is_err(), "Unsigned steward action MUST fail");
    let err_msg = res_unsigned.err().unwrap().to_string();
    assert!(
        err_msg.contains("STRICT_STEWARD_VIOLATION"),
        "Must fail with STRICT_STEWARD_VIOLATION, got: {}",
        err_msg
    );
    println!("\n[SUCCESS] Scenario 1 Formally Rejected: {}", err_msg);

    // -------------------------------------------------------------------------
    // FAILURE SCENARIO 2: Steward key is registered, but NO decision card is provided
    // -------------------------------------------------------------------------
    let legitimate_signing_key = SigningKey::generate(&mut OsRng);
    let legitimate_verifying_key = legitimate_signing_key.verifying_key();
    kernel.register_steward_key("FoundersExecutiveTrust", legitimate_verifying_key);

    let res_no_card = kernel.try_lock_and_dispatch_signed(tid, None, None);
    assert!(
        res_no_card.is_err(),
        "Steward action without card MUST fail"
    );
    let err_msg_no_card = res_no_card.err().unwrap().to_string();
    assert!(
        err_msg_no_card.contains("CRYPTOGRAPHIC_STEWARD_REQUIRED"),
        "Must fail with CRYPTOGRAPHIC_STEWARD_REQUIRED, got: {}",
        err_msg_no_card
    );
    println!(
        "[SUCCESS] Scenario 2 Formally Rejected: {}",
        err_msg_no_card
    );

    // -------------------------------------------------------------------------
    // FAILURE SCENARIO 3: Forged / Attacker Signature on Decision Card
    // -------------------------------------------------------------------------
    let card = HumanDecisionCard::new("hire-offer-vp-engineering-001", 500_000, true);

    let attacker_signing_key = SigningKey::generate(&mut OsRng);
    let forged_signature = attacker_signing_key
        .sign(&card.signing_payload())
        .to_bytes();

    let res_forged = kernel.try_lock_and_dispatch_signed(tid, Some(&card), Some(&forged_signature));
    assert!(res_forged.is_err(), "Forged signature MUST fail");
    let err_msg_forged = res_forged.err().unwrap().to_string();
    assert!(
        err_msg_forged.contains("CRYPTOGRAPHIC_SIGNATURE_FAILED"),
        "Must fail with CRYPTOGRAPHIC_SIGNATURE_FAILED, got: {}",
        err_msg_forged
    );
    println!("[SUCCESS] Scenario 3 Formally Rejected: {}", err_msg_forged);

    // -------------------------------------------------------------------------
    // FAILURE SCENARIO 4: Legitimate Signature, but Steward Rejected (approved: false)
    // -------------------------------------------------------------------------
    let mut rejected_card = card.clone();
    rejected_card.approved = false;
    let rejected_sig = legitimate_signing_key
        .sign(&rejected_card.signing_payload())
        .to_bytes();

    let res_rejected =
        kernel.try_lock_and_dispatch_signed(tid, Some(&rejected_card), Some(&rejected_sig));
    assert!(res_rejected.is_err(), "Rejected card MUST fail transition");
    let err_msg_rejected = res_rejected.err().unwrap().to_string();
    assert!(
        err_msg_rejected.contains("STEWARD_REJECTED"),
        "Must fail with STEWARD_REJECTED, got: {}",
        err_msg_rejected
    );
    println!(
        "[SUCCESS] Scenario 4 Formally Rejected: {}",
        err_msg_rejected
    );

    // -------------------------------------------------------------------------
    // SUCCESS CASE: Legitimate Signature AND Approved
    // -------------------------------------------------------------------------
    let valid_sig = legitimate_signing_key
        .sign(&card.signing_payload())
        .to_bytes();
    let res_valid = kernel.try_lock_and_dispatch_signed(tid, Some(&card), Some(&valid_sig));
    assert!(
        res_valid.is_ok(),
        "Legitimate signed card MUST succeed: {:?}",
        res_valid.err()
    );
    println!("[SUCCESS] Valid Cryptographic Decision Cleared Kernel!");
}

#[test]
fn test_alphabet_inc_wasm_solvency_trap_blocks_insolvent_spend() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    assert!(wasm_guard.is_some(), "Universal Wasm Guard must compile");
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);

    // Find $AlphabetTreasury place
    let treasury_pid = kernel
        .net
        .find_place_by_name("$AlphabetTreasury")
        .expect("$AlphabetTreasury place must exist");

    // In Alphabet bylaws, floor is 10,000,000,000 (10 Billion)
    let floor = match kernel.net.places[treasury_pid.0 as usize].kind {
        PlaceKind::LinearLedger { floor, .. } => floor,
        _ => panic!("Expected LinearLedger"),
    };
    assert_eq!(
        floor, 10_000_000_000,
        "Alphabet statutory floor must be $10B"
    );

    // Artificially stress the treasury: set balance to $10,000,000,100 ($100 above floor)
    if let PlaceKind::LinearLedger {
        ref mut balance, ..
    } = kernel.net.places[treasury_pid.0 as usize].kind
    {
        *balance = floor + 100;
    }

    // Find a transition that spends from $AlphabetTreasury
    let spend_trans_idx = kernel
        .net
        .transitions
        .iter()
        .position(|t| t.spends.iter().any(|s| s.place == treasury_pid))
        .expect("Must find a transition spending from $AlphabetTreasury");

    let tid = TransitionId(spend_trans_idx as u32);
    let t = &kernel.net.transitions[spend_trans_idx];

    // Seed source place
    match &mut kernel.net.places[t.source_place.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => *count = 1,
        PlaceKind::LinearLedger { balance, .. } => *balance = 1,
    }

    // Attempt to dispatch: spend is >= $500,000, which exceeds the $100 headroom above floor
    let res = kernel.try_lock_and_dispatch(tid);
    assert!(
        res.is_err(),
        "Spend breaching constitutional floor MUST be trapped by Wasm"
    );
    let err_msg = res.err().unwrap().to_string();
    assert!(
        err_msg.contains("WASM_TRAP_01") || err_msg.contains("Solvency Floor Breached"),
        "Must be hard-trapped by Wasm, got: {}",
        err_msg
    );
    println!(
        "\n[SUCCESS] Wasm Constitution Engine Trapped Insolvent Spend: {}",
        err_msg
    );

    // Verify ZERO capital was leaked or deducted from the balance
    let current_balance = match kernel.net.places[treasury_pid.0 as usize].kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("Expected LinearLedger"),
    };
    assert_eq!(
        current_balance,
        floor + 100,
        "Treasury balance must remain untouched"
    );
}

#[test]
fn test_alphabet_inc_inhibitor_freezes_software_deployment_during_incident() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);

    // Find the inhibitor place: #PlatformIncident<ACTIVE>
    let incident_pid = kernel
        .net
        .find_place_by_name("#PlatformIncident<ACTIVE>")
        .expect("#PlatformIncident<ACTIVE> place must exist");

    // Find a transition with that inhibitor arc (e.g. software deployment)
    let inhibited_trans_idx = kernel
        .net
        .transitions
        .iter()
        .position(|t| t.inhibitors.contains(&incident_pid))
        .expect("Must find a transition inhibited by #PlatformIncident<ACTIVE>");

    let tid = TransitionId(inhibited_trans_idx as u32);
    let t = &kernel.net.transitions[inhibited_trans_idx];

    // Seed source place
    match &mut kernel.net.places[t.source_place.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => *count = 1,
        _ => panic!("Expected EntityQueue"),
    }

    // Step 1: When incident place has 0 tokens, the transition CAN be locked
    let res_ok = kernel.try_lock_and_dispatch(tid);
    assert!(
        res_ok.is_ok(),
        "Transition must be permitted when no incident is active: {:?}",
        res_ok.err()
    );
    kernel.abort_dispatch(&res_ok.unwrap()); // restore token

    // Step 2: Inject 1 token into #PlatformIncident<ACTIVE> (simulating a global platform outage)
    match &mut kernel.net.places[incident_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => *count = 1,
        _ => panic!("Expected EntityQueue"),
    }

    // Step 3: Attempt to dispatch software deployment during the outage
    let res_blocked = kernel.try_lock_and_dispatch(tid);
    assert!(
        res_blocked.is_err(),
        "Software deployment MUST be frozen during platform incident"
    );
    let err_msg = res_blocked.err().unwrap().to_string();
    assert!(
        err_msg.contains("inhibited by place #PlatformIncident<ACTIVE>"),
        "Must be inhibited by outage place, got: {}",
        err_msg
    );
    println!(
        "\n[SUCCESS] Production Code Freeze Formally Enforced: {}",
        err_msg
    );
}

#[test]
fn test_alphabet_inc_unclaimed_task_submission_rejected_by_membrane() {
    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net, None);

    // An autonomous AI agent attempts to submit a task output without a valid claim lease
    let fake_submission = TaskSubmission {
        task_id: 999999, // Unclaimed / forged task ID
        transition_id: 1,
        actor_name: "SearchStaffSoftwareEngineer".to_string(),
        passed: true,
        latency_sec: 1.2,
        payload: serde_json::json!({ "result": "deployed" }),
        signature_hex: None,
        proof: None,
    };

    let res = kernel.submit_task(fake_submission);
    assert!(
        res.is_err(),
        "Submission without active lease MUST be rejected"
    );
    let err_msg = res.err().unwrap().to_string();
    assert!(
        err_msg.contains("Invalid or expired") || err_msg.contains("not found or expired"),
        "Must fail with expired/invalid claim lease, got: {}",
        err_msg
    );
    println!(
        "\n[SUCCESS] Quarantined Membrane Rejected Unleased Task: {}",
        err_msg
    );
}

#[test]
fn test_alphabet_inc_strict_steward_mode_blocks_autonomous_firing_of_executive_roles() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);
    kernel.strict_steward_mode = true;

    // Seed 5 tokens into every place that feeds an L10 transition
    let mut l10_transitions = Vec::new();
    for (idx, t) in kernel.net.transitions.iter().enumerate() {
        if let TransitionTargetKind::Actor(ref a) = t.target {
            if a.level.as_deref() == Some("L10") || a.driver.contains("steward") {
                l10_transitions.push((TransitionId(idx as u32), t.source_place));
                if let PlaceKind::EntityQueue { ref mut count, .. } =
                    kernel.net.places[t.source_place.0 as usize].kind
                {
                    *count += 5;
                }
            }
        }
    }

    assert!(
        !l10_transitions.is_empty(),
        "Must have L10 steward transitions in Alphabet"
    );
    println!(
        "\nFound {} L10/Steward transitions in Alphabet",
        l10_transitions.len()
    );

    // Run 5 autonomous cycles
    for cycle in 1..=5 {
        let dispatched = kernel
            .run_autonomous_cycle(50)
            .expect("Autonomous cycle must run");
        println!(
            "Cycle {}: {} autonomous transitions dispatched",
            cycle, dispatched
        );
    }

    // VERIFY: NOT A SINGLE L10 TRANSITION WAS FIRED!
    // The tokens MUST still be stranded in the source places.
    for (tid, src_pid) in &l10_transitions {
        let t = &kernel.net.transitions[tid.0 as usize];
        let token_count = match kernel.net.places[src_pid.0 as usize].kind {
            PlaceKind::EntityQueue { count, .. } => count,
            _ => 0,
        };
        assert!(
            token_count >= 5,
            "L10 transition '{}' must NOT have fired autonomously! Tokens left: {}",
            t.name,
            token_count
        );
    }
    println!(
        "[SUCCESS] Formal Invariant Holds: 0 of {} L10 steward transitions fired autonomously!",
        l10_transitions.len()
    );
}

#[test]
fn test_alphabet_inc_decision_card_replay_attack_prevention() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);

    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    kernel.register_steward_key("FoundersExecutiveTrust", verifying_key);

    let exec_hiring_tid = kernel
        .net
        .transitions
        .iter()
        .position(|t| {
            if let TransitionTargetKind::Actor(ref a) = t.target {
                a.name == "FoundersExecutiveTrust"
            } else {
                false
            }
        })
        .expect("FoundersExecutiveTrust transition must exist");

    let tid = TransitionId(exec_hiring_tid as u32);
    let t = &kernel.net.transitions[exec_hiring_tid];
    let source_pid = t.source_place.0 as usize;

    // Seed 2 tokens into the source place
    match &mut kernel.net.places[source_pid].kind {
        PlaceKind::EntityQueue { count, .. } => *count = 2,
        _ => panic!("Expected EntityQueue"),
    }

    // Step 1: Execute legitimate signed decision card
    let card = HumanDecisionCard::with_nonce_and_ttl(
        "realloc-alpha-001",
        500_000,
        true,
        42,
        Some(kernel.clock_sec + 600.0),
    );
    let sig = signing_key.sign(&card.signing_payload()).to_bytes();

    let receipt = kernel
        .try_lock_and_dispatch_signed(tid, Some(&card), Some(&sig))
        .expect("First dispatch must succeed");
    kernel
        .commit_transition_completion(&receipt, true, 1.0)
        .expect("Commit must succeed");
    println!("\n[SUCCESS] First legitimate decision card executed.");

    // Step 2: Adversary attempts to REPLAY the exact same card and signature
    let res_replay = kernel.try_lock_and_dispatch_signed(tid, Some(&card), Some(&sig));
    assert!(
        res_replay.is_err(),
        "Replayed decision card MUST be rejected"
    );
    let err_msg = res_replay.err().unwrap().to_string();
    assert!(
        err_msg.contains("REPLAY_ATTACK_DETECTED"),
        "Must fail with REPLAY_ATTACK_DETECTED, got: {}",
        err_msg
    );
    println!("[SUCCESS] Replay Attack Blocked: {}", err_msg);

    // Step 3: Expired card rejection test
    let expired_card = HumanDecisionCard::with_nonce_and_ttl(
        "realloc-alpha-002",
        500_000,
        true,
        43,
        Some(kernel.clock_sec - 10.0), // Expired 10 seconds ago
    );
    let expired_sig = signing_key.sign(&expired_card.signing_payload()).to_bytes();
    let res_expired =
        kernel.try_lock_and_dispatch_signed(tid, Some(&expired_card), Some(&expired_sig));
    assert!(
        res_expired.is_err(),
        "Expired decision card MUST be rejected"
    );
    let err_expired = res_expired.err().unwrap().to_string();
    assert!(
        err_expired.contains("DECISION_CARD_EXPIRED"),
        "Must fail with DECISION_CARD_EXPIRED, got: {}",
        err_expired
    );
    println!("[SUCCESS] Expired Card Blocked: {}", err_expired);
}

#[test]
fn test_alphabet_inc_task_claim_ttl_reaper_eviction() {
    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net, None);

    // Find an autonomous task available for claim (e.g. SearchAdAuction or ContentIdMatcher)
    let pending = kernel.list_pending_tasks();
    let task = pending
        .iter()
        .find(|t| t.actor_name.is_some() && !t.requires_signature)
        .expect("Must have an autonomous pending task");

    let actor_name = task.actor_name.as_ref().unwrap();
    let trans = &kernel.net.transitions[task.transition_id as usize];
    let src_pid = trans.source_place.0 as usize;

    let initial_tokens = match kernel.net.places[src_pid].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { balance, .. } => balance as u64,
    };
    assert!(initial_tokens > 0, "Source place must have tokens");

    // Step 1: Agent claims task with a short 5.0 second TTL lease
    let _claim = kernel
        .claim_task_with_ttl(actor_name, 5.0)
        .expect("Task claim must succeed");
    assert_eq!(kernel.active_claims.len(), 1, "Must have 1 active claim");

    // Token was deducted from source queue
    let tokens_after_claim = match kernel.net.places[src_pid].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { balance, .. } => balance as u64,
    };
    assert_eq!(
        tokens_after_claim,
        initial_tokens - 1,
        "Token must be deducted upon lease"
    );

    // Step 2: Time passes without agent submitting (Agent crashed / starved)
    // Advance clock by 10 seconds via apply_operational_burn
    kernel
        .apply_operational_burn(10.0)
        .expect("Operational burn must succeed");

    // Step 3: Verify the reaper automatically evicted the zombie claim and restored the token!
    assert_eq!(
        kernel.active_claims.len(),
        0,
        "Expired claim must be reaped from active_claims"
    );

    let tokens_after_reap = match kernel.net.places[src_pid].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { balance, .. } => balance as u64,
    };
    assert_eq!(
        tokens_after_reap, initial_tokens,
        "Source token must be automatically restored after lease expiration!"
    );
    println!("\n[SUCCESS] Zombie Task Lease Evicted and Token Restored by Kernel Reaper!");
}
