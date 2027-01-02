use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;

use edl_ast::EnterpriseAst;
use edl_assurance::HumanDecisionCard;
use edl_ir::{PlaceKind, TransitionId};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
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

// =========================================================================
// PoC 1: Complete Mediation Bypass via Spend Limit Evasion (FLAW-13)
// =========================================================================
#[test]
fn test_poc_steward_spend_limit_evasion() {
    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net, None);

    // Register a steward key for SundarPichaiCEO
    let mut csprng = OsRng;
    let ceo_sk = SigningKey::generate(&mut csprng);
    kernel.register_steward_key("SundarPichaiCEO", ceo_sk.verifying_key());

    // Find the transition for SundarPichaiCEO: spend is $50,000,000
    let (tid, trans) = kernel
        .net
        .transitions
        .iter()
        .enumerate()
        .find(|(_, t)| match &t.target {
            edl_ir::TransitionTargetKind::Actor(a) => a.name == "SundarPichaiCEO",
            _ => false,
        })
        .expect("SundarPichaiCEO transition must exist");

    // Put 1 token into the source place (#CapitalReallocation<CFO_REVIEWED>)
    match &mut kernel.net.places[trans.source_place.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => *count = 1,
        _ => panic!("Expected EntityQueue"),
    }

    // Steward signs a decision card authorizing ONLY $100
    let card = HumanDecisionCard::with_nonce_and_ttl(
        "CEO_APPROVAL_CARD_100_DOLLARS",
        100, // Proposed/authorized spend is only $100!
        true,
        1,
        Some(1000.0),
    );
    let sig = ceo_sk.sign(&card.signing_payload());

    // Attempt to dispatch a transition requiring $50,000,000 spend using the $100 card
    let dispatch_res = kernel.try_lock_and_dispatch_signed(
        TransitionId(tid as u32),
        Some(&card),
        Some(&sig.to_bytes()),
    );

    println!(
        "[PoC 1 SPEND LIMIT EVASION] Dispatch result: {:?}",
        dispatch_res.as_ref().map(|r| &r.spends)
    );

    // REMEDIATION VERIFICATION:
    // Dispatch is rejected with STEWARD_SPEND_LIMIT_EXCEEDED!
    assert!(
        dispatch_res.is_err(),
        "Steward authorized $100 but kernel dispatched and locked $50,000,000!"
    );
    let err_msg = dispatch_res.unwrap_err().to_string();
    assert!(
        err_msg.contains("STEWARD_SPEND_LIMIT_EXCEEDED"),
        "Expected STEWARD_SPEND_LIMIT_EXCEEDED, got: {}",
        err_msg
    );
}

// =========================================================================
// PoC 2: Negative Spend / Floor Inversion Bypass (FLAW-14)
// =========================================================================
#[test]
fn test_poc_negative_spend_floor_inversion() {
    let guard = WasmConstitutionEngine::compile_universal_guard().expect("Guard compile");

    // Adversary supplies negative spend of -$10,000
    let balance: i128 = 50_000;
    let negative_spend: i128 = -10_000;
    let floor: i128 = 10_000;

    let res = guard.verify_floor_and_separation_i128(balance, negative_spend, floor, 1, 2);
    println!(
        "[PoC 2 NEGATIVE SPEND] Guard decision on negative spend (-$10k): {:?}",
        res
    );

    // REMEDIATION VERIFICATION:
    // Negative spend is rejected as an illegal capital creation operation!
    assert!(
        res.is_err(),
        "Negative spend must be rejected by Wasm constitution guard!"
    );
}

// =========================================================================
// PoC 3: WAL Recovery Desynchronization on Reaped Expired Lease (FLAW-15)
// =========================================================================
#[test]
fn test_poc_wal_recovery_reaped_lease_desynchronization() {
    let temp_dir = std::env::temp_dir().join(format!("edl_poc_flaw15_{}", rand::random::<u64>()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let wal_path = temp_dir.join("wal.log");

    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net.clone(), None);
    kernel.wal.disk_path = Some(wal_path.clone());

    // Find an actor task with spends
    let tasks = kernel.list_pending_tasks();
    let task = tasks
        .iter()
        .find(|t| !t.requires_signature && !t.spends.is_empty() && t.actor_name.is_some())
        .expect("Pending task with spends");
    let actor_name = task.actor_name.as_ref().unwrap().clone();

    // Claim the task (locks spend and input token)
    let claim = kernel
        .claim_task_with_ttl(&actor_name, 10.0)
        .expect("Claim task");

    // Advance clock past TTL so claim expires
    kernel.clock_sec = 20.0;
    let reaped = kernel.reap_expired_claims();
    assert_eq!(reaped, vec![claim.task_id]);

    let live_capital = kernel.total_system_capital();
    drop(kernel);

    // Reboot from disk WAL
    let rebooted = LiveCloudKernel::new(net, None);
    let recovered = rebooted
        .recover_from_disk(None, Some(&wal_path))
        .expect("Recover from disk");
    let recovered_capital = recovered.total_system_capital();

    println!(
        "[PoC 3 REAPED LEASE WAL DESYNC] Live capital: ${}, Recovered capital: ${}",
        live_capital, recovered_capital
    );

    let _ = std::fs::remove_dir_all(&temp_dir);

    // VULNERABILITY ASSERTION:
    // If vulnerable, live_capital != recovered_capital (recovered capital has lost funds!)
    assert_eq!(
        live_capital, recovered_capital,
        "VULNERABILITY DETECTED: Reaped expired claim caused live state vs recovered state capital desynchronization!"
    );
}

// =========================================================================
// PoC 4: Crash Undo Multi-Task Overwrite on Same Transition (FLAW-16)
// =========================================================================
#[test]
fn test_poc_crash_undo_multi_task_overwrite() {
    let temp_dir = std::env::temp_dir().join(format!("edl_poc_flaw16_{}", rand::random::<u64>()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let wal_path = temp_dir.join("wal.log");

    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net.clone(), None);
    kernel.wal.disk_path = Some(wal_path.clone());

    let initial_capital = kernel.total_system_capital();

    // Find an actor task with spends and headcount > 1
    let tasks = kernel.list_pending_tasks();
    let task = tasks
        .iter()
        .find(|t| !t.requires_signature && !t.spends.is_empty() && t.actor_name.is_some())
        .expect("Pending task with spends");
    let _actor_name = task.actor_name.as_ref().unwrap().clone();
    let tid = TransitionId(task.transition_id);

    // Add 5 tokens to source place and expand headcount so we can dispatch multiple times concurrently
    let src_pid = kernel.net.transitions[tid.0 as usize].source_place;
    match &mut kernel.net.places[src_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => *count += 5,
        _ => panic!("Expected EntityQueue"),
    }
    if let edl_ir::TransitionTargetKind::Actor(ref mut a) =
        kernel.net.transitions[tid.0 as usize].target
    {
        a.headcount = 10;
    }

    // Dispatch 2 tasks concurrently for the same transition
    let receipt1 = kernel.try_lock_and_dispatch(tid).expect("Dispatch 1");
    let receipt2 = kernel.try_lock_and_dispatch(tid).expect("Dispatch 2");

    // Settle task 1
    kernel
        .commit_transition_completion(&receipt1, true, 1.0)
        .expect("Commit 1");

    // Task 2 is STILL IN-FLIGHT!
    // Hard crash occurs now!
    let spend1: i128 = receipt1.spends.iter().map(|(_, a)| *a).sum();
    let spend2: i128 = receipt2.spends.iter().map(|(_, a)| *a).sum();
    assert!(spend1 > 0 && spend2 > 0);

    drop(receipt2);
    drop(kernel);

    // Reboot from disk WAL
    let rebooted = LiveCloudKernel::new(net, None);
    let recovered = rebooted
        .recover_from_disk(None, Some(&wal_path))
        .expect("Recover from disk");
    let recovered_capital = recovered.total_system_capital();

    println!(
        "[PoC 4 MULTI-TASK UNDO OVERWRITE] Initial: ${}, Recovered: ${}, Task1 Spend: ${}",
        initial_capital, recovered_capital, spend1
    );

    let _ = std::fs::remove_dir_all(&temp_dir);

    // REMEDIATION VERIFICATION:
    // Task 1 was committed and settled (spend deducted).
    // Task 2 was in-flight and uncommitted: its spends and tokens were 100% refunded in the Undo phase!
    assert_eq!(
        recovered_capital, initial_capital - spend1,
        "Concurrent in-flight task on same transition was refunded during crash Undo without overwriting!"
    );
}

// =========================================================================
// PoC 5: Hot-Swap Topology With Active Claims (FLAW-17)
// =========================================================================
#[test]
fn test_poc_hot_swap_topology_active_claims_safety() {
    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net.clone(), None);

    let tasks = kernel.list_pending_tasks();
    let task = tasks
        .iter()
        .find(|t| !t.requires_signature && t.actor_name.is_some())
        .unwrap();
    let actor_name = task.actor_name.as_ref().unwrap().clone();

    // Claim a task: claim is active
    let _claim = kernel.claim_task(&actor_name).expect("Claim task");
    assert!(!kernel.active_claims.is_empty());

    // Attempt to hot swap while tasks are active in-flight
    let res = kernel.hot_swap_topology(net);
    println!(
        "[PoC 5 HOT SWAP ACTIVE CLAIMS] Hot-swap result with active claims: {:?}",
        res
    );

    // VULNERABILITY ASSERTION:
    // If vulnerable, hot-swap succeeds, corrupting in-flight arena indices!
    // When remediated, hot-swap MUST be rejected while active claims exist!
    assert!(
        res.is_err(),
        "VULNERABILITY DETECTED: Hot swap succeeded while active claims were in flight!"
    );
}
