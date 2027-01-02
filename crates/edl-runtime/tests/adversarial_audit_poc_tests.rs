use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use edl_ast::EnterpriseAst;
use edl_assurance::{HumanDecisionCard, MultiSigHumanStewardDriver};
use edl_ir::{PlaceKind, TransitionId};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edl_wasm_guard::{WasmConstitutionEngine, WasmDecision};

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
// Remediation 1: Zeno's Burn Paradox Fixed via Fractional Residue Accumulator
// =========================================================================
#[test]
fn test_remediation_zeno_burn_paradox() {
    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net, None);

    // AlphabetTreasury has burn_rate_daily = 25_000_000 ($25M/day)
    let treasury_pid = kernel
        .net
        .find_place_by_name("$AlphabetTreasury")
        .expect("Treasury ledger must exist");

    let initial_balance = match kernel.net.places[treasury_pid.0 as usize].kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("Expected LinearLedger"),
    };

    // Advance time by 10,000 steps of 0.001 seconds (1ms each) = 10.0s total
    // Expected burn over 10s: 25,000,000 * 10 / 86400 = 2893.5185 -> floor = 2,893
    for _ in 0..10_000 {
        let _ = kernel.apply_operational_burn(0.001);
    }

    let ending_balance = match kernel.net.places[treasury_pid.0 as usize].kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("Expected LinearLedger"),
    };

    let actual_burned = initial_balance - ending_balance;
    println!(
        "\n[REMEDIATION 1 ZENO BURN] Actual burned across 10,000 1ms ticks: ${}",
        actual_burned
    );
    // REMEDIATION VERIFICATION: Exactly $2,893 is burned! Zero evasion!
    assert_eq!(
        actual_burned, 2893,
        "Zeno's paradox eliminated: 1ms ticks burned exact expected dollars!"
    );
}

// =========================================================================
// Remediation 2: Wasm VM i128 Solvency Arithmetic Protected from Overflow
// =========================================================================
#[test]
fn test_remediation_wasm_i128_truncation_false_solvency_trap() {
    let guard = WasmConstitutionEngine::compile_universal_guard().expect("Compile guard");

    // Enterprise treasury holds 10 quintillion dollars ($10 * 10^18)
    let massive_balance: i128 = 10_000_000_000_000_000_000;
    let spend: i128 = 1_000_000;
    let floor: i128 = 100_000_000;

    // Use the 128-bit verified method
    let decision = guard.verify_floor_and_separation_i128(massive_balance, spend, floor, 1, 2);
    println!(
        "\n[REMEDIATION 2 WASM i128] Decision for $10 quintillion balance: {:?}",
        decision
    );
    assert_eq!(
        decision.unwrap(),
        WasmDecision::Permit,
        "Ultra-wealthy enterprise must be permitted without false solvency traps!"
    );

    // Verify solvency breach still catches true insolvency at i128 scale
    let insolvent_decision = guard.verify_floor_and_separation_i128(
        massive_balance,
        massive_balance, // Spending everything
        floor,           // Leaving 0 < floor
        1,
        2,
    );
    assert_eq!(
        insolvent_decision.unwrap(),
        WasmDecision::SolvencyFloorBreached,
        "Solvency floor breach correctly caught at i128 scale"
    );

    // Verify separation of powers still catches collusion
    let collusion_decision = guard.verify_floor_and_separation_i128(
        massive_balance,
        spend,
        floor,
        5,
        5, // builder == auditor
    );
    assert_eq!(
        collusion_decision.unwrap(),
        WasmDecision::AdversarialSeparationViolation,
        "Collusion trap correctly triggered at i128 scale"
    );
}

// =========================================================================
// Remediation 3: In-Flight Tokens & Spends Automatically Refunded on Crash
// =========================================================================
#[test]
fn test_remediation_wal_uncommitted_token_refund_on_crash() {
    let temp_dir = std::env::temp_dir().join(format!("edl_rem3_{}", rand::random::<u64>()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let wal_path = temp_dir.join("wal.log");

    let (_ast, net) = load_alphabet_inc();
    let initial_capital = {
        let k = LiveCloudKernel::new(net.clone(), None);
        k.total_system_capital()
    };

    let mut kernel = LiveCloudKernel::new(net.clone(), None);
    kernel.wal.disk_path = Some(wal_path.clone());

    let tasks = kernel.list_pending_tasks();
    let task = tasks
        .iter()
        .find(|t| !t.requires_signature && t.actor_name.is_some())
        .unwrap();
    let actor_name = task.actor_name.as_ref().unwrap().clone();

    // Claim a task: tokens deducted, spends deducted, TokenLocked written to disk
    let claim = kernel.claim_task(&actor_name).expect("Claim task");
    assert!(kernel.active_claims.contains_key(&claim.task_id));

    // SIMULATE SUDDEN POWER OUTAGE / HARD CRASH WHILE TASK IS IN-FLIGHT
    drop(kernel);

    // REBOOT NEW KERNEL FROM DISK WAL
    let rebooted_kernel = LiveCloudKernel::new(net, None);
    let recovered_kernel = rebooted_kernel
        .recover_from_disk(None, Some(&wal_path))
        .expect("Recover");

    let recovered_capital = recovered_kernel.total_system_capital();
    println!(
        "\n[REMEDIATION 3 WAL CRASH REFUND] Initial: ${}, Recovered: ${}",
        initial_capital, recovered_capital
    );

    // REMEDIATION VERIFICATION:
    // Unsettled in-flight tokens and spends were rolled back by the Undo recovery phase!
    assert_eq!(
        initial_capital, recovered_capital,
        "Total capital must be 100% conserved: in-flight interrupted spends refunded!"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

// =========================================================================
// Remediation 4: Multi-Sig Duplicate Key Sybil Attack Prevented
// =========================================================================
#[test]
#[should_panic(expected = "MultiSig keys must be unique: duplicate public keys detected!")]
fn test_remediation_multisig_duplicate_key_sybil_prevention() {
    let mut csprng = OsRng;
    let signing_key_alice = SigningKey::generate(&mut csprng);
    let verifying_key_alice = signing_key_alice.verifying_key();

    // Adversary attempts to create a multi-sig with duplicated keys: MUST PANIC
    let _multisig = MultiSigHumanStewardDriver::new(
        vec![
            verifying_key_alice,
            verifying_key_alice,
            verifying_key_alice,
        ],
        2,
    );
}

#[test]
fn test_remediation_multisig_distinct_keys_deduplicate_signatures() {
    let mut csprng = OsRng;
    let signing_key_alice = SigningKey::generate(&mut csprng);
    let verifying_key_alice = signing_key_alice.verifying_key();

    let signing_key_bob = SigningKey::generate(&mut csprng);
    let verifying_key_bob = signing_key_bob.verifying_key();

    let signing_key_carol = SigningKey::generate(&mut csprng);
    let verifying_key_carol = signing_key_carol.verifying_key();

    let multisig = MultiSigHumanStewardDriver::new(
        vec![verifying_key_alice, verifying_key_bob, verifying_key_carol],
        2,
    );

    let card = HumanDecisionCard::new("CARD_DISTINCT_KEYS", 500_000, true);
    let alice_sig = signing_key_alice.sign(&card.signing_payload());

    // Alice submits her signature twice targeting different indices (0 and 0)
    let signatures = vec![(0, alice_sig.to_bytes()), (0, alice_sig.to_bytes())];

    let verify_res = multisig.verify_decision(&card, &signatures);
    println!(
        "\n[REMEDIATION 4 MULTISIG DEDUPE] Duplicate sig rejection: {:?}",
        verify_res
    );
    assert!(
        verify_res.is_err(),
        "Duplicate signature for same key must NOT satisfy 2-of-3 quorum"
    );
}

// =========================================================================
// Remediation 5: Monotonic Parallel Clock Prevents Premature Lease Eviction
// =========================================================================
#[test]
fn test_remediation_concurrent_clock_parallel_monotonicity() {
    let (_ast, net) = load_alphabet_inc();
    let mut kernel = LiveCloudKernel::new(net, None);

    // Agent 1 claims a 15.0s lease at clock = 0.0
    let tasks = kernel.list_pending_tasks();
    let task_long = tasks
        .iter()
        .find(|t| !t.requires_signature && t.actor_name.is_some())
        .unwrap();
    let actor_name = task_long.actor_name.as_ref().unwrap().clone();

    let claim_long = kernel
        .claim_task_with_ttl(&actor_name, 15.0)
        .expect("Claim long task");
    let long_task_id = claim_long.task_id;
    assert_eq!(kernel.clock_sec, 0.0);

    // Simulate 20 parallel agent completions, each leased at clock = 0.0 with 1.0s latency
    for _ in 0..20 {
        let fake_receipt = edl_runtime::DispatchReceipt {
            transition_id: TransitionId(1),
            spends: Vec::new(),
            settles: Vec::new(),
            ok_place: None,
            err_place: None,
            actor_name: None,
            decision_card_id: None,
            leased_at_sec: Some(0.0), // Leased in parallel at time 0.0
        };
        let _ = kernel.commit_transition_completion(&fake_receipt, true, 1.0);
    }

    println!(
        "\n[REMEDIATION 5 PARALLEL CLOCK] Clock after 20 parallel 1.0s completions: {:.2}s",
        kernel.clock_sec
    );
    // REMEDIATION VERIFICATION: Clock is 1.0s, NOT 20.0s!
    assert_eq!(
        kernel.clock_sec, 1.0,
        "Clock correctly represents max parallel completion timestamp!"
    );

    // Reaper runs: Agent 1's 15s lease has 14s remaining and must NOT be evicted!
    let expired = kernel.reap_expired_claims();
    println!("  -> Reaped expired claims: {:?}", expired);
    assert!(
        !expired.contains(&long_task_id),
        "Active lease must be preserved! Clock was not artificially accelerated."
    );
}

// =========================================================================
// Remediation 6: Clean Truncated Trailing Line Recovery at EOF
// =========================================================================
#[test]
fn test_remediation_wal_trailing_truncated_line_recovery() {
    let temp_dir = std::env::temp_dir().join(format!("edl_rem6_{}", rand::random::<u64>()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let wal_path = temp_dir.join("wal.log");

    // Write a valid record followed by a partially-written truncated line
    {
        let mut file = File::create(&wal_path).unwrap();
        writeln!(
            file,
            r#"{{"OperationalBurnApplied":{{"seq":1,"dt_sec":3600.0,"timestamp_sec":3600}}}}"#
        )
        .unwrap();
        write!(
            file,
            r#"{{"OperationalBurnApplied":{{"seq":2,"dt_sec":3600"#
        )
        .unwrap();
    }

    let (_ast, net) = load_alphabet_inc();
    let rebooted_kernel = LiveCloudKernel::new(net, None);
    let recovery_res = rebooted_kernel.recover_from_disk(None, Some(&wal_path));

    println!(
        "\n[REMEDIATION 6 WAL EOF TOLERANCE] Recovery result: {}",
        recovery_res.is_ok()
    );
    // REMEDIATION VERIFICATION: Successfully recovered up to the last complete record!
    assert!(
        recovery_res.is_ok(),
        "WAL crash recovery must cleanly handle truncated trailing line at EOF!"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
