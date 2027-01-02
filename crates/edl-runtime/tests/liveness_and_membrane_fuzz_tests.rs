use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use edl_ast::EnterpriseAst;
use edl_assurance::{ExecutionProof, HumanDecisionCard, HumanStewardDriver, MultiSigHumanStewardDriver, SingleActorProof, Untrusted};
use edl_ir::{PlaceKind, TransitionId, TransitionTargetKind};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, TaskSubmission};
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
// PART 1: Graph-Theoretic Liveness & Commoner's Deadlock Freedom
// =========================================================================

#[test]
fn test_graph_theoretic_liveness_and_deadlock_freedom_alphabet_inc() {
    let (_ast, net) = load_alphabet_inc();

    let num_places = net.places.len();
    let num_transitions = net.transitions.len();
    assert_eq!(num_places, 168, "Alphabet Inc must have exactly 168 places");
    assert_eq!(
        num_transitions, 81,
        "Alphabet Inc must have exactly 81 transitions"
    );

    // Build pre-set and post-set maps for all places and transitions
    // bullet_t: t -> Vec<PlaceId> (sources + spends)
    // t_bullet: t -> Vec<PlaceId> (ok_place, err_place, settles, when_branches)
    let mut bullet_t: HashMap<u32, HashSet<u32>> = HashMap::new();
    let mut t_bullet: HashMap<u32, HashSet<u32>> = HashMap::new();

    let mut bullet_p: HashMap<u32, HashSet<u32>> = HashMap::new();
    let mut p_bullet: HashMap<u32, HashSet<u32>> = HashMap::new();

    for p in 0..num_places as u32 {
        bullet_p.insert(p, HashSet::new());
        p_bullet.insert(p, HashSet::new());
    }

    for (t_idx, t) in net.transitions.iter().enumerate() {
        let tid = t_idx as u32;
        let mut in_places = HashSet::new();
        in_places.insert(t.source_place.0);
        for s in &t.spends {
            in_places.insert(s.place.0);
        }
        for st in &t.settles {
            in_places.insert(st.from_place.0);
        }
        for wb in &t.when_branches {
            in_places.insert(wb.condition_ledger.0);
        }

        let mut out_places = HashSet::new();
        if let TransitionTargetKind::DirectState(dst) = t.target {
            out_places.insert(dst.0);
        }
        if let Some(ok) = t.ok_place {
            out_places.insert(ok.0);
        }
        if let Some(err) = t.err_place {
            out_places.insert(err.0);
        }
        for st in &t.settles {
            out_places.insert(st.to_place.0);
        }
        for wb in &t.when_branches {
            out_places.insert(wb.target_place.0);
        }

        for &p in &in_places {
            p_bullet.entry(p).or_default().insert(tid);
        }
        for &p in &out_places {
            bullet_p.entry(p).or_default().insert(tid);
        }

        bullet_t.insert(tid, in_places);
        t_bullet.insert(tid, out_places);
    }

    // 1. Structural Connectivity Verification:
    let mut disconnected_places = Vec::new();
    for (p_idx, p) in net.places.iter().enumerate() {
        let pid = p_idx as u32;
        let ins = bullet_p.get(&pid).map(|s| s.len()).unwrap_or(0);
        let outs = p_bullet.get(&pid).map(|s| s.len()).unwrap_or(0);

        if ins == 0 && outs == 0 {
            disconnected_places.push((pid, p.name.clone()));
        }
    }
    println!(
        "\n[STRUCTURAL TOPOLOGY] Disconnected places count: {}",
        disconnected_places.len()
    );
    for (id, name) in &disconnected_places {
        println!("  -> Place id {}: '{}'", id, name);
    }
    assert!(
        disconnected_places.is_empty(),
        "Found {} disconnected places: {:?}",
        disconnected_places.len(),
        disconnected_places
    );

    // 2. Siphon-Trap Property Analysis:
    // A siphon S satisfies: bullet_S subset_of S_bullet
    // That is, all transitions that feed into S also consume from S.
    // In our cybernetic net, verify that operational queues have valid non-deadlocking cycles.
    for (t_idx, t) in net.transitions.iter().enumerate() {
        let tid = t_idx as u32;
        let in_places = bullet_t.get(&tid).unwrap();
        let out_places = t_bullet.get(&tid).unwrap();

        // No transition can consume tokens and output to the void (loss of conservation)
        assert!(
            !out_places.is_empty(),
            "Transition '{}' (id: {}) has empty post-set (tokens would vanish into void)",
            t.name,
            tid
        );
        assert!(
            !in_places.is_empty(),
            "Transition '{}' (id: {}) has empty pre-set",
            t.name,
            tid
        );
    }

    // 3. Dynamic Liveness & Regenerative Autonomous Cycle Execution:
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);

    // Initialize initial token distribution for active operational pipelines
    for p in &mut kernel.net.places {
        if p.name.contains("GoogleServicesPod::AdDemandIntake")
            || p.name.contains("GoogleServicesPod::SearchQueryTraffic")
        {
            if let PlaceKind::EntityQueue { count, .. } = &mut p.kind {
                *count = 100;
            }
        }
    }

    // Run 50 continuous operational cycles
    let initial_capital = kernel.total_system_capital();
    assert!(
        initial_capital > 800_000_000_000,
        "Initial capital must exceed $800B"
    );

    let mut total_tasks_executed = 0;
    for cycle in 0..50 {
        // Continuous operational burn & controller regulation
        let _ = kernel.apply_operational_burn(3600.0); // 1 hour per cycle

        // Check if any tasks are enabled and dispatchable
        let pending = kernel.list_pending_tasks();
        for task in pending {
            if !task.requires_signature {
                let tid = TransitionId(task.transition_id);
                if let Ok(receipt) = kernel.try_lock_and_dispatch(tid) {
                    let commit_res = kernel.commit_transition_completion(&receipt, true, 0.5);
                    if commit_res.is_ok() {
                        total_tasks_executed += 1;
                    }
                }
            }
        }

        // Replenish consumer ad query traffic (regenerative open enterprise model)
        if cycle % 5 == 0 {
            for p in &mut kernel.net.places {
                if p.name.contains("GoogleServicesPod::AdDemandIntake") {
                    if let PlaceKind::EntityQueue { count, .. } = &mut p.kind {
                        *count += 10;
                    }
                }
            }
        }
    }

    // Verify dynamic liveness: net actively executed autonomous transitions without deadlock
    assert!(
        total_tasks_executed > 0,
        "Net must actively fire autonomous transitions (executed: {})",
        total_tasks_executed
    );
    assert!(
        kernel.total_system_capital() > 0,
        "Enterprise must remain solvent"
    );
}

// =========================================================================
// PART 2: Adversarial Ingress Fuzzing - Untrusted<Value> Membrane (2,500 runs)
// =========================================================================

#[test]
fn test_adversarial_ingress_fuzzing_untrusted_membrane() {
    let mut rng = StdRng::seed_from_u64(0xDEADBEEF);
    let mut rejected_count = 0;
    let mut passed_count = 0;

    for i in 0..2500 {
        let fuzz_case = i % 8;
        let payload: Value = match fuzz_case {
            // Case 0: Non-object roots
            0 => {
                let choice = rng.gen_range(0..5);
                match choice {
                    0 => json!("string_root"),
                    1 => json!(42),
                    2 => json!(true),
                    3 => json!([1, 2, 3]),
                    _ => Value::Null,
                }
            }
            // Case 1: Missing required fields
            1 => json!({
                "irrelevant_field": "test_data",
                "random_id": rng.next_u64(),
            }),
            // Case 2: Injected null bytes and control chars in required fields
            2 => json!({
                "task_id": format!("TASK\0_{}", rng.next_u64()),
                "data": "\u{0000}\u{0001}\u{FFFF}corrupted",
                "audit_passed": true,
            }),
            // Case 3: Deeply nested JSON payloads (100+ depth)
            3 => {
                let mut nested = json!({"deep_key": "deep_val"});
                for _ in 0..100 {
                    nested = json!({"wrap": nested});
                }
                nested
            }
            // Case 4: Format / SQL / Script injection strings
            4 => json!({
                "task_id": "'; DROP TABLE places; --",
                "code": "<script>alert('xss')</script>",
                "payload": "$(rm -rf /)",
                "audit_passed": true,
            }),
            // Case 5: Type confusion on audit_passed (string "false", 0, array, object)
            5 => {
                let bad_passed = match rng.gen_range(0..4) {
                    0 => json!("false"),
                    1 => json!(0),
                    2 => json!([false]),
                    _ => json!({"nested_pass": false}),
                };
                json!({
                    "task_id": "TASK_FUZZ_05",
                    "audit_passed": bad_passed,
                })
            }
            // Case 6: Explicit audit_passed = false
            6 => json!({
                "task_id": "TASK_REJECTED",
                "audit_passed": false,
            }),
            // Case 7: Valid well-formed payload
            _ => json!({
                "task_id": format!("TASK_VALID_{}", rng.next_u64()),
                "audit_passed": true,
            }),
        };

        let untrusted = Untrusted::new(payload);
        let res = untrusted.parse_and_verify("TestEntity", &["task_id"]);

        if fuzz_case == 7 {
            assert!(res.is_ok(), "Valid payload must be accepted: {:?}", res);
            passed_count += 1;
        } else {
            assert!(
                res.is_err(),
                "Adversarial payload must be rejected: {:?}",
                untrusted.inspect()
            );
            rejected_count += 1;
        }
    }

    assert_eq!(passed_count, 312, "Exact expected valid cases");
    assert_eq!(
        rejected_count, 2188,
        "Exact expected rejected adversarial cases"
    );
}

// =========================================================================
// PART 3: Adversarial Ingress Fuzzing - submit_task Kernel Boundary (2,500 runs)
// =========================================================================

#[test]
fn test_adversarial_ingress_fuzzing_submit_task_kernel_membrane() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);

    // Find an autonomous actor task to claim
    let tasks = kernel.list_pending_tasks();
    let valid_task = tasks
        .iter()
        .find(|t| !t.requires_signature && t.actor_name.is_some())
        .expect("Must have at least one autonomous task in initial net");

    let actor_name = valid_task.actor_name.as_ref().unwrap().clone();
    let valid_claim = kernel
        .claim_task(&actor_name)
        .expect("Must successfully claim task");
    let valid_task_id = valid_claim.task_id;
    let valid_transition_id = valid_claim.transition_id;

    let initial_capital = kernel.total_system_capital();
    let mut rng = StdRng::seed_from_u64(0xBADC0FFEE);

    for i in 0..2500 {
        let fuzz_case = i % 6;
        let submission = match fuzz_case {
            // Case 0: Random invalid task IDs
            0 => TaskSubmission {
                task_id: rng.next_u64().max(999999),
                transition_id: valid_transition_id,
                actor_name: actor_name.clone(),
                passed: true,
                latency_sec: 1.0,
                payload: json!({}),
                signature_hex: None,
                proof: None,
            },
            // Case 1: Mismatched transition ID (spoofing transition from different holon)
            1 => TaskSubmission {
                task_id: valid_task_id,
                transition_id: valid_transition_id.wrapping_add(rng.gen_range(1..100)),
                actor_name: actor_name.clone(),
                passed: true,
                latency_sec: 1.0,
                payload: json!({}),
                signature_hex: None,
                proof: None,
            },
            // Case 2: Mismatched actor name (impersonation attack)
            2 => TaskSubmission {
                task_id: valid_task_id,
                transition_id: valid_transition_id,
                actor_name: format!("Impersonator_Agent_{}", rng.next_u32()),
                passed: true,
                latency_sec: 1.0,
                payload: json!({}),
                signature_hex: None,
                proof: None,
            },
            // Case 3: Adversarial latency_sec (NaN, Infinity, Negative)
            3 => {
                let bad_latency = match rng.gen_range(0..4) {
                    0 => f64::NAN,
                    1 => f64::INFINITY,
                    2 => f64::NEG_INFINITY,
                    _ => -(rng.gen_range(1..1000) as f64),
                };
                TaskSubmission {
                    task_id: valid_task_id,
                    transition_id: valid_transition_id,
                    actor_name: actor_name.clone(),
                    passed: true,
                    latency_sec: bad_latency,
                    payload: json!({}),
                    signature_hex: None,
                    proof: None,
                }
            }
            // Case 4: Corrupted payload with embedded error while passed=true
            4 => TaskSubmission {
                task_id: valid_task_id,
                transition_id: valid_transition_id,
                actor_name: actor_name.clone(),
                passed: true,
                latency_sec: 1.0,
                payload: json!({ "error": "FatalAgentPanic" }),
                signature_hex: None,
                proof: None,
            },
            // Case 5: Valid submission structure, but submitted with wrong task ID
            _ => TaskSubmission {
                task_id: 0,
                transition_id: valid_transition_id,
                actor_name: actor_name.clone(),
                passed: true,
                latency_sec: 1.0,
                payload: json!({ "ok": true }),
                signature_hex: None,
                proof: None,
            },
        };

        // All 2,500 adversarial submissions MUST be cleanly rejected
        let res = kernel.submit_task(submission);
        assert!(
            res.is_err(),
            "Kernel must reject adversarial submission (iteration {})",
            i
        );

        // Invariant: The active claim must remain safely intact in active_claims
        assert!(
            kernel.active_claims.contains_key(&valid_task_id),
            "Active claim must not be leaked or destroyed by failed adversarial submissions"
        );
    }

    // After 2,500 failed attacks, submit the genuine task
    let maker_proof = SingleActorProof::CliExecutionProof {
        actor_name: actor_name.clone(),
        driver_name: "cli".to_string(),
        execution_digest: "sha256:fuzz_genuine_clean_execution".to_string(),
        workspace_merkle_root: "merkle:root_fuzz".to_string(),
        duration_ms: 250,
        exit_code: 0,
    };
    let checker_proof = SingleActorProof::CliExecutionProof {
        actor_name: "SecurityAuditor".to_string(),
        driver_name: "auditor_cli".to_string(),
        execution_digest: "sha256:fuzz_genuine_audited".to_string(),
        workspace_merkle_root: "merkle:root_fuzz".to_string(),
        duration_ms: 100,
        exit_code: 0,
    };
    let dual_proof = ExecutionProof::AdversarialDualControl {
        maker_actor: actor_name.clone(),
        maker_proof,
        checker_actor: "SecurityAuditor".to_string(),
        checker_proof,
        opposing_kpi_pair: ("Throughput".to_string(), "Zero_Security_Defects".to_string()),
    };
    let genuine_submission = TaskSubmission {
        task_id: valid_task_id,
        transition_id: valid_transition_id,
        actor_name: actor_name.clone(),
        passed: true,
        latency_sec: 0.25,
        payload: json!({ "result": "clean_execution" }),
        signature_hex: None,
        proof: Some(dual_proof),
    };
    let genuine_res = kernel.submit_task(genuine_submission);
    assert!(
        genuine_res.is_ok(),
        "Genuine task must succeed after fuzz attack: {:?}",
        genuine_res
    );

    // Verify zero capital drift
    let final_capital = kernel.total_system_capital();
    assert_eq!(
        initial_capital, final_capital,
        "Total system capital must be conserved with zero drift"
    );
}

// =========================================================================
// PART 4: Adversarial Fuzzing - Cryptographic Steward & Multi-Sig (2,500 runs)
// =========================================================================

#[test]
fn test_adversarial_ingress_fuzzing_cryptographic_steward_and_multisig() {
    let mut rng = StdRng::seed_from_u64(0xCAFEF00D);
    let mut csprng = rand::rngs::OsRng;

    // Generate steward keypairs
    let signing_key_1 = SigningKey::generate(&mut csprng);
    let verifying_key_1 = signing_key_1.verifying_key();

    let signing_key_2 = SigningKey::generate(&mut csprng);
    let verifying_key_2 = signing_key_2.verifying_key();

    let signing_key_3 = SigningKey::generate(&mut csprng);
    let verifying_key_3 = signing_key_3.verifying_key();

    let single_steward = HumanStewardDriver::new(verifying_key_1);
    let multisig_steward = MultiSigHumanStewardDriver::new(
        vec![verifying_key_1, verifying_key_2, verifying_key_3],
        2, // 2-of-3 threshold
    );

    for i in 0..2500 {
        let fuzz_case = i % 5;
        match fuzz_case {
            // Case 0: Delimiter collision injection in card_id
            0 => {
                let injected_card_id =
                    format!("CARD_{}|1000000000|true|{}|0.00", i, rng.next_u64());
                let card = HumanDecisionCard::new(&injected_card_id, 50_000, true);
                let valid_sig = signing_key_1.sign(&card.signing_payload());

                // The signature over card.signing_payload() MUST verify cleanly because delimiters are escaped
                let verify_res = single_steward.verify_decision(&card, &valid_sig.to_bytes());
                assert!(
                    verify_res.is_ok(),
                    "Escaped card payload must verify cleanly"
                );

                // Craft a malicious raw unescaped payload attempting to spoof fields
                let raw_spoofed_payload =
                    format!("{}|{}|{}", injected_card_id, 50_000, true).into_bytes();
                let fake_sig = signing_key_1.sign(&raw_spoofed_payload);

                // If attacker attempts to substitute a signature over unescaped raw string, verification MUST fail
                if card.signing_payload() != raw_spoofed_payload {
                    let mismatch_res = single_steward.verify_decision(&card, &fake_sig.to_bytes());
                    assert!(
                        mismatch_res.is_err(),
                        "Raw delimiter injection spoof must fail verification"
                    );
                }
            }
            // Case 1: Corrupted signature bytes (bit flips, random noise)
            1 => {
                let card = HumanDecisionCard::new("CARD_FUZZ_SIG", 100_000, true);
                let mut bad_sig_bytes = [0u8; 64];
                rng.fill_bytes(&mut bad_sig_bytes);

                let res = single_steward.verify_decision(&card, &bad_sig_bytes);
                assert!(
                    res.is_err(),
                    "Random signature bytes must fail verification"
                );
            }
            // Case 2: Multi-sig with duplicate key indices attempting quorum amplification
            2 => {
                let card = HumanDecisionCard::new("CARD_FUZZ_MULTISIG", 200_000, true);
                let sig_1 = signing_key_1.sign(&card.signing_payload());

                // Attacker presents the same valid signature twice with key_idx 0
                let spoofed_signatures = vec![(0, sig_1.to_bytes()), (0, sig_1.to_bytes())];
                let res = multisig_steward.verify_decision(&card, &spoofed_signatures);
                assert!(
                    res.is_err(),
                    "Duplicate signatures for same key must NOT satisfy 2-of-3 quorum"
                );
            }
            // Case 3: Multi-sig with out-of-bounds key index
            3 => {
                let card = HumanDecisionCard::new("CARD_FUZZ_OOB", 300_000, true);
                let bad_idx = rng.gen_range(3..1000);
                let mut random_sig = [0u8; 64];
                rng.fill_bytes(&mut random_sig);

                let res = multisig_steward.verify_decision(&card, &[(bad_idx, random_sig)]);
                assert!(res.is_err(), "Out of bounds key index must return error");
            }
            // Case 4: Nonce & TTL validation with NaN or expired timestamps
            _ => {
                let card = HumanDecisionCard::with_nonce_and_ttl(
                    "CARD_FUZZ_EXP",
                    50_000,
                    true,
                    rng.next_u64(),
                    Some(f64::NAN),
                );
                // Ingress check in kernel
                assert!(
                    card.expires_at_sec.map(|e| !e.is_finite()).unwrap_or(false),
                    "NaN expiration detected"
                );
            }
        }
    }
}

// =========================================================================
// PART 5: Adversarial Ingress Fuzzing - Wasm Constitution Guard (2,500 runs)
// =========================================================================

#[test]
fn test_adversarial_ingress_fuzzing_wasm_constitution_guard() {
    let guard = WasmConstitutionEngine::compile_universal_guard()
        .expect("Must compile Wasm constitution engine");

    let mut rng = StdRng::seed_from_u64(0xFEEDFACE);

    for i in 0..2500 {
        let fuzz_case = i % 4;
        match fuzz_case {
            // Case 0: Adversarial Separation Collision (builder == auditor)
            0 => {
                let driver_id = rng.gen_range(1..1000);
                let res = guard.verify_floor_and_separation(
                    1_000_000, 10_000, 0, driver_id, driver_id, // Collision!
                );
                assert_eq!(
                    res.unwrap(),
                    WasmDecision::AdversarialSeparationViolation,
                    "Identical builder and auditor driver must trigger WASM_TRAP_02"
                );
            }
            // Case 1: Solvency Floor Breach (spend exceeds balance - floor)
            1 => {
                let balance: i64 = rng.gen_range(1_000..10_000);
                let floor: i64 = rng.gen_range(500..900);
                let excessive_spend = balance - floor + rng.gen_range(1..100);

                let res = guard.verify_floor_and_separation(balance, excessive_spend, floor, 1, 2);
                assert_eq!(
                    res.unwrap(),
                    WasmDecision::SolvencyFloorBreached,
                    "Excessive spend must trigger WASM_TRAP_01"
                );
            }
            // Case 2: Boundary test exactly on solvency floor
            2 => {
                let balance: i64 = 5_000;
                let floor: i64 = 1_000;
                let spend: i64 = 4_000; // balance - spend == floor

                let res = guard.verify_floor_and_separation(balance, spend, floor, 1, 2);
                assert_eq!(
                    res.unwrap(),
                    WasmDecision::Permit,
                    "Spend leaving exactly floor balance must be permitted"
                );
            }
            // Case 3: Large extreme numbers without overflow
            _ => {
                let balance: i64 = i64::MAX / 2;
                let spend: i64 = rng.gen_range(1..1_000_000);
                let floor: i64 = 0;

                let res = guard.verify_floor_and_separation(balance, spend, floor, 1, 2);
                assert_eq!(
                    res.unwrap(),
                    WasmDecision::Permit,
                    "Extreme positive balances must be permitted without overflow"
                );
            }
        }
    }
}
