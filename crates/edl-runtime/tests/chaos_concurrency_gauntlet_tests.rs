use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use edl_ast::EnterpriseAst;
use edl_assurance::{ExecutionProof, HumanDecisionCard, SingleActorProof};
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
fn test_gauntlet_high_concurrency_multi_agent_leases_and_zombie_eviction() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let kernel = Arc::new(Mutex::new(LiveCloudKernel::new(net, wasm_guard)));

    // Seed multiple tokens into starting queues so agents have plenty of work
    {
        let mut k = kernel.lock().unwrap();
        for p in &mut k.net.places {
            if let PlaceKind::EntityQueue { ref mut count, .. } = p.kind {
                if *count > 0 {
                    *count += 50; // Add extra tokens for concurrency stress
                }
            }
        }
    }

    // Spawn 20 concurrent AI agent worker threads
    let num_agents = 20;
    let mut handles = Vec::new();

    for agent_idx in 0..num_agents {
        let kernel_clone = Arc::clone(&kernel);
        let handle = thread::spawn(move || {
            let mut tasks_completed = 0;
            let mut abandoned_leases = 0;

            for step in 0..10 {
                let claim_opt = {
                    let mut k = kernel_clone.lock().unwrap();
                    let pending: Vec<_> = k
                        .list_pending_tasks()
                        .into_iter()
                        .filter(|t| t.actor_name.is_some() && !t.requires_signature)
                        .collect();
                    let mut chosen = None;
                    if !pending.is_empty() {
                        let offset = (agent_idx + step) % pending.len();
                        for i in 0..pending.len() {
                            let idx = (offset + i) % pending.len();
                            let actor = pending[idx].actor_name.as_ref().unwrap();
                            let ttl = if step % 5 == 0 { 0.5 } else { 300.0 };
                            if let Ok(c) = k.claim_task_with_ttl(actor, ttl) {
                                chosen = Some(c);
                                break;
                            }
                        }
                    }
                    chosen
                };

                if let Some(claim) = claim_opt {
                    if step % 5 == 0 {
                        // Intentionally abandon lease to simulate a crashed / unresponsive AI agent
                        abandoned_leases += 1;
                    } else {
                        // Simulate agent work latency
                        thread::sleep(Duration::from_millis(2));
                        let maker_proof = SingleActorProof::CliExecutionProof {
                            actor_name: claim.actor_name.clone(),
                            driver_name: "cli".to_string(),
                            execution_digest: format!("sha256:agent_{}_{}", agent_idx, step),
                            workspace_merkle_root: "merkle:root_concurrency".to_string(),
                            duration_ms: 100,
                            exit_code: 0,
                        };
                        let checker_proof = SingleActorProof::CliExecutionProof {
                            actor_name: "IndependentAuditor".to_string(),
                            driver_name: "auditor_cli".to_string(),
                            execution_digest: format!("sha256:audit_{}_{}", agent_idx, step),
                            workspace_merkle_root: "merkle:root_concurrency".to_string(),
                            duration_ms: 50,
                            exit_code: 0,
                        };
                        let dual_proof = ExecutionProof::AdversarialDualControl {
                            maker_actor: claim.actor_name.clone(),
                            maker_proof,
                            checker_actor: "IndependentAuditor".to_string(),
                            checker_proof,
                            opposing_kpi_pair: ("Throughput".to_string(), "Zero_Defects".to_string()),
                        };
                        let submission = TaskSubmission {
                            task_id: claim.task_id,
                            transition_id: claim.transition_id,
                            actor_name: claim.actor_name.clone(),
                            passed: true,
                            latency_sec: 0.1,
                            payload: serde_json::json!({ "agent_id": agent_idx, "step": step }),
                            signature_hex: None,
                            proof: Some(dual_proof),
                        };
                        let mut k = kernel_clone.lock().unwrap();
                        if k.submit_task(submission).is_ok() {
                            tasks_completed += 1;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(1));
            }
            (tasks_completed, abandoned_leases)
        });
        handles.push(handle);
    }

    let mut total_completed = 0;
    let mut total_abandoned = 0;
    for h in handles {
        let (completed, abandoned) = h.join().expect("Agent thread panicked");
        total_completed += completed;
        total_abandoned += abandoned;
    }

    println!(
        "\n[CONCURRENCY STRESS] 20 Agents Completed: {} tasks, Intentionally Abandoned: {} tasks",
        total_completed, total_abandoned
    );
    assert!(
        total_completed > 0,
        "Agents must successfully process tasks concurrently"
    );

    // Advance time past the longest abandoned lease (max of 0.5s TTL and declared task SLA)
    {
        let mut k = kernel.lock().unwrap();
        let max_abandoned_ttl = k
            .active_claims
            .values()
            .map(|(c, _)| c.ttl_sec)
            .fold(10.0_f64, f64::max);
        k.clock_sec += max_abandoned_ttl + 1.0;
        let reaped = k.reap_expired_claims();
        println!(
            "[CONCURRENCY STRESS] Final Lease Reaper evicted {} zombie claims",
            reaped.len()
        );
        // Verify active claims are completely cleared of expired leases
        assert_eq!(
            k.active_claims.len(),
            0,
            "All active claims must be 0 after timeout and reaping!"
        );
    }
}

#[test]
fn test_gauntlet_concurrent_replay_attack_race_condition() {
    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let kernel = Arc::new(Mutex::new(LiveCloudKernel::new(net, wasm_guard)));

    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    let exec_tid = {
        let mut k = kernel.lock().unwrap();
        k.register_steward_key("FoundersExecutiveTrust", verifying_key);
        let idx = k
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
        let src_place = k.net.transitions[idx].source_place;
        if let PlaceKind::EntityQueue { ref mut count, .. } =
            k.net.places[src_place.0 as usize].kind
        {
            *count = 10;
        }
        TransitionId(idx as u32)
    };

    // Prepare ONE legitimate signed decision card
    let card = HumanDecisionCard::with_nonce_and_ttl(
        "single-use-m-and-a-ratification-999",
        1_000_000,
        true,
        999,
        Some(1000.0),
    );
    let sig = signing_key.sign(&card.signing_payload()).to_bytes();

    // Spawn 20 concurrent attacker threads all submitting the EXACT SAME decision card at the same millisecond
    let num_attackers = 20;
    let mut handles = Vec::new();

    for _ in 0..num_attackers {
        let kernel_clone = Arc::clone(&kernel);
        let card_clone = card.clone();
        let handle = thread::spawn(move || {
            let mut k = kernel_clone.lock().unwrap();
            k.try_lock_and_dispatch_signed(exec_tid, Some(&card_clone), Some(&sig))
        });
        handles.push(handle);
    }

    let mut successes = 0;
    let mut replay_rejections = 0;

    for h in handles {
        match h.join().expect("Attacker thread panicked") {
            Ok(receipt) => {
                successes += 1;
                let mut k = kernel.lock().unwrap();
                let _ = k.commit_transition_completion(&receipt, true, 0.5);
            }
            Err(e) => {
                if e.to_string().contains("REPLAY_ATTACK_DETECTED") {
                    replay_rejections += 1;
                }
            }
        }
    }

    println!(
        "\n[REPLAY RACE GAUNTLET] Simultaneous Submissions: 20 -> Successes: {}, Replays Blocked: {}",
        successes, replay_rejections
    );

    // INVARIANT: Exactly 1 submission can succeed. The remaining 19 MUST be rejected!
    assert_eq!(successes, 1, "Exactly ONE submission must succeed!");
    assert_eq!(
        replay_rejections, 19,
        "Exactly 19 submissions must be blocked by replay detection!"
    );
}

#[test]
fn test_gauntlet_black_swan_macro_chaos_and_stability() {
    let (ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);

    let initial_capital: i128 = ast.ledgers.iter().map(|l| l.init).sum();
    println!(
        "\n[CHAOS GAUNTLET] Initial Conglomerate Capital: ${}",
        initial_capital
    );

    // Find incident place to simulate infrastructure outages
    let incident_pid = kernel
        .net
        .find_place_by_name("#PlatformIncident<ACTIVE>")
        .expect("#PlatformIncident<ACTIVE> place must exist");

    // Run 100 autonomous cycles with catastrophic shocks injected
    for cycle in 1..=100 {
        // Shock 1: At cycle 20-30, simulate a global P0 platform outage (inhibits deployments)
        if cycle == 20 {
            if let PlaceKind::EntityQueue { ref mut count, .. } =
                kernel.net.places[incident_pid.0 as usize].kind
            {
                *count = 1;
                println!("[CHAOS GAUNTLET] >>> SHOCK INJECTED: Global Platform Outage Active (Deployments Frozen)");
            }
        } else if cycle == 30 {
            if let PlaceKind::EntityQueue { ref mut count, .. } =
                kernel.net.places[incident_pid.0 as usize].kind
            {
                *count = 0;
                println!(
                    "[CHAOS GAUNTLET] >>> SHOCK RESOLVED: Platform Restored to Operational Standby"
                );
            }
        }

        // Shock 2: At cycle 50, simulate an ad market crash: throttle advertiser pool
        if cycle == 50 {
            println!("[CHAOS GAUNTLET] >>> SHOCK INJECTED: 70% Global Ad Market Contraction");
            let adv_pid = kernel
                .net
                .find_place_by_name("$AdvertiserGlobalPool")
                .unwrap();
            if let PlaceKind::LinearLedger {
                ref mut balance, ..
            } = kernel.net.places[adv_pid.0 as usize].kind
            {
                *balance = (*balance * 3) / 10; // Reduce by 70%
            }
        }

        let dispatched = kernel
            .run_autonomous_cycle(20)
            .expect("Cycle must run without error");
        assert!(
            dispatched > 0,
            "System must make progress despite macro shocks"
        );

        // Verify PID controller health: no NaN, no negative values outside envelope
        for reg_val in &kernel.reg_values {
            assert!(
                *reg_val >= 0,
                "Register value cannot be negative: {}",
                reg_val
            );
        }
    }

    // Verify statutory floors on all 27 ledgers: NOT A SINGLE LEDGER CAN BREACH ITS FLOOR
    for p in &kernel.net.places {
        if let PlaceKind::LinearLedger { balance, floor, .. } = p.kind {
            assert!(
                balance >= floor,
                "Ledger '{}' breached statutory floor! Balance: {}, Floor: {}",
                p.name,
                balance,
                floor
            );
        }
    }

    println!("[CHAOS GAUNTLET] 100 Cycles Completed Across All Shocks: 0 Solvency Breaches, 0 Controller Divergences!");
}

#[test]
fn test_gauntlet_wal_crash_recovery_and_bit_for_bit_merkle_parity() {
    let temp_dir = std::env::temp_dir().join(format!("edsc_crash_test_{}", std::process::id()));
    fs::create_dir_all(&temp_dir).expect("Failed to create temp dir");
    let wal_path = temp_dir.join("live_enterprise.wal");
    let checkpoint_path = temp_dir.join("checkpoint_seq_20.json");

    let (_ast, net) = load_alphabet_inc();
    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();

    let mut kernel = LiveCloudKernel::new(net, wasm_guard);
    kernel.wal = edl_runtime::WalJournal::with_disk_persistence(wal_path.clone());

    // Step 1: Run 20 cycles
    for _ in 0..20 {
        let _ = kernel.run_autonomous_cycle(10);
    }

    // Step 2: Checkpoint at sequence 20
    let cp = kernel.create_checkpoint_and_compact_wal();
    fs::write(&checkpoint_path, serde_json::to_string_pretty(&cp).unwrap())
        .expect("Failed to write checkpoint");

    // Step 3: Run another 10 cycles (appends post-checkpoint WAL records to disk)
    for _ in 0..10 {
        let _ = kernel.run_autonomous_cycle(10);
    }

    // Capture exact pre-crash state WITHOUT truncating the active WAL
    let expected_state = kernel.compute_merkle_checkpoint();
    let expected_hash = expected_state.state_root_hash.clone();
    let expected_capital = expected_state.total_ledger_capital;
    let expected_next_seq = kernel.wal.next_seq;

    println!(
        "\n[CRASH RECOVERY] Pre-Crash Merkle Root Hash: {}",
        expected_hash
    );
    println!(
        "[CRASH RECOVERY] Pre-Crash Total Capital:    ${}",
        expected_capital
    );

    // SIMULATE SUDDEN CRASH / HARD SIGKILL:
    drop(kernel);

    // REBOOT FROM DISK:
    let (_fresh_ast, fresh_net) = load_alphabet_inc();
    let fresh_guard = WasmConstitutionEngine::compile_universal_guard().ok();
    let fresh_kernel = LiveCloudKernel::new(fresh_net, fresh_guard);

    let recovered_kernel = fresh_kernel
        .recover_from_disk(Some(&checkpoint_path), Some(&wal_path))
        .expect("Recovery from disk must succeed");

    let recovered_state = recovered_kernel.compute_merkle_checkpoint();
    let recovered_hash = recovered_state.state_root_hash;
    let recovered_capital = recovered_state.total_ledger_capital;

    println!(
        "[CRASH RECOVERY] Post-Crash Merkle Root Hash: {}",
        recovered_hash
    );
    println!(
        "[CRASH RECOVERY] Post-Crash Total Capital:   ${}",
        recovered_capital
    );

    // Print diff
    for (name, exp_bal) in &expected_state.place_balances {
        if let Some((_, rec_bal)) = recovered_state
            .place_balances
            .iter()
            .find(|(n, _)| n == name)
        {
            if exp_bal != rec_bal {
                println!(
                    "[DIFF] Place '{}': expected {}, recovered {} (diff: {})",
                    name,
                    exp_bal,
                    rec_bal,
                    rec_bal - exp_bal
                );
            }
        }
    }

    println!(
        "[WAL DEBUG] Checkpoint seq: {}, Recovered seq: {}, Expected next_seq: {}",
        cp.checkpoint_seq, recovered_kernel.wal.next_seq, expected_next_seq
    );

    // BIT-FOR-BIT CRYPTOGRAPHIC AND CAPITAL PARITY:
    assert_eq!(
        recovered_hash, expected_hash,
        "Recovered state root hash MUST match pre-crash state root hash bit-for-bit!"
    );
    assert_eq!(
        recovered_capital, expected_capital,
        "Total capital must be conserved exactly with 0 drift!"
    );

    println!("[SUCCESS] Deterministic WAL Crash Recovery Verified: 100.00% Cryptographic Parity!");

    // Clean up temp dir
    let _ = fs::remove_dir_all(temp_dir);
}
