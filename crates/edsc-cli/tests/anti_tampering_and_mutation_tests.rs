use edl_assurance::{AssuranceError, ExecutionProof, MutationSieveEngine, SingleActorProof};
use edl_runtime::{RuntimeError, WorkspaceSandboxManager};
use std::fs;
use std::path::PathBuf;

#[test]
fn test_acceptance_test_tampering_is_rejected() {
    let sandbox_dir = PathBuf::from("target/test_workspaces/tamper_guard");
    let _ = fs::remove_dir_all(&sandbox_dir);
    fs::create_dir_all(&sandbox_dir).unwrap();
    let sm = WorkspaceSandboxManager::new(&sandbox_dir);

    let ws = sandbox_dir.join("worker_ws");
    let acceptance_dir = ws.join("tests/acceptance");
    fs::create_dir_all(&acceptance_dir).unwrap();

    let golden_test = r#"
#[test]
fn test_tax_rate_strict() {
    assert_eq!(calculate_tax(100), 15);
}
"#;
    fs::write(acceptance_dir.join("tax_test.rs"), golden_test).unwrap();

    // 1. Pin acceptance test suite hash before dispatch
    let pinned_hash = sm
        .compute_subpath_tree_hash(&ws, "tests/acceptance")
        .expect("Must compute initial tree hash");
    assert!(!pinned_hash.is_empty());

    // 2. Untampered check must pass
    let initial_verify = sm.verify_test_suite_integrity(&ws, "tests/acceptance", &pinned_hash);
    assert!(initial_verify.is_ok(), "Untampered test suite must verify cleanly");

    // 3. Agent tampers with test: weakens assertion to assert!(true) to fake passing
    let tampered_test = r#"
#[test]
fn test_tax_rate_strict() {
    assert!(true); // Tampered!
}
"#;
    fs::write(acceptance_dir.join("tax_test.rs"), tampered_test).unwrap();

    // 4. Verifier MUST catch tampering and reject
    let tampered_verify = sm.verify_test_suite_integrity(&ws, "tests/acceptance", &pinned_hash);
    assert!(
        tampered_verify.is_err(),
        "Tampered acceptance test must be caught and rejected"
    );
    match tampered_verify.unwrap_err() {
        RuntimeError::TestTamperingViolation {
            path,
            original_hash,
            tampered_hash,
        } => {
            assert_eq!(path, "tests/acceptance");
            assert_eq!(original_hash, pinned_hash);
            assert_ne!(tampered_hash, original_hash);
        }
        other => panic!("Expected TestTamperingViolation, got {:?}", other),
    }
}

#[test]
fn test_hollow_test_suite_rejected_by_mutation_sieve() {
    let source_code = r#"
pub fn calculate_discount(amount: u64, is_vip: bool) -> u64 {
    if is_vip && amount >= 100 {
        amount - 20
    } else {
        amount
    }
}
"#;

    let mutants = MutationSieveEngine::generate_mutants("src/discount.rs", source_code);
    assert!(
        !mutants.is_empty(),
        "Must generate deterministic mutation targets"
    );

    // Simulate hollow test suite: agent wrote tests that run the code but assert nothing
    // Hollow runner: always returns `true` (simulating assert!(true) or missing asserts)
    let hollow_runner = |_mutant: &edl_assurance::SourceMutant, _mutated_code: &str| -> bool {
        true // Tests "passed" even though code is mutated!
    };

    let result = MutationSieveEngine::evaluate_sieve(&mutants, hollow_runner, 0.95);
    assert!(
        result.is_err(),
        "Hollow test suite where mutants survive must be rejected"
    );
    match result.unwrap_err() {
        AssuranceError::MutationScoreDeficit {
            score_bps,
            threshold_bps,
            survived,
        } => {
            assert_eq!(score_bps, 0);
            assert_eq!(threshold_bps, 9500);
            assert_eq!(survived, mutants.len());
        }
        other => panic!("Expected MutationScoreDeficit, got {:?}", other),
    }
}

#[test]
fn test_robust_test_suite_passes_mutation_sieve() {
    let source_code = r#"
pub fn calculate_discount(amount: u64, is_vip: bool) -> u64 {
    if is_vip && amount >= 100 {
        amount - 20
    } else {
        amount
    }
}
"#;

    let mutants = MutationSieveEngine::generate_mutants("src/discount.rs", source_code);
    assert!(!mutants.is_empty());

    // Robust runner: simulates a real, comprehensive test suite that catches every operator mutation
    let robust_runner = |mutant: &edl_assurance::SourceMutant, _mutated_code: &str| -> bool {
        // Any mutation to operators (-, >=, true) causes a test assertion failure!
        if mutant.original_token == "-" || mutant.original_token == ">=" || mutant.original_token == "true" {
            false // Test failed! Mutant killed!
        } else {
            true // Mutant survived
        }
    };

    let result = MutationSieveEngine::evaluate_sieve(&mutants, robust_runner, 0.95);
    assert!(
        result.is_ok(),
        "Robust test suite that kills mutants must pass"
    );
    let report = result.unwrap();
    assert_eq!(report.surviving_mutants, 0);
    assert_eq!(report.mutation_score, 1.0);
}

#[test]
fn test_mutation_verified_proof_invariants() {
    // 1. Deficit proof is rejected
    let deficit_proof = SingleActorProof::MutationVerifiedProof {
        actor_name: "dev".to_string(),
        driver_name: "cli".to_string(),
        test_tree_hash: "a".repeat(64),
        mutation_score: 0.70, // Below 0.95 threshold
        total_mutants: 10,
        killed_mutants: 7,
        exit_code: 0,
    };
    let verify_res = deficit_proof.verify();
    assert!(verify_res.is_err());
    match verify_res.unwrap_err() {
        AssuranceError::MutationScoreDeficit {
            score_bps,
            threshold_bps,
            ..
        } => {
            assert_eq!(score_bps, 7000);
            assert_eq!(threshold_bps, 9500);
        }
        other => panic!("Expected MutationScoreDeficit, got {:?}", other),
    }

    // 2. Empty test tree hash is rejected as tampering
    let empty_hash_proof = SingleActorProof::MutationVerifiedProof {
        actor_name: "dev".to_string(),
        driver_name: "cli".to_string(),
        test_tree_hash: String::new(),
        mutation_score: 1.0,
        total_mutants: 10,
        killed_mutants: 10,
        exit_code: 0,
    };
    assert!(matches!(
        empty_hash_proof.verify(),
        Err(AssuranceError::TestTamperingDetected(_))
    ));

    // 3. Fully verified proof passes
    let valid_proof = ExecutionProof::Single(SingleActorProof::MutationVerifiedProof {
        actor_name: "dev".to_string(),
        driver_name: "cli".to_string(),
        test_tree_hash: "b".repeat(64),
        mutation_score: 1.0,
        total_mutants: 10,
        killed_mutants: 10,
        exit_code: 0,
    });
    assert!(valid_proof.verify_totalitarian("cli", None, false).is_ok());
}
