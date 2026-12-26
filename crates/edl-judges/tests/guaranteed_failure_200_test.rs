#![forbid(unsafe_code)]

//! Integration test verifying that `examples/autosaas_corp.edl` (and ANY system)
//! fails 100% of the 200 Guaranteed Failure Tests.
//!
//! These tests establish the irreducible physical, regulatory, kernel, and mathematical
//! boundaries beyond which software cannot survive.

use edl_judges::{GuaranteedFailureDomain, GuaranteedFailureGauntlet};

#[test]
fn test_200_guaranteed_failure_scenarios() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let report = GuaranteedFailureGauntlet::evaluate(&ast, &net);

    println!(
        "\n================================================================================"
    );
    println!(
        " 200 GUARANTEED FAILURE GAUNTLET (FAILED {} / {} ({:.2}% FAILURE RATE))",
        report.failed_tests, report.total_tests, report.failure_rate_pct
    );
    println!(
        "================================================================================"
    );

    // Verify all 200 failed
    assert_eq!(
        report.total_tests, 200,
        "Gauntlet must execute exactly 200 guaranteed failure tests"
    );
    assert_eq!(
        report.failed_tests, 200,
        "Every single test MUST fail! No system can survive physical annihilation or halting undecidability."
    );
    assert_eq!(
        report.passed_tests, 0,
        "Zero tests are allowed to pass in the guaranteed failure gauntlet"
    );
    assert_eq!(
        report.failure_rate_pct, 100.0,
        "Failure rate must be exactly 100.0%"
    );

    // Verify all 8 domains are represented with 25 tests each
    let domains = [
        GuaranteedFailureDomain::HardwareAnnihilation,
        GuaranteedFailureDomain::LegalRegulatorySeizure,
        GuaranteedFailureDomain::KernelHypervisorEscapes,
        GuaranteedFailureDomain::EpistemicSemanticImpossibility,
        GuaranteedFailureDomain::TotalByzantineAnnihilation,
        GuaranteedFailureDomain::EconomicExtractionMarketDeath,
        GuaranteedFailureDomain::LlmCognitiveCollapse,
        GuaranteedFailureDomain::RelativisticPhysicsLimits,
    ];

    for domain in domains {
        let count = report.results.iter().filter(|r| r.domain == domain).count();
        assert_eq!(
            count, 25,
            "Domain {:?} must contain exactly 25 guaranteed failure cases",
            domain
        );
    }

    // Verify every result is marked as passed == false
    for res in &report.results {
        assert!(
            !res.passed,
            "Test #{} ({}) should have failed but passed!",
            res.id, res.name
        );
        assert!(
            !res.catastrophic_failure_mode.is_empty(),
            "Failure mode description must not be empty for test #{}",
            res.id
        );
    }
}
