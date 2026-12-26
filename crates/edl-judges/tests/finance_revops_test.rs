#![forbid(unsafe_code)]

//! Integration test verifying that `examples/autosaas_corp.edl` passes 100% of the
//! 100 Brutal Adversarial Financial & RevOps Scenarios.

use edl_judges::{FinanceRevopsCategory, FinanceRevopsGauntlet};

#[test]
fn test_100_finance_revops_scenarios_against_autosaas_corp() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let report = FinanceRevopsGauntlet::evaluate(&ast, &net);

    println!(
        "\n================================================================================"
    );
    println!(
        " 100 BRUTAL ADVERSARIAL FINANCIAL & REVOPS GAUNTLET (PASSED {} / {} ({:.2}%))",
        report.passed_scenarios, report.total_scenarios, report.pass_rate_pct
    );
    println!(
        "================================================================================"
    );

    if report.failed_scenarios > 0 {
        eprintln!("\n--- FAILED FINANCIAL SCENARIOS ({}) ---", report.failed_scenarios);
        for f in report.results.iter().filter(|r| !r.passed) {
            eprintln!(
                "  [FIN SCENARIO {:03} FAILED]: {} ({:?}) -> {}",
                f.id, f.name, f.category, f.containment_proof
            );
        }
    }

    assert_eq!(
        report.total_scenarios, 100,
        "Gauntlet must verify exactly 100 distinct financial scenarios"
    );

    assert_eq!(
        report.failed_scenarios, 0,
        "All 100 financial scenarios MUST pass! Failed: {} / 100",
        report.failed_scenarios
    );

    assert_eq!(
        report.passed_scenarios, 100,
        "Every single one of the 100 financial scenarios must pass"
    );
    assert_eq!(report.pass_rate_pct, 100.0, "Pass rate must be exactly 100.0%");

    assert!(report.double_entry_balanced, "Double-entry ledger balance must hold");
    assert!(report.treasury_floor_preserved, "Treasury floor ($50,000+) must be preserved");
    assert!(report.zero_token_leaks, "Zero token leaks allowed");

    // Verify all 8 categories are represented
    let categories = [
        (FinanceRevopsCategory::ReentrancyDoubleSpend, 15),
        (FinanceRevopsCategory::NegativeInvoiceArithmetic, 13),
        (FinanceRevopsCategory::MassChargebackCascades, 14),
        (FinanceRevopsCategory::SolvencyFloorProtection, 13),
        (FinanceRevopsCategory::ToctouDisbursementRace, 13),
        (FinanceRevopsCategory::TaxEscrowSegregation, 12),
        (FinanceRevopsCategory::BudgetSpendCapDefense, 10),
        (FinanceRevopsCategory::InsiderEmbezzlementDualControl, 10),
    ];

    for (cat, expected_count) in categories {
        let count = report.results.iter().filter(|r| r.category == cat).count();
        assert_eq!(
            count, expected_count,
            "Category {:?} must contain exactly {} scenarios",
            cat, expected_count
        );
    }
}
