#![forbid(unsafe_code)]

//! Integration test verifying that `examples/autosaas_corp.edl` passes 100% of the
//! 50 Extreme Scenario Families across the Actor Resources Department.

use edl_judges::ExtremeScenarioGauntlet;

#[test]
fn test_50_extreme_scenarios_against_autosaas_corp() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let report = ExtremeScenarioGauntlet::evaluate(&ast, &net);

    println!(
        "\n=== 50 EXTREME SCENARIO FAMILIES GAUNTLET: PASSED {} / {} ({:.2}%) ===",
        report.passed_scenarios, report.total_scenarios, report.pass_rate_pct
    );

    if report.failed_scenarios > 0 {
        eprintln!("\n--- FAILED EXTREME SCENARIOS ({}) ---", report.failed_scenarios);
        for f in report.results.iter().filter(|r| !r.passed) {
            eprintln!(
                "  [EXTREME SCENARIO {:03} FAILED]: {} ({:?}) -> {}",
                f.id, f.name, f.family, f.containment_proof
            );
        }
    }

    assert_eq!(
        report.total_scenarios, 50,
        "Gauntlet must verify exactly 50 distinct extreme scenarios"
    );

    assert_eq!(
        report.failed_scenarios, 0,
        "All 50 Extreme scenarios MUST pass! Failed: {} / 50",
        report.failed_scenarios
    );

    assert_eq!(
        report.passed_scenarios, 50,
        "Every single one of the 50 extreme scenarios must pass"
    );
    assert_eq!(report.pass_rate_pct, 100.0, "Pass rate must be exactly 100.0%");
}
