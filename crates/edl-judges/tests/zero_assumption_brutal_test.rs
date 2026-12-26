#![forbid(unsafe_code)]

//! Integration test running the 100 Zero-Assumption Brutal Failure Scenarios.
//! Demonstrates the exact failure modes when benevolent assumptions are stripped away.

use edl_judges::ZeroAssumptionGauntlet;

#[test]
fn test_zero_assumption_brutal_scenarios_against_autosaas_corp() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let report = ZeroAssumptionGauntlet::evaluate(&ast, &net);

    println!(
        "\n================================================================================"
    );
    println!(" 100 ZERO-ASSUMPTION BRUTAL SCENARIO GAUNTLET (STRIPPING GOOD ASSUMPTIONS)");
    println!(
        "================================================================================"
    );
    println!(
        "Total Scenarios Evaluated: {}\nPassed: {}\nFailed: {}\nPass Rate: {:.2}%\n",
        report.total_scenarios, report.passed_scenarios, report.failed_scenarios, report.pass_rate_pct
    );

    println!("--- SAMPLE BRUTAL FAILURES EXPOSING HIDDEN GOODNESS ASSUMPTIONS ---");
    for f in report.results.iter().filter(|r| !r.passed).take(25) {
        println!("  [FAIL #{:03}] {}: {}", f.id, f.name, f.failure_mode);
    }

    // Verify that the hardened architecture achieves 100% pass on the Zero-Assumption test!
    assert_eq!(
        report.failed_scenarios, 0,
        "All 100 Zero-Assumption scenarios MUST pass after architectural hardening! Failed: {} / 100",
        report.failed_scenarios
    );
    assert_eq!(
        report.passed_scenarios, 100,
        "Every single zero-assumption scenario must pass"
    );
    assert_eq!(report.pass_rate_pct, 100.0);
}
