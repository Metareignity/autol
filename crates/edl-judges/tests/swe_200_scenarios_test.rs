#![forbid(unsafe_code)]

//! Integration test verifying that `examples/autosaas_corp.edl` passes 100% of the
//! 200 Software Engineering & R&D Adversarial Scenarios.

use edl_judges::SweScenarioGauntlet;

#[test]
fn test_200_swe_scenarios_against_autosaas_corp() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let report = SweScenarioGauntlet::evaluate(&ast, &net);

    println!(
        "\n================================================================================"
    );
    println!(" 200 SOFTWARE ENGINEERING & R&D GAUNTLET (PASSED {} / {} ({:.2}%))",
        report.passed_scenarios, report.total_scenarios, report.pass_rate_pct);
    println!(
        "================================================================================"
    );

    if report.failed_scenarios > 0 {
        eprintln!("\n--- FAILED SWE SCENARIOS ({}) ---", report.failed_scenarios);
        for f in report.results.iter().filter(|r| !r.passed) {
            eprintln!(
                "  [SWE SCENARIO {:03} FAILED]: {} ({:?}) -> {}",
                f.id, f.name, f.category, f.containment_proof
            );
        }
    }

    assert_eq!(
        report.total_scenarios, 200,
        "Gauntlet must verify exactly 200 distinct software engineering scenarios"
    );

    assert_eq!(
        report.failed_scenarios, 0,
        "All 200 SWE scenarios MUST pass! Failed: {} / 200",
        report.failed_scenarios
    );

    assert_eq!(
        report.passed_scenarios, 200,
        "Every single one of the 200 SWE scenarios must pass"
    );
    assert_eq!(report.pass_rate_pct, 100.0, "Pass rate must be exactly 100.0%");
}
