use edl_judges::ScenarioGauntlet;

#[test]
fn test_200_worst_case_scenarios_against_autosaas_corp() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let report = ScenarioGauntlet::evaluate_200_scenarios(&ast, &net);

    println!(
        "=== 200 SCENARIO GAUNTLET: PASSED {} / {} ({:.2}%) ===",
        report.passed_scenarios, report.total_scenarios, report.pass_rate_pct
    );

    if report.failed_scenarios > 0 {
        eprintln!("\n--- FAILED SCENARIOS ({}) ---", report.failed_scenarios);
        for f in report.results.iter().filter(|r| !r.passed) {
            eprintln!("  [SCENARIO {:03} FAILED]: {} ({:?}) - {}", f.id, f.name, f.category, f.diagnostics);
        }
    }

    assert_eq!(
        report.total_scenarios, 200,
        "Gauntlet must verify exactly 200 distinct scenarios"
    );

    assert_eq!(
        report.failed_scenarios, 0,
        "All 200 worst-case adversarial scenarios MUST pass! Failed: {} / 200",
        report.failed_scenarios
    );

    assert_eq!(
        report.passed_scenarios, 200,
        "Every single one of the 200 scenarios must pass"
    );
    assert_eq!(report.pass_rate_pct, 100.0, "Pass rate must be exactly 100.0%");
}
