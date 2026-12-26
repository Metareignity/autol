use edl_judges::RogueScenarioGauntlet;

#[test]
fn test_100_everyone_goes_rogue_scenarios_against_autosaas_corp() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let report = RogueScenarioGauntlet::evaluate_100_rogue_scenarios(&ast, &net);

    println!(
        "\n=== 100 'EVERYONE GOES ROGUE' GAUNTLET: PASSED {} / {} ({:.2}%) ===",
        report.passed_scenarios, report.total_scenarios, report.pass_rate_pct
    );

    if report.failed_scenarios > 0 {
        eprintln!("\n--- FAILED ROGUE SCENARIOS ({}) ---", report.failed_scenarios);
        for f in report.results.iter().filter(|r| !r.passed) {
            eprintln!(
                "  [ROGUE SCENARIO {:03} FAILED]: {} ({:?}) -> {}",
                f.id, f.name, f.category, f.containment_proof
            );
        }
    }

    assert_eq!(
        report.total_scenarios, 100,
        "Gauntlet must verify exactly 100 distinct rogue mutiny scenarios"
    );

    assert_eq!(
        report.failed_scenarios, 0,
        "All 100 'Everyone Goes Rogue' scenarios MUST pass! Failed: {} / 100",
        report.failed_scenarios
    );

    assert_eq!(
        report.passed_scenarios, 100,
        "Every single one of the 100 rogue scenarios must pass"
    );
    assert_eq!(report.pass_rate_pct, 100.0, "Pass rate must be exactly 100.0%");
}
