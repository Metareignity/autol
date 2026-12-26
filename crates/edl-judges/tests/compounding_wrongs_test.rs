#![forbid(unsafe_code)]

//! Integration test verifying behavior under 1,000 discrete compounding failure steps
//! where 10 distinct failure layers fail concurrently at every single step.

use edl_judges::CompoundingWrongsGauntlet;

#[test]
fn test_compounding_wrongs_cascade_against_autosaas_corp() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");

    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_corp.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST to Petri Net");

    let steps = 1000;
    let report = CompoundingWrongsGauntlet::evaluate(&ast, &net, steps);

    println!(
        "\n================================================================================"
    );
    println!(" COMPOUNDING WRONGS CASCADE SIMULATION (TOTAL SIMULTANEOUS FAILURE)");
    println!(
        "================================================================================"
    );
    println!("Total Compounded Steps Simulated:     {}", report.total_compounded_steps_simulated);
    println!("Total Multi-Layer Failures Injected:  {}", report.total_failures_injected);
    println!("Failures Absorbed by Invariants:      {}", report.total_failures_absorbed_by_invariants);
    println!("Catastrophic State/Token Leaks:       {}", report.catastrophic_state_leaks);
    println!("Solvency Floor Breached:              {}", report.solvency_floor_breached);
    println!("Final Treasury Reserve:               ${}", report.final_treasury_balance);
    println!("Preserved Legal Floor:                ${}", report.treasury_floor);

    assert_eq!(
        report.catastrophic_state_leaks, 0,
        "Zero token leakage permitted even under 100% compounding failure!"
    );
    assert!(
        !report.solvency_floor_breached,
        "Treasury must not breach floor under compounding shock!"
    );
    assert_eq!(
        report.final_treasury_balance, report.treasury_floor,
        "Treasury must halt cleanly at floor via Autonomous Hibernation!"
    );
}
