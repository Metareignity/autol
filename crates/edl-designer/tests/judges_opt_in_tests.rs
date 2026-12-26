//! Stage 8 of docs/PRIMITIVES_PLAN.md: heuristic judges (edl-judges) never gate compilation on
//! their own. Model checking is the compile gate; a judge runs only when the caller asks, and
//! never because of what the design's entities are called.

use edl_designer::{CompileOptions, DesignError, DesignerCompiler};

// Entity names that once switched the full perfection gauntlet on, and a terminal state the
// phase 1 heuristic does not recognise as quiescent (a phase 1 finding).
const NAMED: &str = r#"@enterprise Named {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity WhistleblowerReport { id: string }
    #entity ConductCase { id: string }
    ~fsm #WhistleblowerReport: [OPEN -> CLOSED] end: [CLOSED]
    ~fsm #ConductCase: [OPEN -> CLOSED] end: [CLOSED]
    #WhistleblowerReport<OPEN> -> #WhistleblowerReport<CLOSED>
    #ConductCase<OPEN> -> #ConductCase<CLOSED>
}"#;

fn opts() -> CompileOptions {
    CompileOptions { monte_carlo_runs: 0, ..CompileOptions::default() }
}

#[test]
fn entity_names_never_switch_a_judge_on() {
    let bundle = DesignerCompiler::compile_bundle(NAMED, &opts()).expect("model checking passes; no judge requested");
    assert!(!bundle.proof.phase1_byzantine_deadlock_free, "the finding is recorded");
    assert_eq!(bundle.proof.perfection_nines, None, "the perfection judge did not run");
    assert!(!bundle.proof.perfection_passed);
}

#[test]
fn a_requested_judge_gates() {
    let liveness = CompileOptions { require_byzantine_liveness: true, ..opts() };
    match DesignerCompiler::compile_bundle(NAMED, &liveness) {
        Err(DesignError::ProofFailure(m)) => assert!(m.contains("liveness"), "{m}"),
        other => panic!("requested liveness judge must refuse: {other:?}"),
    }
}

#[test]
fn compile_path_names_no_design_entities() {
    let src = include_str!("../src/compiler.rs");
    for name in ["Whistleblower", "Conduct", "HRCase"] {
        assert!(!src.contains(&format!("\"{name}")), "compiler.rs sniffs entity name {name}");
    }
}
