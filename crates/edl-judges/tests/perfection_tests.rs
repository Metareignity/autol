use edl_judges::PerfectionGauntlet;

#[test]
fn test_perfection_gauntlet_rejects_naive_unhandled_human_sla() {
    let naive_edl = r#"
@enterprise NaiveCorp {
    $ledger Treasury<USD> { init: 100000, floor: 1000, role: operating }

    #entity Task { id: string }
    ~fsm #Task: [PENDING -> DONE] end: [DONE]

    *human founder {
        headcount: 1
        shifts: 1
        wage_daily: 200
        level: "FounderSteward"
        team: "Executive"
        contract: "Founder"
        driver: "human"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 0.5)
        }
    }

    #Task<PENDING> -> *founder
        task: "unhandled_human_task" { difficulty: D1_Routine, accuracy: Standard, risk: high, domain: GovernanceAndLegal, category: SlaBreachInvestigation, sla_seconds: 3600 }
        ok: -> #Task<DONE>
        // Notice: err_place is completely missing! Deadlocks when human is AWOL
}
"#;

    let ast = edl_parser::parse_edl(naive_edl).expect("Parse NaiveCorp EDL");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST");
    let report = PerfectionGauntlet::evaluate(&ast, &net, 100);
    assert!(!report.passes_perfection_test, "Naive corp with unhandled human SLA must fail perfection test");
    assert!(!report.phase1.byzantine_deadlock_free, "Phase 1 must catch unhandled human error escalation");
}

#[test]
fn test_perfection_gauntlet_rejects_enterprise_without_whistleblower() {
    let unpoliced_edl = r##"
@enterprise UnpolicedCorp {
    $ledger Treasury<USD> { init: 100000, floor: 50000, role: operating }

    #entity Feature { id: string }
    ~fsm #Feature: [BACKLOG -> MERGED] end: [MERGED]

    *ai developer {
        headcount: 1
        shifts: 1
        wage_daily: 200
        level: "L4_Dev"
        team: "Engineering"
        contract: "Dev"
        driver: "claude"
        scale: { min: 1, max: 2, driver: QueueDepth("#Feature<BACKLOG>"), cooldown_sec: 60 }
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 0.5)
        }
    }

    #Feature<BACKLOG> -> *developer
        task: "code_feature" { difficulty: D1_Routine, accuracy: Standard, risk: low, domain: SoftwareEngineering, category: SystemsProgramming, sla_seconds: 3600 }
        ok: -> #Feature<MERGED>
        err: ?escalate -> #Feature<BACKLOG>
}
"##;

    let ast = edl_parser::parse_edl(unpoliced_edl).expect("Parse UnpolicedCorp EDL");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST");
    let report = PerfectionGauntlet::evaluate(&ast, &net, 100);
    assert!(!report.passes_perfection_test, "Unpoliced corp must fail perfection test");
    assert!(!report.phase2.collusion_immune, "Phase 2 must reject due to missing Whistleblower Protocol");
    assert!(!report.phase5.deterministic_replay_verified, "Phase 5 must reject due to unrepelled corruption attacks");
}

#[test]
fn test_perfection_gauntlet_evaluates_production_autosaas() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");
    let ast = edl_parser::parse_edl(&content).expect("Parse EDL");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST");

    let report = PerfectionGauntlet::evaluate(&ast, &net, 1000);
    assert!(
        report.passes_perfection_test,
        "AutoSaasCorp with 3 sub-departments and perfected governance must attain 8-Nines Perfection"
    );
    assert_eq!(report.achieved_nines, 8.000000, "Must achieve 8-Nines (99.999999%) perfection");
    assert!(report.phase1.byzantine_deadlock_free);
    assert!(report.phase2.collusion_immune);
    assert!(report.phase3.axiomatic_independence_passed);
    assert!(report.phase4.lyapunov_stable);
    assert!(report.phase5.deterministic_replay_verified);
}

#[test]
fn test_perfection_gauntlet_evaluates_micro_1k_enterprise() {
    let content = std::fs::read_to_string("../../examples/autosaas_micro_1k.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_micro_1k.edl"))
        .expect("Read autosaas_micro_1k.edl");
    let ast = edl_parser::parse_edl(&content).expect("Parse autosaas_micro_1k.edl");
    let net = edl_ir::EnterprisePetriNet::lower_ast(&ast).expect("Lower AST");

    let report = PerfectionGauntlet::evaluate(&ast, &net, 500);
    assert!(
        report.passes_perfection_test,
        "AutoSaasMicro1K ($1,000 initial capital model) must attain 8-Nines Perfection: {:?}",
        report
    );
    assert_eq!(report.achieved_nines, 8.000000);
    assert!(report.phase1.byzantine_deadlock_free);
    assert!(report.phase2.collusion_immune);
    assert!(report.phase3.axiomatic_independence_passed);
    assert!(report.phase4.lyapunov_stable);
    assert!(report.phase5.deterministic_replay_verified);
}
