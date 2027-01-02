//! Stage 3 of docs/PRIMITIVES_PLAN.md: tunables are declared in the design (`@policy`, niche
//! `policy:`), checked against germline bounds, and read before any environment variable.

use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::{run_pass, PassConfig};
use edl_runtime::{LiveCloudKernel, VariantStats};
use edsc_cli::supervisor::AutonomousRuntimeSupervisor;

const EDL: &str = r#"@enterprise Tuned {
    $ledger Treasury<USD> { init: 1000, floor: 0, burn_rate_daily: 10, role: operating }
    $ledger Reserve<USD> { init: 100, floor: 0, burn_rate_daily: 10, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> A -> B] end: [B]
    *ai bot {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @policy { lease_sec: 900, renewals: 0, evidence_days: 14 }
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        policy: { rate_pct: 50 }
        variant a: #Ticket<A> weight 3
        variant b: #Ticket<B> weight 1
    }
    #Ticket<NEW> -> #Ticket<A>
    #Ticket<NEW> -> #Ticket<B>
    #Ticket<A> -> *bot
        task: "work" { difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 60 }
        ok: -> #Ticket<B>
        err: ?escalate -> #Ticket<NEW>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *bot
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

fn kernel(src: &str) -> LiveCloudKernel {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

#[test]
fn policy_round_trips_and_is_checked_against_germline_bounds() {
    let ast = parse_edl(EDL).unwrap();
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
        assert_eq!(again.policy, ast.policy, "{printed}");
        assert_eq!(again.niches[0].policy, ast.niches[0].policy);
    }
    assert_eq!(codes(EDL), Vec::<&str>::new());
    assert_eq!(codes(&EDL.replace("renewals: 0", "renewals: 0, warp_speed: 9")), vec!["E1401"], "unknown key");
    assert_eq!(codes(&EDL.replace("policy: { rate_pct: 50 }", "policy: { lease_sec: 60 }")), vec!["E1401"], "design-only key in a niche");
    assert_eq!(codes(&EDL.replace("evidence_days: 14", "evidence_days: 0")), vec!["E1402"]);
    assert_eq!(codes(&EDL.replace("policy: { rate_pct: 50 }", "policy: { min_settled: 10 }")), vec!["E1402"], "no weaker evidence than the charter");
    assert_eq!(codes(&EDL.replace("policy: { rate_pct: 50 }", "policy: { min_confidence: 0.9 }")), vec!["E1402"]);
}

#[test]
fn a_niche_policy_changes_its_selection_step() {
    let mut k = kernel(EDL);
    let s = |p, f| VariantStats { dispatched: p + f, passed: p, failed: f, latency_sec_total: 0, cost_total: 0 };
    k.variant_daily.entry("Triage::a".into()).or_default().insert(0, s(95, 5));
    k.variant_daily.entry("Triage::b".into()).or_default().insert(0, s(50, 50));
    run_pass(&mut k, &PassConfig::default(), 0);
    let n = &k.net.niches[0];
    let w = |v: &str| k.variant_weight(n, n.variants.iter().find(|x| x.name == v).unwrap());
    // 3:1 is 750:250; rate 50% (declared) halves the dominated share in one step (default 20%: 200).
    assert_eq!((w("a"), w("b")), (875, 125));
}

#[test]
fn leases_renewals_and_runway_follow_the_declared_policy() {
    let mut k = kernel(EDL);
    k.inject_tokens("#Ticket<A>", 1).unwrap();
    assert_eq!(k.default_lease_sec(), 900.0);
    let claim = k.claim_task("bot").unwrap();
    assert_eq!(claim.ttl_sec, 900.0, "declared lease (above the 60 s SLA)");
    assert!(k.renew_claim(claim.task_id, "bot").unwrap_err().to_string().starts_with("CLAIM_RENEWAL_LIMIT"), "renewals: 0");
    // Runway reads the ledger declared `role: operating` ($Reserve: 100 at 10/day), not "Treasury".
    assert!((k.calculate_solvency_runway_days() - 10.0).abs() < 1e-6, "{}", k.calculate_solvency_runway_days());
}

#[test]
fn policy_comes_from_the_design_never_the_environment() {
    std::env::set_var("EDSC_SELECTION_WINDOW_DAYS", "45");
    let declared = kernel(EDL);
    assert_eq!(AutonomousRuntimeSupervisor::selection_config(&declared.net).evidence_days, 14, "design wins");
    let undeclared = kernel(&EDL.replace(", evidence_days: 14", ""));
    assert_eq!(AutonomousRuntimeSupervisor::selection_config(&undeclared.net).evidence_days, 30, "built-in default, env ignored");
    std::env::remove_var("EDSC_SELECTION_WINDOW_DAYS");
}
