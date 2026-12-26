//! Stage 6 of docs/PRIMITIVES_PLAN.md: strategies are variants, not code paths. Planner
//! strategies compete on their proposals' kept rate; allocation and squeeze rules are declared
//! choices per niche (judged by evolution trials like any design change).

use edl_checker::check_ast;
use edl_designer::mutation::{cell, Behaviour, Elite, EliteArchive, MutationOperator, SharedGenome};
use edl_designer::PlannerStrategy;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::{run_pass, PassConfig};
use edl_runtime::{LiveCloudKernel, VariantMoney, VariantStats};
use edsc_cli::supervisor::mutation::{MutationBook, ProposalRecord};

const SEATS: &str = r#"@enterprise Seats {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    *ai bot {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *ai cheap {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.5, 0.2), pass: Beta(7.0, 3.0), cost: Gamma(0.5, 0.1) }
    }
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate, minimize cost]
        capacity: 3
        variant a: *bot weight 1
    }
    #Ticket<NEW> -> *bot
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *bot
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

#[test]
fn planner_strategies_choose_differently() {
    let ast = parse_edl(SEATS).unwrap();
    let mut archive = EliteArchive::default();
    let b = Behaviour { pass_rate: 0.7, latency_sec: 30.0, cost: 5.0, settled: 50 };
    archive.insert(Elite { niche: "Triage".into(), variant: "a".into(), parent: None, cell: cell(&b), behaviour: b, day: 1 });
    let mut genome = SharedGenome::default();
    for _ in 0..5 {
        genome.record("add_verification", &ast.niches[0].objectives, true);
        genome.record("swap_actor", &ast.niches[0].objectives, false);
    }
    let kind = |s: PlannerStrategy| archive.plan_with(s, &ast, "Triage", &genome).map(|m| m.operator.kind());
    assert_eq!(kind(PlannerStrategy::Gap), Some("add_verification"), "accuracy gap: verify");
    assert_eq!(kind(PlannerStrategy::Cheapest), Some("swap_actor"), "cheapest capable seat first");
    assert_eq!(kind(PlannerStrategy::Genome), Some("add_verification"), "what was kept elsewhere first");
    let m = archive.plan_with(PlannerStrategy::Cheapest, &ast, "Triage", &genome).unwrap();
    assert_eq!(m.operator, MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "cheap".into() });
}

fn record(strategy: &str, kept: bool) -> ProposalRecord {
    ProposalRecord {
        day: 0,
        niche: "Triage".into(),
        operator: MutationOperator::Prune { niche: "Triage".into(), variant: "x".into() },
        variant: "x".into(),
        branch: None,
        pr_opened: false,
        outcome: Some(kept),
        strategy: Some(strategy.into()),
    }
}

#[test]
fn planner_strategies_compete_on_kept_rate_and_never_vanish() {
    let mut book = MutationBook::default();
    let picks: Vec<&str> = (0..30).map(|_| book.next_strategy().name()).collect();
    for s in ["gap", "genome", "cheapest"] {
        assert!(picks.contains(&s), "equal shares rotate through every strategy: {picks:?}");
    }
    for i in 0..20 {
        book.proposals.push(record("gap", true));
        book.proposals.push(record("cheapest", i % 10 == 0));
        book.proposals.push(record("genome", i % 2 == 0));
    }
    assert!(book.select_strategies(10), "enough evidence: a verdict");
    assert!(book.planner_weights["cheapest"] < book.planner_weights["gap"], "one step already favours the kept strategy");
    for _ in 0..60 {
        book.select_strategies(10);
    }
    assert!(book.planner_weights["gap"] > book.planner_weights["cheapest"], "{:?}", book.planner_weights);
    assert!(book.planner_weights["cheapest"] >= 1, "a losing strategy keeps a minimal share");
}

const MONEY: &str = r#"@enterprise Money {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> A -> B] end: [A, B]
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        policy: { allocation_rule: ["kelly"] }
        variant a: #Ticket<A> weight 1
        variant b: #Ticket<B> weight 1
    }
    #Ticket<NEW> -> #Ticket<A>
    #Ticket<NEW> -> #Ticket<B>
}"#;

fn seeded(src: &str) -> LiveCloudKernel {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    let mut k = LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None);
    for (v, revenue) in [("a", [10, 10, 10, 10, 10, 10, 10]), ("b", [0, 20, 0, 20, 0, 20, 10])] {
        let key = format!("Triage::{v}");
        k.variant_daily.entry(key.clone()).or_default().insert(6, VariantStats { dispatched: 70, passed: 63, failed: 7, latency_sec_total: 0, cost_total: 0 });
        k.variant_first_day.insert(key.clone(), 0);
        for (d, r) in revenue.iter().enumerate() {
            k.variant_money.entry(key.clone()).or_default().insert(d as u64, VariantMoney { revenue: *r, cost: 0 });
        }
    }
    k
}

fn weights(k: &LiveCloudKernel) -> (u32, u32) {
    let n = &k.net.niches[0];
    let w = |v: &str| k.variant_weight(n, n.variants.iter().find(|x| x.name == v).unwrap());
    (w("a"), w("b"))
}

#[test]
fn the_declared_allocation_rule_decides_how_return_is_read() {
    // Same mean daily margin (10); a is steady, b volatile. Kelly prefers steady returns.
    let mut kelly = seeded(MONEY);
    run_pass(&mut kelly, &PassConfig::default(), 6);
    let (a, b) = weights(&kelly);
    assert!(a > b, "kelly favours the steady variant: {a} vs {b}");
    // Return per unit cannot tell them apart.
    let mut per_unit = seeded(&MONEY.replace("allocation_rule: [\"kelly\"]", "allocation_rule: [\"per_unit_return\"]"));
    run_pass(&mut per_unit, &PassConfig::default(), 6);
    let (a, b) = weights(&per_unit);
    assert_eq!(a, b, "equal return per unit: equal shares");
}

#[test]
fn the_declared_squeeze_rule_decides_who_leaves_a_full_niche() {
    let src = MONEY.replace("policy: { allocation_rule: [\"kelly\"] }", "capacity: 1\n        policy: { squeeze_rule: [\"return_first\"] }");
    let stopped = |src: &str| {
        let ast = parse_edl(src).unwrap();
        // Capacity 1 with both routable is a design-time error; build the net, then overfill it.
        let mut k = LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None);
        // a: better pass rate (dominates) but lower return; b: dominated, higher return.
        let key = |v: &str| format!("Triage::{v}");
        k.variant_daily.entry(key("a")).or_default().insert(0, VariantStats { dispatched: 100, passed: 95, failed: 5, latency_sec_total: 0, cost_total: 0 });
        k.variant_daily.entry(key("b")).or_default().insert(0, VariantStats { dispatched: 100, passed: 50, failed: 50, latency_sec_total: 0, cost_total: 0 });
        k.variant_money.entry(key("a")).or_default().insert(0, VariantMoney { revenue: 10, cost: 0 });
        k.variant_money.entry(key("b")).or_default().insert(0, VariantMoney { revenue: 500, cost: 0 });
        let out = run_pass(&mut k, &PassConfig::default(), 0);
        out.iter().find(|e| e["event"] == "SELECTION_SQUEEZED").map(|e| e["stopped"].as_str().unwrap().to_string())
    };
    assert_eq!(stopped(&src).as_deref(), Some("a"), "return first: the lower return leaves");
    let dominated_first = src.replace("return_first", "dominated_first");
    assert_eq!(stopped(&dominated_first).as_deref(), Some("b"), "dominance first: the dominated one leaves");
}

#[test]
fn strategy_choices_are_validated() {
    let codes = |src: &str| -> Vec<&'static str> {
        check_ast(&parse_edl(src).unwrap()).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
    };
    assert_eq!(codes(MONEY), Vec::<&str>::new());
    assert_eq!(codes(&MONEY.replace("[\"kelly\"]", "[\"astrology\"]")), vec!["E1402"]);
    assert_eq!(codes(&MONEY.replace("[\"kelly\"]", "[\"kelly\", \"per_unit_return\"]")), vec!["E1402"]);
}
