use edl_ast::{
    AccuracyTier, ActorDecl, ActorKind, ComparisonOp, DifficultyBand, DistBlock, DistSpec,
    EnterpriseAst, EntityDecl, FsmDecl, GuardClause, HolonDecl, LedgerDecl, ParamValue, Policy,
    RiskTier, SettleClause, SettleKind, SpendClause, StateRef, TaskSpecDecl, TransitionDecl,
    TransitionTarget, WhenBranch,
};
use std::collections::BTreeMap;

fn empty_enterprise(name: &str) -> EnterpriseAst {
    EnterpriseAst {
        name: name.to_string(),
        ledgers: Vec::new(),
        entities: Vec::new(),
        fsms: Vec::new(),
        constitutions: Vec::new(),
        probes: Vec::new(),
        registers: Vec::new(),
        controllers: Vec::new(),
        mutations: Vec::new(),
        actors: Vec::new(),
        transitions: Vec::new(),
        holons: Vec::new(),
        port_wires: Vec::new(),
        lifecycle: Vec::new(),
        niches: Vec::new(),
        stewards: None,
        blind_spots: None,
        fair_pay: None,
        revocations: Vec::new(),
        cost_exceptions_to: None,
        policy: Policy::new(),
        schedules: Vec::new(),
        channels: Vec::new(),
        senses: Vec::new(),
        priority: Vec::new(),
        ingress: Vec::new(),
        egress: Vec::new(),
        decisions: Vec::new(),
        compliance_profiles: Vec::new(),
        line: 1,
    }
}

fn sample_ledger(name: &str, init: i128) -> LedgerDecl {
    LedgerDecl {
        name: name.to_string(),
        unit: "USD".to_string(),
        init,
        floor: 0,
        burn_rate_daily: 0.0,
        role: None,
        line: 1,
    }
}

fn sample_actor(name: &str) -> ActorDecl {
    ActorDecl {
        name: name.to_string(),
        kind: ActorKind::Ai,
        driver: "agy".to_string(),
        headcount: 1,
        wage_daily: 0,
        level: None,
        shifts: 1,
        dist: DistBlock {
            latency: DistSpec::LogNormal {
                mu: 1.0,
                sigma: 0.1,
            },
            pass: DistSpec::Beta {
                alpha: 9.0,
                beta: 1.0,
            },
            cost: DistSpec::Gamma {
                shape: 1.0,
                scale: 1.0,
            },
        },
        line: 1,
        allow_tools: Vec::new(),
        deny_tools: Vec::new(),
        workspace: None,
        persistence: false,
        spend_cap: None,
        accounts: Vec::new(),
        contract: None,
        skills: Vec::new(),
        team: None,
        scope: vec!["jobs/*".to_string()],
        reports_to: None,
        evolution: None,
        scale_policy: None,
    }
}

fn sample_transition(
    source_entity: &str,
    source_state: &str,
    target_actor: &str,
    spend_ledger: &str,
) -> TransitionDecl {
    TransitionDecl {
        source: StateRef {
            entity: source_entity.to_string(),
            state: source_state.to_string(),
        },
        target: TransitionTarget::Actor(target_actor.to_string()),
        spends: vec![SpendClause {
            ledger: spend_ledger.to_string(),
            amount: ParamValue::Fixed(10),
            line: 1,
        }],
        guards: Vec::new(),
        ok_target: Some(StateRef {
            entity: source_entity.to_string(),
            state: "DONE".to_string(),
        }),
        err_target: None,
        settles: Vec::new(),
        inhibitors: Vec::new(),
        when_branches: Vec::new(),
        task: None,
        line: 1,
    }
}

#[test]
fn canonicalize_resolves_local_parent_qualified_and_unknown_names() {
    let mut ast = empty_enterprise("ScopedCorp");
    ast.ledgers.push(sample_ledger("GlobalCash", 10_000));

    let child = HolonDecl {
        name: "Sub".to_string(),
        in_ports: Vec::new(),
        out_ports: Vec::new(),
        ledgers: vec![sample_ledger("Cash", 500)],
        entities: Vec::new(),
        fsms: Vec::new(),
        constitutions: Vec::new(),
        probes: Vec::new(),
        registers: Vec::new(),
        controllers: Vec::new(),
        mutations: Vec::new(),
        actors: vec![sample_actor("worker")],
        transitions: vec![
            // Resolves local Cash -> Parent_Sub_Cash
            sample_transition("Job", "OPEN", "worker", "Cash"),
            // Resolves dot-qualified Parent.Sub.Cash -> Parent_Sub_Cash
            sample_transition("Job", "OPEN", "worker", "Parent.Sub.Cash"),
            // Unknown ledger name remains untouched (no panic)
            sample_transition("Job", "OPEN", "worker", "NoSuch.Ledger"),
            // Single dot edge case must never panic on split_last
            sample_transition("Job", "OPEN", "worker", "."),
        ],
        holons: Vec::new(),
        port_wires: Vec::new(),
        line: 1,
    };

    let parent = HolonDecl {
        name: "Parent".to_string(),
        in_ports: Vec::new(),
        out_ports: Vec::new(),
        ledgers: vec![sample_ledger("Cash", 2_000)],
        entities: Vec::new(),
        fsms: Vec::new(),
        constitutions: Vec::new(),
        probes: Vec::new(),
        registers: Vec::new(),
        controllers: Vec::new(),
        mutations: Vec::new(),
        actors: vec![sample_actor("lead")],
        transitions: vec![sample_transition("Job", "OPEN", "lead", "Cash")],
        holons: vec![child],
        port_wires: Vec::new(),
        line: 1,
    };

    ast.holons.push(parent);
    let flat = ast.canonicalize_fractal_tree();

    assert!(flat.ledgers.iter().any(|l| l.name == "GlobalCash"));
    assert!(flat.ledgers.iter().any(|l| l.name == "Parent_Cash"));
    assert!(flat.ledgers.iter().any(|l| l.name == "Parent_Sub_Cash"));
    let all_tx: Vec<_> = flat
        .transitions
        .iter()
        .chain(flat.holons.iter().flat_map(|h| h.transitions.iter()))
        .collect();
    assert!(all_tx
        .iter()
        .any(|t| t.spends.iter().any(|s| s.ledger == "Parent_Sub_Cash")));
    assert!(all_tx
        .iter()
        .any(|t| t.spends.iter().any(|s| s.ledger == "NoSuch.Ledger")));
    assert!(all_tx
        .iter()
        .any(|t| t.spends.iter().any(|s| s.ledger == ".")));
}

#[test]
fn formatter_renders_all_transition_clauses_without_panicking() {
    let mut ast = empty_enterprise("FmtCorp");
    ast.ledgers.push(sample_ledger("Cash", 1000));
    ast.ledgers.push(sample_ledger("Payroll", 500));
    ast.entities.push(EntityDecl {
        name: "Job".to_string(),
        fields: vec![("id".to_string(), "string".to_string())],
        field_tags: BTreeMap::new(),
        line: 1,
    });
    ast.fsms.push(FsmDecl {
        entity: "Job".to_string(),
        states: vec!["OPEN".to_string(), "DONE".to_string()],
        start: 1,
        ends: vec!["DONE".to_string()],
        line: 1,
    });
    ast.actors.push(sample_actor("worker"));

    let mut t = sample_transition("Job", "OPEN", "worker", "Cash");
    t.task = Some(TaskSpecDecl {
        task_type: "audit".to_string(),
        domain: None,
        category: None,
        difficulty: DifficultyBand::D2Scoped,
        accuracy: AccuracyTier::Critical,
        risk: RiskTier::High,
        sla_seconds: Some(900),
        budget_usd: None,
        verify: Vec::new(),
        min_tests: None,
        requires: vec!["security".to_string()],
        review: true,
        call: Some("stripe.refund".to_string()),
        line: 1,
    });
    t.guards.push(GuardClause {
        constitution: "Solvency".to_string(),
        invariant_ident: "Cash".to_string(),
        line: 1,
    });
    t.settles.push(SettleClause {
        kind: SettleKind::SettleNet,
        from_ledger: "Cash".to_string(),
        to_ledger: "Payroll".to_string(),
        amount: ParamValue::Fixed(50),
        line: 1,
    });
    t.inhibitors.push(StateRef {
        entity: "Job".to_string(),
        state: "FROZEN".to_string(),
    });
    t.when_branches.push(WhenBranch {
        condition_ledger: "Cash".to_string(),
        op: ComparisonOp::Gte,
        threshold: ParamValue::Fixed(100),
        target: StateRef {
            entity: "Job".to_string(),
            state: "DONE".to_string(),
        },
        line: 1,
    });
    t.err_target = Some(StateRef {
        entity: "Job".to_string(),
        state: "OPEN".to_string(),
    });
    ast.transitions.push(t);

    let out = edl_ast::format_enterprise(&ast);
    assert!(out.contains("task: \"audit\""));
    assert!(out.contains("review: independent"));
    assert!(out.contains("call: \"stripe.refund\""));
    assert!(out.contains("spend: $Cash => 10"));
    assert!(out.contains("guard: !Solvency.Cash"));
    assert!(out.contains("settle_net: $Cash => $Payroll(50)"));
    assert!(out.contains("inhibited_by: #Job<FROZEN>"));
    assert!(out.contains("when: [$Cash >= 100 => #Job<DONE>]"));
    assert!(out.contains("ok: -> #Job<DONE>"));
    assert!(out.contains("err: ?escalate -> #Job<OPEN>"));
}
