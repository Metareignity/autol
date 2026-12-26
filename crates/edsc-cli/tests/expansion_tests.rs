//! Expansion (Phase 7): speciation of a saturated niche into its downstream work, two isolated
//! tenants on one runtime, and a shared genome (mutation patterns only, never data) that lets a
//! new tenant start from what worked elsewhere.

use edl_designer::mutation::{minimal_patch, propose, speciation_site, EliteArchive, MutationOperator, SharedGenome};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::PassConfig;
use edl_runtime::sim::{MarketSim, Segment, VariantTruth};
use edl_runtime::tenant::{TenantId, TenantManager, TenantQuota};
use edl_runtime::LiveCloudKernel;

const EDL: &str = r#"@enterprise Expand {
    $ledger Treasury<USD> { init: 100000, floor: 0, role: operating }
    #entity Order { id: string }
    ~fsm #Order: [NEW -> A -> B -> PACKED -> SHIPPED -> COURIER] end: [SHIPPED, COURIER]
    *ai packer {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["orders/*"]
        skills: ["packing"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(2.0, 1.0) }
    }
    *ai packer_lite {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "codex"
        scope: ["orders/*"]
        skills: ["packing"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 0.5) }
    }
    @niche Fulfil on #Order<NEW> {
        objectives: [maximize pass_rate, minimize cost]
        capacity: 2
        variant a: #Order<A> weight 1
        variant b: #Order<B> weight 1
    }
    #Order<NEW> -> #Order<A>
    #Order<NEW> -> #Order<B>
    #Order<A> -> #Order<PACKED>
    #Order<B> -> #Order<PACKED>
    #Order<PACKED> -> *packer
        ok: -> #Order<SHIPPED>
        err: ?escalate -> #Order<NEW>
    #Order<PACKED> -> #Order<COURIER>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *packer
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

#[test]
fn a_saturated_niche_speciates_into_its_downstream_work() {
    let ast = parse_edl(EDL).unwrap();
    let op = speciation_site(&ast, "Fulfil").expect("a downstream site");
    let MutationOperator::Speciate { source, name, .. } = &op else { panic!("{op:?}") };
    assert_eq!(source.to_string(), "#Order<PACKED>");
    assert_eq!(name, "Fulfil_packed");
    let m = propose(&ast, &op).expect("verified");
    let mutated = parse_edl(&m.edl).unwrap();
    let child = mutated.niches.iter().find(|n| &n.name == name).unwrap();
    assert_eq!(child.variants.len(), 2, "both packing routes compete");
    assert_eq!(child.capacity, Some(2), "inherits the parent's capacity");
    // Minimal diff: only the new niche lines are added.
    let patched = minimal_patch(EDL, &ast, &mutated).expect("patch");
    assert_eq!(patched.lines().count(), EDL.lines().count() + child.to_edl("    ").lines().count());
    // Nothing left to speciate into once the site has a niche.
    assert_eq!(speciation_site(&mutated, "Fulfil"), None);
}

#[test]
fn two_tenants_run_isolated_on_one_runtime() {
    let net = CyberneticPetriNet::link(&parse_edl(EDL).unwrap()).unwrap();
    let mut manager = TenantManager::new();
    let quota = TenantQuota::default();
    let (acme, globex) = (TenantId::new("acme"), TenantId::new("globex"));
    manager.register_tenant(acme.clone(), quota.clone(), 0.0);
    manager.register_tenant(globex.clone(), quota, 0.0);
    let mut kernels = [LiveCloudKernel::new_live(net.clone(), None), LiveCloudKernel::new_live(net, None)];
    let truths = || {
        vec![
            VariantTruth { variant: "a".into(), pass_pct: 95, cost_per_unit: 10, hours_per_unit: 1.0 },
            VariantTruth { variant: "b".into(), pass_pct: 70, cost_per_unit: 4, hours_per_unit: 1.0 },
        ]
    };
    let seg = |demand| vec![Segment { name: "all".into(), demand, cap: 80, min_pass_pct: 60, price: 30, growth_pct: 5, churn_pct: 10 }];
    let mut markets = [MarketSim::new("Fulfil", truths(), seg(20), "$Treasury", 1), MarketSim::new("Fulfil", truths(), seg(5), "$Treasury", 2)];
    let before_globex = manager.compute_tenant_state_root(&globex, &kernels[1]);
    for day in 0..30 {
        markets[0].run_day(&mut kernels[0], day, &PassConfig::default()).unwrap();
    }
    // Tenant acme's month leaves tenant globex untouched.
    assert_eq!(manager.compute_tenant_state_root(&globex, &kernels[1]), before_globex);
    for day in 0..30 {
        markets[1].run_day(&mut kernels[1], day, &PassConfig::default()).unwrap();
    }
    assert_ne!(manager.compute_tenant_state_root(&acme, &kernels[0]), manager.compute_tenant_state_root(&globex, &kernels[1]));
    assert_ne!(markets[0].total_revenue, markets[1].total_revenue, "separate markets, separate books");
    assert_ne!(TenantManager::storage_key(&acme, "wal"), TenantManager::storage_key(&globex, "wal"), "namespaced storage");
}

#[test]
fn a_new_tenant_starts_from_the_shared_genome() {
    let src = EDL
        .replace("        variant a: #Order<A> weight 1\n        variant b: #Order<B> weight 1\n", "        variant a: *packer weight 1\n")
        .replace("    #Order<NEW> -> #Order<A>\n    #Order<NEW> -> #Order<B>\n", "    #Order<NEW> -> *packer\n        ok: -> #Order<SHIPPED>\n        err: ?escalate -> #Order<NEW>\n")
        .replace("    #Order<A> -> #Order<PACKED>\n    #Order<B> -> #Order<PACKED>\n", "    #Order<SHIPPED> -> #Order<PACKED>\n")
        .replace("end: [SHIPPED, COURIER]", "end: [A, B, COURIER]");
    let ast = parse_edl(&src).unwrap();
    edl_checker::check_ast(&ast).unwrap_or_else(|e| panic!("{e:?}"));
    let objectives = ast.niches[0].objectives.clone();
    // Another tenant learned: seat swaps are usually kept here, added verification reverted.
    let mut elsewhere = SharedGenome::default();
    for _ in 0..8 {
        elsewhere.record("swap_actor", &objectives, true);
        elsewhere.record("add_verification", &objectives, false);
    }
    let mut genome = SharedGenome::default();
    genome.merge(&elsewhere);
    assert!(genome.keep_rate("swap_actor", &objectives) > genome.keep_rate("add_verification", &objectives));

    let fresh = EliteArchive::default();
    let m = fresh.plan_with_genome(&ast, "Fulfil", &genome).expect("a first mutation");
    assert_eq!(m.operator, MutationOperator::SwapActor { niche: "Fulfil".into(), parent: "a".into(), actor: "packer_lite".into() });
    // Without pooled evidence, priors are equal and the declared order stands.
    let m = fresh.plan_with_genome(&ast, "Fulfil", &SharedGenome::default()).unwrap();
    assert_eq!(m.operator.kind(), "swap_actor", "equal priors keep the declared order (swaps first)");
}
