//! Engineered mutation (Phase 3): every operator yields a design that re-parses, verifies and
//! links; the MAP-Elites archive keeps the best variant per behaviour cell and aims the next
//! mutation at what a niche lacks.

use edl_designer::mutation::{cell, propose, Behaviour, Elite, EliteArchive, MutationError, MutationOperator};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;

const EDL: &str = r#"@enterprise Evolve {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED -> FLOW] end: [DONE, FAILED, FLOW]
    *ai bot {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *human clerk {
        headcount: 1
        shifts: 1
        wage_daily: 0
        ~dist { latency: LogNormal(2.0, 0.2), pass: Beta(9.9, 0.1), cost: Gamma(2.0, 1.0) }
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
    #Revocation<OPEN> -> *clerk
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn ast() -> edl_ast::EnterpriseAst {
    parse_edl(EDL).expect("parses")
}

fn variant_region_len(edl: &str, variant: &str) -> usize {
    let net = CyberneticPetriNet::link(&parse_edl(edl).unwrap()).unwrap();
    net.niches[0].variants.iter().find(|v| v.name == variant).unwrap().region.len()
}

#[test]
fn swap_actor_adds_a_verified_variant_with_lineage() {
    let op = MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "cheap".into() };
    let m = propose(&ast(), &op).expect("valid mutation");
    assert_eq!(m.variant, "a_swap1");
    let mutated = parse_edl(&m.edl).unwrap();
    let v = mutated.niches[0].variants.iter().find(|v| v.name == "a_swap1").unwrap();
    assert_eq!((v.weight, v.parent.as_deref()), (1, Some("a")));
    // Swapping to a seat that already competes is refused.
    let again = MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "bot".into() };
    assert!(matches!(propose(&ast(), &again), Err(MutationError::NotApplicable(_))));
    assert!(matches!(
        propose(&ast(), &MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "ghost".into() }),
        Err(MutationError::UnknownActor(_))
    ));
}

#[test]
fn add_verification_builds_a_two_step_workflow_variant() {
    let op = MutationOperator::AddVerification { niche: "Triage".into(), parent: "a".into(), verifier: "clerk".into() };
    let m = propose(&ast(), &op).expect("valid mutation");
    assert_eq!(m.variant, "a_verified1");
    assert!(m.edl.contains("A_VERIFIED1_WORK") && m.edl.contains("A_VERIFIED1_CHECK"), "{}", m.edl);
    assert_eq!(variant_region_len(&m.edl, "a_verified1"), 3, "entry + work + verification");

    // A workflow variant can be verified too (check before handing work to it).
    let flow = EDL
        .replace("        variant a: *bot weight 1\n", "        variant a: *bot weight 1\n        variant f: #Ticket<FLOW> weight 1\n")
        .replace("    #Ticket<NEW> -> *bot\n", "    #Ticket<NEW> -> #Ticket<FLOW>\n    #Ticket<FLOW> -> #Ticket<DONE>\n    #Ticket<NEW> -> *bot\n")
        .replace("end: [DONE, FAILED, FLOW]", "end: [DONE, FAILED]");
    let op = MutationOperator::AddVerification { niche: "Triage".into(), parent: "f".into(), verifier: "clerk".into() };
    let m = propose(&parse_edl(&flow).unwrap(), &op).expect("valid mutation");
    assert_eq!(variant_region_len(&m.edl, "f_verified1"), 2, "entry + verification");
}

#[test]
fn prune_removes_a_variant_but_never_the_last_routable_one() {
    let swapped = propose(&ast(), &MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "cheap".into() }).unwrap();
    let pruned = propose(&parse_edl(&swapped.edl).unwrap(), &MutationOperator::Prune { niche: "Triage".into(), variant: "a_swap1".into() })
        .expect("valid prune");
    assert!(!pruned.edl.contains("a_swap1"));
    assert!(!pruned.edl.contains("*cheap\n"), "its entry transition is gone");
    let last = propose(&ast(), &MutationOperator::Prune { niche: "Triage".into(), variant: "a".into() });
    assert!(matches!(last, Err(MutationError::NotApplicable(_))));
}

#[test]
fn capacity_bounds_mutation() {
    let full = EDL.replace("capacity: 3", "capacity: 1");
    let op = MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "cheap".into() };
    assert!(matches!(propose(&parse_edl(&full).unwrap(), &op), Err(MutationError::NotApplicable(_))));
}

fn elite(variant: &str, pass_rate: f64, cost: f64) -> Elite {
    let behaviour = Behaviour { pass_rate, latency_sec: 30.0, cost, settled: 50 };
    Elite { niche: "Triage".into(), variant: variant.into(), parent: None, cell: cell(&behaviour), behaviour, day: 1 }
}

#[test]
fn the_archive_keeps_one_elite_per_cell() {
    let mut archive = EliteArchive::default();
    assert!(archive.insert(elite("a", 0.62, 5.0)));
    assert!(!archive.insert(elite("b", 0.61, 5.0)), "worse in the same cell");
    assert!(archive.insert(elite("c", 0.65, 5.0)), "better in the same cell");
    assert!(archive.insert(elite("d", 0.95, 5.0)), "a new cell");
    assert_eq!(archive.elites.len(), 2);
    assert_eq!(cell(&Behaviour { pass_rate: 0.95, latency_sec: 30.0, cost: 0.5, settled: 1 }), (4, 2, 0));
    let json = serde_json::to_string(&archive).unwrap();
    assert_eq!(serde_json::from_str::<EliteArchive>(&json).unwrap(), archive, "persists");
}

#[test]
fn plan_targets_what_the_niche_lacks() {
    let mut archive = EliteArchive::default();
    // Accuracy below the top fifth: add verification by the cheapest other seat.
    archive.insert(elite("a", 0.7, 5.0));
    let m = archive.plan(&ast(), "Triage").expect("a mutation");
    assert_eq!(m.operator, MutationOperator::AddVerification { niche: "Triage".into(), parent: "a".into(), verifier: "cheap".into() });

    // Top accuracy reached but nothing cheaper known: hand the work to the cheapest new seat.
    let mut archive = EliteArchive::default();
    archive.insert(elite("a", 0.95, 5.0));
    let m = archive.plan(&ast(), "Triage").expect("a mutation");
    assert_eq!(m.operator, MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "cheap".into() });
    assert_eq!(archive.plan(&ast(), "Triage"), Some(m), "deterministic");
}

#[test]
fn proposals_patch_only_the_lines_they_change() {
    use edl_designer::mutation::minimal_patch;
    // A hand-formatted design (comments, spacing) must keep its formatting.
    let source = EDL.replace("    @niche Triage", "    // hand-written comment\n    @niche Triage");
    let base = parse_edl(&source).unwrap();
    for op in [
        MutationOperator::SwapActor { niche: "Triage".into(), parent: "a".into(), actor: "cheap".into() },
        MutationOperator::AddVerification { niche: "Triage".into(), parent: "a".into(), verifier: "clerk".into() },
    ] {
        let m = propose(&base, &op).unwrap();
        let mutated = parse_edl(&m.edl).unwrap();
        let patched = minimal_patch(&source, &base, &mutated).expect("patch proven equivalent");
        assert!(patched.contains("// hand-written comment"), "formatting kept");
        let old: Vec<&str> = source.lines().collect();
        let removed = old.iter().filter(|l| !patched.lines().any(|p| &p == *l)).count();
        assert!(removed <= 1, "at most the fsm line changes: {patched}");
        // And back: pruning the newcomer from the patched design is minimal too.
        let pbase = parse_edl(&patched).unwrap();
        let pruned = propose(&pbase, &MutationOperator::Prune { niche: "Triage".into(), variant: m.variant.clone() }).unwrap();
        let back = minimal_patch(&patched, &pbase, &parse_edl(&pruned.edl).unwrap()).expect("prune patch");
        assert!(!back.contains(&format!("variant {}:", m.variant)));
        assert_eq!(back, source, "mutate then prune restores the original file exactly");
    }
}
