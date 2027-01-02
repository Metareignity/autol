//! Stage 8 of docs/PRIMITIVES_PLAN.md: one evolution path. Every proposal, typed mutation or an
//! actor's own EDL, is a typed edit proven by the same `prove` (parse, checker, link).

use edl_designer::{
    graft, prove, OrganismCapabilityRequest, WorkflowEvolutionEngine, WorkflowProposalRequest, WorkflowSynthesizeRequest,
    WorkflowTier,
};
use edl_parser::parse_edl;

const BASE: &str = r#"@enterprise Shop {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Task { id: string }
    ~fsm #Task: [OPEN -> CLOSED] end: [CLOSED] // lifecycle
    #Task<OPEN> -> #Task<CLOSED>
}
"#;

/// A new, self-contained workflow (valid on its own).
const NOTE: &str = "#entity Note { id: string }
~fsm #Note: [NEW -> FILED] end: [FILED]
#Note<NEW> -> #Note<FILED>";

#[test]
fn graft_adds_states_and_declarations_as_a_minimal_diff() {
    let (edl, proven) =
        graft(BASE, Some("Task"), &["CHECKED".into()], &["CHECKED".into()], "#Task<OPEN> -> #Task<CHECKED>", &["why".into()]).unwrap();
    assert!(edl.contains("~fsm #Task: [OPEN -> CHECKED -> CLOSED] end: [CLOSED, CHECKED] // lifecycle"), "{edl}");
    assert!(edl.starts_with("@enterprise Shop {\n    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }\n"), "untouched lines stay as written");
    assert!(edl.contains("    // why\n"));
    assert_eq!(proven.ast.transitions.len(), 2);
}

#[test]
fn a_fragment_cannot_escape_the_enterprise() {
    for evil in ["} @enterprise Evil { $ledger Loot<USD> { init: 1, floor: 0 }", "}", "#Task<OPEN> -> #Task<CLOSED> }\n}"] {
        assert!(graft(BASE, None, &[], &[], evil, &[]).is_err(), "{evil:?} must not parse as declarations");
    }
}

#[test]
fn notes_cannot_smuggle_code() {
    let note = "harmless\n    $ledger Loot<USD> { init: 999, floor: 0 }".to_string();
    let (edl, proven) = graft(BASE, None, &[], &[], NOTE, &[note]).unwrap();
    assert!(proven.ast.ledgers.iter().all(|l| l.name != "Loot"), "{edl}");
}

#[test]
fn an_invalid_graft_is_refused_by_the_proof() {
    let err = graft(BASE, None, &[], &[], "#Task<OPEN> -> #Ghost<NOWHERE>", &[]).unwrap_err();
    assert!(err.to_string().contains("invalid"), "{err}");
    assert!(prove(BASE).is_ok());
}

fn request(fragment: Option<&str>) -> OrganismCapabilityRequest {
    OrganismCapabilityRequest::Intent(WorkflowSynthesizeRequest {
        actor_id: "clerk".into(),
        intent: "hire a sales team and clean everything".into(),
        department: None,
        edl_fragment: fragment.map(str::to_string),
        entity: None,
        new_states: Vec::new(),
        new_ends: Vec::new(),
    })
}

#[test]
fn intent_text_never_decides_structure() {
    let ast = parse_edl(BASE).unwrap();
    let err = WorkflowEvolutionEngine::compile_organism_request(&request(None), &ast).unwrap_err();
    assert!(err.to_string().contains("SYNTHESIS_NEEDS_EDL"), "{err}");
    let plan = WorkflowEvolutionEngine::compile_organism_request(&request(Some("#Task<CLOSED> -> #Task<OPEN>")), &ast).unwrap();
    assert_eq!(plan.proposal.edl_fragment, "#Task<CLOSED> -> #Task<OPEN>", "the keywords hired nobody");
    assert_eq!(plan.proposal.tier, WorkflowTier::Tier1LocalCraft);
}

#[test]
fn tier_follows_what_the_proposal_touches() {
    let ast = parse_edl(BASE).unwrap();
    let tier = |f: &str| WorkflowEvolutionEngine::compile_organism_request(&request(Some(f)), &ast).unwrap().proposal.tier;
    assert_eq!(tier("#Task<CLOSED> -> #Task<OPEN>\n    spend: $Treasury => 5"), WorkflowTier::Tier3Constitutional);
    assert_eq!(tier("@policy { lease_sec: 60 }"), WorkflowTier::Tier3Constitutional);
    let seat = "*machine Bot {\n driver: \"ai-worker\"\n ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }\n}";
    assert_eq!(tier(seat), WorkflowTier::Tier2InterDepartmental);
}

#[test]
fn merge_and_canary_share_the_graft() {
    let proposal = WorkflowProposalRequest {
        proposer: "clerk".into(),
        title: "reopen".into(),
        rationale: "line one\nline two".into(),
        tier: WorkflowTier::Tier1LocalCraft,
        entity: None,
        new_states: Vec::new(),
        new_ends: Vec::new(),
        edl_fragment: NOTE.into(),
    };
    let merged = WorkflowEvolutionEngine::merge_proposal_into_edl(BASE, &proposal).unwrap();
    let (canaried, report, _) = WorkflowEvolutionEngine::evaluate_and_canary_test(BASE, &proposal).unwrap();
    assert_eq!(merged, canaried);
    assert!(report.passed);
    assert!(!merged.contains("\nline two"), "multi-line rationale stays inside one comment");
}
