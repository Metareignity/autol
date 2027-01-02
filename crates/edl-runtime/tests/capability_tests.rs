//! Capability model (Foundation Phase 5): a task's `requires:` must be covered by the assigned
//! actor's `skills:`. The checker rejects the mismatch (E1101) and the kernel refuses the claim,
//! whatever kind of actor (AI or human) holds the seat.

use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;

const SRC: &str = r#"@enterprise Capable {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    *ai triager {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        skills: ["triage", "billing"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #Ticket<NEW> -> *triager
        task: "triage_ticket" { requires: ["triage", "billing"], difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 900 }
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *triager
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    match check_ast(&parse_edl(src).expect("parses")) {
        Ok(()) => vec![],
        Err(errs) => errs.into_iter().map(|e| e.code).collect(),
    }
}

fn requires(ast: &edl_ast::EnterpriseAst) -> Vec<String> {
    ast.transitions.iter().find_map(|t| t.task.as_ref()).expect("task").requires.clone()
}

#[test]
fn requires_round_trips_through_both_printers() {
    let ast = parse_edl(SRC).expect("parses");
    assert_eq!(requires(&ast), vec!["triage", "billing"]);
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
        assert_eq!(requires(&again), requires(&ast), "{printed}");
    }
}

#[test]
fn checker_rejects_a_task_the_actor_cannot_do() {
    assert_eq!(codes(SRC), Vec::<&str>::new());
    let missing = SRC.replace("skills: [\"triage\", \"billing\"]", "skills: [\"triage\"]");
    assert_ne!(missing, SRC);
    assert_eq!(codes(&missing), vec!["E1101"]);
}

#[test]
fn linker_carries_capabilities_and_requirements_into_the_net() {
    let net = CyberneticPetriNet::link(&parse_edl(SRC).unwrap()).expect("links");
    let t = net.transitions.iter().find(|t| t.task.is_some()).expect("task transition");
    assert_eq!(t.task.as_ref().unwrap().requires, vec!["triage", "billing"]);
    match &t.target {
        edl_ir::TransitionTargetKind::Actor(a) => assert_eq!(a.capabilities, vec!["triage", "billing"]),
        other => panic!("expected actor target, got {other:?}"),
    }
}

#[test]
fn kernel_refuses_a_claim_by_an_actor_missing_a_capability() {
    // The checker would reject this design; link it anyway to prove the kernel holds the line
    // on its own (e.g. a net arriving through a path that skipped the checker).
    let missing = SRC.replace("skills: [\"triage\", \"billing\"]", "skills: [\"triage\"]");
    let net = CyberneticPetriNet::link(&parse_edl(&missing).unwrap()).expect("links");
    let mut k = LiveCloudKernel::new_live(net, None);
    k.inject_tokens("#Ticket<NEW>", 1).unwrap();
    let err = k.claim_task("triager").expect_err("claim must be refused");
    let err = err.to_string();
    assert!(err.starts_with("CAPABILITY_MISSING"), "{err}");
    assert!(err.contains("lacks [billing]"), "{err}");

    let net = CyberneticPetriNet::link(&parse_edl(SRC).unwrap()).expect("links");
    let mut k = LiveCloudKernel::new_live(net, None);
    k.inject_tokens("#Ticket<NEW>", 1).unwrap();
    k.claim_task("triager").expect("capable actor claims the task");
}
