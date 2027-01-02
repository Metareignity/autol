//! Workflow lifecycle (Evolution Charter law 8, no silent death): a deprecated workflow drains but
//! takes no new work, and a live swap never drops queued work without a declared migration.

use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;

const V1: &str = r#"@enterprise Lifecycle {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Order { id: string }
    ~fsm #Order: [OPEN -> CLOSED] end: [CLOSED]
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE] end: [DONE]
    #Order<OPEN> -> #Ticket<NEW>
    #Ticket<NEW> -> #Ticket<DONE>
}"#;

fn net(src: &str) -> CyberneticPetriNet {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    CyberneticPetriNet::link(&ast).expect("links")
}

fn count(k: &LiveCloudKernel, place: &str) -> u64 {
    let pid = k.net.find_place_by_name(place).unwrap_or_else(|| panic!("{place} exists"));
    match k.net.places[pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { balance, .. } => balance as u64,
    }
}

fn transition(k: &LiveCloudKernel, name_part: &str) -> edl_ir::TransitionId {
    k.net.transitions.iter().find(|t| t.name.contains(name_part)).map(|t| t.id).unwrap_or_else(|| panic!("{name_part}"))
}

fn kernel_with_work() -> LiveCloudKernel {
    let mut k = LiveCloudKernel::new_live(net(V1), None);
    k.inject_tokens("#Order<OPEN>", 3).unwrap();
    k.inject_tokens("#Ticket<NEW>", 2).unwrap();
    k
}

#[test]
fn lifecycle_declarations_round_trip_through_the_formatter() {
    let src = V1.replace(
        "    #Order<OPEN> -> #Ticket<NEW>",
        "    !deprecate #Ticket\n    !migrate #Ticket<NEW> -> #Ticket<DONE>\n    #Order<OPEN> -> #Ticket<NEW>",
    );
    let ast = parse_edl(&src).expect("parses");
    assert_eq!(without_lines(&ast.lifecycle).len(), 2);
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).expect("printed EDL parses");
        assert_eq!(without_lines(&again.lifecycle), without_lines(&ast.lifecycle), "{printed}");
    }
}

/// Lifecycle declarations as comparable strings (line numbers change when reformatted).
fn without_lines(l: &[edl_ast::LifecycleDecl]) -> Vec<String> {
    l.iter()
        .map(|d| match d {
            edl_ast::LifecycleDecl::Deprecate { entity, .. } => format!("deprecate {entity}"),
            edl_ast::LifecycleDecl::Migrate { from, to, .. } => format!("migrate {from} {to}"),
        })
        .collect()
}

#[test]
fn lifecycle_declarations_inside_a_holon_are_rejected() {
    let src = V1.replace(
        "    #Ticket<NEW> -> #Ticket<DONE>\n}",
        "    #Ticket<NEW> -> #Ticket<DONE>\n    @holon Pod(in: [], out: []) {\n        !deprecate #Ticket\n    }\n}",
    );
    assert!(parse_edl(&src).unwrap_err().to_string().contains("not allowed inside @holon"));
}

#[test]
fn checker_rejects_unknown_deprecations_and_migrations_into_nothing() {
    let codes = |extra: &str| -> Vec<&'static str> {
        let ast = parse_edl(&V1.replace("    #Order<OPEN> -> #Ticket<NEW>", &format!("    {extra}\n    #Order<OPEN> -> #Ticket<NEW>")))
            .expect("parses");
        check_ast(&ast).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
    };
    assert!(codes("!deprecate #Invoice").contains(&"E0901"));
    assert!(codes("!migrate #Ticket<NEW> -> #Ticket<ARCHIVED>").contains(&"E0902"));
    assert!(codes("!migrate #Ticket<NEW> -> #Ticket<DONE>").is_empty());
}

#[test]
fn a_deprecated_workflow_drains_but_takes_no_new_work() {
    let mut k = kernel_with_work();
    let deprecated = V1.replace("    #Order<OPEN> -> #Ticket<NEW>", "    !deprecate #Ticket\n    #Order<OPEN> -> #Ticket<NEW>");
    k.hot_swap_topology(net(&deprecated)).expect("deprecation swaps in");

    assert!(k.inject_tokens("#Ticket<NEW>", 1).unwrap_err().to_string().contains("DEPRECATED_INTAKE"));
    let intake = transition(&k, "#Order<OPEN>");
    assert!(k.try_lock_and_dispatch(intake).unwrap_err().to_string().contains("DEPRECATED_INTAKE"));
    assert!(k.list_pending_tasks().iter().all(|t| t.transition_id != intake.0), "intake is not scheduled");

    // In-flight tickets still finish.
    let drain = transition(&k, "#Ticket<NEW>");
    let receipt = k.try_lock_and_dispatch(drain).expect("drain runs");
    k.commit_transition_completion(&receipt, true, 0.1).unwrap();
    assert_eq!(count(&k, "#Ticket<DONE>"), 1);
    assert_eq!(count(&k, "#Order<OPEN>"), 3, "orders wait; they are not pushed into the deprecated workflow");
}

#[test]
fn a_swap_that_would_strand_work_is_refused_and_a_declared_migration_moves_it() {
    let removes_new = V1.replace("[NEW -> DONE]", "[TRIAGED -> DONE]").replace("#Ticket<NEW>", "#Ticket<TRIAGED>");

    let mut k = kernel_with_work();
    let err = k.hot_swap_topology(net(&removes_new)).unwrap_err();
    assert!(err.to_string().contains("#Ticket<NEW> (2 in flight)"), "{err}");
    assert_eq!(count(&k, "#Ticket<NEW>"), 2, "refused swap changes nothing");

    let migrated = removes_new.replace(
        "    #Order<OPEN> -> #Ticket<TRIAGED>",
        "    !migrate #Ticket<NEW> -> #Ticket<TRIAGED>\n    #Order<OPEN> -> #Ticket<TRIAGED>",
    );
    k.hot_swap_topology(net(&migrated)).expect("migration swaps in");
    assert_eq!(count(&k, "#Ticket<TRIAGED>"), 2, "queued tickets moved to the successor state");
}
