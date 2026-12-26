//! Anything that receives work competes the same way: an actor seat, a workflow, a department.
//! A variant's region is what is reachable only through it, and a unit of work is measured end
//! to end across that region (entry to exit), so whole workflows and departments are compared,
//! not just their first step.

use edl_checker::check_ast;
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WalJournal};

/// Two competing workflows (2 and 3 steps) feeding shared downstream work.
const WORKFLOWS: &str = r#"@enterprise Flows {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Order { id: string }
    ~fsm #Order: [NEW -> LEAN_1 -> LEAN_2 -> HEAVY_1 -> HEAVY_2 -> HEAVY_3 -> DONE -> SHIPPED] end: [SHIPPED]
    @niche Fulfil on #Order<NEW> {
        objectives: [maximize pass_rate, minimize latency]
        variant lean: #Order<LEAN_1> weight 1
        variant heavy: #Order<HEAVY_1> weight 1
    }
    #Order<NEW> -> #Order<LEAN_1>
    #Order<NEW> -> #Order<HEAVY_1>
    #Order<LEAN_1> -> #Order<LEAN_2>
    #Order<LEAN_2> -> #Order<DONE>
    #Order<HEAVY_1> -> #Order<HEAVY_2>
    #Order<HEAVY_2> -> #Order<HEAVY_3>
    #Order<HEAVY_3> -> #Order<DONE>
    #Order<DONE> -> #Order<SHIPPED>
}"#;

/// Two competing departments (holons), each running its own internal workflow.
const DEPARTMENTS: &str = r#"@enterprise Depts {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> A_IN -> A_WORK -> B_IN -> B_WORK -> DONE] end: [DONE]
    @niche Support on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant alpha: #Ticket<A_IN> weight 1
        variant beta: #Ticket<B_IN> weight 1
    }
    #Ticket<NEW> -> #Ticket<A_IN>
    #Ticket<NEW> -> #Ticket<B_IN>
    @holon Alpha(in: [#Ticket<A_IN>], out: []) {
        #Ticket<A_IN> -> #Ticket<A_WORK>
        #Ticket<A_WORK> -> #Ticket<DONE>
    }
    @holon Beta(in: [#Ticket<B_IN>], out: []) {
        #Ticket<B_IN> -> #Ticket<B_WORK>
        #Ticket<B_WORK> -> #Ticket<DONE>
    }
}"#;

fn net(src: &str) -> CyberneticPetriNet {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    CyberneticPetriNet::link(&ast).expect("links")
}

fn names(net: &CyberneticPetriNet, variant: &str) -> Vec<String> {
    let v = net.niches[0].variants.iter().find(|v| v.name == variant).unwrap();
    v.region.iter().map(|t| net.transitions[t.0 as usize].name.clone()).collect()
}

fn count(k: &LiveCloudKernel, place: &str) -> u64 {
    match k.net.places[k.net.find_place_by_name(place).unwrap().0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { balance, .. } => balance as u64,
    }
}

/// Fires the transition leaving `from` (10 s later), passing or failing it.
fn step(k: &mut LiveCloudKernel, from: &str, passed: bool) {
    let source = k.net.find_place_by_name(from).unwrap();
    let tid = if k.net.niches.iter().any(|n| n.source == source) {
        let niche = k.net.niches.iter().find(|n| n.source == source).unwrap().clone();
        k.selected_variant(&niche).unwrap()
    } else {
        k.net.transitions.iter().find(|t| t.source_place == source).unwrap().id
    };
    let receipt = k.try_lock_and_dispatch(tid).expect("dispatches");
    let now = k.clock_sec;
    k.advance_clock(now + 10.0).unwrap();
    k.commit_transition_completion(&receipt, passed, 10.0).unwrap();
}

#[test]
fn a_workflow_variant_owns_the_steps_only_it_reaches() {
    let net = net(WORKFLOWS);
    let lean = names(&net, "lean");
    let heavy = names(&net, "heavy");
    assert_eq!(lean.len(), 3, "entry + 2 steps: {lean:?}");
    assert_eq!(heavy.len(), 4, "entry + 3 steps: {heavy:?}");
    for shared in [&lean, &heavy] {
        assert!(!shared.iter().any(|n| n.contains("#Order<DONE>") && n.contains("SHIPPED")), "shared downstream belongs to neither");
    }
    let place = |n: &str| net.find_place_by_name(n).unwrap();
    let v = &net.niches[0].variants[0];
    assert_eq!(v.region_places, vec![place("#Order<LEAN_1>"), place("#Order<LEAN_2>")]);
}

#[test]
fn a_department_variant_owns_its_internal_workflow() {
    let net = net(DEPARTMENTS);
    for (variant, holon) in [("alpha", "Alpha"), ("beta", "Beta")] {
        let v = net.niches[0].variants.iter().find(|v| v.name == variant).unwrap();
        assert_eq!(v.region.len(), 3, "entry + the department's 2 steps");
        let inside: Vec<&str> = v.region[1..].iter().map(|t| net.transitions[t.0 as usize].holon.as_str()).collect();
        assert!(inside.iter().all(|h| h.contains(holon)), "{variant}: {inside:?}");
    }
}

#[test]
fn workflows_are_measured_end_to_end_and_replay_exactly() {
    let d = std::env::temp_dir().join(format!("variant_region_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = LiveCloudKernel::new_live(net(WORKFLOWS), None);
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Order<NEW>", 2).unwrap();

    // Weighted round robin 1:1 sends one order into each workflow.
    step(&mut k, "#Order<NEW>", true);
    step(&mut k, "#Order<NEW>", true);
    assert_eq!((count(&k, "#Order<LEAN_1>"), count(&k, "#Order<HEAVY_1>")), (1, 1));
    let entered = |k: &LiveCloudKernel, v: &str| k.variant_stats[&format!("Fulfil::{v}")].clone();
    assert_eq!(entered(&k, "lean").passed, 0, "entering is not finishing");

    // Lean: two clean steps. Heavy: its middle step fails once (retried in place), then passes.
    step(&mut k, "#Order<LEAN_1>", true);
    step(&mut k, "#Order<LEAN_2>", true);
    step(&mut k, "#Order<HEAVY_1>", true);
    step(&mut k, "#Order<HEAVY_2>", false);
    step(&mut k, "#Order<HEAVY_2>", true);
    step(&mut k, "#Order<HEAVY_3>", true);
    // Shared downstream work is nobody's.
    step(&mut k, "#Order<DONE>", true);

    let (lean, heavy) = (entered(&k, "lean"), entered(&k, "heavy"));
    assert_eq!((lean.dispatched, lean.passed, lean.failed), (1, 1, 0));
    assert_eq!((heavy.dispatched, heavy.passed, heavy.failed), (1, 1, 1), "an inner failure counts against the workflow");
    // Lean was locked in at t=0 and left at t=40; heavy was locked in at t=10 and left at t=80.
    assert_eq!(lean.latency_sec_total, 40, "latency runs from entry to exit");
    assert_eq!(heavy.latency_sec_total, 70);

    let replayed = LiveCloudKernel::new_live(net(WORKFLOWS), None).recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_stats, k.variant_stats);
    assert_eq!(replayed.variant_daily, k.variant_daily);
}

#[test]
fn a_unit_leaving_a_department_closes_its_measurement() {
    let mut k = LiveCloudKernel::new_live(net(DEPARTMENTS), None);
    k.inject_tokens("#Ticket<NEW>", 2).unwrap();
    step(&mut k, "#Ticket<NEW>", true);
    step(&mut k, "#Ticket<NEW>", true);
    step(&mut k, "#Ticket<B_IN>", true);
    step(&mut k, "#Ticket<B_WORK>", true);
    let beta = &k.variant_stats["Support::beta"];
    assert_eq!((beta.dispatched, beta.passed, beta.failed), (1, 1, 0));
    assert_eq!(k.variant_locks.get("Support::beta").map_or(0, |q| q.len()), 0, "the unit has left");
    assert_eq!(k.variant_locks.get("Support::alpha").map_or(0, |q| q.len()), 1, "alpha's unit is still inside");
}
