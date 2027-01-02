//! Niches (Evolution Charter laws 1-5): competing variants share a niche's work by weight,
//! routing is deterministic, and per-variant measurements replay exactly from the WAL.

use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WalJournal};

const EDL: &str = r#"@enterprise Niches {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAST] end: [DONE, FAST]
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate, minimize latency]
        variant slow: #Ticket<DONE> weight 3
        variant fast: #Ticket<FAST> weight 1
    }
    #Ticket<NEW> -> #Ticket<DONE>
    #Ticket<NEW> -> #Ticket<FAST>
}"#;

fn kernel(src: &str) -> LiveCloudKernel {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).expect("links"), None)
}

fn count(k: &LiveCloudKernel, place: &str) -> u64 {
    match k.net.places[k.net.find_place_by_name(place).unwrap().0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { balance, .. } => balance as u64,
    }
}

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

/// Dispatches every queued ticket through whichever variant the kernel selects.
fn run_all(k: &mut LiveCloudKernel, passed: impl Fn(&str) -> bool) {
    while count(k, "#Ticket<NEW>") > 0 {
        let pending: Vec<_> = k.list_pending_tasks().into_iter().filter(|t| t.source_place == "#Ticket<NEW>").collect();
        assert_eq!(pending.len(), 1, "exactly one variant is offered at a time");
        let tid = edl_ir::TransitionId(pending[0].transition_id);
        let other = k.net.transitions.iter().find(|t| t.name.contains("#Ticket<NEW>") && t.id != tid).unwrap().id;
        assert!(k.try_lock_and_dispatch(other).unwrap_err().to_string().contains("NICHE_ROUTING"));
        let receipt = k.try_lock_and_dispatch(tid).expect("selected variant dispatches");
        let ok = passed(pending[0].ok_place.as_deref().unwrap_or(""));
        let now = k.clock_sec;
        k.advance_clock(now + if ok { 10.0 } else { 30.0 }).unwrap();
        k.commit_transition_completion(&receipt, ok, 1.0).unwrap();
    }
}

#[test]
fn niches_round_trip_through_both_printers() {
    let ast = parse_edl(EDL).expect("parses");
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).expect("printed EDL parses");
        assert_eq!(again.niches.len(), 1);
        assert_eq!(again.niches[0].variants, ast.niches[0].variants.iter().cloned().map(|mut v| {
            v.line = again.niches[0].variants.iter().find(|a| a.name == v.name).unwrap().line;
            v
        }).collect::<Vec<_>>());
        assert_eq!(again.niches[0].objectives, ast.niches[0].objectives);
    }
}

#[test]
fn checker_rejects_ambiguous_or_broken_niches() {
    assert!(codes(EDL).is_empty());
    assert!(codes(&EDL.replace("variant fast: #Ticket<FAST>", "variant fast: #Ticket<NOWHERE>")).contains(&"E1001"));
    assert!(codes(&EDL.replace("variant fast:", "variant slow:")).contains(&"E1002"));
    assert!(codes(&EDL.replace("weight 3", "weight 0").replace("weight 1", "weight 0")).contains(&"E1002"));
    let second = EDL.replace(
        "    #Ticket<NEW> -> #Ticket<DONE>\n",
        "    @niche Again on #Ticket<NEW> {\n        objectives: [maximize pass_rate]\n        variant only: #Ticket<DONE> weight 1\n    }\n    #Ticket<NEW> -> #Ticket<DONE>\n",
    );
    assert!(codes(&second).contains(&"E1003"));
    let stray = EDL.replace("        variant fast: #Ticket<FAST> weight 1\n", "");
    assert!(codes(&stray).contains(&"E1005"), "a transition outside the niche would compete unrouted");
}

#[test]
fn work_is_split_exactly_by_weight_and_deterministically() {
    let mut k = kernel(EDL);
    k.inject_tokens("#Ticket<NEW>", 8).unwrap();
    run_all(&mut k, |_| true);
    assert_eq!((count(&k, "#Ticket<DONE>"), count(&k, "#Ticket<FAST>")), (6, 2), "3:1 weights over 8 dispatches");

    let mut again = kernel(EDL);
    again.inject_tokens("#Ticket<NEW>", 8).unwrap();
    run_all(&mut again, |_| true);
    assert_eq!(again.compute_merkle_checkpoint().state_root_hash, k.compute_merkle_checkpoint().state_root_hash);
}

#[test]
fn variant_measurements_are_recorded_and_replay_exactly() {
    let d = std::env::temp_dir().join(format!("niche_stats_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");

    let mut k = kernel(EDL);
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Ticket<NEW>", 8).unwrap();
    // The fast variant fails; the slow one passes.
    run_all(&mut k, |ok_place| ok_place != "#Ticket<FAST>");

    let slow = &k.variant_stats["Triage::slow"];
    let fast = &k.variant_stats["Triage::fast"];
    // Failed tickets have no err path, so they return to NEW and are routed again.
    assert_eq!((slow.failed, fast.passed), (0, 0));
    assert_eq!(slow.passed, slow.dispatched);
    assert_eq!(fast.failed, fast.dispatched);
    assert_eq!(slow.passed, 8, "every ticket eventually completes");
    assert!(fast.dispatched >= 2);
    let (slow_avg, fast_avg) = (slow.latency_sec_total / slow.settled(), fast.latency_sec_total / fast.settled());
    assert!(slow_avg >= 10 && fast_avg >= 30 && slow_avg < fast_avg, "latency from lock to settle: {slow_avg} vs {fast_avg}");
    assert_eq!(k.niche_dispatches["Triage"], slow.dispatched + fast.dispatched);

    let replayed = kernel(EDL).recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_stats, k.variant_stats);
    assert_eq!(replayed.variant_daily, k.variant_daily);
    assert_eq!(replayed.variant_first_day, k.variant_first_day);
    assert_eq!(replayed.niche_dispatches, k.niche_dispatches);
}
