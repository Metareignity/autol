//! Erase cycle kernel primitive: only finished work in terminal states can be retired, never
//! money or live work, and every retirement replays bit-for-bit.

use edl_checker::check_ast;
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WalJournal};

const EDL: &str = r#"@enterprise Erase {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE] end: [DONE]
    #Ticket<NEW> -> #Ticket<DONE>
}"#;

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).expect("links"), None)
}

fn count(k: &LiveCloudKernel, place: &str) -> u64 {
    match k.net.places[k.net.find_place_by_name(place).unwrap().0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { balance, .. } => balance as u64,
    }
}

#[test]
fn only_terminal_states_are_terminal() {
    let k = kernel();
    let names: Vec<&str> = k.terminal_places().iter().map(|p| k.net.places[p.0 as usize].name.as_str()).collect();
    assert_eq!(names, vec!["#Ticket<DONE>"]);
}

#[test]
fn money_and_live_work_can_never_be_retired() {
    let mut k = kernel();
    k.inject_tokens("#Ticket<NEW>", 2).unwrap();
    assert!(k.retire_tokens("$Treasury", 10).unwrap_err().to_string().contains("RETIRE_REFUSED"));
    assert!(k.retire_tokens("#Ticket<NEW>", 1).unwrap_err().to_string().contains("RETIRE_REFUSED"));
    assert_eq!(count(&k, "#Ticket<NEW>"), 2);
    assert_eq!(count(&k, "$Treasury"), 100);
}

#[test]
fn finished_work_is_retired_journaled_and_replays_exactly() {
    let d = std::env::temp_dir().join(format!("erase_cycle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");

    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Ticket<DONE>", 5).unwrap();
    assert_eq!(k.retire_tokens("#Ticket<DONE>", 3).unwrap(), 3);
    assert_eq!(k.retire_tokens("#Ticket<DONE>", 99).unwrap(), 2, "never more than is queued");
    assert_eq!(k.retire_tokens("#Ticket<DONE>", 1).unwrap(), 0);
    assert_eq!(count(&k, "#Ticket<DONE>"), 0);

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.compute_merkle_checkpoint().state_root_hash, k.compute_merkle_checkpoint().state_root_hash);
    assert_eq!(count(&replayed, "#Ticket<DONE>"), 0);
}
