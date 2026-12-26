//! Supervisor erase cycle: never on the first tick, then once per kernel day it retires finished
//! work, removes stale worktrees and trims the consciousness log, journaling one summary.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WorkspaceSandboxManager};
use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, ProductionDriverBackend};
use std::sync::{Arc, RwLock};

const EDL: &str = r#"@enterprise Erase {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE] end: [DONE]
    #Ticket<NEW> -> #Ticket<DONE>
    @policy { erase_worktree_days: 0 }
}"#;

/// One test owns the environment (tests in a binary run in parallel).
#[test]
fn erase_cycle_runs_once_per_day_and_never_on_the_first_tick() {
    std::env::remove_var("EDSC_ERASE_CYCLE");
    let root = std::env::temp_dir().join(format!("erase_sup_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("worktrees/old_task")).unwrap();
    let log: String = (0..6_000).map(|i| format!("{{\"n\":{i}}}\n")).collect();
    std::fs::write(root.join("consciousness.jsonl"), log).unwrap();

    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)));
    kernel.write().unwrap().inject_tokens("#Ticket<DONE>", 4).unwrap();
    kernel.write().unwrap().inject_tokens("#Ticket<NEW>", 2).unwrap();
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(root.clone()),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        EDL.to_string(),
        SigningKey::from_bytes(&[9u8; 32]),
    );

    assert!(sup.run_erase_cycle().is_none(), "first tick only records the day");
    assert!(sup.run_erase_cycle().is_none(), "same day: nothing");

    kernel.write().unwrap().advance_clock(86_400.0).unwrap();
    let summary = sup.run_erase_cycle().expect("a new day runs the cycle");
    assert_eq!(summary["tokens_retired"]["#Ticket<DONE>"], 4);
    assert_eq!(summary["worktrees_removed"], 1);
    assert_eq!(summary["log_lines_dropped"], 4_000);
    assert!(!root.join("worktrees/old_task").exists());
    assert_eq!(std::fs::read_to_string(root.join("consciousness.jsonl")).unwrap().lines().count(), 2_000);

    let k = kernel.read().unwrap();
    let new_pid = k.net.find_place_by_name("#Ticket<NEW>").unwrap();
    assert!(matches!(k.net.places[new_pid.0 as usize].kind, edl_ir::PlaceKind::EntityQueue { count: 2, .. }), "live work untouched");
    drop(k);
    assert!(sup.audit_journal.read().unwrap().records().iter().any(|r| r.event_type == "ERASE_CYCLE"));

    std::env::set_var("EDSC_ERASE_CYCLE", "0");
    kernel.write().unwrap().advance_clock(86_400.0).unwrap();
    assert!(sup.run_erase_cycle().is_none(), "disabled by EDSC_ERASE_CYCLE=0");
    std::env::remove_var("EDSC_ERASE_CYCLE");
}
