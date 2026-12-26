//! Survival by solvency (Evolution Charter law 3): variants earn and spend attributed money; only
//! live revenue counts; a variant is judged only after its runway, on its margin over a window.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::{is_bankrupt, window_margin};
use edl_runtime::{LiveCloudKernel, VariantMoney, WalJournal};
use std::collections::BTreeMap;

const EDL: &str = r#"@enterprise Money {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAST] end: [DONE, FAST]
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant slow: #Ticket<DONE> weight 1
        variant fast: #Ticket<FAST> weight 1
    }
    #Ticket<NEW> -> #Ticket<DONE>
    #Ticket<NEW> -> #Ticket<FAST>
}"#;

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).expect("links"), None)
}

#[test]
fn attributed_money_is_booked_simulated_revenue_never_counts_and_it_replays() {
    let d = std::env::temp_dir().join(format!("solvency_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");

    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.record_revenue_attributed(120, "stripe:evt_1", true, Some("Triage::slow")).unwrap();
    k.record_revenue_attributed(999, "stripe:evt_test", false, Some("Triage::slow")).unwrap();
    k.charge_operating_cost_attributed("$Treasury", 30, "llm_tokens", Some("Triage::slow")).unwrap();
    k.charge_operating_cost_attributed("$Treasury", 50, "llm_tokens", Some("Triage::fast")).unwrap();

    assert_eq!(k.variant_money["Triage::slow"][&0], VariantMoney { revenue: 120, cost: 30 }, "test-mode revenue excluded");
    assert_eq!(k.variant_money["Triage::fast"][&0], VariantMoney { revenue: 0, cost: 50 });

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_money, k.variant_money);
}

#[test]
fn bankruptcy_needs_a_full_runway_and_a_negative_window_margin() {
    let mut days = BTreeMap::new();
    days.insert(1, VariantMoney { revenue: 10, cost: 40 });
    days.insert(5, VariantMoney { revenue: 0, cost: 10 });
    days.insert(9, VariantMoney { revenue: 100, cost: 0 });

    assert_eq!(window_margin(&days, 7, 7), -40, "days 1..=7");
    assert!(!is_bankrupt(Some(1), Some(&days), 7, 7), "still inside the runway");
    assert!(is_bankrupt(Some(1), Some(&days), 8, 7), "runway over, margin negative");
    assert!(!is_bankrupt(Some(1), Some(&days), 9, 7), "the window now includes the profitable day");
    assert!(!is_bankrupt(None, Some(&days), 30, 7), "a variant that never worked is not judged");
}
