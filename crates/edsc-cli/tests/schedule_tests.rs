//! Stage 5 of docs/PRIMITIVES_PLAN.md (first slice): the clock primitive (`@every`) and primitive
//! calls (`call:` on seats with driver `primitive`) turn supervisor departments into declared
//! workflows. A declared department is no longer self-scheduled by the supervisor.

use ed25519_dalek::SigningKey;
use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, VariantStats, WalJournal, WorkspaceSandboxManager};
use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, ProductionDriverBackend};
use std::sync::{Arc, RwLock};

const DAY: f64 = 86_400.0;

const EDL: &str = r#"@enterprise Scheduled {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> A -> B] end: [A, B]
    #entity Ops { id: string }
    ~fsm #Ops: [SELECTION_DUE -> DONE -> FAILED] end: [DONE, FAILED]
    *machine runner {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "primitive"
        ~dist { latency: LogNormal(0.1, 0.1), pass: Beta(9.9, 0.1), cost: Gamma(0.1, 0.1) }
    }
    @every 1 day -> #Ops<SELECTION_DUE>
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant a: #Ticket<A> weight 3
        variant b: #Ticket<B> weight 1
    }
    #Ticket<NEW> -> #Ticket<A>
    #Ticket<NEW> -> #Ticket<B>
    #Ops<SELECTION_DUE> -> *runner
        task: "selection" { call: "selection_pass", difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 600 }
        ok: -> #Ops<DONE>
        err: ?escalate -> #Ops<FAILED>
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

fn count(k: &LiveCloudKernel, place: &str) -> u64 {
    match k.net.places[k.net.find_place_by_name(place).unwrap().0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { .. } => 0,
    }
}

#[test]
fn schedules_and_calls_round_trip_and_are_checked() {
    let ast = parse_edl(EDL).unwrap();
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
        assert_eq!(again.schedules.len(), 1);
        assert_eq!(again.schedules[0].period_sec, 86_400);
        assert!(printed.contains("call: \"selection_pass\""), "{printed}");
    }
    assert_eq!(codes(EDL), Vec::<&str>::new());
    assert_eq!(codes(&EDL.replace("-> #Ops<SELECTION_DUE>\n    @niche", "-> #Ops<NOWHERE>\n    @niche")), vec!["E1501"]);
    assert_eq!(codes(&EDL.replace("call: \"selection_pass\"", "call: \"launch_rockets\"")), vec!["E1502"]);
    assert_eq!(codes(&EDL.replace("driver: \"primitive\"", "driver: \"claude\"")), vec!["E1503"], "calls only on primitive seats");
    assert_eq!(codes(&EDL.replace("call: \"selection_pass\", ", "")), vec!["E1503"], "primitive seats only take calls");
}

#[test]
fn the_clock_fires_once_per_boundary_never_a_backlog_and_replays() {
    let d = std::env::temp_dir().join(format!("schedules_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let net = CyberneticPetriNet::link(&parse_edl(EDL).unwrap()).unwrap();
    let mut k = LiveCloudKernel::new_live(net.clone(), None);
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.initialize_live_genesis();
    assert!(k.fire_schedules().is_empty(), "first observation only records the baseline");
    assert!(k.fire_schedules().is_empty(), "same period: nothing");
    k.advance_clock(DAY).unwrap();
    assert_eq!(k.fire_schedules(), vec!["#Ops<SELECTION_DUE>"]);
    k.advance_clock(5.0 * DAY).unwrap();
    assert_eq!(k.fire_schedules().len(), 1, "four missed days give one token, not a backlog");
    assert_eq!(count(&k, "#Ops<SELECTION_DUE>"), 2);

    let replayed = LiveCloudKernel::new_live(net, None).recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.schedule_periods, k.schedule_periods);
}

#[test]
fn a_declared_selection_pass_runs_on_its_schedule_through_the_primitive_seat() {
    let ast = parse_edl(EDL).unwrap();
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)));
    {
        let mut k = kernel.write().unwrap();
        k.initialize_live_genesis();
        let s = |p, f| VariantStats { dispatched: p + f, passed: p, failed: f, latency_sec_total: 0, cost_total: 0 };
        k.variant_daily.entry("Triage::a".into()).or_default().insert(0, s(95, 5));
        k.variant_daily.entry("Triage::b".into()).or_default().insert(0, s(50, 50));
    }
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(std::env::temp_dir().join(format!("schedule_ws_{}", std::process::id()))),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        EDL.to_string(),
        SigningKey::from_bytes(&[12u8; 32]),
    );
    assert!(sup.declared_calls().contains("selection_pass"), "the design owns this department");

    kernel.write().unwrap().fire_schedules();
    assert!(sup.run_primitive_tasks().is_empty(), "nothing due before the first boundary");
    kernel.write().unwrap().advance_clock(DAY).unwrap();
    kernel.write().unwrap().fire_schedules();
    assert_eq!(sup.run_primitive_tasks(), vec!["selection_pass"]);

    let k = kernel.read().unwrap();
    assert_eq!(count(&k, "#Ops<DONE>"), 1, "the primitive task settled");
    let n = &k.net.niches[0];
    let w = |v: &str| k.variant_weight(n, n.variants.iter().find(|x| x.name == v).unwrap());
    assert_eq!((w("a"), w("b")), (800, 200), "the declared pass stepped the weights");
}
