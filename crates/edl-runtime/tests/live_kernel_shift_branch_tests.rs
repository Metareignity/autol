use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;

#[test]
fn test_live_kernel_inhibitor_and_shift_capacity() {
    let edl = r#"
@enterprise LiveShiftEnterprise {
    $ledger OperatingCash<USD> { init: 1000000, floor: 100000 }

    #entity CleanroomTask { id: String }
    #entity FacilityAlert { id: String }

    ~fsm #CleanroomTask: [DIRTY -> STERILE | CONTAMINATED] end: [STERILE, CONTAMINATED]
    ~fsm #FacilityAlert: [ACTIVE -> RESOLVED] end: [ACTIVE, RESOLVED]

    *human ShiftJanitor {
        headcount: 3
        shifts: 3
        level: "TVC-L1"
        driver: "tvc-janitor"
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(99.0, 1.0), cost: Gamma(10.0, 1.0) }
    }

    #CleanroomTask<DIRTY> -> *ShiftJanitor
        inhibited_by: #FacilityAlert<ACTIVE>
        ok: -> #CleanroomTask<STERILE>
        err: ?escalate -> #CleanroomTask<CONTAMINATED>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse EDL");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link CyberneticPetriNet");
    let mut kernel = LiveCloudKernel::new(net, None);

    // Seed 5 dirty cleanroom tasks and 1 active facility alert
    let dirty_pid = kernel
        .net
        .find_place_by_name("#CleanroomTask<DIRTY>")
        .unwrap();
    let alert_pid = kernel
        .net
        .find_place_by_name("#FacilityAlert<ACTIVE>")
        .unwrap();
    let sterile_pid = kernel
        .net
        .find_place_by_name("#CleanroomTask<STERILE>")
        .unwrap();

    if let PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[dirty_pid.0 as usize].kind
    {
        *count = 5;
    }
    if let PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[alert_pid.0 as usize].kind
    {
        *count = 1;
    }

    // 1. Inhibitor Arc Test: Alert is ACTIVE (count == 1), transition 0 must be rejected
    let res_inhibited = kernel.try_lock_and_dispatch(edl_ir::TransitionId(0));
    assert!(
        res_inhibited.is_err(),
        "Dispatch must fail when transition is inhibited"
    );
    assert!(res_inhibited
        .unwrap_err()
        .to_string()
        .contains("Transition is inhibited"));

    // Clear active alert
    if let PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[alert_pid.0 as usize].kind
    {
        *count = 0;
    }

    // 2. Shift Capacity Partitioning Test:
    // Headcount = 3, Shifts = 3 -> active capacity is max(1, 3/3) = 1 in flight!
    let receipt1 = kernel
        .try_lock_and_dispatch(edl_ir::TransitionId(0))
        .expect("First dispatch should succeed");
    assert_eq!(*kernel.actor_in_flight.get("ShiftJanitor").unwrap(), 1);

    // Second dispatch must fail because capacity is 1!
    let res_capacity = kernel.try_lock_and_dispatch(edl_ir::TransitionId(0));
    assert!(
        res_capacity.is_err(),
        "Second dispatch must be blocked due to shift capacity saturation"
    );
    assert!(res_capacity
        .unwrap_err()
        .to_string()
        .contains("capacity saturated (1/1 active across 3 shifts)"));

    // Commit completion of first dispatch
    kernel
        .commit_transition_completion(&receipt1, true, 1.0)
        .expect("Commit must succeed");
    assert_eq!(*kernel.actor_in_flight.get("ShiftJanitor").unwrap(), 0);

    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[sterile_pid.0 as usize].kind {
        assert_eq!(count, 1, "Task must have transitioned to STERILE");
    }

    // Now second dispatch can proceed
    let receipt2 = kernel
        .try_lock_and_dispatch(edl_ir::TransitionId(0))
        .expect("Subsequent dispatch should succeed after capacity freed");
    assert_eq!(*kernel.actor_in_flight.get("ShiftJanitor").unwrap(), 1);
    kernel
        .commit_transition_completion(&receipt2, true, 1.0)
        .expect("Commit must succeed");
    assert_eq!(*kernel.actor_in_flight.get("ShiftJanitor").unwrap(), 0);
}

#[test]
fn test_live_kernel_value_based_when_branching() {
    let edl = r#"
@enterprise ValueBranchEnterprise {
    $ledger Treasury<USD> { init: 200000, floor: 0, role: operating }

    #entity Deal { id: String }
    ~fsm #Deal: [SOURCED -> STANDARD_REVIEW -> VIP_CLOSED | CHURNED] end: [STANDARD_REVIEW, VIP_CLOSED, CHURNED]

    *human DealLead {
        headcount: 5
        shifts: 1
        level: "L6"
        driver: "deal-lead"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(48.0, 1.0), cost: Gamma(50.0, 5.0) }
    }

    #Deal<SOURCED> -> *DealLead
        when: [
            $Treasury >= 100000 => #Deal<VIP_CLOSED>
        ]
        ok: -> #Deal<STANDARD_REVIEW>
        err: ?escalate -> #Deal<CHURNED>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse EDL");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link CyberneticPetriNet");
    let mut kernel = LiveCloudKernel::new(net, None);

    let sourced_pid = kernel.net.find_place_by_name("#Deal<SOURCED>").unwrap();
    let standard_pid = kernel
        .net
        .find_place_by_name("#Deal<STANDARD_REVIEW>")
        .unwrap();
    let vip_pid = kernel.net.find_place_by_name("#Deal<VIP_CLOSED>").unwrap();
    let treasury_pid = kernel.net.find_place_by_name("$Treasury").unwrap();

    if let PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[sourced_pid.0 as usize].kind
    {
        *count = 2;
    }

    // Case 1: Treasury = 200,000 >= 100,000 threshold -> Routes to #Deal<VIP_CLOSED>
    let receipt1 = kernel
        .try_lock_and_dispatch(edl_ir::TransitionId(0))
        .expect("Dispatch 1");
    kernel
        .commit_transition_completion(&receipt1, true, 0.5)
        .expect("Commit 1");

    match kernel.net.places[vip_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => assert_eq!(count, 1, "Must route to VIP_CLOSED"),
        _ => panic!(),
    }
    match kernel.net.places[standard_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => {
            assert_eq!(count, 0, "Standard place must remain 0")
        }
        _ => panic!(),
    }

    // Lower Treasury below 100,000
    if let PlaceKind::LinearLedger {
        ref mut balance, ..
    } = kernel.net.places[treasury_pid.0 as usize].kind
    {
        *balance = 50_000;
    }

    // Case 2: Treasury = 50,000 < 100,000 threshold -> Routes to fallback #Deal<STANDARD_REVIEW>
    let receipt2 = kernel
        .try_lock_and_dispatch(edl_ir::TransitionId(0))
        .expect("Dispatch 2");
    kernel
        .commit_transition_completion(&receipt2, true, 0.5)
        .expect("Commit 2");

    match kernel.net.places[standard_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => {
            assert_eq!(count, 1, "Must route to fallback STANDARD_REVIEW")
        }
        _ => panic!(),
    }
}

#[test]
fn test_live_kernel_operational_burn_and_autonomous_cycle() {
    let edl = r#"
@enterprise BurnEnterprise {
    $ledger Cash<USD> { init: 10000000, floor: 1000000, burn_rate_daily: 86400 }

    #entity WorkItem { id: String }
    ~fsm #WorkItem: [OPEN -> CLOSED] end: [CLOSED]

    *human Worker {
        headcount: 5
        shifts: 1
        level: "L5"
        driver: "worker-driver"
        ~dist { latency: LogNormal(0.5, 0.1), pass: Beta(99.0, 1.0), cost: Gamma(10.0, 1.0) }
    }

    #WorkItem<OPEN> -> *Worker
        ok: -> #WorkItem<CLOSED>
        err: ?escalate -> #WorkItem<OPEN>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse EDL");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link CyberneticPetriNet");
    let mut kernel = LiveCloudKernel::new(net, None);

    let open_pid = kernel.net.find_place_by_name("#WorkItem<OPEN>").unwrap();
    let closed_pid = kernel.net.find_place_by_name("#WorkItem<CLOSED>").unwrap();
    let cash_pid = kernel.net.find_place_by_name("$Cash").unwrap();

    if let PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[open_pid.0 as usize].kind
    {
        *count = 10;
    }

    // Run 5 autonomous cycles
    for _ in 0..5 {
        let count = kernel
            .run_autonomous_cycle(2)
            .expect("Autonomous cycle should succeed");
        assert!(count <= 2);
    }

    // Cash should have burned for 5 * 60 seconds = 300 seconds ($300 burned at $1/sec)
    if let PlaceKind::LinearLedger { balance, .. } = kernel.net.places[cash_pid.0 as usize].kind {
        assert_eq!(balance, 10_000_000 - 300);
    }

    // Tasks completed
    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[closed_pid.0 as usize].kind {
        assert!(count > 0, "Some items should have transitioned to CLOSED");
    }

    // Check Bayesian posterior calibrated
    let post = kernel
        .posteriors
        .get("Worker")
        .expect("Posterior must exist");
    assert!(
        post.welford_n > 1,
        "Posterior should have observed completed items"
    );
}
