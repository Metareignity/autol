use edl_controllers::*;
use edl_linker::*;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;

#[test]
fn test_live_kernel_aimd_concurrency_throttling() {
    let edl = r#"
@enterprise NetworkControlledCorp {
    $ledger Treasury<USD> { init: 1000000, floor: 10000, role: operating }
    #entity Job { id: string }
    ~fsm #Job: [QUEUED -> DONE] end: [DONE]

    *machine Worker {
        driver: "ai-worker"
        ~dist { latency: LogNormal(0.5, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    ^probe WorkerLatency { source: *Worker, window_sec: 60.0 }
    ^register MaxConcurrency<COUNT> { init: 10, bounds: [1..100] }

    ^controller ConcurrencyGovernor [AIMD] {
        tick_sec: 5.0,
        reads:    ^probe.WorkerLatency,
        writes:   ^register.MaxConcurrency,
        aimd:     { step: 2, backoff: 0.5, threshold: 2.0 }
    }

    #Job<QUEUED> -> *Worker
        spend: $Treasury => 50
        ok: -> #Job<DONE>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse EDL");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link CyberneticPetriNet");
    let mut kernel = LiveCloudKernel::new(net, None);

    // Initial concurrency is 10
    let reg_idx = kernel
        .net
        .find_register_by_name("MaxConcurrency")
        .unwrap()
        .0 as usize;
    assert_eq!(kernel.reg_values[reg_idx], 10);

    // Tick 1: Normal pass rate (~0.90 < 2.0 threshold) -> Additive Increase (+2)
    let new_val1 = kernel.run_live_controller_tick(0).expect("Tick 1 failed");
    assert_eq!(
        new_val1, 12,
        "AIMD must increment concurrency by additive step (+2) under low error"
    );

    // Tick 2: Second probe reading is still low -> Additive Increase (+2) -> 14
    let new_val2 = kernel.run_live_controller_tick(0).expect("Tick 2 failed");
    assert_eq!(new_val2, 14);

    // Simulate high latency / error rate: supply artificial reading directly to controller
    let input = ControllerInput {
        reading: 3.5,
        target: None,
        current_reg: kernel.reg_values[reg_idx],
        dt_sec: 5.0,
        bounds: (1, 100),
    };
    let out = kernel.live_controllers[0].evaluate(&input);
    assert_eq!(
        out.clamped_value, 7,
        "AIMD must cut concurrency in half (14 * 0.5 = 7) on high latency"
    );
}

#[test]
fn test_live_kernel_pid_treasury_homeostasis() {
    let edl = r#"
@enterprise PidHomeostasisCorp {
    $ledger Treasury<USD> { init: 50000, floor: 5000, role: operating }
    ^probe CashReserve { source: $Treasury, target: 60000 }
    ^register SpendAdjustment<USD> { init: 5000, bounds: [0..20000] }

    ^controller TreasuryGovernor [PID] {
        tick_sec: 10.0,
        reads:    ^probe.CashReserve,
        writes:   ^register.SpendAdjustment,
        gains:    { kp: 0.1, ki: 0.01, kd: 0.05 }
    }
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let mut kernel = LiveCloudKernel::new(net, None);

    // Initial Treasury is at $50,000, target is $60,000 => error = +10,000
    // P-term = 0.1 * 10,000 = +1,000 adjustment
    let val1 = kernel.run_live_controller_tick(0).unwrap();
    assert!(
        val1 > 5000,
        "PID should recommend increasing spend adjustment when treasury deficit is positive"
    );

    // Verify WAL record was appended
    let last_rec = kernel.wal.records.last().unwrap();
    match last_rec {
        edl_runtime::WalRecord::ControllerAdjusted {
            controller_id,
            new_value,
            ..
        } => {
            assert_eq!(*controller_id, 0);
            assert_eq!(*new_value, val1);
        }
        _ => panic!("Expected ControllerAdjusted WAL record"),
    }
}

#[test]
fn test_live_kernel_kelly_capital_allocation() {
    let edl = r#"
@enterprise KellyRiskCorp {
    $ledger Treasury<USD> { init: 500000, floor: 100000, role: operating }
    ^probe WinRateProbe { source: $Treasury }
    ^register CapitalAllocation<USD> { init: 50000, bounds: [10000..500000] }

    ^controller KellyAllocator [Kelly] {
        tick_sec: 60.0,
        reads:    ^probe.WinRateProbe,
        writes:   ^register.CapitalAllocation,
        fraction: 0.5
    }
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let mut kernel = LiveCloudKernel::new(net, None);

    let val = kernel.run_live_controller_tick(0).unwrap();
    assert!(
        (10_000..=500_000).contains(&val),
        "Kelly allocation must stay within register bounds"
    );

    // Verify WAL record was appended
    let last_rec = kernel.wal.records.last().unwrap();
    match last_rec {
        edl_runtime::WalRecord::ControllerAdjusted {
            controller_id,
            new_value,
            ..
        } => {
            assert_eq!(*controller_id, 0);
            assert_eq!(*new_value, val);
        }
        _ => panic!("Expected ControllerAdjusted WAL record"),
    }
}
