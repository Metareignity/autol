use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edl_telemetry::*;

#[test]
fn test_telemetry_derived_metrics_and_little_law() {
    let edl = r#"
@enterprise TelemetryTestCorp {
    $ledger Treasury<USD> { init: 600000, floor: 50000, role: operating }
    #entity Order { id: string }
    ~fsm #Order: [PENDING -> PACKED] end: [PACKED]

    *machine Packer {
        driver: "pack-bot"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Order<PENDING> -> *Packer
        spend: $Treasury => 20
        ok: -> #Order<PACKED>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let mut kernel = LiveCloudKernel::new(net, None);

    // Pre-populate 10 pending orders
    let pid = kernel.net.find_place_by_name("#Order<PENDING>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[pid.0 as usize].kind
    {
        *count = 10;
    }

    let mut telemetry = TelemetryEngine::new();

    // 1. Register QueueDepth metric
    telemetry.register_metric(
        "pending_orders",
        MetricFormula::QueueDepth("#Order<PENDING>".into()),
    );
    let queue_depth = telemetry.evaluate(&kernel, telemetry.metrics.get("pending_orders").unwrap());
    assert_eq!(queue_depth, 10.0);

    // 2. Register LedgerBalance metric
    telemetry.register_metric(
        "treasury_cash",
        MetricFormula::LedgerBalance("Treasury".into()),
    );
    let cash = telemetry.evaluate(&kernel, telemetry.metrics.get("treasury_cash").unwrap());
    assert_eq!(cash, 600000.0);

    // 3. Simulate events: burn $10,000 over 1 day (86,400s)
    telemetry.record_ledger_burn("Treasury", 10_000.0, 100.0);
    telemetry.register_metric(
        "daily_burn",
        MetricFormula::BurnRate {
            ledger: "Treasury".into(),
            window_sec: 86400.0,
        },
    );
    let burn = telemetry.evaluate(&kernel, telemetry.metrics.get("daily_burn").unwrap());
    assert_eq!(burn, 10_000.0);

    // 4. Runway calculation: $600,000 / ($10,000/day * 30 days) = 2.0 months
    telemetry.register_metric(
        "runway_months",
        MetricFormula::RunwayMonths {
            ledger: "Treasury".into(),
            window_sec: 86400.0,
        },
    );
    let runway = telemetry.evaluate(&kernel, telemetry.metrics.get("runway_months").unwrap());
    assert!(
        (runway - 2.0).abs() < 1e-4,
        "Runway must be exactly 2.0 months"
    );

    // 5. Latency quantiles: record 10 tasks with latencies 1..10
    for i in 1..=10 {
        telemetry.record_task_completion("Packer", i as f64 * 0.5, i as f64 * 10.0);
    }
    telemetry.register_metric(
        "packer_p95_latency",
        MetricFormula::LatencyQuantile {
            actor: "Packer".into(),
            quantile: 0.95,
            window_sec: 3600.0,
        },
    );
    let p95 = telemetry.evaluate(
        &kernel,
        telemetry.metrics.get("packer_p95_latency").unwrap(),
    );
    assert!(
        (p95 - 4.5).abs() <= 0.5,
        "P95 latency should reflect high-percentile values"
    );

    // 6. Prometheus exporter output
    let prometheus_text = telemetry.export_prometheus(&kernel);
    assert!(prometheus_text.contains("enterprise_pending_orders 10.0000"));
    assert!(prometheus_text.contains("enterprise_runway_months 2.0000"));
    assert!(prometheus_text.contains("# TYPE enterprise_treasury_cash gauge"));
}

#[test]
fn test_formula_algebra_and_divide_by_zero_safety() {
    let edl = r#"
@enterprise AlgebraTestCorp {
    $ledger Operating<USD> { init: 50000, floor: 10000 }
    ^register Concurrency<INT> { init: 4, bounds: [1..10] }
}
"#;
    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let kernel = LiveCloudKernel::new(net, None);
    let telemetry = TelemetryEngine::new();

    // 1. Difference: Operating ($50000) - Reg ($4) = 49996.0
    let diff = MetricFormula::Difference(
        Box::new(MetricFormula::LedgerBalance("Operating".into())),
        Box::new(MetricFormula::RegisterValue("Concurrency".into())),
    );
    assert_eq!(telemetry.evaluate(&kernel, &diff), 49996.0);

    // 2. Sum: Operating ($50000) + Reg ($4) = 50004.0
    let sum = MetricFormula::Sum(
        Box::new(MetricFormula::LedgerBalance("Operating".into())),
        Box::new(MetricFormula::RegisterValue("Concurrency".into())),
    );
    assert_eq!(telemetry.evaluate(&kernel, &sum), 50004.0);

    // 3. Product: Reg (4) * Reg (4) = 16.0
    let prod = MetricFormula::Product(
        Box::new(MetricFormula::RegisterValue("Concurrency".into())),
        Box::new(MetricFormula::RegisterValue("Concurrency".into())),
    );
    assert_eq!(telemetry.evaluate(&kernel, &prod), 16.0);

    // 4. Ratio: Operating ($50000) / Reg ($4) = 12500.0
    let ratio = MetricFormula::Ratio(
        Box::new(MetricFormula::LedgerBalance("Operating".into())),
        Box::new(MetricFormula::RegisterValue("Concurrency".into())),
    );
    assert_eq!(telemetry.evaluate(&kernel, &ratio), 12500.0);

    // 5. Divide by zero protection: Operating ($50000) / 0 -> 0.0 without panic
    let div_zero = MetricFormula::Ratio(
        Box::new(MetricFormula::LedgerBalance("Operating".into())),
        Box::new(MetricFormula::RegisterValue("NonExistentReg".into())),
    );
    assert_eq!(telemetry.evaluate(&kernel, &div_zero), 0.0);
}

#[test]
fn test_rolling_window_buffer_quantiles_and_pruning() {
    let mut buf = RollingWindowBuffer::new();

    // Record samples across time: t = 10, 20, 30, 40, 50, 60, 70, 80, 90, 100
    for i in 1..=10 {
        buf.record(i as f64 * 10.0, i as f64);
    }

    // At now = 100, window = 50: keeps t in [50, 100], values: 5, 6, 7, 8, 9, 10 (count 6)
    assert_eq!(buf.count(100.0, 50.0), 6);
    assert_eq!(buf.sum(100.0, 50.0), 45.0); // 5+6+7+8+9+10 = 45

    // Min / Median / P90
    assert_eq!(buf.quantile(100.0, 50.0, 0.0), 5.0); // Min in window
    assert_eq!(buf.quantile(100.0, 50.0, 1.0), 10.0); // Max in window

    // Prune entries older than cutoff
    buf.prune(100.0, 50.0);
    // After prune, old items (t < 50) are dropped permanently from memory
    assert_eq!(buf.count(100.0, 1000.0), 6);

    // Bounded capacity evicts oldest and ignores NaN/Inf
    let mut bounded = RollingWindowBuffer::with_capacity(3);
    bounded.record(1.0, 10.0);
    bounded.record(2.0, f64::NAN);
    bounded.record(f64::INFINITY, 20.0);
    bounded.record(3.0, 30.0);
    bounded.record(4.0, 40.0);
    bounded.record(5.0, 50.0);
    assert_eq!(bounded.len(), 3);
    assert_eq!(bounded.sum(10.0, 100.0), 120.0);
}
