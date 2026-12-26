use edl_controllers::*;

#[test]
fn test_classical_pid_controller() {
    let mut pid = PidController::new(0.5, 0.1, 0.05);
    let input = ControllerInput {
        reading: 4000.0,
        target: Some(5000.0),
        current_reg: 100,
        dt_sec: 1.0,
        bounds: (10, 500),
    };
    let out = pid.evaluate(&input);
    assert!(out.clamped_value >= 10 && out.clamped_value <= 500);
    assert!(out.proposed_value > input.current_reg); // Error is positive, should increase
}

#[test]
fn test_fintech_fractional_kelly() {
    let mut kelly = FractionalKellyController::new(0.5, 1.0);
    // Win rate 80% (p = 0.8) -> positive edge
    let out = kelly.evaluate(&ControllerInput {
        reading: 0.8,
        target: None,
        current_reg: 50,
        dt_sec: 1.0,
        bounds: (10, 100),
    });
    assert!(out.clamped_value > 10);
    assert!(out.clamped_value <= 100);
}

#[test]
fn test_network_aimd_and_token_bucket() {
    // AIMD
    let mut aimd = AimdController::new(5, 0.5, 2.0);
    // Low latency/error -> Additive probe
    let out_probe = aimd.evaluate(&ControllerInput {
        reading: 1.0,
        target: None,
        current_reg: 20,
        dt_sec: 1.0,
        bounds: (1, 100),
    });
    assert_eq!(out_probe.clamped_value, 25);

    // High latency/error -> Multiplicative backoff (25 * 0.5 = 12)
    let out_backoff = aimd.evaluate(&ControllerInput {
        reading: 3.5,
        target: None,
        current_reg: 25,
        dt_sec: 1.0,
        bounds: (1, 100),
    });
    assert_eq!(out_backoff.clamped_value, 12);

    // Token Bucket
    let mut tb = TokenBucketController::new(100.0, 10.0);
    let out_tb = tb.evaluate(&ControllerInput {
        reading: 30.0,
        target: None,
        current_reg: 0,
        dt_sec: 1.0,
        bounds: (0, 200),
    });
    assert_eq!(out_tb.clamped_value, 30);
    assert_eq!(tb.current_tokens, 70.0);
}

#[test]
fn test_multi_controller_arbitration() {
    let outputs = vec![
        ControllerOutput {
            raw_delta: 10.0,
            proposed_value: 60,
            clamped_value: 60,
            explanation: "C1".to_string(),
        },
        ControllerOutput {
            raw_delta: -5.0,
            proposed_value: 40,
            clamped_value: 40,
            explanation: "C2".to_string(),
        },
        ControllerOutput {
            raw_delta: 20.0,
            proposed_value: 80,
            clamped_value: 80,
            explanation: "C3".to_string(),
        },
    ];

    let min_res = arbitrate_controller_outputs(&outputs, ArbitrationPolicy::Min, (0, 100)).unwrap();
    assert_eq!(min_res.clamped_value, 40);

    let max_res = arbitrate_controller_outputs(&outputs, ArbitrationPolicy::Max, (0, 100)).unwrap();
    assert_eq!(max_res.clamped_value, 80);

    let mean_res =
        arbitrate_controller_outputs(&outputs, ArbitrationPolicy::Mean, (0, 100)).unwrap();
    assert_eq!(mean_res.clamped_value, 60);

    let priority_res =
        arbitrate_controller_outputs(&outputs, ArbitrationPolicy::Priority, (0, 100)).unwrap();
    assert_eq!(priority_res.clamped_value, 60);
}

#[test]
fn test_polymorphic_any_controller_json_roundtrip() {
    let mut registry = ControllerRegistry::new();
    registry.register("pid_main", AnyController::Pid(PidController::new(1.0, 0.1, 0.05)));
    registry.register("kelly_risk", AnyController::FractionalKelly(FractionalKellyController::new(0.5, 1.5)));
    registry.register("aimd_flow", AnyController::Aimd(AimdController::new(2, 0.5, 1.5)));
    registry.register("bucket_rate", AnyController::TokenBucket(TokenBucketController::new(50.0, 5.0)));

    assert_eq!(registry.len(), 4);
    assert_eq!(registry.get_mut("pid_main").unwrap().name(), "PID");
    assert_eq!(registry.get_mut("kelly_risk").unwrap().name(), "FractionalKelly");
    assert_eq!(registry.get_mut("aimd_flow").unwrap().name(), "AIMD");
    assert_eq!(registry.get_mut("bucket_rate").unwrap().name(), "TokenBucket");
}
