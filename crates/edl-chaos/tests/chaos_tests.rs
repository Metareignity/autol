use edl_chaos::{
    ChaosOrchestrator, ChaosSchedule, FaultType, LinearizabilityChecker, OpEvent, OpKind,
};

#[test]
fn test_linearizability_checker_valid_sequence() {
    let events = vec![
        OpEvent {
            op_id: 1,
            client: "c1".to_string(),
            start_time: 10,
            end_time: 20,
            op_kind: OpKind::Write {
                key: "k1".to_string(),
                val: "v1".to_string(),
            },
            observed_val: None,
            success: true,
        },
        OpEvent {
            op_id: 2,
            client: "c2".to_string(),
            start_time: 25,
            end_time: 30,
            op_kind: OpKind::Read {
                key: "k1".to_string(),
            },
            observed_val: Some("v1".to_string()),
            success: true,
        },
    ];

    assert!(LinearizabilityChecker::verify_kv_history(&events).is_ok());
}

#[test]
fn test_linearizability_checker_detects_stale_read() {
    let events = vec![
        OpEvent {
            op_id: 1,
            client: "c1".to_string(),
            start_time: 10,
            end_time: 20,
            op_kind: OpKind::Write {
                key: "k1".to_string(),
                val: "v_new".to_string(),
            },
            observed_val: None,
            success: true,
        },
        OpEvent {
            op_id: 2,
            client: "c2".to_string(),
            start_time: 25,
            end_time: 30,
            op_kind: OpKind::Read {
                key: "k1".to_string(),
            },
            observed_val: Some("v_stale".to_string()),
            success: true,
        },
    ];

    let err = LinearizabilityChecker::verify_kv_history(&events).unwrap_err();
    assert!(err.to_string().contains("Linearizability violation"));
}

#[test]
fn test_chaos_cluster_normal_execution() {
    let schedule = ChaosSchedule::new();
    let mut orchestrator = ChaosOrchestrator::new_cluster(3, schedule);

    let report = orchestrator.run_simulation(15).expect("simulation succeeds");
    assert_eq!(report.total_ticks, 15);
    assert_eq!(report.faults_injected, 0);
    assert!(report.successful_writes > 0);
    assert!(report.successful_reads > 0);
    assert!(report.linearizable);
}

#[test]
fn test_chaos_cluster_under_network_partition_fences_split_brain() {
    let mut schedule = ChaosSchedule::new();
    // At tick 5 for 5 ticks, isolate node-1 (leader) in minority partition
    schedule.add_fault(
        5,
        FaultType::MinorityPartition {
            isolated_nodes: vec!["node-1".to_string()],
        },
        5,
    );

    let mut orchestrator = ChaosOrchestrator::new_cluster(3, schedule);
    let report = orchestrator.run_simulation(15).expect("simulation succeeds");

    assert_eq!(report.total_ticks, 15);
    assert!(report.faults_injected > 0);
    assert!(report.split_brains_prevented > 0);
    assert!(report.linearizable);
}
