use edl_ast::*;
use edl_ir::*;
use edl_kernel::stepper::{execute_petri_net, SimulationConfig};
use rand::SeedableRng;

#[test]
fn test_inhibitor_arc_prevents_firing_when_incident_active() {
    let mut net = EnterprisePetriNet {
        name: "InhibitorTest".to_string(),
        places: vec![
            Place {
                id: PlaceId(0),
                name: "#Feature<STAGED>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Feature".to_string(),
                    state: "STAGED".to_string(),
                    count: 1,
                },
            },
            Place {
                id: PlaceId(1),
                name: "#Feature<DEPLOYED>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Feature".to_string(),
                    state: "DEPLOYED".to_string(),
                    count: 0,
                },
            },
            Place {
                id: PlaceId(2),
                name: "#Incident<ACTIVE>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Incident".to_string(),
                    state: "ACTIVE".to_string(),
                    count: 1,
                }, // Active incident exists!
            },
        ],
        transitions: vec![Transition {
            id: TransitionId(0),
            name: "DeployToProd".to_string(),
            source_place: PlaceId(0),
            target: TransitionTargetKind::DirectState(PlaceId(1)),
            spends: vec![],
            settles: vec![],
            ok_place: Some(PlaceId(1)),
            err_place: None,
            guard: None,
            inhibitors: vec![PlaceId(2)], // Inhibited by Incident<ACTIVE>!
            when_branches: vec![],
            task: None,
        }],
    };

    let config = SimulationConfig {
        max_time_sec: 100.0,
        max_steps: 10,
        initial_work_units: 1,
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);

    // Run simulation: deployment transition should be completely INHIBITED because count of place 2 is 1!
    let res = execute_petri_net(&net, &config, &mut rng, &[]);
    assert_eq!(
        res.completed_transitions, 0,
        "Transition must NOT fire while inhibitor place has tokens"
    );

    // Now resolve incident: set place 2 count to 0
    if let PlaceKind::EntityQueue { ref mut count, .. } = net.places[2].kind {
        *count = 0;
    }

    // Run again: deployment transition should fire!
    let res_resolved = execute_petri_net(&net, &config, &mut rng, &[]);
    assert_eq!(
        res_resolved.completed_transitions, 1,
        "Transition must fire once inhibitor place is empty"
    );
}

#[test]
fn test_continuous_operational_burn() {
    let net = EnterprisePetriNet {
        name: "ContinuousBurnTest".to_string(),
        places: vec![
            Place {
                id: PlaceId(0),
                name: "$Treasury".to_string(),
                kind: PlaceKind::LinearLedger {
                    balance: 100_000,
                    floor: 10_000,
                    burn_rate_daily: 86_400.0, // $1 per second
                    unit: "USD".to_string(),
                },
            },
            Place {
                id: PlaceId(1),
                name: "#Task<START>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Task".to_string(),
                    state: "START".to_string(),
                    count: 1,
                },
            },
        ],
        transitions: vec![Transition {
            id: TransitionId(0),
            name: "SlowTask".to_string(),
            source_place: PlaceId(1),
            target: TransitionTargetKind::Actor(ActorSpec {
                name: "Worker".to_string(),
                kind: ActorKind::Machine,
                driver: "worker".to_string(),
                headcount: 1,
                wage_daily: 0,
                level: None,
                shifts: 1,
                latency: DistSpec::LogNormal {
                    mu: 4.605,
                    sigma: 0.0001,
                }, // ~100 seconds
                pass: DistSpec::Beta {
                    alpha: 99.0,
                    beta: 1.0,
                },
                cost: DistSpec::Gamma {
                    shape: 1.0,
                    scale: 1.0,
                },
                scale_policy: None,
                capabilities: Vec::new(),
            }),
            spends: vec![],
            settles: vec![],
            ok_place: None,
            err_place: None,
            guard: None,
            inhibitors: vec![],
            when_branches: vec![],
            task: None,
        }],
    };

    let config = SimulationConfig {
        max_time_sec: 1000.0,
        max_steps: 10,
        initial_work_units: 1,
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);

    let res = execute_petri_net(&net, &config, &mut rng, &[]);
    if let PlaceKind::LinearLedger { balance, .. } = res.places[0].kind {
        // Balance started at 100,000, after ~100s burn at $1/s, ending balance should be ~99,900
        assert!(
            balance < 100_000,
            "Balance must decrease due to daily burn rate"
        );
        assert!(
            (99_895..=99_905).contains(&balance),
            "Expected ~100 deducted, got balance {}",
            balance
        );
    } else {
        panic!("Place 0 must be LinearLedger");
    }
}

#[test]
fn test_actor_concurrency_capacity_queues_excess_tasks() {
    let net = EnterprisePetriNet {
        name: "ActorConcurrencyTest".to_string(),
        places: vec![
            Place {
                id: PlaceId(0),
                name: "#Cleanroom<DIRTY>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Cleanroom".to_string(),
                    state: "DIRTY".to_string(),
                    count: 5,
                },
            },
            Place {
                id: PlaceId(1),
                name: "#Cleanroom<STERILE>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Cleanroom".to_string(),
                    state: "STERILE".to_string(),
                    count: 0,
                },
            },
        ],
        transitions: vec![Transition {
            id: TransitionId(0),
            name: "SanitizeRoom".to_string(),
            source_place: PlaceId(0),
            target: TransitionTargetKind::Actor(ActorSpec {
                name: "SoloJanitor".to_string(),
                kind: ActorKind::Human,
                driver: "solo-janitor".to_string(),
                headcount: 1, // Exactly 1 worker in this capacity pool!
                wage_daily: 200,
                level: Some("L1".to_string()),
                shifts: 1,
                latency: DistSpec::LogNormal {
                    mu: std::f64::consts::LN_10,
                    sigma: 0.0001,
                }, // ~10 seconds
                pass: DistSpec::Beta {
                    alpha: 99.0,
                    beta: 1.0,
                },
                cost: DistSpec::Gamma {
                    shape: 1.0,
                    scale: 1.0,
                },
                scale_policy: None,
                capabilities: Vec::new(),
            }),
            spends: vec![],
            settles: vec![],
            ok_place: Some(PlaceId(1)),
            err_place: None,
            guard: None,
            inhibitors: vec![],
            when_branches: vec![],
            task: None,
        }],
    };

    // Run for 15 seconds: Solo janitor takes 10s per room.
    // At t=0, Janitor takes 1 room. 4 remain in DIRTY.
    // At t=10, 1st room finishes -> STERILE becomes 1. Janitor takes 2nd room. 3 remain in DIRTY.
    // At t=15, 2nd room is in-flight (5s elapsed of 10s).
    // So DIRTY queue MUST have exactly 3 tokens remaining! (With unbounded concurrency, DIRTY would be 0).
    let config = SimulationConfig {
        max_time_sec: 15.0,
        max_steps: 100,
        initial_work_units: 5,
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);

    let res = execute_petri_net(&net, &config, &mut rng, &[]);
    if let PlaceKind::EntityQueue {
        count: dirty_count, ..
    } = res.places[0].kind
    {
        assert_eq!(
            dirty_count, 3,
            "Exactly 3 dirty rooms must remain queued due to headcount=1 capacity limit"
        );
    } else {
        panic!("Place 0 must be EntityQueue");
    }

    if let PlaceKind::EntityQueue {
        count: sterile_count,
        ..
    } = res.places[1].kind
    {
        assert_eq!(
            sterile_count, 1,
            "Exactly 1 cleanroom must have finished sanitization at t=15s"
        );
    } else {
        panic!("Place 1 must be EntityQueue");
    }
}

#[test]
fn test_when_branch_conditional_routing() {
    // Treasury = 50M.
    // Branch 1: Treasury >= 100M => MEGA_ACQUISITION
    // Branch 2: Treasury >= 10M  => MID_MARKET_ACQUISITION
    // Fallback: SEED_STAGE
    let net = EnterprisePetriNet {
        name: "WhenBranchTest".to_string(),
        places: vec![
            Place {
                id: PlaceId(0),
                name: "$Treasury".to_string(),
                kind: PlaceKind::LinearLedger {
                    balance: 50_000_000,
                    floor: 0,
                    burn_rate_daily: 0.0,
                    unit: "USD".to_string(),
                },
            },
            Place {
                id: PlaceId(1),
                name: "#Deal<EVALUATING>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Deal".to_string(),
                    state: "EVALUATING".to_string(),
                    count: 1,
                },
            },
            Place {
                id: PlaceId(2),
                name: "#Deal<MEGA_ACQUISITION>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Deal".to_string(),
                    state: "MEGA_ACQUISITION".to_string(),
                    count: 0,
                },
            },
            Place {
                id: PlaceId(3),
                name: "#Deal<MID_MARKET_ACQUISITION>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Deal".to_string(),
                    state: "MID_MARKET_ACQUISITION".to_string(),
                    count: 0,
                },
            },
            Place {
                id: PlaceId(4),
                name: "#Deal<SEED_STAGE>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Deal".to_string(),
                    state: "SEED_STAGE".to_string(),
                    count: 0,
                },
            },
        ],
        transitions: vec![Transition {
            id: TransitionId(0),
            name: "EvaluateDeal".to_string(),
            source_place: PlaceId(1),
            target: TransitionTargetKind::Actor(ActorSpec {
                name: "CorpDevDirector".to_string(),
                kind: ActorKind::Human,
                driver: "corpdev-director".to_string(),
                headcount: 1,
                wage_daily: 1000,
                level: Some("L8".to_string()),
                shifts: 1,
                latency: DistSpec::LogNormal {
                    mu: 0.001,
                    sigma: 0.0001,
                },
                pass: DistSpec::Beta {
                    alpha: 99.0,
                    beta: 1.0,
                },
                cost: DistSpec::Gamma {
                    shape: 1.0,
                    scale: 1.0,
                },
                scale_policy: None,
                capabilities: Vec::new(),
            }),
            spends: vec![],
            settles: vec![],
            ok_place: Some(PlaceId(4)), // Fallback: SEED_STAGE
            err_place: None,
            guard: None,
            inhibitors: vec![],
            when_branches: vec![
                WhenBranchSpec {
                    condition_ledger: PlaceId(0),
                    op: ComparisonOp::Gte,
                    threshold: DynamicWeight::Fixed(100_000_000),
                    target_place: PlaceId(2), // MEGA_ACQUISITION
                },
                WhenBranchSpec {
                    condition_ledger: PlaceId(0),
                    op: ComparisonOp::Gte,
                    threshold: DynamicWeight::Fixed(10_000_000),
                    target_place: PlaceId(3), // MID_MARKET_ACQUISITION
                },
            ],
            task: None,
        }],
    };

    let config = SimulationConfig {
        max_time_sec: 10.0,
        max_steps: 10,
        initial_work_units: 1,
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);

    let res = execute_petri_net(&net, &config, &mut rng, &[]);
    if let PlaceKind::EntityQueue {
        count: mid_count, ..
    } = res.places[3].kind
    {
        assert_eq!(
            mid_count, 1,
            "Token must be conditionally routed to MID_MARKET_ACQUISITION when Treasury = $50M"
        );
    } else {
        panic!("Place 3 must be EntityQueue");
    }
}

#[test]
fn test_shift_rotations_partition_active_capacity() {
    // 6 SREs running 3 shifts (Day, Swing, Graveyard) -> Active concurrency capacity = 6 / 3 = 2!
    let net = EnterprisePetriNet {
        name: "ShiftRotationTest".to_string(),
        places: vec![
            Place {
                id: PlaceId(0),
                name: "#Alert<PENDING>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Alert".to_string(),
                    state: "PENDING".to_string(),
                    count: 5,
                },
            },
            Place {
                id: PlaceId(1),
                name: "#Alert<RESOLVED>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Alert".to_string(),
                    state: "RESOLVED".to_string(),
                    count: 0,
                },
            },
        ],
        transitions: vec![Transition {
            id: TransitionId(0),
            name: "ResolveAlert".to_string(),
            source_place: PlaceId(0),
            target: TransitionTargetKind::Actor(ActorSpec {
                name: "SreTeam".to_string(),
                kind: ActorKind::Human,
                driver: "sre-shift-team".to_string(),
                headcount: 6, // 6 total headcount in round-the-clock rotations
                wage_daily: 600,
                level: Some("L5".to_string()),
                shifts: 3, // 3 shifts -> active concurrent capacity = 2!
                latency: DistSpec::LogNormal {
                    mu: std::f64::consts::LN_10,
                    sigma: 0.0001,
                }, // ~10 seconds per alert
                pass: DistSpec::Beta {
                    alpha: 99.0,
                    beta: 1.0,
                },
                cost: DistSpec::Gamma {
                    shape: 1.0,
                    scale: 1.0,
                },
                scale_policy: None,
                capabilities: Vec::new(),
            }),
            spends: vec![],
            settles: vec![],
            ok_place: Some(PlaceId(1)),
            err_place: None,
            guard: None,
            inhibitors: vec![],
            when_branches: vec![],
            task: None,
        }],
    };

    // Run for 15 seconds:
    // t=0: active capacity is 2. 2 alerts taken, 3 remain in PENDING.
    // t=10: 2 alerts finish (RESOLVED=2). Next 2 taken (1 remains in PENDING).
    // t=15: 2 finished, 2 in-flight, exactly 1 remains in PENDING.
    let config = SimulationConfig {
        max_time_sec: 15.0,
        max_steps: 100,
        initial_work_units: 5,
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);

    let res = execute_petri_net(&net, &config, &mut rng, &[]);
    if let PlaceKind::EntityQueue {
        count: pending_count,
        ..
    } = res.places[0].kind
    {
        assert_eq!(pending_count, 1, "Exactly 1 alert must remain queued because active capacity is partitioned to 2 per shift");
    } else {
        panic!("Place 0 must be EntityQueue");
    }

    if let PlaceKind::EntityQueue {
        count: resolved_count,
        ..
    } = res.places[1].kind
    {
        assert_eq!(
            resolved_count, 2,
            "Exactly 2 alerts must have completed at t=15s with 2 active workers"
        );
    } else {
        panic!("Place 1 must be EntityQueue");
    }
}
