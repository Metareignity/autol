use edl_ast::SettleKind;
use edl_ir::*;
use edl_proof::{ProofError, StateSpaceModelChecker, TlaGenerator};

fn create_sample_net() -> EnterprisePetriNet {
    let p_treasury = Place {
        id: PlaceId(0),
        name: "Treasury".to_string(),
        kind: PlaceKind::LinearLedger {
            balance: 1_000_000,
            floor: 100_000,
            burn_rate_daily: 0.0,
            unit: "USD".to_string(),
        },
    };

    let p_payroll = Place {
        id: PlaceId(1),
        name: "Payroll".to_string(),
        kind: PlaceKind::LinearLedger {
            balance: 200_000,
            floor: 50_000,
            burn_rate_daily: 0.0,
            unit: "USD".to_string(),
        },
    };

    let p_work_orders = Place {
        id: PlaceId(2),
        name: "WorkOrders".to_string(),
        kind: PlaceKind::EntityQueue {
            entity: "Order".to_string(),
            state: "Pending".to_string(),
            count: 10,
        },
    };

    let p_completed = Place {
        id: PlaceId(3),
        name: "CompletedOrders".to_string(),
        kind: PlaceKind::EntityQueue {
            entity: "Order".to_string(),
            state: "Done".to_string(),
            count: 0,
        },
    };

    let t_pay_salary = Transition {
        id: TransitionId(0),
        name: "PaySalary".to_string(),
        source_place: PlaceId(2),
        target: TransitionTargetKind::DirectState(PlaceId(3)),
        spends: Vec::new(),
        settles: vec![SettleArc {
            kind: SettleKind::Settle,
            from_place: PlaceId(0),
            to_place: PlaceId(1),
            weight: DynamicWeight::Fixed(50_000),
        }],
        ok_place: Some(PlaceId(3)),
        err_place: None,
        guard: None,
        inhibitors: Vec::new(),
        when_branches: Vec::new(),
        task: None,
    };

    EnterprisePetriNet {
        name: "ProofVerificationSaaS".to_string(),
        places: vec![p_treasury, p_payroll, p_work_orders, p_completed],
        transitions: vec![t_pay_salary],
    }
}

#[test]
fn test_tla_generator_produces_valid_syntax() {
    let net = create_sample_net();
    let tla = TlaGenerator::generate_tla(&net);
    assert!(tla.contains("MODULE ProofVerificationSaaS"));
    assert!(tla.contains("Places == {"));
    assert!(tla.contains("\"Treasury\""));
    assert!(tla.contains("\"Payroll\""));
    assert!(tla.contains("Ledgers == {"));
    assert!(tla.contains("Transitions == {\"PaySalary\"}"));
    assert!(tla.contains("GodelLockConservation"));
}

#[test]
fn test_state_space_model_checker_generates_certificate() {
    let net = create_sample_net();
    let cert = StateSpaceModelChecker::verify_state_space(&net, 100, 20)
        .expect("Verification must succeed");

    assert_eq!(cert.enterprise_name, "ProofVerificationSaaS");
    assert!(cert.verified_states > 0);
    assert!(cert.verified_transitions > 0);
    assert_eq!(cert.invariants_held.len(), 4);
    assert!(!cert.state_space_hash.is_empty());
}

#[test]
fn test_floor_violation_detection() {
    let mut net = create_sample_net();
    // Set Treasury floor higher than initial balance to force floor breach
    if let PlaceKind::LinearLedger { ref mut floor, .. } = net.places[0].kind {
        *floor = 5_000_000;
    }

    let err = StateSpaceModelChecker::verify_state_space(&net, 100, 20).unwrap_err();
    assert!(matches!(err, ProofError::FloorViolation { .. }));
}

#[test]
fn test_algebraic_incidence_and_p_invariants_verification() {
    let net = create_sample_net();
    let cert = StateSpaceModelChecker::verify_algebraic_invariants(&net)
        .expect("Algebraic invariant proof must succeed");

    assert_eq!(cert.enterprise_name, "ProofVerificationSaaS");
    assert_eq!(cert.places_count, 4);
    assert_eq!(cert.transitions_count, 1);
    assert!(cert.conservation_proven);
    assert!(!cert.algebraic_hash.is_empty());
    assert!(!cert.p_invariants.is_empty());

    // Verify incidence matrix matches expected deltas
    // Transition 0: PaySalary
    // places: 0: Treasury (-50000), 1: Payroll (+50000), 2: WorkOrders (-1), 3: CompletedOrders (+1)
    let c = &cert.incidence_matrix.matrix;
    assert_eq!(c[0][0], -50000);
    assert_eq!(c[1][0], 50000);
    assert_eq!(c[2][0], -1);
    assert_eq!(c[3][0], 1);

    // Verify all P-invariants satisfy y^T * C = 0
    for y in &cert.p_invariants {
        let mut sum = 0i128;
        for (p_idx, &weight) in y.iter().enumerate() {
            sum += (weight as i128) * c[p_idx][0];
        }
        assert_eq!(sum, 0, "P-invariant y must satisfy y^T * C = 0");
    }
}
