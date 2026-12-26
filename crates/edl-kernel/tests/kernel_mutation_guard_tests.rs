use edl_ast::DistSpec;
use edl_ir::*;
use edl_kernel::sim::run_monte_carlo;
use edl_kernel::stepper::{sample_pass, InFlightToken};
use rand::SeedableRng;
use std::cmp::Ordering;

fn make_token(fire_at_sec: f64) -> InFlightToken {
    InFlightToken {
        fire_at_sec,
        transition_id: TransitionId(0),
        passed: true,
        spends: vec![],
        settles: vec![],
        destination_place: None,
        driver_name: "drv".to_string(),
        transition_name: "tx".to_string(),
        actor_name: None,
    }
}

#[test]
fn test_in_flight_token_eq_and_min_heap_ordering() {
    let t1 = make_token(1.5);
    let t1_dup = make_token(1.5);
    let t2 = make_token(3.0);

    assert_eq!(t1, t1_dup);
    assert_ne!(t1, t2);
    // Min-heap ordering: earlier fire_at_sec is Greater so BinaryHeap pops it first
    assert_eq!(t1.partial_cmp(&t2), Some(Ordering::Greater));
    assert_eq!(t2.partial_cmp(&t1), Some(Ordering::Less));
    assert_eq!(t1.partial_cmp(&t1_dup), Some(Ordering::Equal));
}

#[test]
fn test_sample_pass_beta_and_fallback_distributions() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    let high_pass = DistSpec::Beta {
        alpha: 100.0,
        beta: 0.001,
    };
    let low_pass = DistSpec::Beta {
        alpha: 0.001,
        beta: 100.0,
    };
    let fallback = DistSpec::LogNormal {
        mu: 0.0,
        sigma: 0.1,
    };

    let high_count = (0..50).filter(|_| sample_pass(&high_pass, &mut rng)).count();
    let low_count = (0..50).filter(|_| sample_pass(&low_pass, &mut rng)).count();
    let fallback_count = (0..200).filter(|_| sample_pass(&fallback, &mut rng)).count();

    assert!(high_count >= 45, "high alpha Beta should almost always pass, got {high_count}");
    assert!(low_count <= 5, "high beta Beta should almost always fail, got {low_count}");
    assert!(
        fallback_count > 150 && fallback_count < 200,
        "LogNormal fallback (~95% pass) should have mostly passes and some failures, got {fallback_count}"
    );
}

fn make_simple_treasury_net(
    init_balance: i128,
    floor: i128,
    spend_amount: i128,
    burn_rate_daily: f64,
) -> EnterprisePetriNet {
    EnterprisePetriNet {
        name: "MonteCarloTestNet".to_string(),
        places: vec![
            Place {
                id: PlaceId(0),
                name: "$Treasury".to_string(),
                kind: PlaceKind::LinearLedger {
                    unit: "USD".to_string(),
                    balance: init_balance,
                    floor,
                    burn_rate_daily,
                },
            },
            Place {
                id: PlaceId(1),
                name: "#Work<QUEUED>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Work".to_string(),
                    state: "QUEUED".to_string(),
                    count: 1,
                },
            },
            Place {
                id: PlaceId(2),
                name: "#Work<DONE>".to_string(),
                kind: PlaceKind::EntityQueue {
                    entity: "Work".to_string(),
                    state: "DONE".to_string(),
                    count: 0,
                },
            },
        ],
        transitions: vec![Transition {
            id: TransitionId(0),
            name: "ProcessWork".to_string(),
            source_place: PlaceId(1),
            target: TransitionTargetKind::DirectState(PlaceId(2)),
            spends: vec![SpendArc {
                place: PlaceId(0),
                weight: DynamicWeight::Fixed(spend_amount),
            }],
            settles: vec![],
            ok_place: Some(PlaceId(2)),
            err_place: None,
            guard: None,
            inhibitors: vec![],
            when_branches: vec![],
            task: None,
        }],
    }
}

#[test]
fn test_run_monte_carlo_solvent_and_breach_and_zero_runs() {
    let solvent_net = make_simple_treasury_net(1000, 100, 50, 0.0);
    let zero_summary = run_monte_carlo(&solvent_net, 0, 1.0, &[]);
    assert_eq!(zero_summary.total_runs, 0);
    assert_eq!(zero_summary.successful_runs, 0);
    assert_eq!(zero_summary.survival_rate_pct, 100.0);
    assert_eq!(zero_summary.mean_ending_treasury, 0.0);

    let ok_summary = run_monte_carlo(&solvent_net, 4, 1.0, &[]);
    assert_eq!(ok_summary.total_runs, 4);
    assert_eq!(ok_summary.successful_runs, 4);
    assert_eq!(ok_summary.survival_rate_pct, 100.0);
    assert_eq!(ok_summary.min_ending_treasury, 950);
    assert_eq!(ok_summary.max_ending_treasury, 950);
    assert!((ok_summary.mean_ending_treasury - 950.0).abs() < 1e-6);
    assert_eq!(ok_summary.total_completed_transitions, 4);

    let breach_net = make_simple_treasury_net(50, 90, 10, 0.0);
    let breach_summary = run_monte_carlo(&breach_net, 3, 1.0, &[]);
    assert_eq!(breach_summary.total_runs, 3);
    assert_eq!(breach_summary.successful_runs, 0);
    assert_eq!(breach_summary.survival_rate_pct, 0.0);
}
