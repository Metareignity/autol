use edl_ast::DistSpec;
use edl_kernel::prov::ProvLedger;
use edl_kernel::stepper::{sample_latency, sample_pass};
use rand::rngs::StdRng;
use rand::SeedableRng;

#[test]
fn distribution_samplers_handle_nan_and_infinity_without_panicking() {
    let mut rng = StdRng::seed_from_u64(42);
    let hostile = [
        DistSpec::LogNormal {
            mu: f64::NAN,
            sigma: f64::NEG_INFINITY,
        },
        DistSpec::LogNormal {
            mu: f64::INFINITY,
            sigma: f64::INFINITY,
        },
        DistSpec::Beta {
            alpha: f64::NAN,
            beta: -5.0,
        },
        DistSpec::Gamma {
            shape: f64::INFINITY,
            scale: f64::NAN,
        },
    ];

    for dist in &hostile {
        let lat = sample_latency(dist, &mut rng);
        assert!(lat.is_finite() && lat > 0.0, "non-finite latency for {dist:?}: {lat}");
        let _ = sample_pass(dist, &mut rng);
    }
}

#[test]
fn provenance_ledger_is_deterministic_and_detects_tampering() {
    let build = || {
        let mut ledger = ProvLedger::new();
        ledger.record_event(100.0, "job_open", "agy", "#Job<DONE>", -10, true);
        ledger.record_event(105.0, "job_done", "claude", "#Job<CLOSED>", 50, true);
        ledger
    };

    let l1 = build();
    let l2 = build();
    assert!(l1.verify_chain());
    assert_eq!(l1.events, l2.events);

    let mut tampered = l1;
    tampered.events[0].ledger_delta_usd = 999_999;
    assert!(!tampered.verify_chain());
}
