//! The payment simulator speaks Stripe's webhook protocol well enough for the real gateway to
//! verify and book it, and its revenue stays quarantined from the self-sustainability verdict.

use edl_checker::check_ast;
use edl_gateway::Gateway;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{assess_sustainability, LiveCloudKernel, SustainabilityInputs};
use edsc_cli::payment_sim::{generate, PaymentSimConfig};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");
const SECRET: &str = "whsec_sim_test";

fn gateway() -> (Gateway, Arc<RwLock<LiveCloudKernel>>) {
    let ast = parse_edl(SAAS_EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)));
    let mut gw = Gateway::new(kernel.clone());
    gw.webhook_secrets.insert("stripe".to_string(), SECRET.to_string());
    (gw, kernel)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn headers(sig: &str) -> HashMap<String, String> {
    HashMap::from([("stripe-signature".to_string(), sig.to_string())])
}

#[test]
fn generation_is_deterministic_per_seed() {
    let cfg = PaymentSimConfig { customers: 50, ..Default::default() };
    let (a, sa) = generate(&cfg, SECRET);
    let (b, sb) = generate(&cfg, SECRET);
    assert_eq!(a, b);
    assert_eq!(sa, sb);
    assert_eq!(sa.paid + sa.failed, 50);
    let (c, _) = generate(&PaymentSimConfig { seed: 7, ..cfg }, SECRET);
    assert_ne!(a, c);
}

#[test]
fn gateway_verifies_and_books_simulated_revenue_separately() {
    let (gw, kernel) = gateway();
    let cfg = PaymentSimConfig { customers: 30, billing_cycles: 2, failure_bps: 1_000, dispute_bps: 0, timestamp_sec: now(), ..Default::default() };
    let (events, summary) = generate(&cfg, SECRET);
    for ev in &events {
        gw.handle_ingress("stripe", &headers(&ev.signature_header), &ev.body)
            .unwrap_or_else(|e| panic!("{} rejected: {e}", ev.event_type));
    }
    let k = kernel.read().expect("lock");
    let day = k.vitals.window(k.clock_sec as u64, 1).totals;
    assert_eq!(day.revenue, 0, "test-mode payments are never live revenue");
    assert_eq!(day.simulated_revenue, i128::from(summary.paid) * 49);

    let a = assess_sustainability(&k, &SustainabilityInputs::default());
    assert!(!a.self_sustaining);
    assert!(a.blockers.iter().any(|b| b.contains("Only simulated")), "{:?}", a.blockers);
}

#[test]
fn tampered_simulated_events_fail_signature_verification() {
    let (gw, _) = gateway();
    let (events, _) = generate(&PaymentSimConfig { customers: 1, failure_bps: 0, timestamp_sec: now(), ..Default::default() }, SECRET);
    let mut body = events[0].body.clone();
    let pos = body.iter().position(|b| *b == b'9').expect("amount digit");
    body[pos] = b'8';
    assert!(gw.handle_ingress("stripe", &headers(&events[0].signature_header), &body).is_err());
}

#[test]
fn production_gateway_rejects_test_mode_payments_without_burning_the_event_id() {
    let (gw, kernel) = gateway();
    let gw = gw.with_accept_test_payments(false);
    let (events, _) = generate(&PaymentSimConfig { customers: 1, failure_bps: 0, timestamp_sec: now(), ..Default::default() }, SECRET);
    let err = gw
        .handle_ingress("stripe", &headers(&events[0].signature_header), &events[0].body)
        .expect_err("must reject livemode=false");
    assert!(err.to_string().contains("TEST_PAYMENT_REJECTED"), "{err}");
    let k = kernel.read().expect("lock");
    assert_eq!(k.vitals.window(k.clock_sec as u64, 1).totals.simulated_revenue, 0);
    drop(k);
    // The rejection must not consume the idempotency key: once allowed, the same event books.
    let gw = gw.with_accept_test_payments(true);
    assert!(gw.handle_ingress("stripe", &headers(&events[0].signature_header), &events[0].body).is_ok());
}
