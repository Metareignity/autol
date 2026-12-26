//! Payment webhooks must feed the vitals ledger: settlements count as revenue, chargebacks
//! reverse it, and neither shows up as owner funding.

use edl_checker::check_ast;
use edl_gateway::{IngressDispatcher, IngressWebhookEvent};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(SAAS_EDL).expect("template parses");
    check_ast(&ast).expect("template verifies");
    LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)
}

#[test]
fn stripe_payment_is_recognized_as_revenue_once() {
    let mut k = kernel();
    let event = IngressWebhookEvent {
        tool: "stripe".to_string(),
        event_type: "invoice.paid".to_string(),
        event_id: "evt_paid_1".to_string(),
        payload: json!({ "amount_cents": 1_234_500, "currency": "USD" }),
    };
    IngressDispatcher::process_event(&mut k, &event).expect("payment processed");
    let day = k.vitals.window(k.clock_sec as u64, 1).totals;
    assert_eq!(day.revenue, 12_345);
    assert_eq!(day.owner_injection, 0);

    // Replayed webhook is rejected and must not double-count revenue.
    assert!(IngressDispatcher::process_event(&mut k, &event).is_err());
    assert_eq!(k.vitals.window(k.clock_sec as u64, 1).totals.revenue, 12_345);
}
