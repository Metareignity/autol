//! Payments may name the variant that earned them (`metadata.autol_variant`); the claim is
//! read from the event or its Stripe object and stays untrusted until the kernel validates it.

use edl_gateway::IngressDispatcher;
use serde_json::json;

#[test]
fn payment_metadata_names_the_variant() {
    let top = json!({ "metadata": { "autol_variant": " Triage::a " } });
    assert_eq!(IngressDispatcher::payment_attribution(&top).as_deref(), Some("Triage::a"));
    let stripe = json!({ "data": { "object": { "amount_paid": 500, "metadata": { "autol_variant": "Sales::direct" } } } });
    assert_eq!(IngressDispatcher::payment_attribution(&stripe).as_deref(), Some("Sales::direct"));
    assert_eq!(IngressDispatcher::payment_attribution(&json!({ "metadata": { "autol_variant": "" } })), None);
    assert_eq!(IngressDispatcher::payment_attribution(&json!({ "metadata": { "autol_variant": "x".repeat(300) } })), None);
    assert_eq!(IngressDispatcher::payment_attribution(&json!({ "amount_cents": 100 })), None);
}
