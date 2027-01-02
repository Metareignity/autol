//! Deterministic Stripe-format payment simulator.
//!
//! Generates signed `invoice.paid`, `invoice.payment_failed` and `charge.dispute.created`
//! webhooks for a seeded customer base and delivers them to the gateway exactly as Stripe would
//! (`Stripe-Signature: t=<ts>,v1=<HMAC-SHA256("<ts>.<body>")>`). Every event carries
//! `"livemode": false`, so the kernel books it as simulated revenue: it exercises the economic
//! loop end to end but can never make the organism report `self_sustaining`.

use edl_gateway::membrane::{hex_encode, hmac_sha256};
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// Shape of the simulated customer base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentSimConfig {
    pub seed: u64,
    pub customers: u32,
    pub billing_cycles: u32,
    pub plan_cents: i64,
    /// Probability (basis points) that an invoice payment fails.
    pub failure_bps: u32,
    /// Probability (basis points) that a paid invoice is later disputed.
    pub dispute_bps: u32,
    /// Unix timestamp used for signatures and event `created` fields.
    pub timestamp_sec: u64,
}

impl Default for PaymentSimConfig {
    fn default() -> Self {
        Self {
            seed: 42,
            customers: 10,
            billing_cycles: 1,
            plan_cents: 4_900,
            failure_bps: 500,
            dispute_bps: 100,
            timestamp_sec: 0,
        }
    }
}

/// One webhook ready for delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedWebhook {
    pub event_id: String,
    pub event_type: String,
    pub body: Vec<u8>,
    pub signature_header: String,
}

/// Totals of what was generated, for reporting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PaymentSimSummary {
    pub paid: u32,
    pub failed: u32,
    pub disputed: u32,
    pub gross_paid_cents: i64,
    pub disputed_cents: i64,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn hits(&mut self, bps: u32) -> bool {
        self.next() % 10_000 < u64::from(bps)
    }
}

/// Builds the `Stripe-Signature` header value for `body` at `timestamp_sec`.
pub fn stripe_signature(secret: &str, timestamp_sec: u64, body: &[u8]) -> String {
    let mut signed = format!("{}.", timestamp_sec).into_bytes();
    signed.extend_from_slice(body);
    format!("t={},v1={}", timestamp_sec, hex_encode(&hmac_sha256(secret.as_bytes(), &signed)))
}

/// Generates the full, deterministic event sequence for `cfg`, signed with `secret`.
pub fn generate(cfg: &PaymentSimConfig, secret: &str) -> (Vec<SimulatedWebhook>, PaymentSimSummary) {
    let mut rng = Rng(cfg.seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut events = Vec::new();
    let mut summary = PaymentSimSummary::default();
    let mut n = 0u64;
    let mut push = |event_type: &str, object: serde_json::Value, events: &mut Vec<SimulatedWebhook>| {
        n += 1;
        let event_id = format!("evt_sim_{}_{}", cfg.seed, n);
        let body = json!({
            "id": event_id,
            "object": "event",
            "type": event_type,
            "livemode": false,
            "created": cfg.timestamp_sec,
            "data": { "object": object },
        })
        .to_string()
        .into_bytes();
        events.push(SimulatedWebhook {
            signature_header: stripe_signature(secret, cfg.timestamp_sec, &body),
            event_id,
            event_type: event_type.to_string(),
            body,
        });
    };

    for cycle in 1..=cfg.billing_cycles {
        for customer in 1..=cfg.customers {
            let invoice = format!("in_sim_{}_{}_{}", cfg.seed, cycle, customer);
            let customer_id = format!("cus_sim_{}", customer);
            if rng.hits(cfg.failure_bps) {
                summary.failed += 1;
                push(
                    "invoice.payment_failed",
                    json!({ "id": invoice, "object": "invoice", "customer": customer_id,
                            "amount_due": cfg.plan_cents, "currency": "usd" }),
                    &mut events,
                );
                continue;
            }
            summary.paid += 1;
            summary.gross_paid_cents += cfg.plan_cents;
            push(
                "invoice.paid",
                json!({ "id": invoice, "object": "invoice", "customer": customer_id,
                        "amount_paid": cfg.plan_cents, "currency": "usd" }),
                &mut events,
            );
            if rng.hits(cfg.dispute_bps) {
                summary.disputed += 1;
                summary.disputed_cents += cfg.plan_cents;
                push(
                    "charge.dispute.created",
                    json!({ "id": format!("dp_sim_{}_{}_{}", cfg.seed, cycle, customer),
                            "object": "dispute", "amount": cfg.plan_cents, "currency": "usd" }),
                    &mut events,
                );
            }
        }
    }
    (events, summary)
}

/// Delivers one webhook to `http://host:port/gateway/v1/ingress/stripe` and returns the HTTP
/// status code. Plain HTTP only: the simulator targets a local or private gateway.
pub fn deliver(base_url: &str, webhook: &SimulatedWebhook) -> Result<u16, crate::CliError> {
    deliver_inner(base_url, webhook).map_err(crate::CliError::PaymentSim)
}

fn deliver_inner(base_url: &str, webhook: &SimulatedWebhook) -> Result<u16, String> {
    let authority = base_url
        .strip_prefix("http://")
        .ok_or_else(|| "gateway URL must start with http:// (the simulator does not speak TLS)".to_string())?
        .trim_end_matches('/');
    let mut stream = TcpStream::connect(authority).map_err(|e| format!("connect {}: {}", authority, e))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    let head = format!(
        "POST /gateway/v1/ingress/stripe HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nStripe-Signature: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        authority,
        webhook.signature_header,
        webhook.body.len()
    );
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&webhook.body).map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream.read_to_string(&mut response).map_err(|e| e.to_string())?;
    response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("malformed HTTP response: {:?}", response.lines().next()))
}
