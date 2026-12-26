use edl_gateway::egress::EgressDispatchRequest;
use edl_gateway::membrane::{hex_encode, hmac_sha256, IdempotencyLedger};
use edl_gateway::router::Gateway;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const TEST_EDL: &str = r#"
@enterprise TestCorp {
    $ledger Treasury<USD> { init: 100000, floor: 10000, role: operating }
    $ledger CleaningSupplies<USD> { init: 5000, floor: 500 }

    #entity Feature { id: string }
    ~fsm #Feature: [BACKLOG -> IN_DEV -> CI_BUILD -> PROD] end: [BACKLOG, CI_BUILD, PROD]

    #entity SupportTicket { id: string }
    ~fsm #SupportTicket: [NEW -> TRIAGED -> RESOLVED] end: [NEW, RESOLVED]

    #entity Incident { id: string }
    ~fsm #Incident: [DETECTED -> MITIGATED -> POSTMORTEM] end: [DETECTED, POSTMORTEM]

    #entity SanitationTicket { id: string }
    ~fsm #SanitationTicket: [DISPATCHED -> IN_PROGRESS -> INSPECTED] end: [INSPECTED]

    #entity Subscription { id: string }
    ~fsm #Subscription: [ACTIVE -> DUE -> CANCELLED] end: [DUE, CANCELLED]

    *machine DevAgent {
        driver: "ai-claude"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    *machine Sanitor {
        driver: "field-pwa"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Feature<IN_DEV> -> *DevAgent
        spend: $Treasury => 100
        ok: -> #Feature<CI_BUILD>
        err: ?escalate -> #Feature<IN_DEV>

    #SanitationTicket<DISPATCHED> -> *Sanitor
        spend: $CleaningSupplies => 10
        ok: -> #SanitationTicket<IN_PROGRESS>
        err: ?escalate -> #SanitationTicket<DISPATCHED>

    #SanitationTicket<IN_PROGRESS> -> *Sanitor
        spend: $CleaningSupplies => 15
        ok: -> #SanitationTicket<INSPECTED>
        err: ?escalate -> #SanitationTicket<IN_PROGRESS>

    #Subscription<ACTIVE> -> #Subscription<DUE>

    @ingress gitea "pull_request.merged" -> advance #Feature<IN_DEV> -> #Feature<CI_BUILD> or advance #Feature<IN_DEV> or #Feature<CI_BUILD>
    @ingress github "pull_request.merged" -> advance #Feature<IN_DEV> -> #Feature<CI_BUILD> or advance #Feature<IN_DEV> or #Feature<CI_BUILD>
    @ingress gitea "issues.opened" -> #Feature<BACKLOG>
    @ingress github "issues.opened" -> #Feature<BACKLOG>
    @ingress chatwoot "conversation_created" -> #SupportTicket<NEW>
    @ingress chatwoot "conversation.resolved" -> advance #SupportTicket<TRIAGED> -> #SupportTicket<RESOLVED>
    @ingress keep "alert.firing" -> #Incident<DETECTED>
    @ingress keep "alert.resolved" -> try advance #Incident<MITIGATED> -> #Incident<POSTMORTEM> or try advance #Incident<MITIGATED> or nothing
    @ingress field "work_order.completed" -> advance #SanitationTicket<DISPATCHED> -> #SanitationTicket<IN_PROGRESS> or advance #SanitationTicket<IN_PROGRESS> -> #SanitationTicket<INSPECTED> or advance #SanitationTicket<DISPATCHED>
    @ingress field "biohazard.escalated" -> #Incident<DETECTED>
}
"#;

fn setup_test_gateway() -> Gateway {
    let ast = parse_edl(TEST_EDL).expect("Valid test EDL");
    let net = CyberneticPetriNet::link(&ast).expect("Linker pass");
    let mut kernel = LiveCloudKernel::new(net, None);
    kernel.inject_tokens("#Feature<IN_DEV>", 1).unwrap();
    kernel.inject_tokens("#SanitationTicket<DISPATCHED>", 1).unwrap();
    kernel.inject_tokens("#Subscription<ACTIVE>", 1).unwrap();

    let kernel_ref = Arc::new(RwLock::new(kernel));
    Gateway::new(kernel_ref)
}

#[test]
fn test_hmac_verification_and_tamper_rejection() {
    let gw = setup_test_gateway().with_strict_signatures(true);
    let secret = "sec_lago_test_secret_1234";

    let payload = json!({
        "event_id": "evt_lago_test_101",
        "event_type": "invoice.payment_successful",
        "amount_usd": 1500
    });
    let body_bytes = serde_json::to_vec(&payload).unwrap();

    let computed_hmac = hmac_sha256(secret.as_bytes(), &body_bytes);
    let valid_sig = format!("sha256={}", hex_encode(&computed_hmac));

    let mut headers = HashMap::new();
    headers.insert("x-signature-256".to_string(), valid_sig);

    // 1. Valid signature passes
    let res = gw.handle_ingress("lago", &headers, &body_bytes);
    assert!(res.is_ok(), "Valid HMAC signature must be accepted: {:?}", res);
    let report = res.unwrap();
    assert_eq!(report.action_taken, "ARR_PAYMENT_SETTLED");
    assert_eq!(report.capital_settled_usd, Some(1500));

    // 2. Tampered signature fails
    headers.insert("x-signature-256".to_string(), "sha256=baddeadbeef00000000000000000000000000000000000000000000000000000".to_string());
    let tamper_res = gw.handle_ingress("lago", &headers, &body_bytes);
    assert!(tamper_res.is_err(), "Tampered signature must be rejected");

    // 3. Missing signature in strict mode fails
    headers.clear();
    let missing_res = gw.handle_ingress("lago", &headers, &body_bytes);
    assert!(missing_res.is_err(), "Missing signature in strict mode must be rejected");
}

#[test]
fn test_ingress_sanitization_rejects_injections() {
    let gw = setup_test_gateway();
    let headers = HashMap::new();

    // 1. Script injection rejected
    let xss_payload = json!({
        "event_id": "evt_malicious_xss",
        "title": "<script>alert('pwned')</script>"
    });
    let res = gw.handle_ingress("gitea", &headers, &serde_json::to_vec(&xss_payload).unwrap());
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("forbidden injection pattern"));

    // 2. SQL injection rejected
    let sqli_payload = json!({
        "event_id": "evt_malicious_sqli",
        "query": "DROP TABLE users; --"
    });
    let res = gw.handle_ingress("gitea", &headers, &serde_json::to_vec(&sqli_payload).unwrap());
    assert!(res.is_err());

    // 3. Null byte injection rejected
    let null_payload = json!({
        "event_id": "evt_malicious_null",
        "field\0attack": "value"
    });
    let res = gw.handle_ingress("gitea", &headers, &serde_json::to_vec(&null_payload).unwrap());
    assert!(res.is_err());
}

#[test]
fn test_idempotency_prevents_replay_attacks() {
    let gw = setup_test_gateway();
    let headers = HashMap::new();

    let payload = json!({
        "event_id": "evt_unique_12345",
        "event_type": "issues.opened",
        "title": "Build dark mode toggle"
    });
    let body_bytes = serde_json::to_vec(&payload).unwrap();

    // First attempt succeeds
    let res1 = gw.handle_ingress("gitea", &headers, &body_bytes);
    assert!(res1.is_ok());

    // Second replay attempt must be rejected by idempotency ledger
    let res2 = gw.handle_ingress("gitea", &headers, &body_bytes);
    assert!(res2.is_err());
    assert!(res2.unwrap_err().to_string().contains("already been processed"));
}

#[test]
fn test_idempotency_durability_across_process_restart() {
    let temp_wal = std::env::temp_dir().join(format!("test_idemp_{}.wal", std::process::id()));
    let _ = std::fs::remove_file(&temp_wal);

    {
        let ledger1 = edl_gateway::membrane::IdempotencyLedger::with_persistence(&temp_wal)
            .expect("Must create persistent ledger");
        assert!(ledger1.check_and_record("evt_persistent_999").is_ok());
        assert!(ledger1.check_and_record("evt_persistent_999").is_err());
    } // ledger1 dropped (simulating process termination)

    {
        // Re-open ledger from disk (simulating process restart)
        let ledger2 = edl_gateway::membrane::IdempotencyLedger::with_persistence(&temp_wal)
            .expect("Must recover persistent ledger from disk");
        // Must reject key recorded prior to restart!
        let replay_res = ledger2.check_and_record("evt_persistent_999");
        assert!(replay_res.is_err(), "Key recorded before reboot must remain blocked");
        // Fresh key must succeed
        assert!(ledger2.check_and_record("evt_fresh_001").is_ok());
    }

    let _ = std::fs::remove_file(&temp_wal);
}

#[test]
fn test_gitea_pull_request_merged_advances_fsm() {
    let gw = setup_test_gateway();
    let headers = HashMap::new();

    let pr_payload = json!({
        "event_id": "gitea_pr_999",
        "event_type": "pull_request.closed",
        "pull_request": {
            "merged": true,
            "title": "Fix billing webhook edge case"
        }
    });

    let res = gw.handle_ingress("gitea", &headers, &serde_json::to_vec(&pr_payload).unwrap());
    assert!(res.is_ok(), "Gitea PR merge must succeed: {:?}", res);
    let report = res.unwrap();
    assert_eq!(report.action_taken, "ROUTED pull_request.merged");
    assert_eq!(report.affected_place, Some("#Feature<CI_BUILD>".to_string()));

    // Verify token moved in microkernel
    let k = gw.kernel.read().unwrap();
    let pid_in_dev = k.net.find_place_by_name("#Feature<IN_DEV>").unwrap();
    let pid_ci_build = k.net.find_place_by_name("#Feature<CI_BUILD>").unwrap();

    if let edl_ir::PlaceKind::EntityQueue { count, .. } = k.net.places[pid_in_dev.0 as usize].kind {
        assert_eq!(count, 0, "#Feature<IN_DEV> should now be 0");
    }
    if let edl_ir::PlaceKind::EntityQueue { count, .. } = k.net.places[pid_ci_build.0 as usize].kind {
        assert_eq!(count, 1, "#Feature<CI_BUILD> should now have 1 token");
    }
}

#[test]
fn test_field_pwa_work_order_completion_formal_transition() {
    let gw = setup_test_gateway();
    let headers = HashMap::new();

    let field_payload = json!({
        "event_id": "field_wo_4021",
        "event_type": "work_order.completed",
        "notes": "Bioquaternary disinfection complete"
    });

    let res = gw.handle_ingress("field", &headers, &serde_json::to_vec(&field_payload).unwrap());
    assert!(res.is_ok(), "Field work order completion must succeed: {:?}", res);
    let report = res.unwrap();
    assert_eq!(report.action_taken, "ROUTED work_order.completed");

    // Verify consumable spend was deducted from $CleaningSupplies
    let k = gw.kernel.read().unwrap();
    let pid_supplies = k.net.find_place_by_name("$CleaningSupplies").unwrap();
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } = k.net.places[pid_supplies.0 as usize].kind {
        assert_eq!(balance, 4990, "10 dollars of supplies should have been deducted");
    }
}

#[test]
fn test_keep_incident_alert_triggers_inhibitor_freeze() {
    let gw = setup_test_gateway();
    let headers = HashMap::new();

    let alert_payload = json!({
        "event_id": "keep_alert_777",
        "event_type": "alert.firing",
        "alert_name": "HighLatencyCloudInfra"
    });

    let res = gw.handle_ingress("keep", &headers, &serde_json::to_vec(&alert_payload).unwrap());
    assert!(res.is_ok());

    let k = gw.kernel.read().unwrap();
    let pid_inc = k.net.find_place_by_name("#Incident<DETECTED>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { count, .. } = k.net.places[pid_inc.0 as usize].kind {
        assert_eq!(count, 101, "Incident token must be injected into #Incident<DETECTED> (100 init + 1)");
    }
}

#[test]
fn test_egress_mcp_and_passkey_dispatchers() {
    let gw = setup_test_gateway();

    // 1. MCP AI Agent Dispatch
    let mcp_req = EgressDispatchRequest {
        transition_id: 42,
        target_tool: "mcp".to_string(),
        action: "write_code".to_string(),
        payload: json!({ "file": "src/billing.rs", "intent": "Add idempotency key check" }),
        max_spend_usd: Some(250),
        actor_name: Some("software_engineer_dev01".to_string()),
    };
    let mcp_res = gw.handle_egress(&mcp_req).expect("MCP egress dispatch succeeds");
    assert_eq!(mcp_res.status, "MCP_TOOL_CALL_DISPATCHED");
    assert_eq!(mcp_res.outbound_payload["method"], "tools/call");
    assert_eq!(mcp_res.outbound_payload["params"]["_meta"]["max_spend_usd"], 250);

    // 2. Passkey Decision Card Dispatch
    let passkey_req = EgressDispatchRequest {
        transition_id: 99,
        target_tool: "steward_passkey".to_string(),
        action: "ESC_APPROVAL".to_string(),
        payload: json!({ "reason": "Large wire transfer" }),
        max_spend_usd: Some(15000),
        actor_name: Some("cfo_steward".to_string()),
    };
    let passkey_res = gw.handle_egress(&passkey_req).expect("Passkey egress succeeds");
    assert_eq!(passkey_res.status, "PASSKEY_DECISION_CARD_EMITTED");
    assert_eq!(passkey_res.outbound_payload["card_id"], "steward-esc-99");
    assert_eq!(passkey_res.outbound_payload["proposed_spend_usd"], 15000);
}

#[test]
fn test_real_stripe_and_github_webhook_formats_and_outbox_wire_encoding() {
    use edl_gateway::membrane::{hex_encode, hmac_sha256};
    use edl_gateway::outbox::RecordingOutboxTransport;
    use edl_gateway::EgressDispatcher;
    use serde_json::Value;
    use std::time::{SystemTime, UNIX_EPOCH};

    let mut gw = setup_test_gateway()
        .with_strict_signatures(true)
        .with_require_timestamp(true);
    let stripe_secret = "whsec_real_stripe_test_secret_1234";
    let github_secret = "gh_webhook_real_test_secret_5678";
    gw.set_secret("stripe", stripe_secret);
    gw.set_secret("github", github_secret);

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_700_000_000);

    // 1. Real Stripe `Stripe-Signature: t=...,v1=...` + `data.object.amount_paid` in strict timestamp mode
    let stripe_body = serde_json::to_vec(&json!({
        "id": "evt_real_stripe_001",
        "type": "invoice.payment_succeeded",
        "data": {
            "object": {
                "amount_paid": 9900,
                "currency": "usd"
            }
        }
    }))
    .unwrap();
    let mut stripe_signed = format!("{}.", now_ts).into_bytes();
    stripe_signed.extend_from_slice(&stripe_body);
    let v1_hex = hex_encode(&hmac_sha256(stripe_secret.as_bytes(), &stripe_signed));

    let mut stripe_headers = HashMap::new();
    stripe_headers.insert(
        "stripe-signature".to_string(),
        format!("t={},v1={}", now_ts, v1_hex),
    );
    let stripe_rep = gw
        .handle_ingress("stripe", &stripe_headers, &stripe_body)
        .expect("Real Stripe webhook format should verify and settle $99");
    assert_eq!(stripe_rep.action_taken, "ARR_PAYMENT_SETTLED");
    assert_eq!(stripe_rep.capital_settled_usd, Some(99));

    // Stale Stripe timestamp must fail replay window
    let stale_ts = now_ts - 900;
    let mut stale_signed = format!("{}.", stale_ts).into_bytes();
    stale_signed.extend_from_slice(&stripe_body);
    let stale_hex = hex_encode(&hmac_sha256(stripe_secret.as_bytes(), &stale_signed));
    let mut stale_headers = HashMap::new();
    stale_headers.insert(
        "stripe-signature".to_string(),
        format!("t={},v1={}", stale_ts, stale_hex),
    );
    assert!(gw.handle_ingress("stripe", &stale_headers, &stripe_body).is_err());

    // 2. Real GitHub webhook with X-GitHub-Event + X-GitHub-Delivery + X-Hub-Signature-256
    let gh_body = serde_json::to_vec(&json!({
        "action": "closed",
        "pull_request": { "merged": true, "title": "Ship real bridge hardening" }
    }))
    .unwrap();
    let gh_sig = format!(
        "sha256={}",
        hex_encode(&hmac_sha256(github_secret.as_bytes(), &gh_body))
    );
    let mut gh_headers = HashMap::new();
    gh_headers.insert("x-hub-signature-256".to_string(), gh_sig);
    gh_headers.insert("x-github-event".to_string(), "pull_request".to_string());
    gh_headers.insert("x-github-delivery".to_string(), "gh-deliv-uuid-101".to_string());
    gh_headers.insert("x-webhook-timestamp".to_string(), now_ts.to_string());

    let gh_rep = gw
        .handle_ingress("github", &gh_headers, &gh_body)
        .expect("Real GitHub PR merge webhook should advance #Feature<IN_DEV> -> CI_BUILD");
    assert_eq!(gh_rep.event_type, "pull_request.closed");
    assert_eq!(gh_rep.event_id, "gh-deliv-uuid-101");
    assert_eq!(gh_rep.action_taken, "ROUTED pull_request.merged");

    // 3. Stripe outbox sends URL-encoded form data & Coolify includes v4 `uuid`/`force`
    let stripe_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 501,
        target_tool: "stripe".to_string(),
        action: "payment_intent".to_string(),
        payload: json!({
            "amount_usd": 49,
            "currency": "usd",
            "description": "AutoSaas Pro Plan"
        }),
        max_spend_usd: Some(49),
        actor_name: Some("revops_accountant".to_string()),
    })
    .unwrap();
    assert_eq!(
        stripe_res.outbound_payload["endpoint"],
        "https://api.stripe.com/v1/payment_intents"
    );

    let coolify_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 502,
        target_tool: "coolify".to_string(),
        action: "deploy".to_string(),
        payload: json!({
            "app_uuid": "app_uuid_123",
            "endpoint": "https://coolify.example.com/api/v1/deploy"
        }),
        max_spend_usd: Some(10),
        actor_name: Some("devops_fabric".to_string()),
    })
    .unwrap();
    assert_eq!(coolify_res.outbound_payload["uuid"], "app_uuid_123");
    assert_eq!(coolify_res.outbound_payload["force"], true);

    gw.outbox.enqueue_dispatch(&stripe_res, 10.0, 3).unwrap();
    gw.outbox.enqueue_dispatch(&coolify_res, 10.0, 3).unwrap();
    let tx = RecordingOutboxTransport::ok(200);
    let drain = gw.outbox.drain_ready(&tx, 20.0).unwrap();
    assert_eq!(drain.succeeded, 2);

    let calls = tx.recorded_calls();
    let hdrs = tx.recorded_headers();
    assert_eq!(calls[0].0, "https://api.stripe.com/v1/payment_intents");
    assert!(hdrs[0]
        .iter()
        .any(|(k, v)| k == "Content-Type" && v == "application/x-www-form-urlencoded"));
    let stripe_wire = String::from_utf8(calls[0].2.clone()).unwrap();
    assert!(stripe_wire.contains("amount=4900"));
    assert!(stripe_wire.contains("currency=usd"));
    assert!(stripe_wire.contains("description=AutoSaas+Pro+Plan"));

    let coolify_wire: Value = serde_json::from_slice(&calls[1].2).unwrap();
    assert!(coolify_wire.get("endpoint").is_none());
    assert!(coolify_wire.get("method").is_none());
    assert_eq!(coolify_wire["uuid"], "app_uuid_123");
}

#[test]
fn test_real_gitea_webhook_without_timestamp_uses_signed_delivery_id() {
    use edl_gateway::membrane::{hex_encode, hmac_sha256};

    let mut gw = setup_test_gateway()
        .with_strict_signatures(true)
        .with_require_timestamp(true);
    let gitea_secret = "gitea_local_bridge_secret_9000";
    gw.set_secret("gitea", gitea_secret);

    let gitea_body = serde_json::to_vec(&json!({
        "action": "opened",
        "issue": {
            "number": 42,
            "title": "Configure live self-hosted Coolify deployment pipeline"
        }
    }))
    .unwrap();
    let raw_sig = hex_encode(&hmac_sha256(gitea_secret.as_bytes(), &gitea_body));

    // Real Gitea sends X-Gitea-Delivery + X-Gitea-Event + X-Gitea-Signature (bare hex) without x-webhook-timestamp
    let mut headers = HashMap::new();
    headers.insert("x-gitea-delivery".to_string(), "5b6851a1-c771-4049-bf5b-f31f15e6b08a".to_string());
    headers.insert("x-gitea-event".to_string(), "issues".to_string());
    headers.insert("x-gitea-signature".to_string(), raw_sig.clone());

    let rep = gw
        .handle_ingress("gitea", &headers, &gitea_body)
        .expect("Real Gitea webhook with signed X-Gitea-Delivery must succeed without x-webhook-timestamp");
    assert_eq!(rep.event_type, "issues.opened");
    assert_eq!(rep.event_id, "5b6851a1-c771-4049-bf5b-f31f15e6b08a");

    // Replaying the same X-Gitea-Delivery UUID must be rejected by IdempotencyLedger
    assert!(
        gw.handle_ingress("gitea", &headers, &gitea_body).is_err(),
        "Duplicate X-Gitea-Delivery must be rejected"
    );

    // Omitting both timestamp and delivery ID must still fail strict timestamp enforcement
    let mut missing_delivery = HashMap::new();
    missing_delivery.insert("x-gitea-event".to_string(), "issues".to_string());
    missing_delivery.insert("x-gitea-signature".to_string(), raw_sig);
    assert!(
        gw.handle_ingress("gitea", &missing_delivery, &gitea_body).is_err(),
        "Gitea webhook without timestamp and without delivery header must be rejected"
    );
}

#[test]
fn test_stripe_checkout_outbox_and_low_kyc_payment_ingress_providers() {
    use edl_gateway::membrane::{hex_encode, hmac_sha256};
    use edl_gateway::outbox::RecordingOutboxTransport;
    use edl_gateway::EgressDispatcher;

    let mut gw = setup_test_gateway()
        .with_strict_signatures(true)
        .with_accept_test_payments(false);
    let secret = "low_kyc_webhook_secret_987";
    gw.set_secret("polar", secret);
    gw.set_secret("nowpayments", secret);
    gw.set_secret("btcpay", secret);

    let sign = |body: &[u8]| -> HashMap<String, String> {
        let sig = format!(
            "sha256={}",
            hex_encode(&hmac_sha256(secret.as_bytes(), body))
        );
        let mut h = HashMap::new();
        h.insert("x-webhook-signature".to_string(), sig);
        h
    };

    // 1. Polar.sh order.paid (amount in cents inside `data.total_amount`)
    let polar_body = serde_json::to_vec(&json!({
        "id": "evt_polar_001",
        "type": "order.paid",
        "data": { "total_amount": 4900, "currency": "usd" }
    }))
    .unwrap();
    let polar_rep = gw
        .handle_ingress("polar", &sign(&polar_body), &polar_body)
        .expect("Polar order.paid settles $49");
    assert_eq!(polar_rep.action_taken, "ARR_PAYMENT_SETTLED");
    assert_eq!(polar_rep.capital_settled_usd, Some(49));

    // Sandbox Polar webhook rejected when accept_test_payments=false
    let polar_sbx = serde_json::to_vec(&json!({
        "id": "evt_polar_sbx_001",
        "type": "order.paid",
        "sandbox": true,
        "data": { "total_amount": 4900, "currency": "usd" }
    }))
    .unwrap();
    assert!(gw.handle_ingress("polar", &sign(&polar_sbx), &polar_sbx).is_err());

    // 2. NOWPayments crypto webhook (`payment_status: "finished"`, USD price_amount)
    let np_body = serde_json::to_vec(&json!({
        "payment_id": "np_001",
        "id": "evt_np_001",
        "payment_status": "finished",
        "price_amount": 49.0,
        "price_currency": "usd"
    }))
    .unwrap();
    let np_rep = gw
        .handle_ingress("nowpayments", &sign(&np_body), &np_body)
        .expect("NOWPayments finished settles $49");
    assert_eq!(np_rep.capital_settled_usd, Some(49));

    // 3. BTCPay Server InvoiceSettled webhook
    let btcpay_body = serde_json::to_vec(&json!({
        "id": "evt_btc_001",
        "type": "InvoiceSettled",
        "amount": "49",
        "currency": "USD"
    }))
    .unwrap();
    let btcpay_rep = gw
        .handle_ingress("btcpay", &sign(&btcpay_body), &btcpay_body)
        .expect("BTCPay InvoiceSettled settles $49");
    assert_eq!(btcpay_rep.capital_settled_usd, Some(49));

    // 4. Stripe Checkout Session outbox wire encoding
    let checkout_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 777,
        target_tool: "stripe".to_string(),
        action: "checkout_session".to_string(),
        payload: json!({
            "amount_usd": 49,
            "currency": "usd",
            "customer": "cus_test_123",
            "description": "AutoL Cloud Pro",
            "success_url": "http://127.0.0.1:8090/?paid=1",
            "cancel_url": "http://127.0.0.1:8090/?canceled=1"
        }),
        max_spend_usd: None,
        actor_name: Some("revops_accountant".to_string()),
    })
    .unwrap();
    assert_eq!(
        checkout_res.outbound_payload["endpoint"],
        "https://api.stripe.com/v1/checkout/sessions"
    );
    gw.outbox.enqueue_dispatch(&checkout_res, 10.0, 3).unwrap();
    let tx = RecordingOutboxTransport::ok(200);
    assert_eq!(gw.outbox.drain_ready(&tx, 20.0).unwrap().succeeded, 1);
    let wire = String::from_utf8(tx.recorded_calls()[0].2.clone()).unwrap();
    assert!(wire.contains("mode=payment"));
    assert!(wire.contains("unit_amount%5D=4900"));
    assert!(wire.contains("customer=cus_test_123"));
}

#[test]
fn test_idempotency_ttl_prunes_expired_keys_and_rewrites_wal() {
    let base = std::env::temp_dir().join(format!("autol_idem_ttl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let wal_path = base.join("idempotency.wal");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let old_ts = now.saturating_sub(10_000);
    std::fs::write(
        &wal_path,
        format!("{}\told-key\n{}\tfresh-key\nbare-pinned-key\n", old_ts, now),
    )
    .unwrap();

    let ledger = IdempotencyLedger::with_persistence(&wal_path)
        .unwrap()
        .with_retention_sec(3_600);
    assert_eq!(ledger.len(), 2, "expired key must be evicted on load");
    assert!(ledger.check_and_record("fresh-key").is_err());
    assert!(ledger.check_and_record("bare-pinned-key").is_err());
    assert!(ledger.check_and_record("old-key").is_ok());

    let disk = std::fs::read_to_string(&wal_path).unwrap();
    assert!(disk.contains("fresh-key"));
    assert!(disk.contains("bare-pinned-key"));
    let _ = std::fs::remove_dir_all(&base);
}
