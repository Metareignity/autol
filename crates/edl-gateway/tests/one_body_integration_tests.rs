#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use edl_checker::check_ast;
use edl_assurance::HumanDecisionCard;
use edl_gateway::egress::{EgressDispatchRequest, EgressDispatcher};
use edl_gateway::membrane::{hex_encode, hmac_sha256};
use edl_gateway::router::Gateway;
use edl_gateway::{IngressDispatcher, IngressWebhookEvent};
use edl_ir::{PlaceKind, TransitionId, TransitionTargetKind};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

fn setup_autosaas_kernel() -> Arc<RwLock<LiveCloudKernel>> {
    let source = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .expect("Failed to read examples/autosaas_corp.edl");
    let ast = parse_edl(&source).expect("Failed to parse autosaas_corp.edl");
    check_ast(&ast).expect("Typecheck failed");
    let net = CyberneticPetriNet::link(&ast).expect("Linker failed");
    Arc::new(RwLock::new(LiveCloudKernel::new(net, None)))
}

fn find_transition_between(
    kernel: &LiveCloudKernel,
    from_place: &str,
    to_place: &str,
) -> Option<TransitionId> {
    let from_pid = kernel.net.find_place_by_name(from_place)?;
    let to_pid = kernel.net.find_place_by_name(to_place)?;
    kernel
        .net
        .transitions
        .iter()
        .find(|t| {
            t.source_place == from_pid
                && (t.ok_place == Some(to_pid)
                    || matches!(t.target, TransitionTargetKind::DirectState(pid) if pid == to_pid)
                    || t.when_branches.iter().any(|b| b.target_place == to_pid))
        })
        .map(|t| t.id)
}

fn execute_atomic(
    kernel: &mut LiveCloudKernel,
    tid: TransitionId,
    passed: bool,
) -> Result<(), String> {
    let receipt = kernel.try_lock_and_dispatch(tid)?;
    kernel
        .commit_transition_completion(&receipt, passed, 0.1)
        .map_err(|e| e.to_string())
}

fn ledger_balance(kernel: &LiveCloudKernel, name: &str) -> i128 {
    let clean = name.trim_start_matches('$');
    for p in &kernel.net.places {
        if p.name.trim_start_matches('$') == clean {
            if let PlaceKind::LinearLedger { balance, .. } = p.kind {
                return balance;
            }
        }
    }
    panic!("Ledger '{}' not found", name);
}

fn place_tokens(kernel: &LiveCloudKernel, name: &str) -> u64 {
    let pid = kernel
        .net
        .find_place_by_name(name)
        .unwrap_or_else(|| panic!("Place '{}' not found", name));
    match kernel.net.places[pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        _ => panic!("Place '{}' is not an EntityQueue", name),
    }
}

fn clear_place_tokens(kernel: &mut LiveCloudKernel, name: &str) {
    let pid = kernel
        .net
        .find_place_by_name(name)
        .unwrap_or_else(|| panic!("Place '{}' not found", name));
    if let PlaceKind::EntityQueue { count, .. } = &mut kernel.net.places[pid.0 as usize].kind {
        *count = 0;
    }
}

fn sign_card(key: &SigningKey, card: &HumanDecisionCard) -> [u8; 64] {
    let payload = card.signing_payload();
    key.sign(&payload).to_bytes()
}

#[test]
fn test_one_body_full_normal_enterprise_flow() {
    let kernel = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();
    clear_place_tokens(&mut k, "#CloudIncident<DETECTED>");
    clear_place_tokens(&mut k, "#CloudIncident<ISOLATED>");

    // 1. Product Discovery -> Product -> SWE -> QA -> DevOps -> Security -> Prod
    k.inject_tokens("#ProductRfcExperiment<PROPOSED>", 1).unwrap();
    for (from, to) in [
        ("#ProductRfcExperiment<PROPOSED>", "#ProductRfcExperiment<TELEMETRY_VALIDATED>"),
        ("#ProductRfcExperiment<TELEMETRY_VALIDATED>", "#ProductRfcExperiment<ACCEPTED_FOR_BUILD>"),
        ("#ProductRfcExperiment<ACCEPTED_FOR_BUILD>", "#ProductFeature<BACKLOG>"),
        ("#ProductFeature<BACKLOG>", "#ProductFeature<SPEC_APPROVED>"),
        ("#ProductFeature<SPEC_APPROVED>", "#ProductFeature<ARCHITECTED>"),
        ("#ProductFeature<ARCHITECTED>", "#ProductFeature<CODED>"),
        ("#ProductFeature<CODED>", "#ProductFeature<TESTS_ADDED>"),
        ("#ProductFeature<TESTS_ADDED>", "#ProductFeature<QA_VERIFIED>"),
        ("#ProductFeature<QA_VERIFIED>", "#ProductFeature<PREVIEW_DEPLOYED>"),
        ("#ProductFeature<PREVIEW_DEPLOYED>", "#ProductFeature<VERIFIED>"),
        ("#ProductFeature<VERIFIED>", "#ProductFeature<MERGED_PROD>"),
        // 2. Cross-dept handoff: SWE/DevOps -> SRE Canary Rollout -> DevRel SDK Release
        ("#ProductFeature<MERGED_PROD>", "#CanaryRollout<STAGED>"),
        ("#CanaryRollout<STAGED>", "#CanaryRollout<CANARY_5PCT>"),
        ("#CanaryRollout<CANARY_5PCT>", "#CanaryRollout<CANARY_50PCT>"),
        ("#CanaryRollout<CANARY_50PCT>", "#CanaryRollout<PROMOTED_PROD>"),
        ("#CanaryRollout<PROMOTED_PROD>", "#DevRelSdkRelease<DRAFTED>"),
        ("#DevRelSdkRelease<DRAFTED>", "#DevRelSdkRelease<SECURITY_SCANNED>"),
        ("#DevRelSdkRelease<SECURITY_SCANNED>", "#DevRelSdkRelease<PUBLISHED_SDK>"),
    ] {
        let tid = find_transition_between(&k, from, to)
            .unwrap_or_else(|| panic!("Missing transition {} -> {}", from, to));
        execute_atomic(&mut k, tid, true)
            .unwrap_or_else(|e| panic!("Failed {} -> {}: {}", from, to, e));
    }

    assert_eq!(place_tokens(&k, "#DevRelSdkRelease<PUBLISHED_SDK>"), 1);

    // 3. Cross-dept handoff: GTM Lead -> Support Onboarding -> Billing -> Tax -> Reconciliation
    k.inject_tokens("#InboundLead<DISCOVERED>", 1).unwrap();
    for (from, to) in [
        ("#InboundLead<DISCOVERED>", "#InboundLead<ENGAGED>"),
        ("#InboundLead<ENGAGED>", "#InboundLead<QUALIFIED>"),
        ("#InboundLead<QUALIFIED>", "#InboundLead<ONBOARDED>"),
        ("#InboundLead<ONBOARDED>", "#SubscriptionInvoice<METERED>"),
        ("#SubscriptionInvoice<METERED>", "#SubscriptionInvoice<INVOICED>"),
        ("#SubscriptionInvoice<INVOICED>", "#SubscriptionInvoice<PAID>"),
    ] {
        let tid = find_transition_between(&k, from, to)
            .unwrap_or_else(|| panic!("Missing transition {} -> {}", from, to));
        execute_atomic(&mut k, tid, true)
            .unwrap_or_else(|e| panic!("Failed {} -> {}: {}", from, to, e));
    }

    assert_eq!(place_tokens(&k, "#SubscriptionInvoice<PAID>"), 1);

    // 4. Tax Remittance + Double-Entry Ledger Reconciliation
    k.inject_tokens("#TaxRemittance<ACCRUED>", 1).unwrap();
    for (from, to) in [
        ("#TaxRemittance<ACCRUED>", "#TaxRemittance<ESCROW_LOCKED>"),
        ("#TaxRemittance<ESCROW_LOCKED>", "#TaxRemittance<AUDITED>"),
        ("#TaxRemittance<AUDITED>", "#TaxRemittance<REMITTED>"),
    ] {
        let tid = find_transition_between(&k, from, to).unwrap();
        execute_atomic(&mut k, tid, true).unwrap();
    }

    k.inject_tokens("#LedgerReconciliation<UNRECONCILED>", 1).unwrap();
    for (from, to) in [
        ("#LedgerReconciliation<UNRECONCILED>", "#LedgerReconciliation<RECONCILING>"),
        ("#LedgerReconciliation<RECONCILING>", "#LedgerReconciliation<BALANCED>"),
    ] {
        let tid = find_transition_between(&k, from, to).unwrap();
        execute_atomic(&mut k, tid, true).unwrap();
    }

    // Verify departmental budget segregation & exact accounting conservation
    assert_eq!(ledger_balance(&k, "ProductBudget"), 50_000 - 150);
    assert_eq!(ledger_balance(&k, "EngineeringBudget"), 150_000 - 700);
    assert_eq!(ledger_balance(&k, "MarketingBudget"), 50_000 - 300);
    assert_eq!(ledger_balance(&k, "CloudSpend"), 100_000 - 50 + 200);
    assert_eq!(ledger_balance(&k, "CustomerReceivables"), 250_000 - 1500);
    assert_eq!(ledger_balance(&k, "TaxWithholding"), 30_000);
    assert_eq!(ledger_balance(&k, "TaxRemittedSink"), 300);
    assert_eq!(ledger_balance(&k, "Treasury"), 1_000_000 - 200 - 30 + 1500 - 300);
    assert_eq!(place_tokens(&k, "#TaxRemittance<REMITTED>"), 1);
    assert_eq!(place_tokens(&k, "#LedgerReconciliation<BALANCED>"), 1);
}

#[test]
fn test_one_body_cross_department_shock_cascade() {
    let kernel = setup_autosaas_kernel();
    let founder_key = SigningKey::from_bytes(&[7u8; 32]);

    let mut k = kernel.write().unwrap();
    clear_place_tokens(&mut k, "#CloudIncident<DETECTED>");
    clear_place_tokens(&mut k, "#CloudIncident<ISOLATED>");
    k.register_steward_key("founder", founder_key.verifying_key());
    k.clock_sec = 100.0;

    // 1. Chargeback Dispute -> Support ChurnRetention cross-department cascade
    k.inject_tokens("#SubscriptionInvoice<PAID>", 1).unwrap();
    for (from, to) in [
        ("#SubscriptionInvoice<PAID>", "#SubscriptionInvoice<DISPUTED>"),
        ("#SubscriptionInvoice<DISPUTED>", "#ChurnRiskEscalation<AT_RISK>"),
        ("#ChurnRiskEscalation<AT_RISK>", "#ChurnRiskEscalation<RETENTION_OFFERED>"),
        ("#ChurnRiskEscalation<RETENTION_OFFERED>", "#ChurnRiskEscalation<RETAINED>"),
    ] {
        let tid = find_transition_between(&k, from, to)
            .unwrap_or_else(|| panic!("Missing transition {} -> {}", from, to));
        execute_atomic(&mut k, tid, true)
            .unwrap_or_else(|e| panic!("Failed {} -> {}: {}", from, to, e));
    }
    assert_eq!(place_tokens(&k, "#ChurnRiskEscalation<RETAINED>"), 1);

    // 2. Keep CloudIncident freezes BOTH ProductFeature<VERIFIED> merge and CanaryRollout<STAGED>
    let alert = IngressWebhookEvent {
        tool: "keep".to_string(),
        event_type: "alert.firing".to_string(),
        event_id: "onebody_keep_1".to_string(),
        payload: json!({ "severity": "critical", "service": "api" }),
    };
    IngressDispatcher::process_event(&mut k, &alert).unwrap();
    assert_eq!(place_tokens(&k, "#CloudIncident<DETECTED>"), 1);

    k.inject_tokens("#ProductFeature<VERIFIED>", 1).unwrap();
    k.inject_tokens("#CanaryRollout<STAGED>", 1).unwrap();
    let prod_merge_tid =
        find_transition_between(&k, "#ProductFeature<VERIFIED>", "#ProductFeature<MERGED_PROD>")
            .unwrap();
    let canary_tid =
        find_transition_between(&k, "#CanaryRollout<STAGED>", "#CanaryRollout<CANARY_5PCT>")
            .unwrap();

    assert!(
        execute_atomic(&mut k, prod_merge_tid, true).is_err(),
        "CloudIncident<DETECTED> must inhibit production merge"
    );
    assert!(
        execute_atomic(&mut k, canary_tid, true).is_err(),
        "CloudIncident<DETECTED> must inhibit canary rollout"
    );

    // Mitigate incident -> CanaryRollout unblocks
    for (from, to) in [
        ("#CloudIncident<DETECTED>", "#CloudIncident<ISOLATED>"),
        ("#CloudIncident<ISOLATED>", "#CloudIncident<MITIGATED>"),
        ("#CloudIncident<MITIGATED>", "#CloudIncident<POSTMORTEM_CLOSED>"),
    ] {
        let tid = find_transition_between(&k, from, to).unwrap();
        execute_atomic(&mut k, tid, true).unwrap();
    }
    assert!(
        execute_atomic(&mut k, canary_tid, true).is_ok(),
        "CanaryRollout must unblock after CloudIncident is mitigated"
    );

    // 3. FinancialCircuitBreaker<HARD_FREEZE> inhibits discretionary Product, GTM, DevRel, and Tax
    let t_pid = k.net.find_place_by_name("$Treasury").unwrap();
    if let PlaceKind::LinearLedger { balance, .. } = &mut k.net.places[t_pid.0 as usize].kind {
        *balance = 59_000;
    }
    k.inject_tokens("#FinancialCircuitBreaker<NORMAL>", 1).unwrap();
    let cb_tid = find_transition_between(
        &k,
        "#FinancialCircuitBreaker<NORMAL>",
        "#FinancialCircuitBreaker<HARD_FREEZE>",
    )
    .unwrap();
    execute_atomic(&mut k, cb_tid, true).unwrap();
    assert_eq!(place_tokens(&k, "#FinancialCircuitBreaker<HARD_FREEZE>"), 1);

    k.inject_tokens("#ProductFeature<BACKLOG>", 1).unwrap();
    k.inject_tokens("#InboundLead<DISCOVERED>", 1).unwrap();
    k.inject_tokens("#DevRelSdkRelease<DRAFTED>", 1).unwrap();
    k.inject_tokens("#TaxRemittance<ACCRUED>", 1).unwrap();

    for (from, to) in [
        ("#ProductFeature<BACKLOG>", "#ProductFeature<SPEC_APPROVED>"),
        ("#InboundLead<DISCOVERED>", "#InboundLead<ENGAGED>"),
        ("#DevRelSdkRelease<DRAFTED>", "#DevRelSdkRelease<SECURITY_SCANNED>"),
        ("#TaxRemittance<ACCRUED>", "#TaxRemittance<ESCROW_LOCKED>"),
    ] {
        let tid = find_transition_between(&k, from, to).unwrap();
        assert!(
            execute_atomic(&mut k, tid, true).is_err(),
            "HARD_FREEZE must inhibit {} -> {}",
            from,
            to
        );
    }

    // 4. HR Sanction -> #HumanStewardOnboarding<REVOKED> revokes the named steward's key
    let fa_pid = k.net.find_place_by_name("$FounderAllowance").unwrap();
    if let PlaceKind::LinearLedger { balance, .. } = &mut k.net.places[fa_pid.0 as usize].kind {
        *balance = 1_000;
    }
    k.inject_tokens("#HRCase<SANCTIONED>", 1).unwrap();
    let hr_from_pid = k.net.find_place_by_name("#HRCase<SANCTIONED>").unwrap();
    let hr_rev_tid = k
        .net
        .transitions
        .iter()
        .find(|t| t.source_place == hr_from_pid)
        .map(|t| t.id)
        .unwrap();
    let rec = k.try_lock_and_dispatch(hr_rev_tid).unwrap();
    k.commit_transition_completion_with_target(&rec, true, 0.1, Some("founder")).unwrap();

    assert!(
        !k.steward_keys.contains_key("founder"),
        "founder key must be removed upon #HumanStewardOnboarding<REVOKED>"
    );
    assert!(
        k.revoked_stewards.contains("founder"),
        "founder must be recorded in revoked_stewards"
    );

    k.inject_tokens("#FounderTask<ASSIGNED>", 1).unwrap();
    let ft_tid =
        find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>").unwrap();
    let card = HumanDecisionCard::with_nonce_and_ttl("post-revoke-card", 100, true, 99, Some(3600.0));
    let sig = sign_card(&founder_key, &card);
    let err = k
        .try_lock_and_dispatch_signed(ft_tid, Some(&card), Some(&sig))
        .unwrap_err();
    assert!(
        err.to_string().contains("STEWARD_REVOKED"),
        "Expected STEWARD_REVOKED lockout, got: {}",
        err
    );
}

#[test]
fn test_protocol_1_gateway_membrane_and_docs_egress_integration() {
    let kernel = setup_autosaas_kernel();
    let mut gw = Gateway::new(kernel).with_strict_signatures(true);
    gw.set_rotated_secrets(
        "lago",
        vec![
            "old_lago_secret_v1".to_string(),
            "new_lago_secret_v2".to_string(),
        ],
    );

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // 1. Old rotated secret + fresh timestamp succeeds
    let payload1 = json!({
        "event_id": "evt_rot_1",
        "event_type": "invoice.payment_successful",
        "amount_usd": 500
    });
    let body1 = serde_json::to_vec(&payload1).unwrap();
    let sig1 = format!(
        "sha256={}",
        hex_encode(&hmac_sha256(b"old_lago_secret_v1", &body1))
    );
    let mut headers1 = HashMap::new();
    headers1.insert("x-signature-256".to_string(), sig1);
    headers1.insert("x-webhook-timestamp".to_string(), now_sec.to_string());
    assert!(
        gw.handle_ingress("lago", &headers1, &body1).is_ok(),
        "Old rotated secret within skew window must be accepted"
    );

    // 2. New rotated secret + fresh timestamp succeeds
    let payload2 = json!({
        "event_id": "evt_rot_2",
        "event_type": "invoice.payment_successful",
        "amount_usd": 750
    });
    let body2 = serde_json::to_vec(&payload2).unwrap();
    let sig2 = format!(
        "sha256={}",
        hex_encode(&hmac_sha256(b"new_lago_secret_v2", &body2))
    );
    let mut headers2 = HashMap::new();
    headers2.insert("x-signature-256".to_string(), sig2);
    headers2.insert("x-webhook-timestamp".to_string(), now_sec.to_string());
    assert!(
        gw.handle_ingress("lago", &headers2, &body2).is_ok(),
        "New rotated secret within skew window must be accepted"
    );

    // 3. Stale timestamp (> 300s skew) is rejected even with valid HMAC
    let payload3 = json!({
        "event_id": "evt_stale_ts",
        "event_type": "invoice.payment_successful",
        "amount_usd": 500
    });
    let body3 = serde_json::to_vec(&payload3).unwrap();
    let sig3 = format!(
        "sha256={}",
        hex_encode(&hmac_sha256(b"new_lago_secret_v2", &body3))
    );
    let mut headers3 = HashMap::new();
    headers3.insert("x-signature-256".to_string(), sig3);
    headers3.insert(
        "x-webhook-timestamp".to_string(),
        (now_sec - 3600).to_string(),
    );
    assert!(
        gw.handle_ingress("lago", &headers3, &body3).is_err(),
        "Stale webhook timestamp outside skew window must be rejected"
    );

    // 4. Protocol 1 docs egress blocks secret exfiltration & allows clean docs
    let bad_docs = EgressDispatchRequest {
        transition_id: 1,
        target_tool: "docs".to_string(),
        action: "publish".to_string(),
        payload: json!({
            "slug": "quickstart",
            "content": "Set STRIPE_KEY=sk_live_51abcdef123456 in your .env"
        }),
        max_spend_usd: None,
        actor_name: Some("growth_marketer".to_string()),
    };
    assert!(
        EgressDispatcher::dispatch(&bad_docs).is_err(),
        "Docs egress must block secret exfiltration"
    );

    let clean_docs = EgressDispatchRequest {
        transition_id: 2,
        target_tool: "docs".to_string(),
        action: "publish".to_string(),
        payload: json!({
            "slug": "quickstart",
            "content": "# AutoSaas Quickstart\nRun `edsc check` to verify your enterprise net."
        }),
        max_spend_usd: None,
        actor_name: Some("growth_marketer".to_string()),
    };
    assert!(
        EgressDispatcher::dispatch(&clean_docs).is_ok(),
        "Clean docs publish must succeed"
    );
}
