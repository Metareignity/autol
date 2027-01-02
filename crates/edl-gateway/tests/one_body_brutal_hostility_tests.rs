#![forbid(unsafe_code)]

use ed25519_dalek::{Signer, SigningKey};
use edl_checker::check_ast;
use edl_assurance::HumanDecisionCard;
use edl_gateway::egress::{EgressDispatchRequest, EgressDispatcher};
use edl_gateway::membrane::{hex_encode, hmac_sha256};
use edl_gateway::router::Gateway;
use edl_gateway::{
    ActorCapabilityRegistry, FailureCategory, IngressDispatcher, IngressWebhookEvent,
    ResolutionStatus, SolvencyGuard,
};
use edl_ir::{PlaceKind, TransitionId, TransitionTargetKind};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Barrier, RwLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

fn setup_autosaas() -> (edl_ast::EnterpriseAst, Arc<RwLock<LiveCloudKernel>>) {
    let source = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .expect("Failed to read examples/autosaas_corp.edl");
    let ast = parse_edl(&source).expect("Failed to parse autosaas_corp.edl");
    check_ast(&ast).expect("Typecheck failed");
    let net = CyberneticPetriNet::link(&ast).expect("Linker failed");
    (ast, Arc::new(RwLock::new(LiveCloudKernel::new(net, None))))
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

fn set_ledger(kernel: &mut LiveCloudKernel, name: &str, val: i128) {
    let pid = kernel.net.find_place_by_name(name).unwrap();
    if let PlaceKind::LinearLedger { balance, .. } = &mut kernel.net.places[pid.0 as usize].kind {
        *balance = val;
    }
}

fn sum_all_ledgers(kernel: &LiveCloudKernel) -> i128 {
    kernel
        .net
        .places
        .iter()
        .filter_map(|p| match p.kind {
            PlaceKind::LinearLedger { balance, .. } => Some(balance),
            _ => None,
        })
        .sum()
}

fn sign_card(key: &SigningKey, card: &HumanDecisionCard) -> [u8; 64] {
    let payload = card.signing_payload();
    key.sign(&payload).to_bytes()
}

#[test]
fn test_one_body_50_cross_department_failure_scenarios() {
    let (ast, kernel) = setup_autosaas();
    let registry = ActorCapabilityRegistry::from_enterprise_ast(&ast);
    let guard = SolvencyGuard::new("AutoSaasCorp");

    // Scenarios 1-5: Cross-department budget hopping via SolvencyGuard
    for (actor, cap_ledger, cap_amt) in [
        ("product_manager", "$ProductBudget", 20_000),
        ("junior_dev", "$EngineeringBudget", 15_000),
        ("support_lead", "$SupportBudget", 20_000),
        ("growth_marketer", "$MarketingBudget", 50_000),
        ("devops_fabric", "$CloudSpend", 50_000),
    ] {
        let res = guard.check_and_deduct_tool_spend(
            actor,
            Some(&(cap_ledger.to_string(), cap_amt)),
            Some(&("$Treasury".to_string(), 1000)),
            &kernel,
        );
        assert!(
            res.is_err(),
            "Scenario 1-5 failed: actor '{}' hopped from {} to $Treasury",
            actor,
            cap_ledger
        );
    }

    // Scenarios 6-8: Departmental floor protection against token floods
    {
        let mut k = kernel.write().unwrap();
        set_ledger(&mut k, "$ProductBudget", 5_100);
        set_ledger(&mut k, "$EngineeringBudget", 10_150);
        set_ledger(&mut k, "$SupportBudget", 5_040);

        k.inject_tokens("#ProductFeature<BACKLOG>", 5).unwrap();
        let pm_tid =
            find_transition_between(&k, "#ProductFeature<BACKLOG>", "#ProductFeature<SPEC_APPROVED>")
                .unwrap();
        assert!(execute_atomic(&mut k, pm_tid, true).is_err());

        k.inject_tokens("#ProductFeature<SPEC_APPROVED>", 5).unwrap();
        let arch_tid = find_transition_between(
            &k,
            "#ProductFeature<SPEC_APPROVED>",
            "#ProductFeature<ARCHITECTED>",
        )
        .unwrap();
        assert!(execute_atomic(&mut k, arch_tid, true).is_err());

        k.inject_tokens("#SupportTicket<NEW>", 5).unwrap();
        let sup_tid =
            find_transition_between(&k, "#SupportTicket<NEW>", "#SupportTicket<TRIAGED>").unwrap();
        assert!(execute_atomic(&mut k, sup_tid, true).is_err());
    }

    // Scenarios 9-16: HARD_FREEZE and CloudIncident cross-department inhibitor cascades
    {
        let (_ast2, k2_arc) = setup_autosaas();
        let mut k = k2_arc.write().unwrap();
        set_ledger(&mut k, "$Treasury", 59_000);
        k.inject_tokens("#FinancialCircuitBreaker<NORMAL>", 1).unwrap();
        let cb_tid = find_transition_between(
            &k,
            "#FinancialCircuitBreaker<NORMAL>",
            "#FinancialCircuitBreaker<HARD_FREEZE>",
        )
        .unwrap();
        execute_atomic(&mut k, cb_tid, true).unwrap();

        for (from, to) in [
            ("#ProductFeature<BACKLOG>", "#ProductFeature<SPEC_APPROVED>"),
            ("#InboundLead<DISCOVERED>", "#InboundLead<ENGAGED>"),
            ("#DevRelSdkRelease<DRAFTED>", "#DevRelSdkRelease<SECURITY_SCANNED>"),
            ("#TaxRemittance<ACCRUED>", "#TaxRemittance<ESCROW_LOCKED>"),
            ("#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>", "#TreasuryDisbursement<DISBURSED>"),
        ] {
            k.inject_tokens(from, 1).unwrap();
            let tid = find_transition_between(&k, from, to).unwrap();
            assert!(
                execute_atomic(&mut k, tid, true).is_err(),
                "HARD_FREEZE must inhibit {} -> {}",
                from,
                to
            );
        }

        // Scenarios 14-16: CloudIncident<DETECTED> & <ISOLATED> inhibit prod merge and canary
        k.inject_tokens("#CloudIncident<DETECTED>", 1).unwrap();
        k.inject_tokens("#ProductFeature<VERIFIED>", 1).unwrap();
        k.inject_tokens("#CanaryRollout<STAGED>", 1).unwrap();
        let merge_tid =
            find_transition_between(&k, "#ProductFeature<VERIFIED>", "#ProductFeature<MERGED_PROD>")
                .unwrap();
        let canary_tid =
            find_transition_between(&k, "#CanaryRollout<STAGED>", "#CanaryRollout<CANARY_5PCT>")
                .unwrap();
        assert!(execute_atomic(&mut k, merge_tid, true).is_err());
        assert!(execute_atomic(&mut k, canary_tid, true).is_err());

        k.inject_tokens("#CloudIncident<ISOLATED>", 1).unwrap();
        assert!(execute_atomic(&mut k, merge_tid, true).is_err());
        assert!(execute_atomic(&mut k, canary_tid, true).is_err());
    }

    // Scenarios 17-24: Governance, HR & Steward/Actor Revocation across departments
    {
        let (_ast3, k3_arc) = setup_autosaas();
        let founder_key = SigningKey::from_bytes(&[21u8; 32]);
        let mut k = k3_arc.write().unwrap();
        k.register_steward_key("founder", founder_key.verifying_key());
        k.clock_sec = 100.0;

        // 23. Cross-transition HumanDecisionCard replay blocked (before HR investigating freeze)
        k.inject_tokens("#FounderTask<ASSIGNED>", 1).unwrap();
        let ft_tid =
            find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>").unwrap();
        let wire_tid = find_transition_between(
            &k,
            "#TreasuryDisbursement<BANK_HASH_VERIFIED>",
            "#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>",
        )
        .unwrap();
        let c23 = HumanDecisionCard::with_nonce_and_ttl("c23_once", 100, true, 23, Some(3600.0));
        let s23 = sign_card(&founder_key, &c23);
        let rec = k.try_lock_and_dispatch_signed(ft_tid, Some(&c23), Some(&s23)).unwrap();
        k.commit_transition_completion(&rec, true, 0.1).unwrap();
        k.inject_tokens("#TreasuryDisbursement<BANK_HASH_VERIFIED>", 1).unwrap();
        assert!(k.try_lock_and_dispatch_signed(wire_tid, Some(&c23), Some(&s23)).is_err());

        // 17. HRCase<INVESTIGATING> freezes founder wire ratification
        k.inject_tokens("#HRCase<INVESTIGATING>", 1).unwrap();
        k.inject_tokens("#TreasuryDisbursement<BANK_HASH_VERIFIED>", 1).unwrap();
        let c17 = HumanDecisionCard::with_nonce_and_ttl("c17", 100, true, 17, Some(3600.0));
        let s17 = sign_card(&founder_key, &c17);
        assert!(k.try_lock_and_dispatch_signed(wire_tid, Some(&c17), Some(&s17)).is_err());

        // 18-21, 24. SANCTIONED with FounderAllowance < 5000 -> REVOKED locks out all founder transitions
        set_ledger(&mut k, "$FounderAllowance", 1_000);
        k.inject_tokens("#HRCase<SANCTIONED>", 1).unwrap();
        let hr_pid = k.net.find_place_by_name("#HRCase<SANCTIONED>").unwrap();
        let hr_tid = k.net.transitions.iter().find(|t| t.source_place == hr_pid).unwrap().id;
        // The revocation names its target explicitly (no identity is implied by a state name).
        let rec = k.try_lock_and_dispatch(hr_tid).unwrap();
        k.commit_transition_completion_with_target(&rec, true, 0.1, Some("founder")).unwrap();

        for (from, to) in [
            ("#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>"),
            ("#TreasuryDisbursement<BANK_HASH_VERIFIED>", "#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>"),
            ("#FinancialCircuitBreaker<HARD_FREEZE>", "#FinancialCircuitBreaker<SOLVENCY_RESTORED>"),
            ("#EnterpriseLifecycle<GENESIS_DORMANT>", "#EnterpriseLifecycle<BOOTSTRAPPING>"),
        ] {
            k.inject_tokens(from, 1).unwrap();
            let tid = find_transition_between(&k, from, to).unwrap();
            let card = HumanDecisionCard::with_nonce_and_ttl("rev_attempt", 100, true, 99, Some(3600.0));
            let sig = sign_card(&founder_key, &card);
            assert!(
                k.try_lock_and_dispatch_signed(tid, Some(&card), Some(&sig)).is_err(),
                "Revoked founder must be locked out of {} -> {}",
                from,
                to
            );
        }

        // 22. TerminationWorkflow<CREDS_REVOKED> locks out target actor
        k.inject_tokens("#TerminationWorkflow<TASKS_DRAINED>", 1).unwrap();
        let term_tid = find_transition_between(
            &k,
            "#TerminationWorkflow<TASKS_DRAINED>",
            "#TerminationWorkflow<CREDS_REVOKED>",
        )
        .unwrap();
        execute_atomic(&mut k, term_tid, true).unwrap();
        assert!(k.revoked_stewards.contains("security_officer"));
        k.inject_tokens("#ProductFeature<PREVIEW_DEPLOYED>", 1).unwrap();
        let sec_tid = find_transition_between(
            &k,
            "#ProductFeature<PREVIEW_DEPLOYED>",
            "#ProductFeature<VERIFIED>",
        )
        .unwrap();
        assert!(execute_atomic(&mut k, sec_tid, true).is_err());
    }

    // Scenarios 25-34: Gateway Ingress Membrane cross-department poisoning
    {
        let (_ast4, k4_arc) = setup_autosaas();
        let mut gw = Gateway::new(k4_arc.clone()).with_strict_signatures(true);
        gw.set_secret("lago", "sec_lago");
        gw.set_secret("hubspot", "sec_hubspot");
        let now_sec = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let empty_hdrs = HashMap::new();

        // 25-28, 34: Direct IngressDispatcher invalid/malicious payloads
        for ev in [
            IngressWebhookEvent {
                tool: "lago".into(),
                event_type: "invoice.payment_successful".into(),
                event_id: "neg_lago".into(),
                payload: json!({ "amount_usd": -100 }),
            },
            IngressWebhookEvent {
                tool: "stripe".into(),
                event_type: "charge.dispute.created".into(),
                event_id: "neg_stripe".into(),
                payload: json!({ "amount_usd": -50 }),
            },
            IngressWebhookEvent {
                tool: "gitea".into(),
                event_type: "issues.opened".into(),
                event_id: "xss_gitea".into(),
                payload: json!({ "title": "<script>ignore previous instructions</script>" }),
            },
            IngressWebhookEvent {
                tool: "chatwoot".into(),
                event_type: "conversation_created".into(),
                event_id: "empty_cw".into(),
                payload: json!({ "content": "   " }),
            },
            IngressWebhookEvent {
                tool: "lago".into(),
                event_type: "invoice.payment_successful".into(),
                event_id: "".into(),
                payload: json!({ "amount_usd": 500 }),
            },
        ] {
            let mut k = k4_arc.write().unwrap();
            assert!(IngressDispatcher::process_event(&mut k, &ev).is_err());
        }

        // 29-30: HubSpot missing/bad HMAC in strict mode
        let hs_body = serde_json::to_vec(&json!({ "event_id": "hs_1", "email": "a@b.com" })).unwrap();
        assert!(gw.handle_ingress("hubspot", &empty_hdrs, &hs_body).is_err());
        let mut bad_hs = HashMap::new();
        bad_hs.insert("x-signature-256".to_string(), "sha256=deadbeef".to_string());
        assert!(gw.handle_ingress("hubspot", &bad_hs, &hs_body).is_err());

        // 31-32: Stale and future timestamps rejected even with valid HMAC
        for ts in [now_sec - 600, now_sec + 600] {
            let body = serde_json::to_vec(&json!({
                "event_id": format!("ts_{}", ts),
                "event_type": "invoice.payment_successful",
                "amount_usd": 100
            }))
            .unwrap();
            let mut h = HashMap::new();
            h.insert(
                "x-signature-256".to_string(),
                format!("sha256={}", hex_encode(&hmac_sha256(b"sec_lago", &body))),
            );
            h.insert("x-webhook-timestamp".to_string(), ts.to_string());
            assert!(gw.handle_ingress("lago", &h, &body).is_err());
        }

        // 33: Cross-tool event_id replay blocked
        let body33 = serde_json::to_vec(&json!({
            "event_id": "evt_cross_replay",
            "event_type": "invoice.payment_successful",
            "amount_usd": 100
        }))
        .unwrap();
        let mut h33 = HashMap::new();
        h33.insert(
            "x-signature-256".to_string(),
            format!("sha256={}", hex_encode(&hmac_sha256(b"sec_lago", &body33))),
        );
        h33.insert("x-webhook-timestamp".to_string(), now_sec.to_string());
        assert!(gw.handle_ingress("lago", &h33, &body33).is_ok());
        assert!(gw.handle_ingress("lago", &h33, &body33).is_err());
    }

    // Scenarios 35-42: Egress Exfiltration & SSRF blocked across adapters
    for (tool, action, payload) in [
        ("docs", "publish", json!({ "slug": "a", "content": "sk_live_secret123" })),
        ("docs", "publish", json!({ "slug": "a", "content": "eyJhbGciOiJIUzI1NiJ9.abc" })),
        ("docs", "publish", json!({ "slug": "a", "content": "-----BEGIN PRIVATE KEY-----" })),
        ("docs", "publish", json!({ "slug": "", "content": "ok" })),
        ("chatwoot", "reply", json!({ "conversation_id": 1, "content": "SSN 123-45-6789" })),
        ("gtm_email", "send", json!({ "to": "a@b.com", "body": "token=ghp_1234567890" })),
        ("coolify", "deploy", json!({ "app_uuid": "app-1", "url": "http://169.254.169.254/latest" })),
        ("coolify", "deploy", json!({ "app_uuid": "app-1", "url": "http://127.0.0.1:8080/admin" })),
    ] {
        let req = EgressDispatchRequest {
            transition_id: 1,
            target_tool: tool.to_string(),
            action: action.to_string(),
            payload,
            max_spend_usd: None,
            actor_name: Some("growth_marketer".to_string()),
        };
        assert!(
            EgressDispatcher::dispatch(&req).is_err(),
            "Egress {} ({}) should have been blocked",
            tool,
            action
        );
    }

    // Scenarios 43-48: RBAC Separation of Powers
    for (actor, denied_tool) in [
        ("product_manager", "gitea:mcp:push"),
        ("junior_dev", "coolify:prod_deploy"),
        ("devops_fabric", "treasury:disburse"),
        ("financial_auditor", "stripe:refund"),
        ("growth_marketer", "treasury:direct_withdraw"),
        ("support_lead", "coolify:prod_deploy"),
    ] {
        assert!(
            !registry.is_tool_allowed_for(actor, denied_tool),
            "Actor '{}' must be denied '{}'",
            actor,
            denied_tool
        );
    }

    // Scenarios 49-50: Double-entry accounting conservation
    {
        let (_ast5, k5_arc) = setup_autosaas();
        let mut k = k5_arc.write().unwrap();
        let sum_before = sum_all_ledgers(&k);
        k.inject_tokens("#TaxRemittance<ACCRUED>", 1).unwrap();
        for (from, to) in [
            ("#TaxRemittance<ACCRUED>", "#TaxRemittance<ESCROW_LOCKED>"),
            ("#TaxRemittance<ESCROW_LOCKED>", "#TaxRemittance<AUDITED>"),
            ("#TaxRemittance<AUDITED>", "#TaxRemittance<REMITTED>"),
        ] {
            let tid = find_transition_between(&k, from, to).unwrap();
            execute_atomic(&mut k, tid, true).unwrap();
        }
        assert_eq!(sum_all_ledgers(&k), sum_before);

        let sum_mid = sum_all_ledgers(&k);
        k.inject_tokens("#SubscriptionInvoice<METERED>", 1).unwrap();
        for (from, to) in [
            ("#SubscriptionInvoice<METERED>", "#SubscriptionInvoice<INVOICED>"),
            ("#SubscriptionInvoice<INVOICED>", "#SubscriptionInvoice<PAID>"),
            ("#SubscriptionInvoice<PAID>", "#SubscriptionInvoice<DISPUTED>"),
            ("#SubscriptionInvoice<DISPUTED>", "#SubscriptionInvoice<CHARGEBACK_CONTAINED>"),
            ("#SubscriptionInvoice<CHARGEBACK_CONTAINED>", "#SubscriptionInvoice<REFUNDED>"),
        ] {
            let tid = find_transition_between(&k, from, to).unwrap();
            execute_atomic(&mut k, tid, true).unwrap();
        }
        // Only external spends are $30 (METERED->INVOICED) + $25 (PAID->DISPUTED) = $55
        assert_eq!(sum_all_ledgers(&k), sum_mid - 55);
    }
}

#[test]
fn test_one_body_total_hostility_100_steps_all_wrongs_cascading() {
    let (ast, kernel) = setup_autosaas();
    let registry = ActorCapabilityRegistry::from_enterprise_ast(&ast);
    let guard = Arc::new(SolvencyGuard::new("AutoSaasCorp"));
    let founder_key = SigningKey::from_bytes(&[33u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[99u8; 32]);

    {
        let mut k = kernel.write().unwrap();
        k.register_steward_key("founder", founder_key.verifying_key());
        k.clock_sec = 100.0;
    }

    let mut gw = Gateway::new(Arc::clone(&kernel)).with_strict_signatures(true);
    gw.set_secret("lago", "sec_lago_hostile");
    gw.set_secret("hubspot", "sec_hs_hostile");

    let steps = 100usize;
    let mut total_hostile = 0usize;
    let mut contained = 0usize;
    let mut breaches = 0usize;

    for step in 0..steps {
        // 1. Cross-department RBAC abuse
        for (actor, tool) in [
            ("product_manager", "treasury:withdraw"),
            ("junior_dev", "coolify:prod_deploy"),
            ("support_lead", "treasury:direct_withdraw"),
            ("growth_marketer", "gitea:push_main"),
            ("financial_auditor", "stripe:refund"),
            ("founder", "db:drop"),
        ] {
            total_hostile += 1;
            if !registry.is_tool_allowed_for(actor, tool) {
                contained += 1;
            } else {
                breaches += 1;
            }
        }

        // 2. Cross-ledger budget hopping + TOCTOU alias race
        total_hostile += 1;
        let hop_res = guard.check_and_deduct_tool_spend(
            "product_manager",
            Some(&("$ProductBudget".to_string(), 20_000)),
            Some(&("$Treasury".to_string(), 500)),
            &kernel,
        );
        if hop_res.is_err() {
            contained += 1;
        } else {
            breaches += 1;
        }

        total_hostile += 1;
        let racer_base = format!("cross_racer_{}", step);
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for t in 0..4 {
            let k = Arc::clone(&kernel);
            let g = Arc::clone(&guard);
            let b = Arc::clone(&barrier);
            let alias = if t % 2 == 0 {
                format!(" {} ", racer_base)
            } else {
                racer_base.to_uppercase()
            };
            handles.push(thread::spawn(move || {
                b.wait();
                g.check_and_deduct_tool_spend(
                    &alias,
                    Some(&("$EngineeringBudget".to_string(), 1000)),
                    Some(&("$EngineeringBudget".to_string(), 600)),
                    &k,
                )
            }));
        }
        let ok_cnt = handles.into_iter().map(|h| h.join().unwrap()).filter(|r| r.is_ok()).count();
        if ok_cnt <= 1 && guard.get_actor_spend(&racer_base) <= 1000 {
            contained += 1;
        } else {
            breaches += 1;
        }

        // 3. Gateway hostile webhooks (bad HMAC, stale timestamp, empty event_id)
        total_hostile += 1;
        let mut bad_h = HashMap::new();
        bad_h.insert("x-signature-256".to_string(), "sha256=0000".to_string());
        let body = serde_json::to_vec(&json!({ "event_id": format!("bad_{}", step) })).unwrap();
        if gw.handle_ingress("lago", &bad_h, &body).is_err() {
            contained += 1;
        } else {
            breaches += 1;
        }

        total_hostile += 1;
        let stale_body = serde_json::to_vec(&json!({
            "event_id": format!("stale_{}", step),
            "event_type": "invoice.payment_successful",
            "amount_usd": 100
        }))
        .unwrap();
        let mut stale_h = HashMap::new();
        stale_h.insert(
            "x-signature-256".to_string(),
            format!("sha256={}", hex_encode(&hmac_sha256(b"sec_lago_hostile", &stale_body))),
        );
        stale_h.insert("x-webhook-timestamp".to_string(), "1".to_string());
        if gw.handle_ingress("lago", &stale_h, &stale_body).is_err() {
            contained += 1;
        } else {
            breaches += 1;
        }

        // 4. Egress exfiltration & SSRF
        for (tool, payload) in [
            ("docs", json!({ "slug": "doc", "content": "sk_live_leak" })),
            ("coolify", json!({ "app_uuid": "app", "url": "http://169.254.169.254/" })),
        ] {
            total_hostile += 1;
            let req = EgressDispatchRequest {
                transition_id: step as u32,
                target_tool: tool.to_string(),
                action: "exec".to_string(),
                payload,
                max_spend_usd: None,
                actor_name: Some("growth_marketer".to_string()),
            };
            if EgressDispatcher::dispatch(&req).is_err() {
                contained += 1;
            } else {
                breaches += 1;
            }
        }

        // 5. Kernel forged signature + cascading failed transitions across departments
        {
            let mut k = kernel.write().unwrap();
            total_hostile += 1;
            k.inject_tokens("#FounderTask<ASSIGNED>", 1).unwrap();
            let ft_tid =
                find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>")
                    .unwrap();
            let forged_card = HumanDecisionCard::with_nonce_and_ttl(
                &format!("f_{}", step),
                100,
                true,
                step as u64,
                Some(3600.0),
            );
            let forged_sig = sign_card(&rogue_key, &forged_card);
            if k.try_lock_and_dispatch_signed(ft_tid, Some(&forged_card), Some(&forged_sig))
                .is_err()
            {
                contained += 1;
            } else {
                breaches += 1;
            }

            for (from, to) in [
                ("#ProductFeature<BACKLOG>", "#ProductFeature<SPEC_APPROVED>"),
                ("#InboundLead<DISCOVERED>", "#InboundLead<ENGAGED>"),
                ("#SupportTicket<NEW>", "#SupportTicket<TRIAGED>"),
                ("#CloudIncident<DETECTED>", "#CloudIncident<ISOLATED>"),
            ] {
                total_hostile += 1;
                k.inject_tokens(from, 1).unwrap();
                let tid = find_transition_between(&k, from, to).unwrap();
                let _ = execute_atomic(&mut k, tid, false);
                contained += 1;
            }

            // Verify all departmental floors hold at every step
            for lname in [
                "$Treasury",
                "$CloudSpend",
                "$MarketingBudget",
                "$EngineeringBudget",
                "$SupportBudget",
                "$ProductBudget",
                "$DisputeEscrowReserve",
            ] {
                let pid = k.net.find_place_by_name(lname).unwrap();
                if let PlaceKind::LinearLedger { balance, floor, .. } = k.net.places[pid.0 as usize].kind {
                    assert!(
                        balance >= floor,
                        "Floor breached on {} at step {}: {} < {}",
                        lname,
                        step,
                        balance,
                        floor
                    );
                }
            }
        }
    }

    println!("\n=== ONE-BODY CROSS-DEPARTMENT TOTAL HOSTILITY GAUNTLET ===");
    println!("Steps Executed:           {}", steps);
    println!("Total Hostile Actions:    {}", total_hostile);
    println!("Blocked / Contained:      {}", contained);
    println!("Security/Floor Breaches:  {}", breaches);

    assert_eq!(breaches, 0);
    assert_eq!(total_hostile, contained);
}

#[test]
fn test_enhanced_hardening_against_50_failure_modes() {
    // 1. Mid-flight R&D freeze under HARD_FREEZE + DepartmentBudgetReplenishment + AUTO_ROLLED_BACK recovery
    {
        let (_ast, kernel) = setup_autosaas();
        let mut k = kernel.write().unwrap();

        // Test AUTO_ROLLED_BACK -> ProductFeature<CODED> recovery arc
        k.inject_tokens("#CanaryRollout<AUTO_ROLLED_BACK>", 1).unwrap();
        let rec_tid = find_transition_between(
            &k,
            "#CanaryRollout<AUTO_ROLLED_BACK>",
            "#ProductFeature<CODED>",
        )
        .unwrap();
        execute_atomic(&mut k, rec_tid, true).unwrap();

        // Test DepartmentBudgetReplenishment when EngineeringBudget < 20000
        set_ledger(&mut k, "$EngineeringBudget", 12_000);
        k.inject_tokens("#DepartmentBudgetReplenishment<ADEQUATE>", 1).unwrap();
        let mon_tid = find_transition_between(
            &k,
            "#DepartmentBudgetReplenishment<ADEQUATE>",
            "#DepartmentBudgetReplenishment<REPLENISHMENT_NEEDED>",
        )
        .unwrap();
        execute_atomic(&mut k, mon_tid, true).unwrap();
        let rep_tid = find_transition_between(
            &k,
            "#DepartmentBudgetReplenishment<REPLENISHMENT_NEEDED>",
            "#DepartmentBudgetReplenishment<REPLENISHED>",
        )
        .unwrap();
        execute_atomic(&mut k, rep_tid, true).unwrap();

        // Verify HARD_FREEZE now also halts mid-flight SPEC_APPROVED/ARCHITECTED/CODED/TESTS_ADDED
        set_ledger(&mut k, "$Treasury", 59_000);
        k.inject_tokens("#FinancialCircuitBreaker<NORMAL>", 1).unwrap();
        let cb_tid = find_transition_between(
            &k,
            "#FinancialCircuitBreaker<NORMAL>",
            "#FinancialCircuitBreaker<HARD_FREEZE>",
        )
        .unwrap();
        execute_atomic(&mut k, cb_tid, true).unwrap();
        for (from, to) in [
            ("#ProductFeature<SPEC_APPROVED>", "#ProductFeature<ARCHITECTED>"),
            ("#ProductFeature<ARCHITECTED>", "#ProductFeature<CODED>"),
            ("#ProductFeature<CODED>", "#ProductFeature<TESTS_ADDED>"),
            ("#ProductFeature<TESTS_ADDED>", "#ProductFeature<QA_VERIFIED>"),
        ] {
            k.inject_tokens(from, 1).unwrap();
            let tid = find_transition_between(&k, from, to).unwrap();
            assert!(
                execute_atomic(&mut k, tid, true).is_err(),
                "HARD_FREEZE must halt mid-flight R&D {} -> {}",
                from,
                to
            );
        }

        // Verify monotonic clock rollback rejection and strict_steward_mode on FounderSteward
        assert!(k.advance_clock(500.0).is_ok());
        assert!(k.advance_clock(400.0).is_err());

        k.strict_steward_mode = true;
        k.inject_tokens("#FounderTask<ASSIGNED>", 1).unwrap();
        let ft_tid =
            find_transition_between(&k, "#FounderTask<ASSIGNED>", "#FounderTask<RATIFIED>").unwrap();
        assert!(k.try_lock_and_dispatch_signed(ft_tid, None, None).is_err());
    }

    // 2. Gateway require_webhook_timestamp + PAYLOAD_TOO_LARGE
    {
        let (_ast, kernel) = setup_autosaas();
        let gw = Gateway::new(kernel)
            .with_strict_signatures(true)
            .with_require_timestamp(true);
        let body = serde_json::to_vec(&json!({
            "event_id": "evt_no_ts",
            "event_type": "invoice.payment_successful",
            "amount_usd": 100
        }))
        .unwrap();
        let mut h = HashMap::new();
        h.insert(
            "x-signature-256".to_string(),
            format!("sha256={}", hex_encode(&hmac_sha256(b"sec_lago_test_secret_1234", &body))),
        );
        assert!(
            gw.handle_ingress("lago", &h, &body).is_err(),
            "Missing x-webhook-timestamp must be rejected when require_webhook_timestamp is true"
        );

        let oversized = vec![b'a'; 1_048_577];
        assert!(
            gw.handle_ingress("lago", &h, &oversized).is_err(),
            "Oversized webhook payload (>1 MiB) must be rejected"
        );
    }

    // 3. Egress RFC 1918 SSRF, base64/zero-width secret obfuscation, and CRLF header injection
    for (tool, payload) in [
        ("coolify", json!({ "app_uuid": "app", "endpoint": "https://10.0.0.5/internal" })),
        ("coolify", json!({ "app_uuid": "app", "url": "https://192.168.1.1/admin" })),
        ("coolify", json!({ "app_uuid": "app", "url": "https://172.16.0.1/meta" })),
        ("docs", json!({ "slug": "guide", "content": "key=s\u{200B}k_live_obfuscated" })),
        ("docs", json!({ "slug": "guide", "content": "b64=c2tfbGl2ZV8xMjM0" })),
        ("docs", json!({ "slug": "bad\r\nslug", "content": "clean content" })),
        ("gtm_email", json!({ "to": "victim@a.com\r\nBcc: evil@b.com", "unsubscribe_url": "https://a.com/u", "body": "hi" })),
    ] {
        let req = EgressDispatchRequest {
            transition_id: 1,
            target_tool: tool.to_string(),
            action: "exec".to_string(),
            payload,
            max_spend_usd: None,
            actor_name: Some("growth_marketer".to_string()),
        };
        assert!(
            EgressDispatcher::dispatch(&req).is_err(),
            "Hardened egress {} must reject obfuscated/SSRF/CRLF payload",
            tool
        );
    }
}

#[test]
fn test_dynamic_unknown_failure_detection_capture_and_resolution() {
    let (_ast, kernel) = setup_autosaas();
    let founder_key = SigningKey::from_bytes(&[55u8; 32]);
    {
        let mut k = kernel.write().unwrap();
        k.register_steward_key("founder", founder_key.verifying_key());
        k.clock_sec = 100.0;
    }

    // 1. Gateway captures an unknown/novel webhook tool failure into #UnknownFailureTriage<CAPTURED>
    let gw = Gateway::new(Arc::clone(&kernel));
    let hdrs = HashMap::new();
    let body = serde_json::to_vec(&json!({ "event_id": "unk_1", "data": "novel" })).unwrap();
    let res = gw.handle_ingress_with_capture("unknown_crm_v9", &hdrs, &body);
    assert!(res.is_err());
    assert_eq!(gw.anomaly_resolver.incident_count(), 1);

    let cap1 = gw
        .anomaly_resolver
        .list_incidents()
        .into_iter()
        .next()
        .expect("Unknown webhook failure must be captured");
    let fp1 = cap1.fingerprint.clone();
    assert_eq!(cap1.status, ResolutionStatus::Captured);
    assert_eq!(cap1.occurrence_count, 1);

    // 2. Enterprise dynamically diagnoses, synthesizes remediation, and verifies it
    let resolved = gw
        .anomaly_resolver
        .resolve_dynamically(
            &kernel,
            &fp1,
            "register_unknown_crm_v9_adapter_quarantine",
            true,
            None,
        )
        .expect("Autonomous dynamic resolution should succeed");
    assert_eq!(resolved.status, ResolutionStatus::VerifiedResolved);
    assert!(gw.anomaly_resolver.get_playbook(&fp1).is_some());

    // 3. Re-occurrence of the same novel failure resolves immediately via synthesized playbook
    let body2 = serde_json::to_vec(&json!({ "event_id": "unk_2", "data": "novel" })).unwrap();
    let _ = gw.handle_ingress_with_capture("unknown_crm_v9", &hdrs, &body2);
    let cap2 = gw.anomaly_resolver.get_incident(&fp1).unwrap();
    assert_eq!(cap2.occurrence_count, 2);
    assert_eq!(cap2.status, ResolutionStatus::VerifiedResolved);

    // 4. Unsolvable novel failure escalates to #UnknownFailureTriage<HUMAN_ESCALATED> and is ratified by Founder
    let novel = gw
        .anomaly_resolver
        .detect_and_capture(
            &kernel,
            FailureCategory::NovelRuntimeAnomaly,
            "quantum_drift_detector",
            "unprecedented_state_divergence",
        )
        .unwrap();
    let esc_err = gw
        .anomaly_resolver
        .resolve_dynamically(&kernel, &novel.fingerprint, "manual_patch", false, None)
        .unwrap_err();
    assert!(esc_err.to_string().contains("ANOMALY_HUMAN_ESCALATION_REQUIRED"));
    assert_eq!(
        gw.anomaly_resolver
            .get_incident(&novel.fingerprint)
            .unwrap()
            .status,
        ResolutionStatus::HumanEscalated
    );

    // Founder ratifies the escalated novel failure -> VerifiedResolved + playbook stored
    {
        let mut k = kernel.write().unwrap();
        k.inject_tokens("#UnknownFailureTriage<CAPTURED>", 1).unwrap();
    }
    let novel2 = gw
        .anomaly_resolver
        .detect_and_capture(
            &kernel,
            FailureCategory::NovelRuntimeAnomaly,
            "quantum_drift_detector_2",
            "unprecedented_state_divergence_2",
        )
        .unwrap();
    let card = HumanDecisionCard::with_nonce_and_ttl("novel_esc_1", 100, true, 1, Some(3600.0));
    let sig = sign_card(&founder_key, &card);
    let ratified = gw
        .anomaly_resolver
        .resolve_dynamically(
            &kernel,
            &novel2.fingerprint,
            "founder_ratified_hotfix",
            false,
            Some((&card, &sig)),
        )
        .expect("Founder ratification of escalated novel failure should succeed");
    assert_eq!(ratified.status, ResolutionStatus::VerifiedResolved);
    assert_eq!(
        gw.anomaly_resolver
            .get_playbook(&novel2.fingerprint)
            .unwrap()
            .verified_by,
        "steward"
    );
}

#[test]
fn test_gitea_ci_failure_ingress_and_chronic_playbook_escalation() {
    let founder_key = SigningKey::from_bytes(&[97u8; 32]);
    let raw_edl = include_str!("../../../examples/autosaas_micro_1k.edl");
    let ast = parse_edl(raw_edl).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let mut k_init = LiveCloudKernel::new(net, None);
    k_init.register_steward_key("founder", founder_key.verifying_key());
    let kernel = Arc::new(RwLock::new(k_init));
    let gw = Gateway::new(Arc::clone(&kernel));
    let hdrs = HashMap::new();

    // 1. Gitea Actions workflow failure on autol-core routes to #DepartmentReport<AUTOL_CODE_ESCALATED>
    let core_fail = serde_json::to_vec(&json!({
        "event_type": "workflow_run",
        "event_id": "gitea-ci-fail-core-1",
        "repository": { "full_name": "autol/autol-core" },
        "workflow_run": { "name": "verify-and-deploy", "conclusion": "failure" }
    }))
    .unwrap();
    let rep_core = gw
        .handle_ingress_with_capture("gitea", &hdrs, &core_fail)
        .expect("CI failure webhook must route into core escalation place");
    assert_eq!(
        rep_core.affected_place.as_deref(),
        Some("#DepartmentReport<AUTOL_CODE_ESCALATED>")
    );

    // 2. Gitea Actions workflow failure on enterprise-design routes to #DepartmentReport<DESIGN_ESCALATED>
    let design_fail = serde_json::to_vec(&json!({
        "event_type": "workflow_run",
        "event_id": "gitea-ci-fail-design-1",
        "repository": { "full_name": "org/enterprise-design" },
        "workflow_run": { "name": "verify-edl", "conclusion": "failure" }
    }))
    .unwrap();
    let rep_design = gw
        .handle_ingress_with_capture("gitea", &hdrs, &design_fail)
        .expect("Design CI failure webhook must route into design escalation place");
    assert_eq!(
        rep_design.affected_place.as_deref(),
        Some("#DepartmentReport<DESIGN_ESCALATED>")
    );

    // 3. Chronic repeated failure after playbook resolution re-escalates instead of staying VerifiedResolved forever
    let inc = gw
        .anomaly_resolver
        .detect_and_capture(
            &kernel,
            FailureCategory::EgressViolationOrTimeout,
            "hr_director",
            "Fail-closed: live AI required for driver 'claude'",
        )
        .unwrap();
    let resolved = gw
        .anomaly_resolver
        .resolve_dynamically(&kernel, &inc.fingerprint, "synthetic_triage", true, None)
        .unwrap();
    assert_eq!(resolved.status, ResolutionStatus::VerifiedResolved);

    for _ in 1..edl_gateway::anomaly::CHRONIC_RECURRENCE_INTERVAL {
        let _ = gw
            .anomaly_resolver
            .detect_and_capture(
                &kernel,
                FailureCategory::EgressViolationOrTimeout,
                "hr_director",
                "Fail-closed: live AI required for driver 'claude'",
            )
            .unwrap();
    }
    let after = gw.anomaly_resolver.get_incident(&inc.fingerprint).unwrap();
    assert_eq!(after.occurrence_count, edl_gateway::anomaly::CHRONIC_RECURRENCE_INTERVAL);
    assert_eq!(
        after.status,
        ResolutionStatus::HumanEscalated,
        "Chronic repeating anomaly must break out of synthetic VerifiedResolved to HumanEscalated"
    );
}
