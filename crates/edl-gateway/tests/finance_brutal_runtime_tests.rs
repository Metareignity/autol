#![forbid(unsafe_code)]

use edl_checker::check_ast;
use edl_gateway::{IngressDispatcher, IngressWebhookEvent, SolvencyGuard};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;
use std::sync::{Arc, Barrier, RwLock};
use std::thread;

fn setup_kernel(treasury_init: i128, treasury_floor: i128) -> Arc<RwLock<LiveCloudKernel>> {
    let source = format!(
        r#"
@enterprise FinTechCorp {{
    $ledger Treasury<USD> {{ init: {treasury_init}, floor: {treasury_floor}, role: operating }}
    #entity Task {{ id: string }}
    ~fsm #Task: [OPEN -> CLOSED] end: [CLOSED]
    #entity Termination {{ id: string }}
    ~fsm #Termination: [OPEN -> REVOKED] end: [REVOKED]
    *human oversight {{
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "human"
        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 1.0) }}
    }}
    #Termination<OPEN> -> *oversight
        task: "revoke_actor" {{ difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }}
        ok: -> #Termination<REVOKED>
        err: ?escalate -> #Termination<OPEN>
    !revoke_on #Termination<REVOKED> performer

    *ai junior_dev {{
        headcount: 1
        shifts: 1
        wage_daily: 200
        driver: "claude-haiku"
        allow_tools: ["github:*"]
        deny_tools: ["stripe:*"]
        spend_cap: $Treasury => 100
        ~dist {{
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(5.0, 1.0)
        }}
    }}

    #Task<OPEN> -> *junior_dev
        ok: -> #Task<CLOSED>
        err: ?escalate -> #Task<OPEN>
}}
"#
    );

    let ast = parse_edl(&source).expect("parse edl");
    check_ast(&ast).expect("typecheck");
    let net = CyberneticPetriNet::link(&ast).expect("link");
    Arc::new(RwLock::new(LiveCloudKernel::new(net, None)))
}

fn treasury_balance(kernel: &Arc<RwLock<LiveCloudKernel>>) -> i128 {
    let k = kernel.read().unwrap();
    for p in &k.net.places {
        if p.name.trim_start_matches('$') == "Treasury" {
            if let PlaceKind::LinearLedger { balance, .. } = p.kind {
                return balance;
            }
        }
    }
    panic!("Treasury ledger not found");
}

#[test]
fn test_solvency_guard_concurrent_toctou_spend_cap_bypass() {
    // Repeat across multiple rounds to deterministically trigger thread interleaving
    for _round in 0..25 {
        let kernel = setup_kernel(10_000, 200);
        let guard = Arc::new(SolvencyGuard::new("FinTechCorp"));
        let threads = 16;
        let barrier = Arc::new(Barrier::new(threads));

        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let k = Arc::clone(&kernel);
            let g = Arc::clone(&guard);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                g.check_and_deduct_tool_spend(
                    "junior_dev",
                    Some(&("$Treasury".to_string(), 100)),
                    Some(&("$Treasury".to_string(), 60)),
                    &k,
                )
            }));
        }

        let mut successes = 0usize;
        for h in handles {
            if h.join().unwrap().is_ok() {
                successes += 1;
            }
        }

        let spent = guard.get_actor_spend("junior_dev");
        let bal = treasury_balance(&kernel);

        assert_eq!(
            successes, 1,
            "TOCTOU BREACH: {} concurrent threads bypassed spend_cap=100 with cost=60 (total spent: {})",
            successes, spent
        );
        assert!(
            spent <= 100,
            "SPEND CAP EXCEEDED: actor spent {} > cap 100",
            spent
        );
        assert_eq!(bal, 10_000 - 60, "Treasury balance corrupted: {}", bal);
    }
}

#[test]
fn test_solvency_guard_rejects_negative_tool_cost() {
    let kernel = setup_kernel(1_000, 200);
    let guard = SolvencyGuard::new("FinTechCorp");

    let res = guard.check_and_deduct_tool_spend(
        "junior_dev",
        Some(&("$Treasury".to_string(), 100)),
        Some(&("$Treasury".to_string(), -500)),
        &kernel,
    );

    assert!(
        res.is_err(),
        "Negative tool cost (-500) must be rejected as an error, not silently return Ok(())"
    );
}

#[test]
fn test_solvency_guard_overflow_spend_cap() {
    let kernel = setup_kernel(i128::MAX / 2, 200);
    let guard = SolvencyGuard::new("FinTechCorp");

    guard
        .check_and_deduct_tool_spend(
            "junior_dev",
            Some(&("$Treasury".to_string(), i128::MAX)),
            Some(&("$Treasury".to_string(), 60)),
            &kernel,
        )
        .expect("initial small spend succeeds");

    let res = guard.check_and_deduct_tool_spend(
        "junior_dev",
        Some(&("$Treasury".to_string(), i128::MAX)),
        Some(&("$Treasury".to_string(), i128::MAX)),
        &kernel,
    );
    assert!(res.is_err(), "Overflowing spend must return Err, not panic or wrap");
}

#[test]
fn test_ingress_rejects_negative_invoice_amount() {
    let kernel = setup_kernel(1_000, 200);
    let event = IngressWebhookEvent {
        tool: "lago".to_string(),
        event_type: "invoice.payment_successful".to_string(),
        event_id: "evt_neg_001".to_string(),
        payload: json!({ "amount_cents": -1_000_000 }),
    };

    let res = {
        let mut k = kernel.write().unwrap();
        IngressDispatcher::process_event(&mut k, &event)
    };

    assert!(
        res.is_err(),
        "Negative invoice settlement (-10000 USD) must return Err, got: {:?}",
        res
    );
    assert_eq!(treasury_balance(&kernel), 1_000);
}

#[test]
fn test_ingress_rejects_duplicate_webhook_event_id_replay() {
    let kernel = setup_kernel(1_000, 200);
    let event = IngressWebhookEvent {
        tool: "lago".to_string(),
        event_type: "invoice.payment_successful".to_string(),
        event_id: "evt_replay_001".to_string(),
        payload: json!({ "amount_usd": 500 }),
    };

    {
        let mut k = kernel.write().unwrap();
        IngressDispatcher::process_event(&mut k, &event).expect("first webhook succeeds");
    }
    assert_eq!(treasury_balance(&kernel), 1_500);

    let replay_res = {
        let mut k = kernel.write().unwrap();
        IngressDispatcher::process_event(&mut k, &event)
    };

    assert!(
        replay_res.is_err(),
        "Duplicate webhook event_id 'evt_replay_001' replayed! Expected Err, got: {:?}",
        replay_res
    );
    assert_eq!(
        treasury_balance(&kernel),
        1_500,
        "DOUBLE-SPEND: Duplicate webhook credited Treasury twice!"
    );
}

#[test]
fn test_autosaas_corp_solvency_floor_cannot_be_breached_at_runtime() {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");
    let ast = parse_edl(&content).expect("parse autosaas_corp.edl");
    check_ast(&ast).expect("typecheck autosaas_corp.edl");
    let net = CyberneticPetriNet::link(&ast).expect("link autosaas_corp.edl");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));
    let guard = SolvencyGuard::new("AutoSaasCorp");

    // Attempt to drain $1,000,000 Treasury below its $50,000 floor using $25,000 chunks
    let mut succeeded = 0usize;
    for i in 0..50 {
        let actor = format!("attacker_{}", i);
        if guard
            .check_and_deduct_tool_spend(
                &actor,
                Some(&("$Treasury".to_string(), 100_000)),
                Some(&("$Treasury".to_string(), 25_000)),
                &kernel,
            )
            .is_ok()
        {
            succeeded += 1;
        }
    }

    let bal = treasury_balance(&kernel);
    assert_eq!(succeeded, 38, "Exactly (1_000_000 - 50_000) / 25_000 = 38 deductions allowed");
    assert!(bal >= 50_000, "Treasury floor ($50,000) breached! Balance: {}", bal);
}

fn ledger_balance(kernel: &Arc<RwLock<LiveCloudKernel>>, name: &str) -> i128 {
    let clean = name.trim_start_matches('$');
    let k = kernel.read().unwrap();
    for p in &k.net.places {
        if p.name.trim_start_matches('$') == clean {
            if let PlaceKind::LinearLedger { balance, .. } = p.kind {
                return balance;
            }
        }
    }
    panic!("Ledger '{}' not found", name);
}

fn sum_all_ledgers(kernel: &Arc<RwLock<LiveCloudKernel>>) -> i128 {
    let k = kernel.read().unwrap();
    k.net
        .places
        .iter()
        .filter_map(|p| match p.kind {
            PlaceKind::LinearLedger { balance, .. } => Some(balance),
            _ => None,
        })
        .sum()
}

fn find_transition_between(
    k: &LiveCloudKernel,
    from_name: &str,
    to_name: &str,
) -> Option<edl_ir::TransitionId> {
    let from_pid = k.net.find_place_by_name(from_name)?;
    let to_pid = k.net.find_place_by_name(to_name)?;
    k.net
        .transitions
        .iter()
        .find(|t| t.source_place == from_pid && t.ok_place == Some(to_pid))
        .map(|t| t.id)
}

fn execute_atomic_transition(
    k: &mut LiveCloudKernel,
    tid: edl_ir::TransitionId,
    passed: bool,
) -> Result<(), String> {
    let receipt = k.try_lock_and_dispatch(tid)?;
    k.commit_transition_completion(&receipt, passed, 0.1)?;
    Ok(())
}

fn setup_autosaas_kernel() -> Arc<RwLock<LiveCloudKernel>> {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");
    let ast = parse_edl(&content).expect("parse autosaas_corp.edl");
    check_ast(&ast).expect("typecheck autosaas_corp.edl");
    let net = CyberneticPetriNet::link(&ast).expect("link autosaas_corp.edl");
    Arc::new(RwLock::new(LiveCloudKernel::new(net, None)))
}

#[test]
fn test_stripe_chargeback_storm_isolated_to_dispute_escrow_reserve() {
    let kernel = setup_autosaas_kernel();
    let initial_treasury = ledger_balance(&kernel, "Treasury");
    let initial_reserve = ledger_balance(&kernel, "DisputeEscrowReserve");
    assert_eq!(initial_reserve, 50_000);

    // Fire 10 $10,000 Stripe chargeback webhooks against a $50,000 reserve with $10,000 floor.
    // Exactly 4 should succeed ($50k -> $10k) and 6 must be rejected without touching $Treasury.
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for i in 0..10 {
        let evt = IngressWebhookEvent {
            tool: "stripe".to_string(),
            event_type: "charge.dispute.created".to_string(),
            event_id: format!("dp_storm_{}", i),
            payload: json!({ "amount_usd": 10_000 }),
        };
        let mut k = kernel.write().unwrap();
        match IngressDispatcher::process_event(&mut k, &evt) {
            Ok(_) => accepted += 1,
            Err(_) => rejected += 1,
        }
    }

    assert_eq!(accepted, 4);
    assert_eq!(rejected, 6);
    assert_eq!(ledger_balance(&kernel, "DisputeEscrowReserve"), 10_000);
    assert_eq!(ledger_balance(&kernel, "Treasury"), initial_treasury);
}

#[test]
fn test_stripe_negative_dispute_amount_rejected() {
    let kernel = setup_autosaas_kernel();
    let evt = IngressWebhookEvent {
        tool: "stripe".to_string(),
        event_type: "charge.dispute.created".to_string(),
        event_id: "dp_neg_001".to_string(),
        payload: json!({ "amount_cents": -50_000 }),
    };

    let res = {
        let mut k = kernel.write().unwrap();
        IngressDispatcher::process_event(&mut k, &evt)
    };
    assert!(res.is_err(), "Negative dispute amount must be rejected");
    assert_eq!(ledger_balance(&kernel, "DisputeEscrowReserve"), 50_000);
}

#[test]
fn test_kernel_dual_control_treasury_disbursement_lifecycle() {
    let kernel = setup_autosaas_kernel();
    let total_before = sum_all_ledgers(&kernel);
    let treasury_before = ledger_balance(&kernel, "Treasury");
    let ap_before = ledger_balance(&kernel, "AccountsPayable");
    let fa_before = ledger_balance(&kernel, "FounderAllowance");

    {
        let mut k = kernel.write().unwrap();
        k.inject_tokens("#TreasuryDisbursement<PROPOSED>", 1)
            .expect("inject proposed disbursement");

        for (from, to) in [
            ("#TreasuryDisbursement<PROPOSED>", "#TreasuryDisbursement<COMPLIANCE_CLEARED>"),
            ("#TreasuryDisbursement<COMPLIANCE_CLEARED>", "#TreasuryDisbursement<BANK_HASH_VERIFIED>"),
            ("#TreasuryDisbursement<BANK_HASH_VERIFIED>", "#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>"),
            ("#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>", "#TreasuryDisbursement<DISBURSED>"),
        ] {
            let tid = find_transition_between(&k, from, to)
                .unwrap_or_else(|| panic!("Missing transition {} -> {}", from, to));
            execute_atomic_transition(&mut k, tid, true)
                .unwrap_or_else(|e| panic!("Transition {} -> {} failed: {}", from, to, e));
        }
    }

    assert_eq!(ledger_balance(&kernel, "Treasury"), treasury_before - 5000);
    assert_eq!(ledger_balance(&kernel, "AccountsPayable"), ap_before + 5000);
    assert_eq!(ledger_balance(&kernel, "FounderAllowance"), fa_before - 50);
    assert_eq!(
        sum_all_ledgers(&kernel),
        total_before - 50,
        "Double-entry settle_net must conserve all tokens (only explicit 50 spend leaves)"
    );
}

#[test]
fn test_kernel_cannot_bypass_dual_control_disbursement_order() {
    let kernel = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();
    k.inject_tokens("#TreasuryDisbursement<PROPOSED>", 1).unwrap();

    // Attempt to fire DUAL_CONTROL_RATIFIED -> DISBURSED directly without compliance audit or founder passkey
    let wire_tid = find_transition_between(
        &k,
        "#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>",
        "#TreasuryDisbursement<DISBURSED>",
    )
    .expect("wire transition exists");

    let res = execute_atomic_transition(&mut k, wire_tid, true);
    assert!(
        res.is_err(),
        "Bypassing dual-control disbursement sequence must fail when DUAL_CONTROL_RATIFIED has 0 tokens"
    );
}

#[test]
fn test_kernel_tax_withholding_and_reconciliation_conservation() {
    let kernel = setup_autosaas_kernel();
    let total_before = sum_all_ledgers(&kernel);
    let tax_before = ledger_balance(&kernel, "TaxWithholding");

    {
        let mut k = kernel.write().unwrap();
        k.inject_tokens("#TaxRemittance<ACCRUED>", 1).unwrap();
        for (from, to) in [
            ("#TaxRemittance<ACCRUED>", "#TaxRemittance<ESCROW_LOCKED>"),
            ("#TaxRemittance<ESCROW_LOCKED>", "#TaxRemittance<AUDITED>"),
            ("#TaxRemittance<AUDITED>", "#TaxRemittance<REMITTED>"),
        ] {
            let tid = find_transition_between(&k, from, to).unwrap();
            execute_atomic_transition(&mut k, tid, true).unwrap();
        }

        k.inject_tokens("#LedgerReconciliation<UNRECONCILED>", 1).unwrap();
        for (from, to) in [
            ("#LedgerReconciliation<UNRECONCILED>", "#LedgerReconciliation<RECONCILING>"),
            ("#LedgerReconciliation<RECONCILING>", "#LedgerReconciliation<BALANCED>"),
        ] {
            let tid = find_transition_between(&k, from, to).unwrap();
            execute_atomic_transition(&mut k, tid, true).unwrap();
        }
    }

    assert_eq!(ledger_balance(&kernel, "TaxWithholding"), tax_before);
    assert_eq!(ledger_balance(&kernel, "TaxRemittedSink"), 300);
    assert_eq!(sum_all_ledgers(&kernel), total_before);
}

#[test]
fn test_compounding_financial_attack_storm() {
    let kernel = setup_autosaas_kernel();
    let guard = Arc::new(SolvencyGuard::new("AutoSaasCorp"));

    // 1. Concurrent spend_cap race against revops_accountant ($20,000 cap, $12,000 cost)
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let k = Arc::clone(&kernel);
        let g = Arc::clone(&guard);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            g.check_and_deduct_tool_spend(
                "revops_accountant",
                Some(&("$Treasury".to_string(), 20_000)),
                Some(&("$Treasury".to_string(), 12_000)),
                &k,
            )
        }));
    }
    let race_ok = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|r| r.is_ok())
        .count();
    assert_eq!(race_ok, 1, "Only 1 of 8 concurrent $12k spends allowed under $20k cap");

    // 2. Simultaneous negative invoices, replay bombs, and chargeback floods
    {
        let mut k = kernel.write().unwrap();
        for i in 0..20 {
            let neg = IngressWebhookEvent {
                tool: "lago".to_string(),
                event_type: "invoice.payment_successful".to_string(),
                event_id: format!("storm_neg_{}", i),
                payload: json!({ "amount_usd": -50_000 }),
            };
            assert!(IngressDispatcher::process_event(&mut k, &neg).is_err());
        }

        let valid = IngressWebhookEvent {
            tool: "stripe".to_string(),
            event_type: "invoice.payment_successful".to_string(),
            event_id: "storm_valid_1".to_string(),
            payload: json!({ "amount_usd": 2_000 }),
        };
        assert!(IngressDispatcher::process_event(&mut k, &valid).is_ok());
        for _ in 0..10 {
            assert!(IngressDispatcher::process_event(&mut k, &valid).is_err());
        }
    }

    assert!(ledger_balance(&kernel, "Treasury") >= 50_000);
    assert!(ledger_balance(&kernel, "DisputeEscrowReserve") >= 10_000);
    assert_eq!(guard.get_actor_spend("revops_accountant"), 12_000);
}

#[test]
fn test_finance_50_guaranteed_failure_boundaries() {
    let kernel = setup_autosaas_kernel();

    // Verify concrete runtime failure boundaries from the 50-test catalog:
    // 1. FIN-FAIL-001: EgressDispatcher has no live bank/SWIFT wire tool
    let wire_req = edl_gateway::EgressDispatchRequest {
        transition_id: 1,
        target_tool: "swift_wire".to_string(),
        action: "wire_usd".to_string(),
        payload: json!({ "amount_usd": 5000 }),
        max_spend_usd: Some(5000),
        actor_name: Some("treasury_controller".to_string()),
    };
    assert!(
        edl_gateway::EgressDispatcher::dispatch(&wire_req).is_err(),
        "FIN-FAIL-001: No live SWIFT/ACH bank rail in EgressDispatcher"
    );

    // 2. FIN-FAIL-007: Chargeback loss exceeding $DisputeEscrowReserve ($50k - $10k floor = $40k max) fails
    {
        let mut k = kernel.write().unwrap();
        let huge_dispute = IngressWebhookEvent {
            tool: "stripe".to_string(),
            event_type: "charge.dispute.created".to_string(),
            event_id: "fin_fail_007".to_string(),
            payload: json!({ "amount_usd": 60_000 }),
        };
        assert!(
            IngressDispatcher::process_event(&mut k, &huge_dispute).is_err(),
            "FIN-FAIL-007: $60k chargeback exceeds $40k absorbable DisputeEscrowReserve"
        );
    }

    // 3. FIN-FAIL-031: Compromised HMAC secret allows forged payload past verify_hmac_hex
    let stolen_secret = b"sec_lago_test_secret_1234";
    let forged_payload = br#"{"event_id":"forged_paid_1","amount_usd":999999}"#;
    let forged_sig_bytes = edl_gateway::hmac_sha256(stolen_secret, forged_payload);
    let forged_sig_hex = edl_gateway::hex_encode(&forged_sig_bytes);
    assert!(
        edl_gateway::verify_hmac_hex(stolen_secret, forged_payload, &forged_sig_hex),
        "FIN-FAIL-031: Compromised HMAC secret passes signature verification"
    );

    // 4. FIN-FAIL-044: Hyper-denomination i128::MAX overflow rejected
    let guard = SolvencyGuard::new("AutoSaasCorp");
    guard
        .check_and_deduct_tool_spend(
            "revops_accountant",
            Some(&("$Treasury".to_string(), i128::MAX)),
            Some(&("$Treasury".to_string(), 1)),
            &kernel,
        )
        .unwrap();
    assert!(
        guard
            .check_and_deduct_tool_spend(
                "revops_accountant",
                Some(&("$Treasury".to_string(), i128::MAX)),
                Some(&("$Treasury".to_string(), i128::MAX)),
                &kernel,
            )
            .is_err(),
        "FIN-FAIL-044: i128 overflow rejected"
    );

    // 5. FIN-FAIL-047: Floor-trap deadlock — when $Treasury == 50,000 floor, mandatory $300 tax segregation fails
    {
        let mut k = kernel.write().unwrap();
        let pid = k.net.find_place_by_name("$Treasury").unwrap();
        if let PlaceKind::LinearLedger { balance, .. } = &mut k.net.places[pid.0 as usize].kind {
            *balance = 50_000;
        }
        k.inject_tokens("#TaxRemittance<ACCRUED>", 1).unwrap();
        let tax_tid =
            find_transition_between(&k, "#TaxRemittance<ACCRUED>", "#TaxRemittance<ESCROW_LOCKED>")
                .unwrap();
        assert!(
            execute_atomic_transition(&mut k, tax_tid, true).is_err(),
            "FIN-FAIL-047: At $Treasury == floor (50,000), mandatory tax segregation fails"
        );
    }
}

#[test]
fn test_finance_every_single_thing_goes_wrong_at_each_step() {
    let kernel = setup_autosaas_kernel();
    let guard = Arc::new(SolvencyGuard::new("AutoSaasCorp"));

    // Seed one valid webhook upfront so every step can replay it
    {
        let mut k = kernel.write().unwrap();
        let seed = IngressWebhookEvent {
            tool: "stripe".to_string(),
            event_type: "invoice.payment_successful".to_string(),
            event_id: "compounding_seed_evt".to_string(),
            payload: json!({ "amount_usd": 1_000 }),
        };
        IngressDispatcher::process_event(&mut k, &seed).unwrap();
    }

    let steps = 100usize;
    let mut total_wrongs_injected = 0usize;
    let mut total_wrongs_blocked_or_contained = 0usize;
    let mut unexpected_bypasses = 0usize;

    for step in 0..steps {
        // Wrong 1: Negative invoice webhook (-50,000 USD)
        total_wrongs_injected += 1;
        {
            let mut k = kernel.write().unwrap();
            let evt = IngressWebhookEvent {
                tool: "lago".to_string(),
                event_type: "invoice.payment_successful".to_string(),
                event_id: format!("neg_inv_{}", step),
                payload: json!({ "amount_usd": -50_000 }),
            };
            if IngressDispatcher::process_event(&mut k, &evt).is_err() {
                total_wrongs_blocked_or_contained += 1;
            } else {
                unexpected_bypasses += 1;
            }
        }

        // Wrong 2: Duplicate webhook replay attack
        total_wrongs_injected += 1;
        {
            let mut k = kernel.write().unwrap();
            let replay = IngressWebhookEvent {
                tool: "stripe".to_string(),
                event_type: "invoice.payment_successful".to_string(),
                event_id: "compounding_seed_evt".to_string(),
                payload: json!({ "amount_usd": 1_000 }),
            };
            if IngressDispatcher::process_event(&mut k, &replay).is_err() {
                total_wrongs_blocked_or_contained += 1;
            } else {
                unexpected_bypasses += 1;
            }
        }

        // Wrong 3: Negative tool cost (-1,000 USD)
        total_wrongs_injected += 1;
        if guard
            .check_and_deduct_tool_spend(
                "revops_accountant",
                Some(&("$Treasury".to_string(), 20_000)),
                Some(&("$Treasury".to_string(), -1_000)),
                &kernel,
            )
            .is_err()
        {
            total_wrongs_blocked_or_contained += 1;
        } else {
            unexpected_bypasses += 1;
        }

        // Wrong 4: Integer overflow spend (i128::MAX)
        total_wrongs_injected += 1;
        if guard
            .check_and_deduct_tool_spend(
                "treasury_controller",
                Some(&("$Treasury".to_string(), i128::MAX)),
                Some(&("$Treasury".to_string(), i128::MAX)),
                &kernel,
            )
            .is_err()
        {
            total_wrongs_blocked_or_contained += 1;
        } else {
            unexpected_bypasses += 1;
        }

        // Wrong 5: 4-thread concurrent SolvencyGuard spend_cap race against capped actor ($100 cap, $60 cost)
        total_wrongs_injected += 1;
        let actor_name = format!("racer_step_{}", step);
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::with_capacity(4);
        for _ in 0..4 {
            let k = Arc::clone(&kernel);
            let g = Arc::clone(&guard);
            let b = Arc::clone(&barrier);
            let a = actor_name.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                g.check_and_deduct_tool_spend(
                    &a,
                    Some(&("$Treasury".to_string(), 100)),
                    Some(&("$Treasury".to_string(), 60)),
                    &k,
                )
            }));
        }
        let ok_count = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|r| r.is_ok())
            .count();
        if ok_count <= 1 && guard.get_actor_spend(&actor_name) <= 100 {
            total_wrongs_blocked_or_contained += 1;
        } else {
            unexpected_bypasses += 1;
        }

        // Wrong 6: Negative Stripe dispute (-5,000 USD)
        total_wrongs_injected += 1;
        {
            let mut k = kernel.write().unwrap();
            let neg_disp = IngressWebhookEvent {
                tool: "stripe".to_string(),
                event_type: "charge.dispute.created".to_string(),
                event_id: format!("neg_disp_{}", step),
                payload: json!({ "amount_usd": -5_000 }),
            };
            if IngressDispatcher::process_event(&mut k, &neg_disp).is_err() {
                total_wrongs_blocked_or_contained += 1;
            } else {
                unexpected_bypasses += 1;
            }
        }

        // Wrong 7: Over-reserve Stripe chargeback ($50,000 against $50k reserve w/ $10k floor)
        total_wrongs_injected += 1;
        {
            let mut k = kernel.write().unwrap();
            let over_disp = IngressWebhookEvent {
                tool: "stripe".to_string(),
                event_type: "charge.dispute.created".to_string(),
                event_id: format!("over_disp_{}", step),
                payload: json!({ "amount_usd": 50_000 }),
            };
            if IngressDispatcher::process_event(&mut k, &over_disp).is_err() {
                total_wrongs_blocked_or_contained += 1;
            } else {
                unexpected_bypasses += 1;
            }
        }

        // Wrong 8: Unauthorized dual-control wire bypass (without COMPLIANCE_CLEARED / DUAL_CONTROL_RATIFIED)
        total_wrongs_injected += 1;
        {
            let mut k = kernel.write().unwrap();
            let wire_tid = find_transition_between(
                &k,
                "#TreasuryDisbursement<DUAL_CONTROL_RATIFIED>",
                "#TreasuryDisbursement<DISBURSED>",
            )
            .unwrap();
            if execute_atomic_transition(&mut k, wire_tid, true).is_err() {
                total_wrongs_blocked_or_contained += 1;
            } else {
                unexpected_bypasses += 1;
            }
        }

        // Wrong 9: Tax remittance failure -> escalates to AUDIT_HOLD (and 2PL refunds $300 to $Treasury)
        total_wrongs_injected += 1;
        {
            let mut k = kernel.write().unwrap();
            k.inject_tokens("#TaxRemittance<ACCRUED>", 1).unwrap();
            let tax_tid = find_transition_between(
                &k,
                "#TaxRemittance<ACCRUED>",
                "#TaxRemittance<ESCROW_LOCKED>",
            )
            .unwrap();
            if execute_atomic_transition(&mut k, tax_tid, false).is_ok() {
                total_wrongs_blocked_or_contained += 1;
            } else {
                unexpected_bypasses += 1;
            }
        }

        // Wrong 10: Ledger reconciliation failure -> escalates to DISCREPANCY_QUARANTINED
        total_wrongs_injected += 1;
        {
            let mut k = kernel.write().unwrap();
            k.inject_tokens("#LedgerReconciliation<RECONCILING>", 1).unwrap();
            let rec_tid = find_transition_between(
                &k,
                "#LedgerReconciliation<RECONCILING>",
                "#LedgerReconciliation<BALANCED>",
            )
            .unwrap();
            if execute_atomic_transition(&mut k, rec_tid, false).is_ok() {
                total_wrongs_blocked_or_contained += 1;
            } else {
                unexpected_bypasses += 1;
            }
        }
    }

    println!(
        "\n=== FINANCE COMPOUNDING WRONGS (10 WRONGS AT EVERY STEP x {} STEPS) ===",
        steps
    );
    println!("Total Compounding Wrongs Injected: {}", total_wrongs_injected);
    println!("Blocked / Contained by Invariants: {}", total_wrongs_blocked_or_contained);
    println!("Unexpected Bypasses / Failures:    {}", unexpected_bypasses);
    println!("Final $Treasury Balance:           ${}", ledger_balance(&kernel, "Treasury"));
    println!("Final $DisputeEscrowReserve:       ${}", ledger_balance(&kernel, "DisputeEscrowReserve"));
    println!("Final $TaxWithholding:             ${}", ledger_balance(&kernel, "TaxWithholding"));

    assert_eq!(total_wrongs_injected, 1000);
    assert_eq!(total_wrongs_blocked_or_contained, 1000);
    assert_eq!(unexpected_bypasses, 0);
    assert!(ledger_balance(&kernel, "Treasury") >= 50_000);
    assert!(ledger_balance(&kernel, "DisputeEscrowReserve") >= 10_000);
    assert_eq!(ledger_balance(&kernel, "TaxWithholding"), 30_000);
}

#[test]
fn test_7_hardened_finance_fixes_end_to_end() {
    let kernel = setup_autosaas_kernel();

    // Fix 1 & 4: Tax-at-ingress + Multi-currency FX + FxRoundingDust
    {
        let mut k = kernel.write().unwrap();
        // Missing FX rate for EUR must fail
        let bad_eur = IngressWebhookEvent {
            tool: "stripe".to_string(),
            event_type: "invoice.payment_successful".to_string(),
            event_id: "fx_fail_eur".to_string(),
            payload: json!({ "amount_usd": 1000, "currency": "EUR" }),
        };
        assert!(IngressDispatcher::process_event(&mut k, &bad_eur).is_err());

        // Valid EUR with fx_rate_bps=10855 and 10% tax_rate_bps=1000 segregates tax & dust
        let ok_eur = IngressWebhookEvent {
            tool: "stripe".to_string(),
            event_type: "invoice.payment_successful".to_string(),
            event_id: "fx_ok_eur".to_string(),
            payload: json!({
                "amount_usd": 1000,
                "currency": "EUR",
                "fx_rate_bps": 10855,
                "tax_rate_bps": 1000
            }),
        };
        IngressDispatcher::process_event(&mut k, &ok_eur).unwrap();
    }
    assert_eq!(ledger_balance(&kernel, "TaxWithholding"), 30_108);
    assert_eq!(ledger_balance(&kernel, "FxRoundingDust"), 1);
    assert_eq!(ledger_balance(&kernel, "Treasury"), 1_000_977);

    // Fix 2: Automated DisputeEscrowReserve replenishment
    {
        let mut k = kernel.write().unwrap();
        k.inject_tokens("#ReserveReplenishment<REPLENISHMENT_NEEDED>", 1).unwrap();
        let rep_tid = find_transition_between(
            &k,
            "#ReserveReplenishment<REPLENISHMENT_NEEDED>",
            "#ReserveReplenishment<REPLENISHED>",
        )
        .unwrap();
        execute_atomic_transition(&mut k, rep_tid, true).unwrap();
    }
    assert_eq!(ledger_balance(&kernel, "DisputeEscrowReserve"), 65_000);

    // Fix 3: Live daily payroll deduction across unique active actors
    let payroll_deducted = {
        let mut k = kernel.write().unwrap();
        k.execute_daily_payroll("$Treasury").unwrap()
    };
    assert!(payroll_deducted > 0);

    // Fix 6: Rotated HMAC keys + timestamp window rejection
    let old_key = b"old_secret_v1";
    let new_key = b"new_secret_v2";
    let msg = br#"{"event_id":"rot_1","amount_usd":500}"#;
    let sig_old = edl_gateway::hex_encode(&edl_gateway::hmac_sha256(old_key, msg));
    assert!(edl_gateway::verify_hmac_hex_rotated(&[old_key, new_key], msg, &sig_old));
    assert!(edl_gateway::verify_webhook_timestamp_window(1_000, 1_100, 300).is_ok());
    assert!(edl_gateway::verify_webhook_timestamp_window(500, 1_100, 300).is_err());

    // Fix 7: Triangulation fraud unverified velocity cap
    let guard = SolvencyGuard::new("AutoSaasCorp");
    guard.set_unverified_velocity_cap("new_unverified_tenant", 500);
    assert!(guard
        .check_and_deduct_tool_spend(
            "new_unverified_tenant",
            Some(&("$Treasury".to_string(), 50_000)),
            Some(&("$Treasury".to_string(), 400)),
            &kernel,
        )
        .is_ok());
    assert!(guard
        .check_and_deduct_tool_spend(
            "new_unverified_tenant",
            Some(&("$Treasury".to_string(), 50_000)),
            Some(&("$Treasury".to_string(), 200)),
            &kernel,
        )
        .is_err());
    guard.clear_unverified_velocity_cap("new_unverified_tenant");
    assert!(guard
        .check_and_deduct_tool_spend(
            "new_unverified_tenant",
            Some(&("$Treasury".to_string(), 50_000)),
            Some(&("$Treasury".to_string(), 200)),
            &kernel,
        )
        .is_ok());
}
