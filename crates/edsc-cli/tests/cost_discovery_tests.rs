//! Costs are learned from evidence, never asked of the founder: supplier bills arrive as
//! verified, de-duplicated events and are split across the variants that used the billed
//! resource (or, without usage records, by their work); payment-processor fees are taken from
//! each payment. Everything is journaled and replays.

use edl_checker::check_ast;
use edl_gateway::{IngressDispatcher, IngressWebhookEvent};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, VariantMoney, WalJournal};
use serde_json::json;

const EDL: &str = r#"@enterprise Costs {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    $ledger AiCapacity_claude<CALLS> { init: 1000, floor: 0 }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    *ai bot {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *ai helper {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate, minimize cost]
        variant a: *bot weight 1
        variant b: *helper weight 1
    }
    #Ticket<NEW> -> *bot
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #Ticket<NEW> -> *helper
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *helper
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn treasury(k: &LiveCloudKernel) -> i128 {
    match k.net.places[k.net.find_place_by_name("$Treasury").unwrap().0 as usize].kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        PlaceKind::EntityQueue { .. } => 0,
    }
}

fn cost(k: &LiveCloudKernel, key: &str) -> i128 {
    k.variant_money.get(key).map_or(0, |d| d.values().map(|m: &VariantMoney| m.cost).sum())
}

fn event(tool: &str, event_type: &str, id: &str, payload: serde_json::Value) -> IngressWebhookEvent {
    IngressWebhookEvent { tool: tool.into(), event_type: event_type.into(), event_id: id.into(), payload }
}

#[test]
fn a_supplier_bill_is_split_by_who_used_the_resource_and_replays() {
    let d = std::env::temp_dir().join(format!("costs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Ticket<NEW>", 2).unwrap();
    // Each agent run draws provider capacity for the variant it serves: a uses 3, b uses 1.
    let a = k.claim_task("bot").unwrap();
    let b = k.claim_task("helper").unwrap();
    for _ in 0..3 {
        let key = k.attribution_for_task(a.task_id);
        k.consume_resource_attributed("$AiCapacity_claude", 1, key.as_deref()).unwrap();
    }
    let key = k.attribution_for_task(b.task_id);
    k.consume_resource_attributed("$AiCapacity_claude", 1, key.as_deref()).unwrap();

    let bill = json!({ "supplier": "anthropic", "amount_usd": 100, "usage_resource": "$AiCapacity_claude", "period_days": 30 });
    IngressDispatcher::process_event(&mut k, &event("billing", "bill.received", "bill_2026_12", bill.clone())).expect("booked");
    assert_eq!(treasury(&k), 900);
    assert_eq!((cost(&k, "Triage::a"), cost(&k, "Triage::b")), (75, 25), "split by actual use");
    // The same bill twice is rejected (idempotency ledger).
    assert!(IngressDispatcher::process_event(&mut k, &event("billing", "bill.received", "bill_2026_12", bill)).is_err());
    assert_eq!(treasury(&k), 900);

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_money, k.variant_money);
    assert_eq!(replayed.resource_usage, k.resource_usage);
}

#[test]
fn without_usage_records_a_bill_follows_the_work_and_never_breaches_the_floor() {
    let mut k = kernel();
    k.inject_tokens("#Ticket<NEW>", 4).unwrap();
    let niche = k.net.niches[0].clone();
    for _ in 0..4 {
        let t = k.selected_variant(&niche).unwrap();
        let r = k.try_lock_and_dispatch(t).unwrap();
        k.commit_transition_completion(&r, true, 1.0).unwrap();
    }
    // Hosting has no usage ledger: split by dispatched work (2 and 2).
    let hosting = json!({ "supplier": "hetzner", "amount_cents": 4001 });
    IngressDispatcher::process_event(&mut k, &event("billing", "bill.received", "hetzner_1", hosting)).unwrap();
    assert_eq!(cost(&k, "Triage::a") + cost(&k, "Triage::b"), 40, "shares sum to the bill exactly");
    // A bill that would take the treasury below its floor is refused and charges nothing.
    let before = treasury(&k);
    let huge = json!({ "supplier": "hetzner", "amount_usd": 5000 });
    let err = IngressDispatcher::process_event(&mut k, &event("billing", "bill.received", "hetzner_2", huge)).unwrap_err();
    assert!(err.to_string().contains("FLOOR"), "{err}");
    assert_eq!(treasury(&k), before);
}

#[test]
fn processor_fees_are_learned_from_live_payments() {
    let mut k = kernel();
    let pay = |id: &str, live: bool| {
        event(
            "stripe",
            "payment_intent.succeeded",
            id,
            json!({ "amount_cents": 10000, "livemode": live, "fee_cents": 320, "metadata": { "autol_variant": "Triage::a" } }),
        )
    };
    IngressDispatcher::process_event(&mut k, &pay("pi_live", true)).unwrap();
    assert_eq!(cost(&k, "Triage::a"), 4, "3.20 USD fee, rounded up to whole USD, charged to the earning variant");
    assert_eq!(treasury(&k), 1000 + 100 - 4);
    IngressDispatcher::process_event(&mut k, &pay("pi_test", false)).unwrap();
    assert_eq!(cost(&k, "Triage::a"), 4, "test-mode fees never touch real money");
}

fn with_exception_queue() -> LiveCloudKernel {
    let src = EDL.replace(
        "    #entity Ticket { id: string }\n",
        "    #entity Ticket { id: string }\n    #entity CostException { id: string }\n    ~fsm #CostException: [OPEN -> RESOLVED] end: [OPEN, RESOLVED]\n    !cost_exceptions_to #CostException<OPEN>\n",
    );
    let ast = parse_edl(&src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn queue(k: &LiveCloudKernel) -> u64 {
    match k.net.places[k.net.find_place_by_name("#CostException<OPEN>").unwrap().0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { .. } => 0,
    }
}

#[test]
fn one_charge_per_reference_later_evidence_upgrades_or_disputes() {
    let d = std::env::temp_dir().join(format!("cost_evidence_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = with_exception_queue();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    let cost = |id: &str, reference: &str, grade: &str, usd: i64| {
        event("cost", "cost.evidence", id, json!({ "reference": reference, "grade": grade, "supplier": "hetzner", "amount_usd": usd }))
    };
    // Invoice INV-1 (30), then the bank line for it: upgraded, not charged twice.
    IngressDispatcher::process_event(&mut k, &cost("e1", "INV-1", "invoiced", 30)).unwrap();
    IngressDispatcher::process_event(&mut k, &cost("e2", "INV-1", "paid", 30)).unwrap();
    assert_eq!(treasury(&k), 970);
    // Invoice INV-2 (20) never paid; INV-3 (10) paid at a different amount: disputed.
    IngressDispatcher::process_event(&mut k, &cost("e3", "INV-2", "invoiced", 20)).unwrap();
    IngressDispatcher::process_event(&mut k, &cost("e4", "INV-3", "invoiced", 10)).unwrap();
    IngressDispatcher::process_event(&mut k, &cost("e5", "INV-3", "paid", 12)).unwrap();
    assert_eq!(treasury(&k), 940, "a dispute moves no money");
    // An internal estimate without a reference counts as estimated.
    k.charge_operating_cost("$Treasury", 5, "llm_tokens").unwrap();

    let r = k.cost_evidence_report(0, 30);
    assert_eq!((r["by_grade"]["paid"].as_i64(), r["by_grade"]["invoiced"].as_i64(), r["by_grade"]["estimated"].as_i64()), (Some(30), Some(30), Some(5)));
    assert_eq!(r["proven_by_payment_permille"], 461, "30 of 65 proven by payment");
    assert_eq!(r["disputed"], json!(["INV-3"]));

    // Day 0: only the dispute is due; day 45: the unpaid invoice too. Each is raised once and
    // queued for the enterprise's own workflows.
    assert_eq!(k.raise_cost_exceptions(0, 45), vec!["INV-3"]);
    assert_eq!(k.raise_cost_exceptions(45, 45), vec!["INV-2"]);
    assert!(k.raise_cost_exceptions(90, 45).is_empty(), "raised once");
    assert_eq!(queue(&k), 2);

    let replayed = with_exception_queue().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.cost_refs, k.cost_refs);
    assert_eq!(replayed.total_operating_cost, k.total_operating_cost);
    assert_eq!(replayed.cost_grade_daily, k.cost_grade_daily);
    assert_eq!(queue(&replayed), 2);
}

#[test]
fn proven_old_costs_are_pruned_unresolved_ones_never() {
    let mut k = with_exception_queue();
    let cost = |id: &str, reference: &str, grade: &str, usd: i64| {
        event("cost", "cost.evidence", id, json!({ "reference": reference, "grade": grade, "supplier": "hetzner", "amount_usd": usd }))
    };
    IngressDispatcher::process_event(&mut k, &cost("p1", "PAID-1", "paid", 10)).unwrap();
    IngressDispatcher::process_event(&mut k, &cost("u1", "UNPAID-1", "invoiced", 10)).unwrap();
    IngressDispatcher::process_event(&mut k, &cost("d1", "DISP-1", "invoiced", 10)).unwrap();
    IngressDispatcher::process_event(&mut k, &cost("d2", "DISP-1", "paid", 11)).unwrap();
    assert_eq!(k.cost_refs.len(), 3);

    // 200 days later another cost arrives: day 0 is past the 120-day retention.
    k.advance_clock(200.0 * 86_400.0).unwrap();
    IngressDispatcher::process_event(&mut k, &cost("n1", "NEW-1", "paid", 5)).unwrap();
    let kept: Vec<&str> = k.cost_refs.keys().map(String::as_str).collect();
    assert_eq!(kept, vec!["DISP-1", "NEW-1", "UNPAID-1"], "proven old cost pruned; unpaid and disputed kept");
    // Late evidence for a kept reference is still matched, never charged twice.
    let before = treasury(&k);
    IngressDispatcher::process_event(&mut k, &cost("u2", "UNPAID-1", "paid", 10)).unwrap();
    assert_eq!(treasury(&k), before);
    // The report covers its window only.
    assert_eq!(k.cost_evidence_report(200, 30)["total"], 5);
}
