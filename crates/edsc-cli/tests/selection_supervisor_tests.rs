//! Daily selection pass: never on the first tick; then every niche's weights move one
//! continuous step (a variant dominated with evidence shrinks and is stopped below the stop
//! threshold), bankruptcy stops a variant outright, and every decision is journaled.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, VariantMoney, VariantStats, WorkspaceSandboxManager};
use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, ProductionDriverBackend};
use serde_json::Value;
use std::sync::{Arc, RwLock};

const EDL: &str = r#"@enterprise Sel {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAST] end: [DONE, FAST]
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant slow: #Ticket<DONE> weight 3
        variant fast: #Ticket<FAST> weight 1
    }
    #Ticket<NEW> -> #Ticket<DONE>
    #Ticket<NEW> -> #Ticket<FAST>
}"#;

const DAY: f64 = 86_400.0;

fn outcomes(passed: u64, failed: u64) -> VariantStats {
    VariantStats { dispatched: passed + failed, passed, failed, latency_sec_total: 0, cost_total: 0 }
}

/// Seeds a variant's measurements on `day`, as the WAL would have produced them.
fn seed(k: &mut LiveCloudKernel, key: &str, day: u64, s: VariantStats) {
    k.variant_daily.entry(key.to_string()).or_default().insert(day, s.clone());
    k.variant_stats.insert(key.to_string(), s);
}

fn setup(src: &str, tag: &str, key: u8) -> (Arc<RwLock<LiveCloudKernel>>, AutonomousRuntimeSupervisor) {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)));
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(std::env::temp_dir().join(format!("{tag}_ws_{}", std::process::id()))),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        src.to_string(),
        SigningKey::from_bytes(&[key; 32]),
    );
    (kernel, sup)
}

fn weight(kernel: &Arc<RwLock<LiveCloudKernel>>, variant: &str) -> u32 {
    let k = kernel.read().unwrap();
    let niche = &k.net.niches[0];
    let v = niche.variants.iter().find(|v| v.name == variant).unwrap();
    k.variant_weight(niche, v)
}

/// The share (out of 1000) a variant holds, whatever scale its weights are in.
fn share(kernel: &Arc<RwLock<LiveCloudKernel>>, variant: &str) -> u32 {
    let k = kernel.read().unwrap();
    let niche = &k.net.niches[0];
    let total: u32 = niche.variants.iter().map(|v| k.variant_weight(niche, v)).sum();
    weight(kernel, variant) * 1000 / total.max(1)
}

fn events(out: &[Value], event: &str) -> usize {
    out.iter().filter(|r| r["event"] == event).count()
}

#[test]
fn a_dominated_variant_shrinks_continuously_then_stops_below_the_threshold() {
    let (kernel, sup) = setup(EDL, "sel", 4);
    {
        let mut k = kernel.write().unwrap();
        seed(&mut k, "Triage::slow", 0, outcomes(95, 5));
        seed(&mut k, "Triage::fast", 0, outcomes(50, 50));
    }
    assert!(sup.run_selection().is_empty(), "first tick only records the day");

    let mut prev = share(&kernel, "fast");
    assert_eq!(prev, 250, "design weights 3:1");
    let mut stopped_on = None;
    for day in 1..=29u64 {
        kernel.write().unwrap().advance_clock(day as f64 * DAY).unwrap();
        let out = sup.run_selection();
        let now = share(&kernel, "fast");
        assert!(now < prev, "day {day}: demotion is monotone ({prev} -> {now})");
        assert_eq!(out[0]["dominated"][0]["by"], "slow", "{out:?}");
        if now == 0 {
            assert_eq!(events(&out, "SELECTION_STOPPED"), 1, "{out:?}");
            assert!((20..25).contains(&prev), "stopped on the first step below 2%, from {prev}");
            stopped_on = Some(day);
            break;
        }
        assert!(prev - now <= prev.div_ceil(5), "day {day}: one bounded step ({prev} -> {now})");
        prev = now;
    }
    let stopped_on = stopped_on.expect("stopped once below the threshold");
    assert!(stopped_on > 5, "gradual, not a switch: stopped on day {stopped_on}");
    assert_eq!(share(&kernel, "slow"), 1000);
    assert!(sup.audit_journal.read().unwrap().records().iter().any(|r| r.event_type == "SELECTION_STOPPED"));

    // A stopped variant gets no work. On day 30 its day-0 evidence has left the window and it
    // re-enters at the exploration share (10% split across 2 variants) to prove itself again.
    kernel.write().unwrap().advance_clock(30.0 * DAY).unwrap();
    let out = sup.run_selection();
    assert_eq!(events(&out, "SELECTION_READMITTED"), 1, "{out:?}");
    assert_eq!(share(&kernel, "fast"), 48, "50 next to the survivor's 1000, rescaled to 1000");
}

/// Survival by solvency: after its runway, a variant losing money leaves the routing; the last
/// routable variant is never removed, the niche is escalated as insolvent instead.
#[test]
fn bankrupt_variants_leave_and_an_insolvent_niche_is_escalated() {
    let (kernel, sup) = setup(EDL, "solv", 6);
    {
        let mut k = kernel.write().unwrap();
        for (variant, revenue, cost) in [("slow", 500, 100), ("fast", 10, 300)] {
            let key = format!("Triage::{variant}");
            k.variant_first_day.insert(key.clone(), 0);
            k.variant_money.entry(key).or_default().insert(1, VariantMoney { revenue, cost });
        }
    }
    assert!(sup.run_selection().is_empty(), "first tick only records the day");

    kernel.write().unwrap().advance_clock(3.0 * DAY).unwrap();
    assert!(sup.run_selection().is_empty(), "day 3: still inside the 7-day runway");

    kernel.write().unwrap().advance_clock(7.0 * DAY).unwrap();
    let out = sup.run_selection();
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!((out[0]["event"].as_str(), out[0]["demoted"].as_str()), (Some("SELECTION_BANKRUPT"), Some("fast")));
    assert_eq!(kernel.read().unwrap().variant_weight_overrides["Triage::fast"], 0);

    // Now the only routable variant goes bankrupt too: escalated, never removed.
    kernel.write().unwrap().variant_money.get_mut("Triage::slow").unwrap().insert(8, VariantMoney { revenue: 0, cost: 900 });
    kernel.write().unwrap().advance_clock(8.0 * DAY).unwrap();
    let out = sup.run_selection();
    assert_eq!(out[0]["event"], "NICHE_INSOLVENT");
    assert!(!kernel.read().unwrap().variant_weight_overrides.contains_key("Triage::slow"), "last variant keeps routing");
    assert!(sup.audit_journal.read().unwrap().records().iter().any(|r| r.event_type == "NICHE_INSOLVENT"));
}

/// Size by return: two proven, solvent variants drift towards shares proportional to their
/// margin, a bounded step per day.
#[test]
fn proven_variants_drift_towards_their_return_share_once_money_exists() {
    let (kernel, sup) = setup(EDL, "alloc", 8);
    {
        let mut k = kernel.write().unwrap();
        for (variant, margin) in [("slow", 100), ("fast", 300)] {
            let key = format!("Triage::{variant}");
            // Equal, indistinguishable pass rates: neither dominates; both stay on the front.
            seed(&mut k, &key, 0, outcomes(90, 10));
            k.variant_first_day.insert(key.clone(), 0);
            k.variant_money.entry(key).or_default().insert(1, VariantMoney { revenue: margin, cost: 0 });
        }
    }
    assert!(sup.run_selection().is_empty());
    kernel.write().unwrap().advance_clock(2.0 * DAY).unwrap();
    let out = sup.run_selection();
    assert_eq!(events(&out, "SELECTION_STEPPED"), 1, "{out:?}");
    assert_eq!(out[0]["has_money"], true);
    // 750:250 moves 20% of the way to 250:750.
    assert_eq!((weight(&kernel, "slow"), weight(&kernel, "fast")), (650, 350));
    for day in 3..=7u64 {
        let before = weight(&kernel, "fast");
        kernel.write().unwrap().advance_clock(day as f64 * DAY).unwrap();
        sup.run_selection();
        assert!(weight(&kernel, "fast") > before, "day {day}: keeps drifting towards the better return");
    }
}

/// Two actor seats compete in one niche, driven through real kernel dispatches so stats come
/// from the WAL. The kinds (here one `*ai`, one `*human`) are irrelevant to selection: only
/// measurements count. While seat A is better seat B shrinks gradually and is stopped below
/// the threshold; when A degrades, B re-enters once its old evidence expires, proves better,
/// and A shrinks and stops.
#[test]
fn actor_seats_swap_as_measurements_move() {
    const SWAP: &str = r#"@enterprise Swap {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    *ai bot {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *human clerk {
        headcount: 1
        shifts: 1
        wage_daily: 0
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant ai: *bot weight 1
        variant human: *clerk weight 1
    }
    #Ticket<NEW> -> *bot
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #Ticket<NEW> -> *clerk
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *clerk
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;
    let (kernel, sup) = setup(SWAP, "swap", 9);

    // One day of work: `units` tickets, each routed by the kernel; `pass_pct(actor)`% of each
    // actor's tickets pass (deterministic quality, no RNG).
    let mut seen = std::collections::HashMap::<String, u64>::new();
    let mut work_day = |day: u64, units: u64, pass_pct: &dyn Fn(&str) -> u64| {
        let mut k = kernel.write().unwrap();
        k.advance_clock(day as f64 * DAY + 10.0).unwrap();
        k.inject_tokens("#Ticket<NEW>", units).unwrap();
        for _ in 0..units {
            let task = k.list_pending_tasks().into_iter().find(|t| t.source_place == "#Ticket<NEW>").expect("routed");
            let actor = task.actor_name.clone().expect("actor seat");
            let n = seen.entry(actor.clone()).or_insert(0);
            *n += 1;
            let ok = (*n * 19) % 100 < pass_pct(&actor);
            let receipt = k.try_lock_and_dispatch(edl_ir::TransitionId(task.transition_id)).expect("dispatches");
            k.commit_transition_completion(&receipt, ok, 1.0).unwrap();
        }
    };
    let select = |day: u64| {
        kernel.write().unwrap().advance_clock(day as f64 * DAY + 5.0).unwrap();
        sup.run_selection()
    };

    // Phase 1: AI 95% vs human 60%. The human seat shrinks step by step, then stops.
    assert!(select(0).is_empty(), "first tick only records the day");
    let good_ai = |a: &str| if a == "bot" { 95 } else { 60 };
    work_day(0, 80, &good_ai);
    let mut prev = share(&kernel, "human");
    let mut day = 1;
    loop {
        assert!(day <= 30, "the human seat stops within 30 days");
        select(day);
        let now = share(&kernel, "human");
        assert!(now < prev, "day {day}: gradual demotion {prev} -> {now}");
        if now == 0 {
            assert!(prev < 25, "stopped only from below the threshold's step, from {prev}");
            break;
        }
        prev = now;
        work_day(day, 40, &good_ai);
        day += 1;
    }
    assert!(day > 5, "gradual, not a switch: stopped on day {day}");

    // Phase 2: the AI degrades to 40% while humans do 92%. The AI is the last seat, so it keeps
    // running; once the human seat's old evidence expires it re-enters, builds fresh evidence,
    // and the AI is the one that shrinks and stops.
    let bad_ai = |a: &str| if a == "bot" { 40 } else { 92 };
    let mut readmitted_on = None;
    let mut ai_prev = share(&kernel, "ai");
    let mut ai_stopped_on = None;
    for d in day..=day + 150 {
        work_day(d, 40, &bad_ai);
        let out = select(d + 1);
        let (ai, human) = (share(&kernel, "ai"), share(&kernel, "human"));
        if readmitted_on.is_none() {
            assert!(ai > 0, "day {d}: the last seat is never stopped");
            if events(&out, "SELECTION_READMITTED") == 1 {
                readmitted_on = Some(d + 1);
                assert!(human > 0 && human < 100, "re-enters at the exploration share: {human}");
            }
        } else if ai == 0 {
            assert!(ai_prev < 25, "day {d}: the AI stops only from below the threshold, from {ai_prev}");
            assert_eq!(human, 1000);
            ai_stopped_on = Some(d + 1);
            break;
        } else {
            assert!(ai <= ai_prev, "day {d}: the AI only shrinks ({ai_prev} -> {ai})");
            assert!(ai_prev - ai <= ai_prev.div_ceil(5), "day {d}: one bounded step ({ai_prev} -> {ai})");
        }
        ai_prev = ai;
    }
    let readmitted_on = readmitted_on.expect("the human seat re-enters once its evidence has expired");
    let ai_stopped_on = ai_stopped_on.expect("the degraded AI seat is stopped");
    assert!(ai_stopped_on > readmitted_on + 5, "the swap is gradual: {readmitted_on} -> {ai_stopped_on}");
    let audit = sup.audit_journal.read().unwrap();
    for event in ["SELECTION_STEPPED", "SELECTION_STOPPED", "SELECTION_READMITTED"] {
        assert!(audit.records().iter().any(|r| r.event_type == event), "{event} journaled");
    }
    assert!(!audit.records().iter().any(|r| r.event_type == "SELECTION_BANKRUPT"));
}

/// Departments compete exactly like actor seats: each is measured end to end over its own
/// internal workflow, and the worse department shrinks day by day and is stopped.
#[test]
fn departments_compete_end_to_end_and_the_worse_one_is_stopped() {
    const DEPTS: &str = r#"@enterprise Depts {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> A_IN -> A_WORK -> B_IN -> B_WORK -> DONE] end: [DONE]
    @niche Support on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant alpha: #Ticket<A_IN> weight 1
        variant beta: #Ticket<B_IN> weight 1
    }
    #Ticket<NEW> -> #Ticket<A_IN>
    #Ticket<NEW> -> #Ticket<B_IN>
    @holon Alpha(in: [#Ticket<A_IN>], out: []) {
        #Ticket<A_IN> -> #Ticket<A_WORK>
        #Ticket<A_WORK> -> #Ticket<DONE>
    }
    @holon Beta(in: [#Ticket<B_IN>], out: []) {
        #Ticket<B_IN> -> #Ticket<B_WORK>
        #Ticket<B_WORK> -> #Ticket<DONE>
    }
}"#;
    let (kernel, sup) = setup(DEPTS, "depts", 10);
    let mut attempts = 0u64;
    // A day of work: tickets routed by the kernel, then every department step fired until all
    // tickets are done; a failed step is retried in place. Alpha's steps pass 95%, Beta's 50%.
    let mut work_day = |day: u64| {
        let mut k = kernel.write().unwrap();
        k.advance_clock(day as f64 * DAY + 10.0).unwrap();
        k.inject_tokens("#Ticket<NEW>", 40).unwrap();
        while let Some(task) = k.list_pending_tasks().into_iter().find(|t| t.source_place != "#Ticket<DONE>") {
            attempts += 1;
            let pct = if task.source_place.contains("B_") { 50 } else { 95 };
            let ok = task.source_place == "#Ticket<NEW>" || (attempts * 19) % 100 < pct;
            let receipt = k.try_lock_and_dispatch(edl_ir::TransitionId(task.transition_id)).expect("dispatches");
            k.commit_transition_completion(&receipt, ok, 1.0).unwrap();
        }
    };
    let select = |day: u64| {
        kernel.write().unwrap().advance_clock(day as f64 * DAY + 5.0).unwrap();
        sup.run_selection()
    };

    assert!(select(0).is_empty(), "first tick only records the day");
    let mut prev = share(&kernel, "beta");
    let mut stopped_on = None;
    for day in 0..40 {
        work_day(day);
        let out = select(day + 1);
        let now = share(&kernel, "beta");
        assert!(now <= prev, "day {day}: Beta only shrinks ({prev} -> {now})");
        if now == 0 {
            assert_eq!(events(&out, "SELECTION_STOPPED"), 1, "{out:?}");
            stopped_on = Some(day + 1);
            break;
        }
        assert!(prev - now <= prev.div_ceil(5), "day {day}: one bounded step ({prev} -> {now})");
        prev = now;
    }
    let stopped_on = stopped_on.expect("the worse department is stopped");
    assert!(stopped_on > 5, "gradual: stopped on day {stopped_on}");
    assert_eq!(share(&kernel, "alpha"), 1000);
    let k = kernel.read().unwrap();
    let (a, b) = (&k.variant_stats["Support::alpha"], &k.variant_stats["Support::beta"]);
    assert!(a.passed * b.settled() > b.passed * a.settled(), "measured end to end: alpha {a:?} beats beta {b:?}");
}
