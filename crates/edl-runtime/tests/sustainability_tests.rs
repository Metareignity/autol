//! Self-sustainability benchmark and vitals ledger: ground-truth scoring, and replay/checkpoint
//! exactness for every ledger mutation that feeds it.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::vitals::SECONDS_PER_DAY;
use edl_runtime::{assess_sustainability, CapitalSource, LiveCloudKernel, SustainabilityInputs};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(SAAS_EDL).expect("template parses");
    check_ast(&ast).expect("template verifies");
    LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("template links"), None)
}

fn at_day(k: &mut LiveCloudKernel, day: u64) {
    k.advance_clock((day * SECONDS_PER_DAY + 3_600) as f64).expect("clock advances");
}

fn blockers_text(k: &LiveCloudKernel) -> String {
    assess_sustainability(k, &SustainabilityInputs::default()).blockers.join(" | ")
}

#[test]
fn fresh_enterprise_is_not_self_sustaining_and_says_why() {
    let k = kernel();
    let a = assess_sustainability(&k, &SustainabilityInputs::default());
    assert!(!a.self_sustaining);
    assert_eq!(a.factors.len(), 10);
    assert_eq!(a.closures.len(), 5);
    assert_eq!(a.total_score, a.factors.iter().map(|f| f.score).sum::<u32>());
    let text = a.blockers.join(" | ");
    assert!(text.contains("No external revenue"), "{text}");
    assert!(text.contains("observed day"), "{text}");
}

#[test]
fn revenue_covering_burn_over_an_observed_window_is_self_sustaining() {
    let mut k = kernel();
    for day in 0..10 {
        at_day(&mut k, day);
        k.record_revenue(1_000, &format!("inv_{day}"), true).expect("revenue");
        k.charge_operating_cost("$CloudInfra", 400, "llm_tokens").expect("cost");
    }
    let a = assess_sustainability(&k, &SustainabilityInputs::default());
    assert!(a.self_sustaining, "blockers: {:?}", a.blockers);
    let economic = a.factors.iter().find(|f| f.id == "revenue_coverage").expect("factor");
    assert_eq!(economic.score, 10);
    assert_eq!(a.window.totals.revenue, 10_000);
    assert_eq!(a.window.totals.operational_burn, 4_000);
}

#[test]
fn revenue_below_burn_blocks_with_coverage_percentage() {
    let mut k = kernel();
    for day in 0..8 {
        at_day(&mut k, day);
        k.record_revenue(250, &format!("inv_{day}"), true).expect("revenue");
        k.charge_operating_cost("$CloudInfra", 1_000, "llm_tokens").expect("cost");
    }
    let a = assess_sustainability(&k, &SustainabilityInputs::default());
    assert!(!a.self_sustaining);
    assert!(a.blockers.iter().any(|b| b.contains("covers 25% of burn")), "{:?}", a.blockers);
    assert_eq!(a.factors.iter().find(|f| f.id == "revenue_coverage").map(|f| f.score), Some(2));
}

#[test]
fn owner_funding_is_never_counted_as_revenue() {
    let mut k = kernel();
    for day in 0..8 {
        at_day(&mut k, day);
        k.deposit_capital_with_source("$Treasury", 1_000_000, CapitalSource::OwnerInjection)
            .expect("owner deposit");
        k.charge_operating_cost("$CloudInfra", 100, "infra").expect("cost");
    }
    let a = assess_sustainability(&k, &SustainabilityInputs::default());
    assert_eq!(a.window.totals.revenue, 0);
    assert_eq!(a.window.totals.owner_injection, 8_000_000);
    assert!(!a.self_sustaining);
    assert_eq!(a.factors.iter().find(|f| f.id == "funding_independence").map(|f| f.score), Some(0));
}

#[test]
fn human_interventions_block_self_sustainability() {
    let mut k = kernel();
    for day in 0..8 {
        at_day(&mut k, day);
        k.record_revenue(1_000, &format!("inv_{day}"), true).expect("revenue");
    }
    k.record_human_intervention("tokens_inject");
    assert!(blockers_text(&k).contains("1 unplanned human intervention"));
}

#[test]
fn chargebacks_reverse_recognized_revenue() {
    let mut k = kernel();
    at_day(&mut k, 0);
    k.record_revenue(5_000, "inv_1", true).expect("revenue");
    k.debit_chargeback("$Treasury", 2_000, "dispute_1", true).expect("chargeback");
    let a = assess_sustainability(&k, &SustainabilityInputs::default());
    assert_eq!(a.window.totals.revenue, 3_000);
}

#[test]
fn evolution_only_scores_when_changes_were_applied_in_window() {
    let mut k = kernel();
    at_day(&mut k, 20);
    let none = assess_sustainability(&k, &SustainabilityInputs::default());
    let some = assess_sustainability(
        &k,
        &SustainabilityInputs {
            applied_evolution_timestamps: vec![20 * SECONDS_PER_DAY, 19 * SECONDS_PER_DAY],
            ..Default::default()
        },
    );
    let stale = assess_sustainability(
        &k,
        &SustainabilityInputs { applied_evolution_timestamps: vec![0], window_days: 7, ..Default::default() },
    );
    let score = |a: &edl_runtime::SustainabilityAssessment| {
        a.factors.iter().find(|f| f.id == "evolution_activity").map(|f| f.score)
    };
    assert_eq!(score(&none), Some(0));
    assert_eq!(score(&some), Some(10));
    assert_eq!(score(&stale), Some(0), "changes outside the window do not count");
}

/// Every vitals-relevant mutation must replay exactly, including the formerly unjournaled
/// payroll, chargeback and operating-cost deductions.
#[test]
fn ledger_mutations_and_vitals_replay_exactly() {
    let mut k = kernel();
    at_day(&mut k, 1);
    k.record_revenue(9_000, "inv_a", true).expect("revenue");
    k.deposit_capital_with_source("$Treasury", 50_000, CapitalSource::OwnerInjection).expect("deposit");
    k.charge_operating_cost("$CloudInfra", 1_234, "llm_tokens").expect("cost");
    k.debit_chargeback("$Treasury", 777, "dispute_a", true).expect("chargeback");
    let payroll = k.execute_daily_payroll("$Treasury").expect("payroll");
    assert!(payroll > 0, "template actors carry wages");
    k.record_human_intervention("register_override");

    let original = k.compute_merkle_checkpoint();
    let mut replayed = kernel();
    for rec in &k.wal.records {
        replayed.replay_wal_record(rec).expect("replay");
    }
    assert_eq!(replayed.compute_merkle_checkpoint().place_balances, original.place_balances);
    assert_eq!(replayed.vitals, k.vitals);
    let day = k.vitals.window(k.clock_sec as u64, 1).totals;
    assert_eq!(day.payroll, payroll);
    assert_eq!(day.revenue, 9_000 - 777);
    assert_eq!(day.interventions, 1);
}

#[test]
fn vitals_survive_checkpoint_compaction_and_recovery() {
    let mut k = kernel();
    for day in 0..3 {
        at_day(&mut k, day);
        k.record_revenue(1_000, &format!("inv_{day}"), true).expect("revenue");
    }
    let cp = k.create_checkpoint_and_compact_wal();
    assert!(k.wal.records.is_empty(), "WAL compacted");
    at_day(&mut k, 3);
    k.record_revenue(500, "inv_3", true).expect("revenue");

    let mut recovered = kernel();
    recovered.apply_merkle_checkpoint(&cp).expect("checkpoint applies");
    for rec in &k.wal.records {
        recovered.replay_wal_record(rec).expect("replay");
    }
    assert_eq!(recovered.vitals, k.vitals);
    assert_eq!(recovered.vitals.window(k.clock_sec as u64, 28).totals.revenue, 3_500);
}

#[test]
fn negative_amounts_are_rejected() {
    let mut k = kernel();
    assert!(k.record_revenue(-1, "x", true).is_err());
    assert!(k.charge_operating_cost("$CloudInfra", -1, "x").is_err());
    assert!(k.debit_chargeback("$Treasury", 0, "x", true).is_err());
}
