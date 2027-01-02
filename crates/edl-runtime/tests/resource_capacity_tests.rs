//! AI agent capacity as a resource: `$AiCapacity_<provider>` ledgers are consumed per CLI run,
//! refilled once per day, kept out of capital totals, and replay/checkpoint exactly.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::vitals::SECONDS_PER_DAY;
use edl_runtime::{ai_capacity_ledger, assess_sustainability, LiveCloudKernel, SustainabilityInputs};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");
const TREASURY: &str = "$ledger Treasury<USD> { init: 10000000, floor: 1000000, role: operating }";

fn with_capacity() -> String {
    assert!(SAAS_EDL.contains(TREASURY));
    SAAS_EDL.replace(
        TREASURY,
        &format!(
            "{}\n    $ledger AiCapacity_codex<CALLS> {{ init: 3, floor: 0 }}\n    $ledger AiCapacity_agy<CALLS> {{ init: 2, floor: 0 }}",
            TREASURY
        ),
    )
}

fn kernel_from(src: &str) -> LiveCloudKernel {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).expect("verifies");
    LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)
}

fn at_day(k: &mut LiveCloudKernel, day: u64) {
    k.advance_clock((day * SECONDS_PER_DAY + 60) as f64).expect("clock");
}

#[test]
fn provider_names_map_to_valid_ledger_identifiers() {
    assert_eq!(ai_capacity_ledger("codex"), "$AiCapacity_codex");
    assert_eq!(ai_capacity_ledger("Claude-Agent-Teams"), "$AiCapacity_claude_agent_teams");
}

#[test]
fn capacity_is_consumed_until_exhausted() {
    let mut k = kernel_from(&with_capacity());
    let codex = ai_capacity_ledger("codex");
    assert_eq!(k.resource_headroom(&codex), Some(3));
    for left in [2, 1, 0] {
        assert_eq!(k.consume_resource(&codex, 1).expect("draw"), left);
    }
    let err = k.consume_resource(&codex, 1).expect_err("exhausted");
    assert!(err.to_string().contains("RESOURCE_EXHAUSTED"), "{err}");
    assert_eq!(k.vitals.resource_window(k.clock_sec as u64, 1).get(&codex), Some(&3));
    assert_eq!(k.resource_headroom(&ai_capacity_ledger("claude")), None, "undeclared = untracked");
}

#[test]
fn capacity_ledgers_are_not_capital() {
    let plain = kernel_from(SAAS_EDL);
    let with = kernel_from(&with_capacity());
    assert_eq!(with.total_system_capital(), plain.total_system_capital());
    assert_eq!(
        with.compute_merkle_checkpoint().total_ledger_capital,
        plain.compute_merkle_checkpoint().total_ledger_capital
    );
}

#[test]
fn capacity_refills_once_per_day_to_declared_level() {
    let mut k = kernel_from(&with_capacity());
    let codex = ai_capacity_ledger("codex");
    at_day(&mut k, 0);
    k.refill_ai_capacity();
    k.consume_resource(&codex, 3).expect("draw all");
    assert_eq!(k.refill_ai_capacity(), 0, "no second refill on the same day");
    assert_eq!(k.resource_headroom(&codex), Some(0));

    at_day(&mut k, 1);
    assert_eq!(k.refill_ai_capacity(), 1, "only the drained ledger needs a top-up");
    assert_eq!(k.resource_headroom(&codex), Some(3), "refills to declared level, not above");
    assert_eq!(k.refill_ai_capacity(), 0);
}

#[test]
fn consumption_and_refills_replay_and_survive_checkpoints() {
    let src = with_capacity();
    let mut k = kernel_from(&src);
    let codex = ai_capacity_ledger("codex");
    at_day(&mut k, 0);
    k.refill_ai_capacity();
    k.consume_resource(&codex, 2).expect("draw");
    at_day(&mut k, 1);
    k.refill_ai_capacity();
    let cp = k.create_checkpoint_and_compact_wal();
    k.consume_resource(&codex, 1).expect("draw");

    let mut recovered = kernel_from(&src);
    recovered.apply_merkle_checkpoint(&cp).expect("checkpoint");
    for rec in &k.wal.records {
        recovered.replay_wal_record(rec).expect("replay");
    }
    assert_eq!(recovered.resource_headroom(&codex), k.resource_headroom(&codex));
    assert_eq!(recovered.vitals, k.vitals);
    assert_eq!(recovered.last_capacity_refill_day, Some(1));
    assert_eq!(recovered.refill_ai_capacity(), 0, "recovery must not grant a second refill today");
}

#[test]
fn benchmark_lists_cash_and_ai_capacity_resources() {
    let mut k = kernel_from(&with_capacity());
    k.consume_resource(&ai_capacity_ledger("agy"), 1).expect("draw");
    let a = assess_sustainability(&k, &SustainabilityInputs::default());
    let agy = a.resources.iter().find(|r| r.name == "$AiCapacity_agy").expect("agy listed");
    assert_eq!(agy.kind, "ai_capacity");
    assert_eq!(agy.daily_capacity, Some(2));
    assert_eq!(agy.used_today, Some(1));
    let cloud = a.resources.iter().find(|r| r.name == "$CloudInfra").expect("cash listed");
    assert_eq!(cloud.kind, "cash");
    assert!(cloud.runway_days.is_some_and(|d| d > 0.0));
}

#[test]
fn ai_tokens_ledger_is_capacity_and_subscription_burn_accumulates() {
    use edl_runtime::ai_tokens_ledger;

    assert_eq!(ai_tokens_ledger("agy"), "$AiCapacity_agy_tokens");
    assert_eq!(ai_tokens_ledger("Claude-Code"), "$AiCapacity_claude_code_tokens");

    // Add token ledger and fractional daily burn matching $20/month ($0.67/day) subscription
    let src = SAAS_EDL.replace(
        TREASURY,
        "$ledger Treasury<USD> { init: 10000000, floor: 1000000, burn_rate_daily: 0.67, role: operating }\n    $ledger AiCapacity_agy<CALLS> { init: 200, floor: 0 }\n    $ledger AiCapacity_agy_tokens<TOKENS> { init: 100000, floor: 0 }",
    );
    let mut k = kernel_from(&src);
    let cap_before = k.total_system_capital();
    let tok_ledger = ai_tokens_ledger("agy");

    k.consume_resource(&tok_ledger, 2500).expect("draw tokens");
    assert_eq!(k.resource_headroom(&tok_ledger), Some(97_500));
    assert_eq!(k.total_system_capital(), cap_before, "token draws never alter USD capital");

    // 30 days of fractional burn at $0.67/day accrues $20 USD on $Treasury (floor(30 * 0.67) = 20)
    let treasury_bal = |k: &LiveCloudKernel| -> i128 {
        let pid = k.net.find_place_by_name("$Treasury").unwrap();
        match k.net.places[pid.0 as usize].kind {
            edl_ir::PlaceKind::LinearLedger { balance, .. } => balance,
            _ => 0,
        }
    };
    let treasury_before = treasury_bal(&k);
    for _ in 0..30 {
        k.apply_operational_burn(SECONDS_PER_DAY as f64).expect("burn day");
    }
    assert_eq!(treasury_bal(&k), treasury_before - 20);
    assert_eq!(k.refill_ai_capacity(), 1, "token ledger refills daily");
    assert_eq!(k.resource_headroom(&tok_ledger), Some(100_000));
}
