//! Keep-or-revert loop: trial lifecycle, persistence, and a real supervisor rolling back a
//! topology change that made outcomes worse.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_designer::{CompileOptions, DesignerCompiler};
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::vitals::{VitalsLedger, SECONDS_PER_DAY};
use edl_runtime::{LiveCloudKernel, WalRecord, WorkspaceSandboxManager};
use edsc_cli::supervisor::{
    AutonomousRuntimeSupervisor, ProductionDriverBackend, TrialAction, TrialBook, TrialConfig, TrialStatus,
};
use std::sync::{Arc, RwLock};

const BASE_EDL: &str = include_str!("../../../templates/saas_company.edl");
const TREASURY: &str = "$ledger Treasury<USD> { init: 10000000, floor: 1000000, role: operating }";

fn changed_edl() -> String {
    BASE_EDL.replace(TREASURY, &format!("{TREASURY}\n    $ledger ExperimentFund<USD> {{ init: 0, floor: 0 }}"))
}

fn settled(passed: bool, day: u64) -> WalRecord {
    WalRecord::TransitionSettled {
        seq: 0,
        transition_id: 0,
        passed,
        dest_place: None,
        settles: vec![],
        timestamp_sec: day * SECONDS_PER_DAY + 100,
    }
}

/// `per_day` tasks on each day in `days`, with `passes` of them succeeding.
fn record_days(v: &mut VitalsLedger, days: std::ops::RangeInclusive<u64>, per_day: u32, passes: u32) {
    for day in days {
        for i in 0..per_day {
            v.observe(&settled(i < passes, day));
        }
    }
}

fn day(d: u64) -> u64 {
    d * SECONDS_PER_DAY + 3_600
}

#[test]
fn first_observation_is_baseline_and_changes_open_trials() {
    let mut book = TrialBook::load(None, TrialConfig::default());
    assert_eq!(book.observe("v1", day(1)), None);
    assert_eq!(book.observe("v1", day(1)), None);
    assert!(book.observe("v2", day(2)).is_some());
    assert_eq!(book.trials.len(), 1);
    assert_eq!(book.trials[0].status, TrialStatus::Pending);
    assert_eq!(book.trials[0].previous_edl, "v1");
}

#[test]
fn improvement_is_kept_as_proven() {
    let mut book = TrialBook::load(None, TrialConfig::default());
    let mut v = VitalsLedger::new();
    book.observe("v1", day(9));
    book.observe("v2", day(10));
    record_days(&mut v, 7..=9, 5, 3); // 60% before
    record_days(&mut v, 11..=13, 5, 5); // 100% after
    assert!(book.evaluate(&v, day(13), "v2").is_empty(), "window not yet complete");
    assert!(book.evaluate(&v, day(14), "v2").is_empty());
    assert_eq!(book.trials[0].status, TrialStatus::KeptProven);
    assert!(book.outcomes()[0].proven);
}

#[test]
fn regression_and_no_gain_both_revert() {
    for (after_passes, label) in [(2, "regressed"), (5, "neutral")] {
        let mut book = TrialBook::load(None, TrialConfig::default());
        let mut v = VitalsLedger::new();
        book.observe("v1", day(9));
        book.observe("v2", day(10));
        record_days(&mut v, 7..=9, 5, 5);
        record_days(&mut v, 11..=13, 5, after_passes);
        let actions = book.evaluate(&v, day(14), "v2");
        let [TrialAction::Revert { trial_id, previous_edl, .. }] = actions.as_slice() else {
            panic!("{label}: expected one revert, got {actions:?}");
        };
        assert_eq!(previous_edl, "v1");
        book.mark_reverted(trial_id, "v1", label, day(14));
        assert_eq!(book.trials[0].status, TrialStatus::Reverted);
        assert_eq!(book.observe("v1", day(14)), None, "{label}: the revert must not open a new trial");
    }
}

#[test]
fn thin_data_waits_then_keeps_unproven() {
    let mut book = TrialBook::load(None, TrialConfig { eval_days: 3, max_days: 6, ..TrialConfig::default() });
    let v = VitalsLedger::new();
    book.observe("v1", day(9));
    book.observe("v2", day(10));
    assert!(book.evaluate(&v, day(14), "v2").is_empty());
    assert_eq!(book.trials[0].status, TrialStatus::Pending);
    book.evaluate(&v, day(16), "v2");
    assert_eq!(book.trials[0].status, TrialStatus::KeptUnproven);
}

#[test]
fn newer_change_supersedes_pending_trial() {
    let mut book = TrialBook::load(None, TrialConfig::default());
    book.observe("v1", day(1));
    book.observe("v2", day(2));
    book.observe("v3", day(3));
    assert_eq!(book.trials[0].status, TrialStatus::Superseded);
    assert_eq!(book.trials[1].status, TrialStatus::Pending);
    assert_eq!(book.trials[1].previous_edl, "v2");
}

#[test]
fn trials_survive_restart() {
    let path = std::env::temp_dir().join(format!("trials_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let mut book = TrialBook::load(Some(path.clone()), TrialConfig::default());
        book.observe("v1", day(9));
        book.observe("v2", day(10));
        let mut v = VitalsLedger::new();
        record_days(&mut v, 7..=9, 5, 3);
        record_days(&mut v, 11..=13, 5, 5);
        book.evaluate(&v, day(14), "v2");
    }
    let reloaded = TrialBook::load(Some(path.clone()), TrialConfig::default());
    assert_eq!(reloaded.trials.len(), 1);
    assert_eq!(reloaded.trials[0].status, TrialStatus::KeptProven);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn supervisor_reverts_a_topology_change_that_made_things_worse() {
    let ast = parse_edl(BASE_EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)));
    let ws = std::env::temp_dir().join(format!("trial_ws_{}", std::process::id()));
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(&ws),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        BASE_EDL.to_string(),
        SigningKey::from_bytes(&[7u8; 32]),
    );

    kernel.write().expect("lock").advance_clock(day(10) as f64).expect("clock");
    assert_eq!(sup.run_evolution_trials(), 0, "baseline pass");

    // A self-made change goes live on day 10.
    let changed = changed_edl();
    let opts = CompileOptions { require_byzantine_liveness: false, monte_carlo_runs: 0, ..CompileOptions::default() };
    let bundle = DesignerCompiler::compile_bundle(&changed, &opts).expect("changed EDL compiles");
    kernel.write().expect("lock").apply_verified_bundle(&bundle, None).expect("hot-swap");
    *sup.active_edl_source.write().expect("lock") = changed.clone();
    assert_eq!(sup.run_evolution_trials(), 0, "opens a trial, nothing to judge yet");
    assert!(kernel.read().expect("lock").net.find_place_by_name("$ExperimentFund").is_some());

    // Outcomes were better before the change than after it.
    {
        let mut k = kernel.write().expect("lock");
        for d in 7..=9 {
            for i in 0..5 {
                k.journal(settled(i < 5, d));
            }
        }
        for d in 11..=13 {
            for i in 0..5 {
                k.journal(settled(i < 2, d));
            }
        }
        k.advance_clock(day(14) as f64).expect("clock");
    }

    assert_eq!(sup.run_evolution_trials(), 1, "the worse change is rolled back");
    let k = kernel.read().expect("lock");
    assert!(k.net.find_place_by_name("$ExperimentFund").is_none(), "previous topology restored");
    drop(k);
    assert_eq!(*sup.active_edl_source.read().expect("lock"), BASE_EDL);
    let book = sup.evolution_trials.read().expect("lock");
    assert_eq!(book.trials[0].status, TrialStatus::Reverted);
    assert!(book.trials[0].detail.contains("success rate fell"), "{}", book.trials[0].detail);
    drop(book);
    assert!(sup
        .evolution_history
        .read()
        .expect("lock")
        .iter()
        .any(|r| r.status == "AUTO_REVERTED"));
    assert_eq!(sup.run_evolution_trials(), 0, "no new trial for the revert itself");
}
