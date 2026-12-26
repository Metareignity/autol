//! Selection (Evolution Charter laws 1-2): many winners coexist on the Pareto front; only a
//! variant dominated with evidence is demoted, and demotion is journaled and replayable.

use edl_ast::{ObjectiveDirection::*, ObjectiveMetric::*};
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::{judge_niche, SelectionPolicy};
use edl_runtime::{LiveCloudKernel, VariantStats, WalJournal};

fn stats(passed: u64, failed: u64, latency_each: u64, cost_each: i128) -> VariantStats {
    let n = passed + failed;
    VariantStats {
        dispatched: n,
        passed,
        failed,
        latency_sec_total: latency_each * n,
        cost_total: cost_each * n as i128,
    }
}

fn v(name: &str, s: VariantStats) -> (String, VariantStats) {
    (name.to_string(), s)
}

const OBJ: &[(edl_ast::ObjectiveDirection, edl_ast::ObjectiveMetric)] =
    &[(Maximize, PassRate), (Minimize, Latency), (Minimize, Cost)];

#[test]
fn a_tradeoff_keeps_both_variants_on_the_front() {
    // Accurate but slow and costly versus cheap and fast but less accurate.
    let verdict = judge_niche(
        OBJ,
        &[v("careful", stats(99, 1, 3600, 400)), v("quick", stats(80, 20, 60, 20))],
        &SelectionPolicy::default(),
    );
    assert_eq!(verdict.front, vec!["careful", "quick"]);
    assert!(verdict.dominated.is_empty());
}

#[test]
fn a_variant_worse_everywhere_is_dominated() {
    let verdict = judge_niche(
        OBJ,
        &[v("good", stats(95, 5, 60, 20)), v("bad", stats(60, 40, 120, 40))],
        &SelectionPolicy::default(),
    );
    assert_eq!(verdict.front, vec!["good"]);
    assert_eq!(verdict.dominated, vec![("bad".to_string(), "good".to_string())]);
}

#[test]
fn noise_never_decides() {
    // Too few outcomes: nothing is judged.
    let few = judge_niche(OBJ, &[v("a", stats(9, 1, 60, 20)), v("b", stats(5, 5, 120, 40))], &SelectionPolicy::default());
    assert!(few.dominated.is_empty());
    assert_eq!(few.insufficient, vec!["a", "b"]);
    // Enough outcomes but overlapping pass-rate intervals and latency within the margin.
    let close = judge_niche(OBJ, &[v("a", stats(90, 10, 100, 20)), v("b", stats(88, 12, 105, 20))], &SelectionPolicy::default());
    assert!(close.dominated.is_empty(), "{close:?}");
}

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

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).expect("links"), None)
}

#[test]
fn demotion_is_journaled_routed_and_replayed() {
    let d = std::env::temp_dir().join(format!("selection_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");

    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.set_variant_weight("Triage", "fast", 0).expect("demote");
    assert!(matches!(k.set_variant_weight("Triage", "slow", 0), Err(edl_runtime::PrimitiveError::NicheEmpty(_))), "a niche keeps one routable variant");
    assert!(k.set_variant_weight("Triage", "ghost", 1).is_err());

    // A demoted variant receives no work.
    k.inject_tokens("#Ticket<NEW>", 6).unwrap();
    let niche = k.net.niches[0].clone();
    let slow = niche.variants.iter().find(|v| v.name == "slow").unwrap().transition;
    for _ in 0..6 {
        assert_eq!(k.selected_variant(&niche), Some(slow));
        let r = k.try_lock_and_dispatch(slow).unwrap();
        k.commit_transition_completion(&r, true, 1.0).unwrap();
    }

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_weight_overrides, k.variant_weight_overrides);
    assert_eq!(replayed.compute_merkle_checkpoint().state_root_hash, k.compute_merkle_checkpoint().state_root_hash);
}

/// Re-admission (weight 0 -> positive) restarts the variant's runway on that day, live and on
/// replay alike, so a returning variant is judged as a newcomer.
#[test]
fn readmission_restarts_the_runway_and_replays() {
    let d = std::env::temp_dir().join(format!("readmit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");

    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Ticket<NEW>", 8).unwrap();
    let niche = k.net.niches[0].clone();
    for _ in 0..8 {
        let t = k.selected_variant(&niche).unwrap();
        let r = k.try_lock_and_dispatch(t).unwrap();
        k.commit_transition_completion(&r, true, 1.0).unwrap();
    }
    assert_eq!(k.variant_first_day["Triage::fast"], 0);
    k.set_variant_weight("Triage", "fast", 0).unwrap();
    k.advance_clock(40.0 * 86_400.0).unwrap();
    k.set_variant_weight("Triage", "fast", 1).unwrap();
    assert_eq!(k.variant_first_day["Triage::fast"], 40);
    assert_eq!(k.variant_first_day["Triage::slow"], 0, "only the returning variant restarts");
    assert_eq!(k.variant_window_stats("Triage::slow", 0, 1).dispatched, k.variant_stats["Triage::slow"].dispatched);
    assert_eq!(k.variant_window_stats("Triage::slow", 40, 30), VariantStats::default(), "old evidence is outside the window");

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_first_day, k.variant_first_day);
    assert_eq!(replayed.variant_daily, k.variant_daily);
    assert_eq!(replayed.variant_weight_overrides, k.variant_weight_overrides);
}

mod allocation {
    use edl_runtime::selection::{allocate, AllocationInput};

    fn input(name: &str, challenger: bool, margin: i128) -> AllocationInput {
        AllocationInput { name: name.to_string(), challenger, margin }
    }

    fn weight(out: &[(String, u32)], name: &str) -> u32 {
        out.iter().find(|(n, _)| n == name).map(|(_, w)| *w).unwrap()
    }

    #[test]
    fn proven_variants_share_by_return_and_challengers_get_the_exploration_slice() {
        let out = allocate(&[input("a", false, 300), input("b", false, 100), input("new", true, 0)], 100, 10);
        assert_eq!(weight(&out, "new"), 10, "exploration share");
        assert_eq!(weight(&out, "a"), 67, "3/4 of the remaining 90");
        assert_eq!(weight(&out, "b"), 22, "1/4 of the remaining 90");
    }

    #[test]
    fn no_positive_margin_splits_evenly_and_nobody_is_starved() {
        let out = allocate(&[input("a", false, -50), input("b", false, 0)], 100, 10);
        assert_eq!((weight(&out, "a"), weight(&out, "b")), (50, 50));
        let lopsided = allocate(&[input("rich", false, 1_000_000), input("poor", false, 1)], 100, 10);
        assert!(weight(&lopsided, "poor") >= 1, "every routable variant keeps at least weight 1");
    }

    #[test]
    fn only_challengers_take_everything() {
        let out = allocate(&[input("x", true, 0), input("y", true, 0)], 100, 10);
        assert_eq!((weight(&out, "x"), weight(&out, "y")), (50, 50));
    }
}

/// Continuous selection: weights move a bounded step per day; a dominated variant is stopped
/// once its share falls below the stop threshold.
mod continuous {
    use edl_runtime::selection::{step_weights, StepInput, WEIGHT_TOTAL};

    const STOP: u32 = 20; // 2% of the total

    fn input(name: &str, weight: u32, dominated: bool) -> StepInput {
        StepInput { name: name.into(), weight, dominated, challenger: false, margin: 0 }
    }

    /// Steps until a variant stops (or `days` pass); returns the daily weights.
    fn run(weights: [u32; 2], dominated: [bool; 2], days: usize) -> Vec<[u32; 2]> {
        let mut w = weights;
        let mut out = Vec::new();
        for _ in 0..days {
            let next = step_weights(&[input("a", w[0], dominated[0]), input("b", w[1], dominated[1])], 10, 20, STOP, false);
            w = [next[0].1, next[1].1];
            assert_eq!(w[0] + w[1], WEIGHT_TOTAL, "shares always sum to the total");
            out.push(w);
            if w.contains(&0) {
                break;
            }
        }
        out
    }

    #[test]
    fn a_dominated_variant_shrinks_gradually_then_stops_below_the_threshold() {
        let path = run([3, 1], [false, true], 60);
        // 3:1 is 750:250; each day closes 20% of the gap to zero.
        assert_eq!(path[0], [800, 200]);
        let mut prev = 250;
        for w in &path[..path.len() - 1] {
            assert!(w[1] < prev && w[1] >= STOP, "monotone, still running above the threshold: {w:?}");
            assert!(prev - w[1] <= prev.div_ceil(5), "no jump bigger than one step: {prev} -> {}", w[1]);
            prev = w[1];
        }
        assert_eq!(path.last().unwrap(), &[1000, 0], "stopped once below 2%; its share passes on");
        assert!(prev >= STOP && prev - prev / 5 < STOP, "stopped on the first step below the threshold");
        assert!(path.len() > 5, "not a switch: it took {} days", path.len());
    }

    #[test]
    fn without_a_verdict_shares_stand_and_nobody_is_stopped() {
        assert_eq!(run([3, 1], [false, false], 5), vec![[750, 250]; 5]);
        // Without a verdict even a share below the threshold keeps running.
        assert_eq!(run([990, 10], [false, false], 3), vec![[990, 10]; 3]);
    }

    #[test]
    fn a_small_variant_grows_while_a_dominated_incumbent_shrinks_and_stops() {
        let path = run([950, 50], [true, false], 60);
        assert_eq!(path[0], [760, 240]);
        assert!(path.windows(2).all(|p| p[1][1] >= p[0][1]), "promotion is monotone");
        assert_eq!(path.last().unwrap(), &[0, 1000]);
    }

    #[test]
    fn a_niche_never_stops_its_last_variant() {
        let next = step_weights(&[input("a", 5, true), input("b", 5, true)], 10, 20, STOP, false);
        assert!(next.iter().all(|(_, w)| *w > 0), "{next:?}");
    }

    #[test]
    fn with_money_proven_variants_drift_towards_their_return_share() {
        let inputs = |w: [u32; 2]| {
            [
                StepInput { name: "a".into(), weight: w[0], dominated: false, challenger: false, margin: 100 },
                StepInput { name: "b".into(), weight: w[1], dominated: false, challenger: false, margin: 300 },
            ]
        };
        let mut w = [750, 250];
        for _ in 0..60 {
            let next = step_weights(&inputs(w), 10, 20, STOP, true);
            assert!(next[0].1 <= w[0], "a only shrinks towards 250");
            w = [next[0].1, next[1].1];
        }
        assert_eq!(w, [250, 750], "not dominated, so never stopped");
        assert_eq!(step_weights(&inputs([750, 250]), 10, 20, STOP, false)[0].1, 750, "no money: no return-based move");
    }
}
