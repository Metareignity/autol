//! Keep-or-revert judgement rules for self-made changes.

use edl_runtime::{judge_trial, TrialMetrics, TrialPolicy, TrialVerdict};

fn m(settled: u64, success: f64) -> TrialMetrics {
    TrialMetrics { settled, success_rate: Some(success), coverage: None, abort_rate: Some(0.01), interventions: 0 }
}

#[test]
fn better_success_rate_is_kept() {
    let v = judge_trial(&m(20, 0.80), &m(20, 0.90), &TrialPolicy::default());
    assert!(matches!(v, TrialVerdict::Improved(_)), "{v:?}");
}

#[test]
fn better_revenue_coverage_is_kept() {
    let before = TrialMetrics { coverage: Some(0.40), ..m(20, 0.9) };
    let after = TrialMetrics { coverage: Some(0.55), ..m(20, 0.9) };
    assert!(matches!(judge_trial(&before, &after, &TrialPolicy::default()), TrialVerdict::Improved(_)));
}

#[test]
fn worse_success_rate_is_reverted() {
    let v = judge_trial(&m(20, 0.90), &m(20, 0.70), &TrialPolicy::default());
    assert!(matches!(v, TrialVerdict::Regressed(_)), "{v:?}");
}

#[test]
fn no_measurable_gain_is_neutral() {
    let v = judge_trial(&m(20, 0.90), &m(20, 0.905), &TrialPolicy::default());
    assert!(matches!(v, TrialVerdict::Neutral(_)), "{v:?}");
}

#[test]
fn safety_guardrails_trigger_even_on_thin_data() {
    let more_humans = TrialMetrics { interventions: 1, ..m(2, 1.0) };
    assert!(matches!(judge_trial(&m(2, 1.0), &more_humans, &TrialPolicy::default()), TrialVerdict::Regressed(_)));
    let more_aborts = TrialMetrics { abort_rate: Some(0.20), ..m(2, 1.0) };
    assert!(matches!(judge_trial(&m(2, 1.0), &more_aborts, &TrialPolicy::default()), TrialVerdict::Regressed(_)));
}

#[test]
fn thin_data_is_inconclusive() {
    let v = judge_trial(&m(3, 0.5), &m(4, 1.0), &TrialPolicy::default());
    assert!(matches!(v, TrialVerdict::Inconclusive(_)), "{v:?}");
}
