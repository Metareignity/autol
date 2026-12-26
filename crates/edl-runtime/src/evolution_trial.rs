//! Keep-or-revert judgement for self-made changes ("evolution trials").
//!
//! Each applied topology change is compared on the vitals ledger: the days before the change
//! against the same number of days after it. A change is kept only if it measurably improved
//! outcomes; any regression on safety or performance means it is reverted.

use crate::vitals::{DayVitals, VitalsLedger};
use serde::{Deserialize, Serialize};

/// Outcome metrics for a span of days.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct TrialMetrics {
    pub settled: u64,
    pub success_rate: Option<f64>,
    /// (live + simulated revenue) / burn. Simulated revenue is included here because trials
    /// judge operational economics, not the self-sustainability verdict.
    pub coverage: Option<f64>,
    pub abort_rate: Option<f64>,
    pub interventions: u64,
}

impl TrialMetrics {
    /// Metrics over days `first_day..=last_day` (day = timestamp / 86_400).
    pub fn over_days(vitals: &VitalsLedger, first_day: u64, last_day: u64) -> Self {
        let t: DayVitals = vitals.range_totals(first_day, last_day);
        let settled = t.tasks_settled();
        let burn = t.total_burn();
        Self {
            settled,
            success_rate: (settled > 0).then_some(t.tasks_passed as f64 / settled as f64),
            coverage: (burn > 0).then(|| (t.revenue + t.simulated_revenue) as f64 / burn as f64),
            abort_rate: (t.dispatches > 0).then_some(t.dispatch_aborts as f64 / t.dispatches as f64),
            interventions: t.interventions,
        }
    }
}

/// Thresholds for judging a trial.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TrialPolicy {
    /// Settled tasks required in each period before performance can be judged.
    pub min_settled: u64,
    /// Success-rate gain that counts as an improvement (0.02 = +2 points).
    pub success_gain: f64,
    /// Coverage gain that counts as an improvement.
    pub coverage_gain: f64,
    /// Success-rate drop tolerated before calling it a regression.
    pub success_tolerance: f64,
    /// Abort-rate increase tolerated before calling it a regression.
    pub abort_tolerance: f64,
}

impl Default for TrialPolicy {
    fn default() -> Self {
        Self {
            min_settled: 10,
            success_gain: 0.02,
            coverage_gain: 0.05,
            success_tolerance: 0.02,
            abort_tolerance: 0.05,
        }
    }
}

/// A concluded trial, as the benchmark sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialOutcome {
    pub concluded_at_sec: u64,
    /// Kept because it measurably improved outcomes.
    pub proven: bool,
    /// Rolled back because it regressed or showed no gain.
    pub reverted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrialVerdict {
    /// Measurably better: keep.
    Improved(String),
    /// Worse on safety or performance: revert.
    Regressed(String),
    /// Enough data, no measurable gain: revert under keep-only-if-better.
    Neutral(String),
    /// Not enough data to judge yet.
    Inconclusive(String),
}

/// Compares `after` against `before`. Safety guardrails are checked before sample size, so a
/// change that adds human interventions or aborts is reverted even on thin data.
pub fn judge(before: &TrialMetrics, after: &TrialMetrics, policy: &TrialPolicy) -> TrialVerdict {
    if after.interventions > before.interventions {
        return TrialVerdict::Regressed(format!(
            "human interventions rose {} -> {}",
            before.interventions, after.interventions
        ));
    }
    if let (Some(b), Some(a)) = (before.abort_rate, after.abort_rate) {
        if a > b + policy.abort_tolerance {
            return TrialVerdict::Regressed(format!("dispatch abort rate rose {:.3} -> {:.3}", b, a));
        }
    }
    if before.settled < policy.min_settled || after.settled < policy.min_settled {
        return TrialVerdict::Inconclusive(format!(
            "need {} settled tasks per period, have {} before / {} after",
            policy.min_settled, before.settled, after.settled
        ));
    }
    let rate_delta = match (before.success_rate, after.success_rate) {
        (Some(b), Some(a)) => a - b,
        _ => 0.0,
    };
    let cov_delta = match (before.coverage, after.coverage) {
        (Some(b), Some(a)) => Some(a - b),
        _ => None,
    };
    if rate_delta < -policy.success_tolerance {
        return TrialVerdict::Regressed(format!("success rate fell by {:.3}", -rate_delta));
    }
    if cov_delta.is_some_and(|d| d < -policy.coverage_gain) {
        return TrialVerdict::Regressed(format!("revenue coverage fell by {:.3}", -cov_delta.unwrap_or(0.0)));
    }
    if rate_delta >= policy.success_gain || cov_delta.is_some_and(|d| d >= policy.coverage_gain) {
        return TrialVerdict::Improved(format!(
            "success rate {:+.3}, coverage {}",
            rate_delta,
            cov_delta.map_or("n/a".to_string(), |d| format!("{:+.3}", d))
        ));
    }
    TrialVerdict::Neutral(format!(
        "no measurable gain (success rate {:+.3}, coverage {})",
        rate_delta,
        cov_delta.map_or("n/a".to_string(), |d| format!("{:+.3}", d))
    ))
}
