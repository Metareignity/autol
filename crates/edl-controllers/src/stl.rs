use serde::{Deserialize, Serialize};

/// Discrete safety zone derived from continuous Signal Temporal Logic (STL) robustness degree ρ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StlSafetyZone {
    /// ρ >= warning_threshold: Ample buffer distance to invariant boundary
    Safe,
    /// 0.0 < ρ < warning_threshold: Buffer eroded; preemptive throttling advised
    Warning,
    /// ρ <= 0.0: Boundary breached or immediate cliff failure
    CriticalViolation,
}

/// Evaluation report capturing quantitative distance to failure and throttle recommendation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StlEvaluationReport {
    pub metric_name: String,
    pub rho: f64,
    pub warning_threshold: f64,
    pub zone: StlSafetyZone,
    pub recommended_throttle_factor: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StlRobustnessMetric;

impl StlRobustnessMetric {
    /// Computes continuous financial solvency robustness degree (runway in days above floor).
    /// ρ = (balance - floor) / burn_rate_daily
    pub fn solvency_margin_days(balance: i128, floor: i128, burn_rate_daily: f64) -> f64 {
        let surplus = (balance - floor) as f64;
        if burn_rate_daily <= 0.0 {
            if surplus >= 0.0 {
                1000.0 // Infinite/ample runway when burn rate is zero
            } else {
                surplus // Immediate floor deficit
            }
        } else {
            surplus / burn_rate_daily
        }
    }

    /// Computes continuous operational deadline robustness degree (time slack in seconds).
    /// ρ = deadline_sec - now_sec - latency_p99_sec
    pub fn sla_slack_seconds(deadline_sec: f64, now_sec: f64, latency_p99_sec: f64) -> f64 {
        deadline_sec - now_sec - latency_p99_sec
    }

    /// Classifies continuous robustness degree into a discrete safety zone and recommended flow throttle factor [0.0, 1.0].
    pub fn evaluate_metric(
        name: &str,
        rho: f64,
        warning_threshold: f64,
    ) -> StlEvaluationReport {
        let (zone, throttle) = if rho <= 0.0 {
            (StlSafetyZone::CriticalViolation, 0.0)
        } else if rho < warning_threshold {
            let ratio = (rho / warning_threshold.max(0.001)).clamp(0.1, 0.9);
            (StlSafetyZone::Warning, ratio)
        } else {
            (StlSafetyZone::Safe, 1.0)
        };

        StlEvaluationReport {
            metric_name: name.to_string(),
            rho,
            warning_threshold,
            zone,
            recommended_throttle_factor: throttle,
        }
    }
}
