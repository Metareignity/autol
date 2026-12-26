use crate::traits::{ControllerFamily, ControllerInput, ControllerOutput, EnterpriseController};
use serde::{Deserialize, Serialize};

/// Additive Increase / Multiplicative Decrease (AIMD) Flow Controller.
/// Modeled after TCP congestion control (RFC 5681) for AI agent concurrency and API rate-limit management.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AimdController {
    /// Additive step during congestion avoidance (e.g. +1 concurrency per tick)
    pub additive_step: i64,
    /// Multiplicative factor upon congestion/error detection (e.g. 0.5 for 50% backoff)
    pub multiplicative_factor: f64,
    /// Error / latency threshold beyond which congestion is triggered
    pub threshold: f64,
}

impl AimdController {
    pub fn new(additive_step: i64, multiplicative_factor: f64, threshold: f64) -> Self {
        Self {
            additive_step: additive_step.max(1),
            multiplicative_factor: multiplicative_factor.clamp(0.1, 0.95),
            threshold: threshold.max(0.0),
        }
    }
}

impl EnterpriseController for AimdController {
    fn name(&self) -> &'static str {
        "AIMD"
    }

    fn family(&self) -> ControllerFamily {
        ControllerFamily::Network
    }

    fn evaluate(&mut self, input: &ControllerInput) -> ControllerOutput {
        let is_congested = input.reading > self.threshold;

        let (proposed, action) = if is_congested {
            let reduced = (input.current_reg as f64 * self.multiplicative_factor).floor() as i128;
            (reduced.max(1), "Multiplicative Decrease (Backoff)")
        } else {
            (
                input.current_reg + self.additive_step as i128,
                "Additive Increase (Probe)",
            )
        };

        let clamped = proposed.clamp(input.bounds.0, input.bounds.1);

        ControllerOutput {
            raw_delta: (clamped - input.current_reg) as f64,
            proposed_value: proposed,
            clamped_value: clamped,
            explanation: format!(
                "AIMD reading={:.2} (threshold={:.2}) => {} proposed={}, clamped={}",
                input.reading, self.threshold, action, proposed, clamped
            ),
        }
    }

    fn reset(&mut self) {}
}

/// Token Bucket Burst & Rate Limiting Controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenBucketController {
    pub capacity: f64,
    pub refill_rate_per_sec: f64,
    pub current_tokens: f64,
}

impl TokenBucketController {
    pub fn new(capacity: f64, refill_rate_per_sec: f64) -> Self {
        Self {
            capacity: capacity.max(1.0),
            refill_rate_per_sec: refill_rate_per_sec.max(0.1),
            current_tokens: capacity,
        }
    }
}

impl EnterpriseController for TokenBucketController {
    fn name(&self) -> &'static str {
        "TokenBucket"
    }

    fn family(&self) -> ControllerFamily {
        ControllerFamily::Network
    }

    fn evaluate(&mut self, input: &ControllerInput) -> ControllerOutput {
        let dt = if input.dt_sec > 0.0 {
            input.dt_sec
        } else {
            1.0
        };
        // Refill tokens
        self.current_tokens =
            (self.current_tokens + self.refill_rate_per_sec * dt).min(self.capacity);

        // input.reading represents incoming task demand rate
        let demand = input.reading.max(0.0);
        let granted = demand.min(self.current_tokens);
        self.current_tokens = (self.current_tokens - granted).max(0.0);

        let proposed = granted.round() as i128;
        let clamped = proposed.clamp(input.bounds.0, input.bounds.1);

        ControllerOutput {
            raw_delta: (clamped - input.current_reg) as f64,
            proposed_value: proposed,
            clamped_value: clamped,
            explanation: format!(
                "TokenBucket tokens={:.1}/{:.1}, demand={:.1} => granted={}, clamped={}",
                self.current_tokens,
                self.capacity,
                demand,
                granted.round() as i128,
                clamped
            ),
        }
    }

    fn reset(&mut self) {
        self.current_tokens = self.capacity;
    }
}
