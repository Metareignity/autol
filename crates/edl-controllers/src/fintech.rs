use crate::traits::{ControllerFamily, ControllerInput, ControllerOutput, EnterpriseController};
use serde::{Deserialize, Serialize};

/// Fractional Kelly Criterion Controller for Dynamic Capital Bet Sizing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FractionalKellyController {
    /// Fraction of Kelly to bet (e.g. 0.5 for Half-Kelly, 0.25 for Quarter-Kelly)
    pub fraction: f64,
    /// Win/loss payoff odds ratio b = (reward / risk)
    pub payoff_ratio: f64,
}

impl FractionalKellyController {
    pub fn new(fraction: f64, payoff_ratio: f64) -> Self {
        Self {
            fraction: fraction.clamp(0.01, 1.0),
            payoff_ratio: payoff_ratio.max(0.1),
        }
    }
}

impl EnterpriseController for FractionalKellyController {
    fn name(&self) -> &'static str {
        "FractionalKelly"
    }

    fn family(&self) -> ControllerFamily {
        ControllerFamily::Fintech
    }

    fn evaluate(&mut self, input: &ControllerInput) -> ControllerOutput {
        // reading is interpreted as empirical success probability p in [0.0, 1.0]
        let p = input.reading.clamp(0.01, 0.99);
        let _q = 1.0 - p;
        let b = self.payoff_ratio;

        // Kelly fraction f* = (p * (b + 1) - 1) / b
        let full_kelly = (p * (b + 1.0) - 1.0) / b;
        let edge = full_kelly.max(0.0);
        let applied_fraction = self.fraction * edge;

        let base = input.bounds.0.max(1) as f64;
        let range = (input.bounds.1 - input.bounds.0).max(1) as f64;
        let proposed = (base + range * applied_fraction).round() as i128;
        let clamped = proposed.clamp(input.bounds.0, input.bounds.1);

        ControllerOutput {
            raw_delta: (clamped - input.current_reg) as f64,
            proposed_value: proposed,
            clamped_value: clamped,
            explanation: format!(
                "Kelly p={:.3}, b={:.2}, full_kelly={:.3}, applied_f={:.3} => proposed={}, clamped={}",
                p, b, full_kelly, applied_fraction, proposed, clamped
            ),
        }
    }

    fn reset(&mut self) {}
}
