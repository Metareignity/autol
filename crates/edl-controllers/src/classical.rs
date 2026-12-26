use crate::traits::{ControllerFamily, ControllerInput, ControllerOutput, EnterpriseController};
use serde::{Deserialize, Serialize};

/// Classical Proportional-Integral-Derivative (PID) Controller with Anti-Windup Clamping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PidController {
    pub kp: f64,
    pub ki: f64,
    pub kd: f64,
    pub integral_limit: f64,
    pub prev_error: f64,
    pub integral: f64,
}

impl PidController {
    pub fn new(kp: f64, ki: f64, kd: f64) -> Self {
        Self {
            kp,
            ki,
            kd,
            integral_limit: 10_000.0,
            prev_error: 0.0,
            integral: 0.0,
        }
    }

    pub fn with_integral_limit(mut self, limit: f64) -> Self {
        self.integral_limit = limit.abs();
        self
    }
}

impl EnterpriseController for PidController {
    fn name(&self) -> &'static str {
        "PID"
    }

    fn family(&self) -> ControllerFamily {
        ControllerFamily::Classical
    }

    fn evaluate(&mut self, input: &ControllerInput) -> ControllerOutput {
        let setpoint = input.target.unwrap_or(0.0);
        let error = setpoint - input.reading;
        let dt = if input.dt_sec > 0.0 {
            input.dt_sec
        } else {
            1.0
        };

        // Anti-windup clamped integration
        self.integral =
            (self.integral + error * dt).clamp(-self.integral_limit, self.integral_limit);

        // Derivative with finite difference
        let derivative = (error - self.prev_error) / dt;
        self.prev_error = error;

        let raw_adjustment = self.kp * error + self.ki * self.integral + self.kd * derivative;
        let proposed = (input.current_reg as f64 + raw_adjustment).round() as i128;
        let clamped = proposed.clamp(input.bounds.0, input.bounds.1);

        ControllerOutput {
            raw_delta: raw_adjustment,
            proposed_value: proposed,
            clamped_value: clamped,
            explanation: format!(
                "PID error={:.2}, P={:.2}, I={:.2}, D={:.2} => proposed={}, clamped={}",
                error,
                self.kp * error,
                self.ki * self.integral,
                self.kd * derivative,
                proposed,
                clamped
            ),
        }
    }

    fn reset(&mut self) {
        self.prev_error = 0.0;
        self.integral = 0.0;
    }
}
