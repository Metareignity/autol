use crate::classical::*;
use crate::fintech::*;
use crate::network::*;
use crate::traits::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Essential industrial enterprise controllers and flow regulators.
/// Enables seamless JSON serialization, AST representation, and dynamic dispatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AnyController {
    /// Classical closed-loop error feedback (PID)
    Pid(PidController),
    /// Empirical risk-managed capital allocator (Kelly Criterion)
    FractionalKelly(FractionalKellyController),
    /// Rate limiter & concurrency governor (Token Bucket)
    TokenBucket(TokenBucketController),
    /// Congestion avoidance & adaptive scaling (AIMD)
    Aimd(AimdController),
}

impl AnyController {
    pub fn name(&self) -> &'static str {
        <Self as EnterpriseController>::name(self)
    }

    pub fn family(&self) -> ControllerFamily {
        <Self as EnterpriseController>::family(self)
    }

    pub fn evaluate(&mut self, input: &ControllerInput) -> ControllerOutput {
        <Self as EnterpriseController>::evaluate(self, input)
    }

    pub fn reset(&mut self) {
        <Self as EnterpriseController>::reset(self)
    }
}

impl EnterpriseController for AnyController {
    fn name(&self) -> &'static str {
        match self {
            Self::Pid(c) => c.name(),
            Self::FractionalKelly(c) => c.name(),
            Self::TokenBucket(c) => c.name(),
            Self::Aimd(c) => c.name(),
        }
    }

    fn family(&self) -> ControllerFamily {
        match self {
            Self::Pid(c) => c.family(),
            Self::FractionalKelly(c) => c.family(),
            Self::TokenBucket(c) => c.family(),
            Self::Aimd(c) => c.family(),
        }
    }

    fn evaluate(&mut self, input: &ControllerInput) -> ControllerOutput {
        match self {
            Self::Pid(c) => c.evaluate(input),
            Self::FractionalKelly(c) => c.evaluate(input),
            Self::TokenBucket(c) => c.evaluate(input),
            Self::Aimd(c) => c.evaluate(input),
        }
    }

    fn reset(&mut self) {
        match self {
            Self::Pid(c) => c.reset(),
            Self::FractionalKelly(c) => c.reset(),
            Self::TokenBucket(c) => c.reset(),
            Self::Aimd(c) => c.reset(),
        }
    }
}

impl From<&edl_ast::ControlAlgorithm> for AnyController {
    fn from(algo: &edl_ast::ControlAlgorithm) -> Self {
        match algo {
            edl_ast::ControlAlgorithm::Pid { kp, ki, kd } => {
                Self::Pid(PidController::new(*kp, *ki, *kd))
            }
            edl_ast::ControlAlgorithm::FractionalKelly { fraction } => {
                Self::FractionalKelly(FractionalKellyController::new(*fraction, 1.0))
            }
            edl_ast::ControlAlgorithm::Aimd {
                additive_step,
                multiplicative_factor,
                threshold,
            } => Self::Aimd(AimdController::new(
                *additive_step,
                *multiplicative_factor,
                *threshold,
            )),
            edl_ast::ControlAlgorithm::Custom { params, .. } => {
                let kp = params.get("kp").copied().unwrap_or(1.0);
                let ki = params.get("ki").copied().unwrap_or(0.0);
                let kd = params.get("kd").copied().unwrap_or(0.0);
                Self::Pid(PidController::new(kp, ki, kd))
            }
            // All other non-essential/fallback algorithms map to a default proportional PID controller
            _ => Self::Pid(PidController::new(1.0, 0.0, 0.0)),
        }
    }
}

/// Registry for managing named controller instances across an enterprise cybernetic plane.
#[derive(Debug, Default)]
pub struct ControllerRegistry {
    controllers: HashMap<String, AnyController>,
}

impl ControllerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, name: &str, controller: AnyController) {
        self.controllers.insert(name.to_string(), controller);
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut AnyController> {
        self.controllers.get_mut(name)
    }

    pub fn len(&self) -> usize {
        self.controllers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.controllers.is_empty()
    }
}
