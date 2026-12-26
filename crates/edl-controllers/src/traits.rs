use serde::{Deserialize, Serialize};

/// High-level taxonomy of cybernetic controller and optimizer families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ControllerFamily {
    /// Classical industrial feedback control (PID, Bang-Bang, Lead-Lag)
    Classical,
    /// Quantitative finance, bet sizing & capital preservation (Kelly, CPPI, Volatility Target)
    Fintech,
    /// Concurrency regulation & network flow control (AIMD, Token Bucket, CoDel)
    Network,
    /// State-space & optimal control (LQR, Sliding Mode, Deadbeat)
    Optimal,
    /// Recursive state estimation & adaptive filtering (Kalman, Exponential Smoothing)
    Adaptive,
    /// Exploration-exploitation & active online learning (Thompson Sampling, UCB1, Epsilon-Greedy)
    Bandits,
    /// Metaheuristics & non-convex parameter tuners (Simulated Annealing, Momentum)
    Metaheuristic,
}

/// Standardized telemetry input packet supplied to a controller during evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerInput {
    /// Current measured value from the assigned @probe (e.g. balance, latency, error rate)
    pub reading: f64,
    /// Target setpoint if declared in the @probe specification
    pub target: Option<f64>,
    /// Current integer value of the destination %register
    pub current_reg: i128,
    /// Elapsed simulated or wall-clock time since last controller evaluation (seconds)
    pub dt_sec: f64,
    /// Statically verified boundaries [min, max] of the destination %register
    pub bounds: (i128, i128),
}

/// Standardized output decision emitted by a controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerOutput {
    /// Floating-point raw adjustment delta computed by the algorithm
    pub raw_delta: f64,
    /// Recommended new value before clamping
    pub proposed_value: i128,
    /// Final safe value guaranteed clamped within the %register's [min, max] envelope
    pub clamped_value: i128,
    /// Human-readable explanation and telemetry diagnostics for WAL audit logging
    pub explanation: String,
}

/// Policy for arbitrating multiple controllers writing to the same destination register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ArbitrationPolicy {
    /// Conservative / Safety-First: Chooses the minimum proposed register value
    #[default]
    Min,
    /// Aggressive / Expansion: Chooses the maximum proposed register value
    Max,
    /// Compromise: Computes the arithmetic mean of all proposed values
    Mean,
    /// Ordered: First declared controller takes precedence
    Priority,
}

/// Unified cybernetic interface implemented by all enterprise controllers and optimizers.
pub trait EnterpriseController: Send + Sync {
    /// Canonical algorithm name (e.g. "PID", "AIMD-Congestion", "ThompsonSampling")
    fn name(&self) -> &'static str;

    /// The cybernetic family this controller belongs to
    fn family(&self) -> ControllerFamily;

    /// Evaluates current probe telemetry and produces an explainable, bounded register adjustment
    fn evaluate(&mut self, input: &ControllerInput) -> ControllerOutput;

    /// Resets internal state (integrals, counters, sliding windows)
    fn reset(&mut self);
}
