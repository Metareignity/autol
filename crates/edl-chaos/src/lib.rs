#![forbid(unsafe_code)]

//! Simulated distributed fault-injection and linearizability checker prototype for AutoL.

pub mod fault;
pub mod linearizability;
pub mod orchestrator;

pub use fault::{ChaosSchedule, FaultType, TimedFault};
pub use linearizability::{LinearizabilityChecker, OpEvent, OpKind};
pub use orchestrator::{ChaosOrchestrator, ChaosReport};

/// Domain errors emitted by the chaos simulator and linearizability checker.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChaosError {
    #[error("{0}")]
    LinearizabilityViolation(String),
    #[error("{0}")]
    Simulation(String),
}

impl From<ChaosError> for String {
    fn from(e: ChaosError) -> Self {
        e.to_string()
    }
}
