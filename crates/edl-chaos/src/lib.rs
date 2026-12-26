#![forbid(unsafe_code)]

//! Simulated distributed fault-injection and linearizability checker prototype for AutoL.

pub mod fault;
pub mod linearizability;
pub mod orchestrator;

pub use fault::{ChaosSchedule, FaultType, TimedFault};
pub use linearizability::{LinearizabilityChecker, OpEvent, OpKind};
pub use orchestrator::{ChaosOrchestrator, ChaosReport};
