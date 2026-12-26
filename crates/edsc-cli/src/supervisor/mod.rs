#![forbid(unsafe_code)]

pub mod autonomy;
pub mod design_sync;
pub mod driver_backend;
pub mod egress;
pub mod evolution_trials;
pub mod mutation;
pub mod orchestrator;
pub mod pr_hygiene;
pub mod task_gates;

pub use driver_backend::{
    CurlLlmTransport, LlmCompletionTransport, ProductionDriverBackend, TaskWorkerBackend,
    WorkerExecutionOutcome,
};
pub use design_sync::{DesignSyncConfig, DesignSyncDecision, DesignSyncState};
pub use evolution_trials::{EvolutionTrial, TrialAction, TrialBook, TrialConfig, TrialKind, TrialStatus};
pub use orchestrator::{
    AutonomousRuntimeSupervisor, BenchmarkFactor, EnterpriseBenchmarkReport, SupervisorTickReport,
};
