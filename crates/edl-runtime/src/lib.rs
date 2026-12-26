#![forbid(unsafe_code)]

pub mod bayesian;
pub mod dispatcher;
pub mod error;
pub mod evolution_trial;
pub mod kernel;
pub mod migrate;
pub mod selection;
pub mod sim;
pub mod task_queue;
pub mod tenant;
pub mod sustainability;
pub mod vitals;
pub mod wal;
pub mod workspace;

pub use bayesian::{AgentCompetencyTensor, CategoryScoreSummary, LiveActorPosterior};
pub use dispatcher::{
    AutonomousTaskDispatcher, CandidateWorker, DeadLetterEntry, DispatcherError, ReconcileOutcome,
    TaskLease,
};
pub use error::{PrimitiveError, RuntimeError};
pub use evolution_trial::{
    judge as judge_trial, TrialMetrics, TrialOutcome, TrialPolicy, TrialVerdict,
};
pub use task_queue::{StandardizedTask, TaskPriorityQueue};

pub use kernel::{
    ai_capacity_ledger, ai_tokens_ledger, is_capacity_ledger, DispatchReceipt, LiveCloudKernel,
    PendingTask, TaskClaim, CostEvent, CostOutcome, CostRef, TaskSubmission, VariantMoney,
    VariantStats, AI_CAPACITY_PREFIX,
};
pub use migrate::MerkleCheckpoint;
pub use tenant::{TenantId, TenantManager, TenantQuota, TokenBucket};
pub use sustainability::{
    assess as assess_sustainability, ClosureScore, ResourceStatus, SustainabilityAssessment,
    SustainabilityFactor,
    SustainabilityInputs,
};
pub use vitals::{CapitalSource, DayVitals, VitalsLedger, VitalsWindow};
pub use wal::{quarantine_path, salvage_wal, scan_wal, CostEvidence, EvidenceGrade, WalCorruption, WalJournal, WalRecord, WalScan};
pub use workspace::{GitWorktreeMeta, WorkspaceMeta, WorkspaceSandboxManager};
