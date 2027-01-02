use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("Actor not registered or unknown: {0}")]
    ActorUnknown(String),
    #[error("No tasks currently available for claim")]
    NoTasksAvailable,
    #[error("Task verification failed: {0}")]
    TaskVerificationFailed(String),
    #[error("Place not found in topology: {0}")]
    PlaceNotFound(String),
    #[error("Ledger not found in topology: {0}")]
    LedgerNotFound(String),
    #[error("Register not found in topology: {0}")]
    RegisterNotFound(String),
    #[error("Constitutional invariant violation: {0}")]
    ConstitutionalViolation(String),
    #[error("Enterprise bundle verification failed: {0}")]
    BundleVerification(String),
    #[error("Topology CAS precondition failed (expected base {expected}, active {actual})")]
    TopologyCasMismatch { expected: String, actual: String },
    #[error("Hot swap rejected: {0}")]
    HotSwapRejected(String),
    #[error("Constitutional change needs a steward quorum: sign '{action}'")]
    QuorumRequired { action: String },
    #[error("Checkpoint error: {0}")]
    CheckpointError(String),
    #[error("WAL replay error: {0}")]
    WalReplayError(String),
    #[error("Workspace I/O error: {0}")]
    WorkspaceIo(String),
    #[error("Workspace path traversal violation: {0}")]
    WorkspaceTraversalViolation(String),
    #[error("Workspace scope boundary violation: {0}")]
    WorkspaceScopeViolation(String),
    #[error("Test tampering violation: path '{path}' was modified (expected hash {original_hash}, got {tampered_hash})")]
    TestTamperingViolation {
        path: String,
        original_hash: String,
        tampered_hash: String,
    },
    #[error("Git worktree operation failed: {0}")]
    GitWorktreeError(String),
    #[error("{0}")]
    Primitive(#[from] PrimitiveError),
    #[error("Runtime error: {0}")]
    General(String),
    #[error("{0}")]
    Domain(String),
}

/// Errors of the kernel's governance and evidence primitives: steward quorum and recall,
/// independent reviews, cost evidence and niche weights. `Display` is `CODE: message`, the form
/// API responses carry.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PrimitiveError {
    #[error("NO_STEWARDS: the design declares no @stewards")]
    NoStewards,
    #[error("NOT_A_STEWARD: '{0}' holds no steward seat")]
    NotASteward(String),
    #[error("STEWARD_REVOKED: '{0}' has been revoked")]
    StewardRevoked(String),
    #[error("STEWARD_KEY_MISSING: seat '{0}' has no registered key")]
    StewardKeyMissing(String),
    #[error("QUORUM_SIGNATURE_INVALID: seat '{0}'")]
    QuorumSignatureInvalid(String),
    #[error("QUORUM_REQUIRED: recall of '{actor}' needs a steward quorum on '{action}'")]
    RecallNeedsQuorum { actor: String, action: String },
    #[error("UNKNOWN_NICHE: '{0}'")]
    UnknownNiche(String),
    #[error("UNKNOWN_VARIANT: '{variant}' in niche '{niche}'")]
    UnknownVariant { niche: String, variant: String },
    #[error("NICHE_EMPTY: niche '{0}' must keep at least one routable variant")]
    NicheEmpty(String),
    #[error("NO_PENDING_REVIEW: task {0}")]
    NoPendingReview(u64),
    #[error("REVIEW_NOT_INDEPENDENT: an actor cannot review its own work")]
    SelfReview,
    #[error("REVIEW_NOT_INDEPENDENT: '{reviewer}' shares driver '{driver}' with the maker")]
    SharedDriver { reviewer: String, driver: String },
    #[error("UNKNOWN_REVIEWER: '{0}' holds no seat")]
    UnknownReviewer(String),
    #[error("MISSING_COST_REFERENCE: evidence needs an external reference")]
    MissingCostReference,
    #[error("INVALID_BILL_AMOUNT: {0}")]
    InvalidBillAmount(i128),
    #[error("LEDGER_NOT_FOUND: {0}")]
    LedgerNotFound(String),
    #[error("CONSTITUTIONAL_FLOOR_VIOLATION: bill {amount} from {supplier} would take {ledger} below its floor")]
    BillBreachesFloor { amount: i128, supplier: String, ledger: String },
    /// Refused further down, by a journaled kernel path (ledger charge, task settlement).
    #[error("{0}")]
    Kernel(String),
}

impl From<PrimitiveError> for String {
    fn from(e: PrimitiveError) -> Self {
        e.to_string()
    }
}

impl From<String> for RuntimeError {
    fn from(s: String) -> Self {
        RuntimeError::General(s)
    }
}

impl From<&str> for RuntimeError {
    fn from(s: &str) -> Self {
        RuntimeError::General(s.to_string())
    }
}

impl From<std::io::Error> for RuntimeError {
    fn from(e: std::io::Error) -> Self {
        RuntimeError::WorkspaceIo(e.to_string())
    }
}

impl From<RuntimeError> for String {
    fn from(e: RuntimeError) -> Self {
        e.to_string()
    }
}

impl From<edl_linker::BundleError> for RuntimeError {
    fn from(e: edl_linker::BundleError) -> Self {
        match e {
            edl_linker::BundleError::BaseTopologyMismatch { expected, actual } => {
                RuntimeError::TopologyCasMismatch { expected, actual }
            }
            other => RuntimeError::BundleVerification(other.to_string()),
        }
    }
}
