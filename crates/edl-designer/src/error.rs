use edl_linker::BundleError;
use thiserror::Error;

/// Domain errors emitted by the pure Enterprise Designer (`edl-designer`).
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum DesignError {
    #[error("EDL parse error: {0}")]
    Parse(String),

    #[error("Static verification failed with {0:?}")]
    StaticVerification(Vec<String>),

    #[error("Petri Net linker error: {0}")]
    Linker(String),

    #[error("Formal proof failure: {0}")]
    ProofFailure(String),

    #[error("Perfection gauntlet rejected design (nines: {achieved_nines}): {reason}")]
    PerfectionRejected {
        achieved_nines: String,
        reason: String,
    },

    #[error("Canary digital twin solvency rejected (observed {survival_rate_pct}%, required >= {threshold_pct}%)")]
    CanaryRejected {
        survival_rate_pct: String,
        threshold_pct: String,
    },

    #[error("Workflow evolution error: {0}")]
    Evolution(String),

    #[error("Bundle sealing error: {0}")]
    Bundle(#[from] BundleError),

    #[error("Invalid designer input: {0}")]
    InvalidInput(String),
}

impl From<DesignError> for String {
    fn from(e: DesignError) -> Self {
        e.to_string()
    }
}
