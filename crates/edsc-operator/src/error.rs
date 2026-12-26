use thiserror::Error;

/// Domain error types for Kubernetes operator reconciliation in AutoL.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum OperatorError {
    #[error("Raft quorum violation: cannot safely transition cluster of {total_replicas} nodes without losing quorum ({required_quorum} needed)")]
    QuorumViolation {
        total_replicas: u32,
        required_quorum: u32,
    },

    #[error("Invalid resource specification: {0}")]
    InvalidSpec(String),

    #[error("Compilation or syntax verification failed: {0}")]
    VerificationFailed(String),

    #[error("Reconciliation conflict: {0}")]
    Conflict(String),
}
