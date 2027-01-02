use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum AssuranceError {
    #[error("Payload is not a valid JSON object")]
    InvalidJsonObject,
    #[error("Quarantine security violation: {0}")]
    QuarantineViolation(String),
    #[error("Missing required field: {0}")]
    MissingRequiredField(String),
    #[error("Cryptographic signature verification failed: {0}")]
    SignatureVerificationFailed(String),
    #[error("Invalid hex encoding: {0}")]
    HexDecodeError(String),
    #[error("Dual control quorum violated: {0}")]
    DualControlQuorumViolated(String),
    #[error("Mutation score deficit: {survived} mutants survived (score {score_bps} bps < threshold {threshold_bps} bps)")]
    MutationScoreDeficit {
        score_bps: u32,
        threshold_bps: u32,
        survived: usize,
    },
    #[error("Test tampering detected: {0}")]
    TestTamperingDetected(String),
    #[error("Code elegance deficit: score {birkhoff_score} < min {min_score} or cyclomatic {cyclomatic} > max {max_cyclomatic}")]
    CodeEleganceDeficit {
        birkhoff_score: u32,
        min_score: u32,
        cyclomatic: u32,
        max_cyclomatic: u32,
    },
    #[error("Decision API invalid response: {0}")]
    DecisionInvalidResponse(String),
    #[error("Assurance verification error: {0}")]
    General(String),
}

impl From<AssuranceError> for String {
    fn from(e: AssuranceError) -> Self {
        e.to_string()
    }
}
