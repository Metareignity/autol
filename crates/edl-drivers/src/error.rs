use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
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
    #[error("Account pool exhaustion: no account available for provider {0}")]
    AccountPoolExhausted(String),
    #[error("Account not found: {0}")]
    AccountNotFound(String),
    #[error("CLI process execution failed: {0}")]
    CliExecutionFailed(String),
    #[error("CLI process timed out after {0} ms")]
    CliTimeout(u64),
    #[error("Raw LLM client error: {0}")]
    RawLlmError(String),
    #[error("Decision API transport error: {0}")]
    DecisionTransportError(String),
    #[error("Decision API invalid response: {0}")]
    DecisionInvalidResponse(String),
    #[error("Decision API timed out after {0} ms")]
    DecisionTimeout(u64),
    #[error("HTTP client execution error: {0}")]
    HttpExecutionFailed(String),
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
    #[error("Driver execution error: {0}")]
    General(String),
}

impl From<String> for DriverError {
    fn from(s: String) -> Self {
        DriverError::General(s)
    }
}

impl From<&str> for DriverError {
    fn from(s: &str) -> Self {
        DriverError::General(s.to_string())
    }
}

impl From<DriverError> for String {
    fn from(e: DriverError) -> Self {
        e.to_string()
    }
}
