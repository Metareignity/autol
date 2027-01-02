use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
    #[error(transparent)]
    Assurance(#[from] edl_assurance::AssuranceError),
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
