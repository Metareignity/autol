#![forbid(unsafe_code)]

use thiserror::Error;

/// Typed domain error hierarchy for `edsc-cli` public library APIs.
/// `Display` preserves the exact inner `CODE: message` string for wire compatibility.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    #[error("{0}")]
    Mcp(String),
    #[error("{0}")]
    Http(String),
    #[error("{0}")]
    PaymentSim(String),
    #[error("{0}")]
    Auth(String),
    #[error("{0}")]
    Steward(String),
    #[error("{0}")]
    DesignSync(String),
    #[error("{0}")]
    WorkspaceTool(String),
    #[error("{0}")]
    Supervisor(String),
    #[error("{0}")]
    TaskGate(String),
}

impl From<CliError> for String {
    fn from(e: CliError) -> Self {
        e.to_string()
    }
}
