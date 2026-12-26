use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum LinkerError {
    #[error("Port type mismatch: {0}")]
    PortTypeMismatch(String),
    #[error("Unknown holon reference: {0}")]
    UnknownHolon(String),
    #[error("Unknown place reference: {0}")]
    UnknownPlace(String),
    #[error("Link error: {0}")]
    General(String),
}

impl From<String> for LinkerError {
    fn from(s: String) -> Self {
        LinkerError::General(s)
    }
}

impl From<&str> for LinkerError {
    fn from(s: &str) -> Self {
        LinkerError::General(s.to_string())
    }
}

impl From<LinkerError> for String {
    fn from(e: LinkerError) -> Self {
        e.to_string()
    }
}
