use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error("[{code}] (line {line}): {message}")]
pub struct CompileError {
    pub code: &'static str,
    pub line: usize,
    pub message: String,
}
