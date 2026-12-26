use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("Pest syntax error: {0}")]
    Syntax(String),
    #[error("Missing @enterprise declaration")]
    MissingEnterpriseDeclaration,
    #[error("Syntax error at line {line}: {message}")]
    Detailed { line: usize, message: String },
    #[error("EDL source ({len} bytes) exceeds maximum allowed size ({max} bytes)")]
    SourceTooLarge { len: usize, max: usize },
    #[error("Holon nesting depth ({depth}) exceeds maximum allowed depth ({max})")]
    NestingTooDeep { depth: usize, max: usize },
    #[error("{0}")]
    General(String),
}

impl From<String> for ParseError {
    fn from(s: String) -> Self {
        ParseError::General(s)
    }
}

impl From<&str> for ParseError {
    fn from(s: &str) -> Self {
        ParseError::General(s.to_string())
    }
}

impl From<ParseError> for String {
    fn from(e: ParseError) -> Self {
        e.to_string()
    }
}
