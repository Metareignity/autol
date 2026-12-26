use thiserror::Error;

/// Domain error types for regulatory compliance and immutable WORM audit trails in AutoL.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ComplianceError {
    #[error("WORM journal tamper detected at sequence {sequence}: expected previous hash {expected_prev}, found {found_prev}")]
    TamperedHashChain {
        sequence: u64,
        expected_prev: String,
        found_prev: String,
    },

    #[error("WORM record hash mismatch at sequence {sequence}: stored hash does not match computed digest")]
    CorruptedRecordDigest { sequence: u64 },

    #[error("Cryptographic signature verification failed on WORM record {sequence}")]
    InvalidStewardSignature { sequence: u64 },

    #[error("JSON serialization error: {0}")]
    Serialization(String),

    #[error("Compliance pack verification failed: {0}")]
    PackVerificationFailed(String),

    #[error("I/O error: {0}")]
    Io(String),
}
