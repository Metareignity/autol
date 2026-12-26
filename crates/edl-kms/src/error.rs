use thiserror::Error;

/// Domain error types for enterprise KMS and envelope encryption in AutoL.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KmsError {
    #[error("Key not found in KMS provider: {0}")]
    KeyNotFound(String),

    #[error("KMS provider operation failed: {0}")]
    ProviderError(String),

    #[error("Decryption failed: cryptographic MAC mismatch or corrupted ciphertext")]
    DecryptionFailed,

    #[error("Invalid key length: expected {expected} bytes, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },

    #[error("Invalid nonce length: expected {expected} bytes, got {got}")]
    InvalidNonceLength { expected: usize, got: usize },

    #[error("Corrupted encrypted envelope or footer: {0}")]
    CorruptedEnvelope(String),

    #[error("Envelope serialization error: {0}")]
    SerializationError(String),
}
