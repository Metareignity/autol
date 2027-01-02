use crate::error::StorageError;
use std::fmt::Debug;

/// Dependency-inversion port for sealing and unsealing storage records and SSTables.
///
/// Layer 2 (`edl-storage`) depends only on this trait; concrete KMS adapters live at
/// outer layers (`edsc-cli`).
pub trait EnvelopeSealer: Send + Sync + Debug {
    /// Encrypts `plaintext` with `aad`, returning `(ciphertext, encoded_footer_bytes)`.
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), StorageError>;

    /// Authenticates and decrypts `ciphertext` using `footer` and `aad`.
    fn unseal(
        &self,
        ciphertext: &[u8],
        footer: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, StorageError>;
}
