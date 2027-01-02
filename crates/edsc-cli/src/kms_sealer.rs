//! Outer-layer adapter binding `edl-kms::EnvelopeEngine` to `edl-storage::EnvelopeSealer`.

use edl_kms::{EncryptedEnvelopeFooter, EnvelopeEngine};
use edl_storage::{EnvelopeSealer, StorageError};
use std::sync::Arc;

/// Adapts an [`EnvelopeEngine`] to the pure Layer 2 [`EnvelopeSealer`] port.
#[derive(Debug, Clone)]
pub struct KmsEnvelopeSealer(Arc<EnvelopeEngine>);

impl KmsEnvelopeSealer {
    /// Wraps an [`EnvelopeEngine`] as an [`EnvelopeSealer`].
    pub fn new(engine: Arc<EnvelopeEngine>) -> Self {
        Self(engine)
    }

    /// Wraps an [`EnvelopeEngine`] into an `Arc<dyn EnvelopeSealer>`.
    pub fn into_arc(engine: Arc<EnvelopeEngine>) -> Arc<dyn EnvelopeSealer> {
        Arc::new(Self(engine))
    }
}

impl EnvelopeSealer for KmsEnvelopeSealer {
    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), StorageError> {
        let (ciphertext, footer) = self
            .0
            .encrypt_payload(plaintext, aad)
            .map_err(|e| StorageError::Encryption(e.to_string()))?;
        Ok((ciphertext, footer.encode()))
    }

    fn unseal(
        &self,
        ciphertext: &[u8],
        footer: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        let decoded = EncryptedEnvelopeFooter::decode(footer)
            .map_err(|e| StorageError::Encryption(e.to_string()))?;
        self.0
            .decrypt_payload(ciphertext, &decoded, aad)
            .map_err(|e| StorageError::Encryption(e.to_string()))
    }
}
