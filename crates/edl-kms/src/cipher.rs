use crate::error::KmsError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// ChaCha20-Poly1305 AEAD (RFC 8439) backed by the audited RustCrypto implementation.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvelopeCipher;

impl EnvelopeCipher {
    /// Nonce length in bytes (96 bits, RFC 8439).
    pub const NONCE_LEN: usize = 12;
    /// Poly1305 tag length in bytes (128 bits).
    pub const TAG_LEN: usize = 16;
    /// Key length in bytes (256 bits).
    pub const KEY_LEN: usize = 32;

    /// Encrypt plaintext with additional authenticated data (AAD).
    /// Returns `(ciphertext, tag)`.
    pub fn encrypt(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; 16]), KmsError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        // The only failure mode is a plaintext above the RFC 8439 per-message limit.
        let mut sealed = cipher
            .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad })
            .map_err(|_| KmsError::ProviderError("plaintext exceeds AEAD message limit".to_string()))?;
        let split = sealed.len() - Self::TAG_LEN;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sealed[split..]);
        sealed.truncate(split);
        Ok((sealed, tag))
    }

    /// Verify the tag and decrypt ciphertext with additional authenticated data (AAD).
    pub fn decrypt(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
    ) -> Result<Vec<u8>, KmsError> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let mut sealed = Vec::with_capacity(ciphertext.len() + Self::TAG_LEN);
        sealed.extend_from_slice(ciphertext);
        sealed.extend_from_slice(tag);
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: &sealed, aad })
            .map_err(|_| KmsError::DecryptionFailed)
    }
}

/// HMAC-SHA256 (RFC 2104) via the RustCrypto `hmac` crate.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time equality for 32-byte digests.
pub fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}
