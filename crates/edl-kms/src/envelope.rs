use crate::cipher::EnvelopeCipher;
use crate::error::KmsError;
use crate::provider::KmsProvider;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Magic bytes identifying an AutoL KMS encrypted envelope footer.
pub const ENVELOPE_MAGIC: &[u8; 4] = b"EDLK";
/// Current envelope format version.
/// v2: ChaCha20-Poly1305 with a 16-byte tag (v1 used a custom 32-byte HMAC tag).
pub const ENVELOPE_VERSION: u8 = 2;
/// Length of the AEAD tag stored in the footer.
const TAG_LEN: usize = EnvelopeCipher::TAG_LEN;

/// Cryptographic envelope metadata appended to encrypted SSTables and WAL logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelopeFooter {
    /// Identifier of the KEK in KMS
    pub key_id: String,
    /// KEK-wrapped Data Encryption Key (DEK)
    pub wrapped_dek: Vec<u8>,
    /// Unique 96-bit nonce used for block cipher
    pub nonce: [u8; 12],
    /// 128-bit Poly1305 authentication tag over ciphertext and AAD
    pub tag: [u8; TAG_LEN],
}

impl EncryptedEnvelopeFooter {
    /// Encode the footer into a compact binary byte vector.
    pub fn encode(&self) -> Vec<u8> {
        let key_id_bytes = self.key_id.as_bytes();
        let total_size = 4 // magic
            + 1 // version
            + 2 + key_id_bytes.len() // key_id
            + 2 + self.wrapped_dek.len() // wrapped_dek
            + 12 // nonce
            + TAG_LEN; // tag

        let mut buf = Vec::with_capacity(total_size);
        buf.extend_from_slice(ENVELOPE_MAGIC);
        buf.push(ENVELOPE_VERSION);

        buf.extend_from_slice(&(key_id_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(key_id_bytes);

        buf.extend_from_slice(&(self.wrapped_dek.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.wrapped_dek);

        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&self.tag);

        buf
    }

    /// Decode the footer from trailing bytes of a file or buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, KmsError> {
        if bytes.len() < 4 + 1 + 2 + 2 + 12 + TAG_LEN {
            return Err(KmsError::CorruptedEnvelope(
                "Buffer too short to contain envelope footer".to_string(),
            ));
        }

        if &bytes[..4] != ENVELOPE_MAGIC {
            return Err(KmsError::CorruptedEnvelope(
                "Invalid envelope magic bytes".to_string(),
            ));
        }

        let version = bytes[4];
        if version != ENVELOPE_VERSION {
            return Err(KmsError::CorruptedEnvelope(format!(
                "Unsupported envelope version: {}",
                version
            )));
        }

        let mut offset = 5;

        // Read key_id
        let key_id_len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
        offset += 2;
        if offset + key_id_len > bytes.len() {
            return Err(KmsError::CorruptedEnvelope("Truncated key_id".to_string()));
        }
        let key_id = String::from_utf8(bytes[offset..offset + key_id_len].to_vec())
            .map_err(|e| KmsError::CorruptedEnvelope(format!("Invalid UTF-8 in key_id: {}", e)))?;
        offset += key_id_len;

        // Read wrapped_dek
        if offset + 2 > bytes.len() {
            return Err(KmsError::CorruptedEnvelope(
                "Truncated wrapped_dek length".to_string(),
            ));
        }
        let wrapped_dek_len =
            u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
        offset += 2;
        if offset + wrapped_dek_len > bytes.len() {
            return Err(KmsError::CorruptedEnvelope(
                "Truncated wrapped_dek".to_string(),
            ));
        }
        let wrapped_dek = bytes[offset..offset + wrapped_dek_len].to_vec();
        offset += wrapped_dek_len;

        // Read nonce (12 bytes)
        if offset + 12 > bytes.len() {
            return Err(KmsError::CorruptedEnvelope("Truncated nonce".to_string()));
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[offset..offset + 12]);
        offset += 12;

        if offset + TAG_LEN > bytes.len() {
            return Err(KmsError::CorruptedEnvelope("Truncated tag".to_string()));
        }
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&bytes[offset..offset + TAG_LEN]);

        Ok(Self {
            key_id,
            wrapped_dek,
            nonce,
            tag,
        })
    }
}

/// Orchestrates envelope encryption and decryption using a configured KMS provider.
#[derive(Debug, Clone)]
pub struct EnvelopeEngine {
    provider: Arc<dyn KmsProvider>,
    default_key_id: String,
}

impl EnvelopeEngine {
    /// Create a new envelope engine bound to a KMS provider and a default Key ID.
    pub fn new(provider: Arc<dyn KmsProvider>, default_key_id: impl Into<String>) -> Self {
        Self {
            provider,
            default_key_id: default_key_id.into(),
        }
    }

    /// Access the underlying KMS provider.
    pub fn provider(&self) -> &Arc<dyn KmsProvider> {
        &self.provider
    }

    /// Access default KEK key ID.
    pub fn default_key_id(&self) -> &str {
        &self.default_key_id
    }

    /// Encrypt a payload using a fresh Data Encryption Key (DEK).
    /// Returns `(ciphertext, footer)`.
    pub fn encrypt_payload(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, EncryptedEnvelopeFooter), KmsError> {
        let data_key = self.provider.generate_data_key(&self.default_key_id)?;

        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);

        let (ciphertext, tag) =
            EnvelopeCipher::encrypt(&data_key.plaintext, &nonce, aad, plaintext)?;

        let footer = EncryptedEnvelopeFooter {
            key_id: self.default_key_id.clone(),
            wrapped_dek: data_key.wrapped.clone(),
            nonce,
            tag,
        };

        Ok((ciphertext, footer))
    }

    /// Decrypt an encrypted payload using the attached envelope footer.
    /// Zeroes unwrapped DEK buffers on both success and failure paths.
    pub fn decrypt_payload(
        &self,
        ciphertext: &[u8],
        footer: &EncryptedEnvelopeFooter,
        aad: &[u8],
    ) -> Result<Vec<u8>, KmsError> {
        let mut unwrapped_dek = self
            .provider
            .unwrap_key(&footer.key_id, &footer.wrapped_dek)?;

        if unwrapped_dek.len() != 32 {
            let got = unwrapped_dek.len();
            unwrapped_dek.fill(0);
            return Err(KmsError::InvalidKeyLength { expected: 32, got });
        }

        let mut dek = [0u8; 32];
        dek.copy_from_slice(&unwrapped_dek);
        unwrapped_dek.fill(0);

        let result = EnvelopeCipher::decrypt(&dek, &footer.nonce, aad, ciphertext, &footer.tag);
        dek.fill(0);
        result
    }

    /// Re-wraps an envelope footer's DEK under `new_key_id` without decrypting or modifying the
    /// bulk ciphertext (matches OpenBao Transit `rewrap` semantics).
    pub fn rewrap_footer(
        &self,
        footer: &EncryptedEnvelopeFooter,
        new_key_id: &str,
    ) -> Result<EncryptedEnvelopeFooter, KmsError> {
        let target = new_key_id.trim();
        if target.is_empty() {
            return Err(KmsError::ProviderError(
                "Target key_id for rewrap must not be empty".to_string(),
            ));
        }
        if footer.key_id == target {
            return Ok(footer.clone());
        }
        let mut unwrapped_dek = self
            .provider
            .unwrap_key(&footer.key_id, &footer.wrapped_dek)?;
        if unwrapped_dek.len() != 32 {
            let got = unwrapped_dek.len();
            unwrapped_dek.fill(0);
            return Err(KmsError::InvalidKeyLength { expected: 32, got });
        }
        let wrap_res = self.provider.wrap_key(target, &unwrapped_dek);
        unwrapped_dek.fill(0);
        let new_wrapped = wrap_res?;

        Ok(EncryptedEnvelopeFooter {
            key_id: target.to_string(),
            wrapped_dek: new_wrapped,
            nonce: footer.nonce,
            tag: footer.tag,
        })
    }
}
