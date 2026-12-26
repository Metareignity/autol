use crate::cipher::EnvelopeCipher;
use crate::error::KmsError;
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// An ephemeral high-entropy Data Encryption Key (DEK).
/// Automatically zeroes memory on drop to prevent memory scraping.
pub struct DataKey {
    pub key_id: String,
    pub plaintext: [u8; 32],
    pub wrapped: Vec<u8>,
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataKey")
            .field("key_id", &self.key_id)
            .field("plaintext", &"[REDACTED 256-bit DEK]")
            .field("wrapped_len", &self.wrapped.len())
            .finish()
    }
}

impl Drop for DataKey {
    fn drop(&mut self) {
        self.plaintext.fill(0);
    }
}

/// Enterprise Key Management Service provider contract.
pub trait KmsProvider: Send + Sync + std::fmt::Debug {
    /// Human-readable provider name (e.g. "LocalKek").
    fn provider_name(&self) -> &'static str;

    /// Generate a fresh random 256-bit DEK and return its plaintext and KEK-wrapped forms.
    fn generate_data_key(&self, key_id: &str) -> Result<DataKey, KmsError>;

    /// Wrap (encrypt) an existing plaintext DEK using the KEK identified by `key_id`.
    fn wrap_key(&self, key_id: &str, plaintext_dek: &[u8]) -> Result<Vec<u8>, KmsError>;

    /// Unwrap (decrypt) a wrapped DEK using the KEK identified by `key_id`.
    fn unwrap_key(&self, key_id: &str, wrapped_dek: &[u8]) -> Result<Vec<u8>, KmsError>;
}

/// KMS provider holding Key Encryption Keys (KEKs) in process memory.
///
/// KEKs are supplied by the operator (e.g. from `EDSC_KMS_KEK_HEX`) or generated for tests.
/// Protection of the KEK at rest is the operator's responsibility; for external KMS/HSM backends
/// use `VaultTransitKmsProvider`, `AwsKmsProvider`, `GcpKmsProvider`, or `AzureKvProvider`.
#[derive(Debug, Clone, Default)]
pub struct LocalKekProvider {
    keks: Arc<RwLock<HashMap<String, [u8; 32]>>>,
}

/// Name kept for tests and fixtures that provision random KEKs.
pub type MockKmsProvider = LocalKekProvider;

/// Wrapped DEK layout: nonce(12) || tag(16) || ciphertext(32).
const WRAPPED_DEK_LEN: usize = EnvelopeCipher::NONCE_LEN + EnvelopeCipher::TAG_LEN + 32;

pub(crate) fn validate_dek_len(bytes: &[u8]) -> Result<(), KmsError> {
    if bytes.len() != 32 {
        return Err(KmsError::InvalidKeyLength {
            expected: 32,
            got: bytes.len(),
        });
    }
    Ok(())
}

pub(crate) fn generate_random_data_key<P: KmsProvider + ?Sized>(
    provider: &P,
    key_id: &str,
) -> Result<DataKey, KmsError> {
    let mut plaintext = [0u8; 32];
    OsRng.fill_bytes(&mut plaintext);
    let wrapped = provider.wrap_key(key_id, &plaintext)?;
    Ok(DataKey {
        key_id: key_id.to_string(),
        plaintext,
        wrapped,
    })
}

impl LocalKekProvider {
    /// Create an empty provider.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a provider with a single KEK parsed from 64 hex characters.
    pub fn from_hex(key_id: impl Into<String>, kek_hex: &str) -> Result<Self, KmsError> {
        let hex = kek_hex.trim();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KmsError::InvalidKeyLength {
                expected: 32,
                got: hex.len() / 2,
            });
        }
        let mut kek = [0u8; 32];
        for (i, byte) in kek.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|e| KmsError::ProviderError(e.to_string()))?;
        }
        let provider = Self::new();
        provider.register_kek(key_id, kek);
        Ok(provider)
    }

    /// Register a Key Encryption Key (KEK) under `key_id`, zeroing any replaced key bytes.
    pub fn register_kek(&self, key_id: impl Into<String>, kek: [u8; 32]) {
        let mut map = self.keks.write().unwrap_or_else(|e| e.into_inner());
        if let Some(mut old) = map.insert(key_id.into(), kek) {
            old.fill(0);
        }
    }

    /// Removes and zeroes a retired KEK from memory. Returns `true` if the key existed.
    pub fn remove_kek(&self, key_id: &str) -> bool {
        let mut map = self.keks.write().unwrap_or_else(|e| e.into_inner());
        if let Some(mut old) = map.remove(key_id) {
            old.fill(0);
            true
        } else {
            false
        }
    }

    /// Returns `true` if a KEK with `key_id` is currently registered.
    pub fn has_key(&self, key_id: &str) -> bool {
        self.keks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(key_id)
    }

    /// Lists all registered KEK identifiers (sorted, never exposing key material).
    pub fn key_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .keks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    /// Generate and register a random 256-bit KEK for `key_id`.
    pub fn provision_random_kek(&self, key_id: impl Into<String>) -> String {
        let id = key_id.into();
        let mut kek = [0u8; 32];
        OsRng.fill_bytes(&mut kek);
        self.register_kek(id.clone(), kek);
        id
    }

    fn kek(&self, key_id: &str) -> Result<[u8; 32], KmsError> {
        let map = self.keks.read().unwrap_or_else(|e| e.into_inner());
        map.get(key_id)
            .copied()
            .ok_or_else(|| KmsError::KeyNotFound(key_id.to_string()))
    }
}

impl KmsProvider for LocalKekProvider {
    fn provider_name(&self) -> &'static str {
        "LocalKek"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<DataKey, KmsError> {
        generate_random_data_key(self, key_id)
    }

    fn wrap_key(&self, key_id: &str, plaintext_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        validate_dek_len(plaintext_dek)?;
        let mut kek = self.kek(key_id)?;

        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);

        let sealed = EnvelopeCipher::encrypt(&kek, &nonce, key_id.as_bytes(), plaintext_dek);
        kek.fill(0);
        let (ciphertext, tag) = sealed?;

        let mut wrapped = Vec::with_capacity(WRAPPED_DEK_LEN);
        wrapped.extend_from_slice(&nonce);
        wrapped.extend_from_slice(&tag);
        wrapped.extend_from_slice(&ciphertext);
        Ok(wrapped)
    }

    fn unwrap_key(&self, key_id: &str, wrapped_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        if wrapped_dek.len() != WRAPPED_DEK_LEN {
            return Err(KmsError::CorruptedEnvelope(format!(
                "Invalid wrapped key length: expected {} bytes, got {}",
                WRAPPED_DEK_LEN,
                wrapped_dek.len()
            )));
        }
        let mut kek = self.kek(key_id)?;

        let (nonce, rest) = wrapped_dek.split_at(EnvelopeCipher::NONCE_LEN);
        let (tag, ciphertext) = rest.split_at(EnvelopeCipher::TAG_LEN);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce);
        let mut tag_arr = [0u8; 16];
        tag_arr.copy_from_slice(tag);

        let result = EnvelopeCipher::decrypt(&kek, &nonce_arr, key_id.as_bytes(), ciphertext, &tag_arr);
        kek.fill(0);
        result
    }
}
