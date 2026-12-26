//! HashiCorp Vault Transit Secrets Engine adapter implementing [`KmsProvider`].
//!
//! Keeps master Key Encryption Keys (KEKs) outside the AutoL process memory (and optionally
//! HSM-backed inside Vault). Uses a pluggable [`VaultHttpTransport`] so `edl-kms` remains free
//! of HTTP/async runtime dependencies.

use crate::error::KmsError;
use crate::provider::{validate_dek_len, DataKey, KmsProvider};
use serde_json::{json, Value};
use std::fmt;

/// Pluggable HTTP POST transport for Vault Transit calls.
pub trait VaultHttpTransport: Send + Sync + fmt::Debug {
    fn post_json(
        &self,
        url: &str,
        vault_token: &str,
        namespace: Option<&str>,
        body: &Value,
    ) -> Result<Value, KmsError>;
}

/// Configuration for a HashiCorp Vault Transit mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultTransitConfig {
    /// Base Vault address, e.g. `https://vault.internal:8200`.
    pub addr: String,
    /// Transit secrets engine mount path (default `"transit"`).
    pub mount: String,
    /// Optional Vault Enterprise namespace.
    pub namespace: Option<String>,
}

impl VaultTransitConfig {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into().trim_end_matches('/').to_string(),
            mount: "transit".to_string(),
            namespace: None,
        }
    }

    pub fn with_mount(mut self, mount: impl Into<String>) -> Self {
        self.mount = mount.into().trim_matches('/').to_string();
        self
    }

    pub fn with_namespace(mut self, ns: impl Into<String>) -> Self {
        let trimmed = ns.into().trim().to_string();
        self.namespace = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    fn endpoint(&self, op: &str, key_id: &str) -> String {
        format!("{}/v1/{}/{}/{}", self.addr, self.mount, op, key_id)
    }
}

/// External KMS provider backed by HashiCorp Vault Transit.
pub struct VaultTransitKmsProvider {
    config: VaultTransitConfig,
    token: String,
    transport: Box<dyn VaultHttpTransport>,
}

impl fmt::Debug for VaultTransitKmsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitKmsProvider")
            .field("addr", &self.config.addr)
            .field("mount", &self.config.mount)
            .field("namespace", &self.config.namespace)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl VaultTransitKmsProvider {
    pub fn new(
        config: VaultTransitConfig,
        token: impl Into<String>,
        transport: Box<dyn VaultHttpTransport>,
    ) -> Self {
        Self {
            config,
            token: token.into(),
            transport,
        }
    }
}

impl KmsProvider for VaultTransitKmsProvider {
    fn provider_name(&self) -> &'static str {
        "VaultTransit"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<DataKey, KmsError> {
        let url = self.config.endpoint("datakey/plaintext", key_id);
        let resp = self.transport.post_json(
            &url,
            &self.token,
            self.config.namespace.as_deref(),
            &json!({ "bits": 256 }),
        )?;
        let data = resp
            .get("data")
            .ok_or_else(|| KmsError::ProviderError("Vault response missing 'data'".into()))?;
        let plain_b64 = data
            .get("plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("Vault response missing 'plaintext'".into()))?;
        let cipher_str = data
            .get("ciphertext")
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("Vault response missing 'ciphertext'".into()))?;
        let plain_bytes = b64_decode(plain_b64)?;
        validate_dek_len(&plain_bytes)?;
        let mut plaintext = [0u8; 32];
        plaintext.copy_from_slice(&plain_bytes);
        Ok(DataKey {
            key_id: key_id.to_string(),
            plaintext,
            wrapped: cipher_str.as_bytes().to_vec(),
        })
    }

    fn wrap_key(&self, key_id: &str, plaintext_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        validate_dek_len(plaintext_dek)?;
        let url = self.config.endpoint("encrypt", key_id);
        let resp = self.transport.post_json(
            &url,
            &self.token,
            self.config.namespace.as_deref(),
            &json!({ "plaintext": b64_encode(plaintext_dek) }),
        )?;
        let cipher_str = resp
            .get("data")
            .and_then(|d| d.get("ciphertext"))
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("Vault encrypt response missing 'ciphertext'".into()))?;
        Ok(cipher_str.as_bytes().to_vec())
    }

    fn unwrap_key(&self, key_id: &str, wrapped_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        let cipher_str = std::str::from_utf8(wrapped_dek)
            .map_err(|_| KmsError::DecryptionFailed)?;
        let url = self.config.endpoint("decrypt", key_id);
        let resp = self.transport.post_json(
            &url,
            &self.token,
            self.config.namespace.as_deref(),
            &json!({ "ciphertext": cipher_str }),
        )?;
        let plain_b64 = resp
            .get("data")
            .and_then(|d| d.get("plaintext"))
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("Vault decrypt response missing 'plaintext'".into()))?;
        b64_decode(plain_b64)
    }
}

/// Standard RFC 4648 base64 encoder (used solely for Vault Transit wire encoding).
pub fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Standard RFC 4648 base64 decoder.
pub fn b64_decode(input: &str) -> Result<Vec<u8>, KmsError> {
    let val = |b: u8| -> Result<u8, KmsError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(KmsError::ProviderError("Invalid base64 character".into())),
        }
    };
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        return Err(KmsError::ProviderError("Invalid base64 length".into()));
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}
