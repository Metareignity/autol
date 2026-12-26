//! Azure Key Vault adapter implementing [`KmsProvider`] via pluggable [`BearerJsonTransport`].

use crate::error::KmsError;
use crate::gcp_kms::BearerJsonTransport;
use crate::provider::{generate_random_data_key, validate_dek_len, DataKey, KmsProvider};
use crate::vault::{b64_decode, b64_encode};
use serde_json::{json, Value};
use std::fmt;

/// Configuration for Azure Key Vault (`wrapkey` / `unwrapkey` REST API v7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureKvConfig {
    /// Vault base URL, e.g. `https://my-vault.vault.azure.net`.
    pub vault_url: String,
    pub key_name: String,
    pub api_version: String,
}

impl AzureKvConfig {
    pub fn new(vault_url: impl Into<String>, key_name: impl Into<String>) -> Self {
        Self {
            vault_url: vault_url.into().trim().trim_end_matches('/').to_string(),
            key_name: key_name.into().trim().to_string(),
            api_version: "7.4".to_string(),
        }
    }

    fn op_url(&self, op: &str, key_override: &str) -> String {
        let name = if key_override.trim().is_empty() {
            &self.key_name
        } else {
            key_override.trim()
        };
        format!(
            "{}/keys/{}/{}?api-version={}",
            self.vault_url, name, op, self.api_version
        )
    }
}

/// External KMS provider backed by Azure Key Vault (`RSA-OAEP-256` key wrapping).
pub struct AzureKvProvider {
    config: AzureKvConfig,
    access_token: String,
    transport: Box<dyn BearerJsonTransport>,
}

impl fmt::Debug for AzureKvProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AzureKvProvider")
            .field("vault_url", &self.config.vault_url)
            .field("key_name", &self.config.key_name)
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

impl AzureKvProvider {
    pub fn new(
        config: AzureKvConfig,
        access_token: impl Into<String>,
        transport: Box<dyn BearerJsonTransport>,
    ) -> Self {
        Self {
            config,
            access_token: access_token.into(),
            transport,
        }
    }
}

impl KmsProvider for AzureKvProvider {
    fn provider_name(&self) -> &'static str {
        "AzureKeyVault"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<DataKey, KmsError> {
        generate_random_data_key(self, key_id)
    }

    fn wrap_key(&self, key_id: &str, plaintext_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        validate_dek_len(plaintext_dek)?;
        let url = self.config.op_url("wrapkey", key_id);
        let resp = self.transport.post_bearer_json(
            &url,
            &self.access_token,
            &json!({ "alg": "RSA-OAEP-256", "value": b64_encode(plaintext_dek) }),
        )?;
        let cipher_b64 = resp
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("Azure KV wrapkey missing 'value'".into()))?;
        Ok(cipher_b64.as_bytes().to_vec())
    }

    fn unwrap_key(&self, key_id: &str, wrapped_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        let cipher_b64 = std::str::from_utf8(wrapped_dek).map_err(|_| KmsError::DecryptionFailed)?;
        let url = self.config.op_url("unwrapkey", key_id);
        let resp = self.transport.post_bearer_json(
            &url,
            &self.access_token,
            &json!({ "alg": "RSA-OAEP-256", "value": cipher_b64 }),
        )?;
        let plain_b64 = resp
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("Azure KV unwrapkey missing 'value'".into()))?;
        b64_decode(plain_b64)
    }
}
