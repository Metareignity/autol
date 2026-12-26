//! Google Cloud KMS adapter implementing [`KmsProvider`] via pluggable [`BearerJsonTransport`].

use crate::error::KmsError;
use crate::provider::{generate_random_data_key, validate_dek_len, DataKey, KmsProvider};
use crate::vault::{b64_decode, b64_encode};
use serde_json::{json, Value};
use std::fmt;

/// Pluggable HTTP POST JSON transport authenticated by a bearer token (shared by GCP & Azure).
pub trait BearerJsonTransport: Send + Sync + fmt::Debug {
    fn post_bearer_json(
        &self,
        url: &str,
        bearer_token: &str,
        body: &Value,
    ) -> Result<Value, KmsError>;
}

/// Configuration for Google Cloud KMS CryptoKey resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcpKmsConfig {
    /// Full resource name, e.g. `projects/p/locations/l/keyRings/r/cryptoKeys/k`.
    pub key_resource_name: String,
    pub endpoint: String,
}

impl GcpKmsConfig {
    pub fn new(key_resource_name: impl Into<String>) -> Self {
        Self {
            key_resource_name: key_resource_name.into().trim_matches('/').to_string(),
            endpoint: "https://cloudkms.googleapis.com".to_string(),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        let ep = endpoint.into().trim().trim_end_matches('/').to_string();
        if !ep.is_empty() {
            self.endpoint = ep;
        }
        self
    }

    fn op_url(&self, op: &str, key_override: &str) -> String {
        let name = if key_override.starts_with("projects/") {
            key_override.trim_matches('/')
        } else {
            &self.key_resource_name
        };
        format!("{}/v1/{}:{}", self.endpoint, name, op)
    }
}

/// External KMS provider backed by Google Cloud KMS (`:encrypt` / `:decrypt`).
pub struct GcpKmsProvider {
    config: GcpKmsConfig,
    access_token: String,
    transport: Box<dyn BearerJsonTransport>,
}

impl fmt::Debug for GcpKmsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpKmsProvider")
            .field("key_resource_name", &self.config.key_resource_name)
            .field("endpoint", &self.config.endpoint)
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

impl GcpKmsProvider {
    pub fn new(
        config: GcpKmsConfig,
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

impl KmsProvider for GcpKmsProvider {
    fn provider_name(&self) -> &'static str {
        "GcpKms"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<DataKey, KmsError> {
        generate_random_data_key(self, key_id)
    }

    fn wrap_key(&self, key_id: &str, plaintext_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        validate_dek_len(plaintext_dek)?;
        let url = self.config.op_url("encrypt", key_id);
        let resp = self.transport.post_bearer_json(
            &url,
            &self.access_token,
            &json!({ "plaintext": b64_encode(plaintext_dek) }),
        )?;
        let cipher_b64 = resp
            .get("ciphertext")
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("GCP KMS encrypt missing 'ciphertext'".into()))?;
        Ok(cipher_b64.as_bytes().to_vec())
    }

    fn unwrap_key(&self, key_id: &str, wrapped_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        let cipher_b64 = std::str::from_utf8(wrapped_dek).map_err(|_| KmsError::DecryptionFailed)?;
        let url = self.config.op_url("decrypt", key_id);
        let resp = self.transport.post_bearer_json(
            &url,
            &self.access_token,
            &json!({ "ciphertext": cipher_b64 }),
        )?;
        let plain_b64 = resp
            .get("plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("GCP KMS decrypt missing 'plaintext'".into()))?;
        b64_decode(plain_b64)
    }
}
