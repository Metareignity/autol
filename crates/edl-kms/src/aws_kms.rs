//! AWS KMS adapter implementing [`KmsProvider`] via pluggable [`AwsKmsTransport`].
//!
//! Keeps `edl-kms` free of HTTP/async runtime dependencies; `edsc-cli` supplies a SigV4-signed
//! `reqwest` transport reusing `edl_gateway::sign_aws_sigv4`. Works with AWS KMS (including
//! FIPS endpoints) and any AWS KMS-compatible endpoint (e.g. LocalStack).

use crate::error::KmsError;
use crate::provider::{validate_dek_len, DataKey, KmsProvider};
use crate::vault::{b64_decode, b64_encode};
use serde_json::{json, Value};
use std::fmt;

/// Pluggable AWS KMS JSON-RPC transport (caller signs request with SigV4).
pub trait AwsKmsTransport: Send + Sync + fmt::Debug {
    fn post_target(&self, url: &str, target: &str, body: &Value) -> Result<Value, KmsError>;
}

/// Endpoint configuration for AWS KMS (or KMS-compatible FIPS endpoint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsKmsConfig {
    pub region: String,
    pub endpoint: String,
}

impl AwsKmsConfig {
    pub fn new(region: impl Into<String>) -> Self {
        let r = region.into().trim().to_string();
        let endpoint = format!("https://kms.{r}.amazonaws.com");
        Self { region: r, endpoint }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        let ep = endpoint.into().trim().trim_end_matches('/').to_string();
        if !ep.is_empty() {
            self.endpoint = ep;
        }
        self
    }
}

/// External KMS provider backed by AWS KMS (`TrentService.*`).
pub struct AwsKmsProvider {
    config: AwsKmsConfig,
    transport: Box<dyn AwsKmsTransport>,
}

impl fmt::Debug for AwsKmsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsProvider")
            .field("region", &self.config.region)
            .field("endpoint", &self.config.endpoint)
            .finish()
    }
}

impl AwsKmsProvider {
    pub fn new(config: AwsKmsConfig, transport: Box<dyn AwsKmsTransport>) -> Self {
        Self { config, transport }
    }
}

impl KmsProvider for AwsKmsProvider {
    fn provider_name(&self) -> &'static str {
        "AwsKms"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<DataKey, KmsError> {
        let resp = self.transport.post_target(
            &self.config.endpoint,
            "TrentService.GenerateDataKey",
            &json!({ "KeyId": key_id, "KeySpec": "AES_256" }),
        )?;
        let plain_b64 = resp
            .get("Plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| KmsError::ProviderError("AWS KMS response missing 'Plaintext'".into()))?;
        let cipher_b64 = resp
            .get("CiphertextBlob")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KmsError::ProviderError("AWS KMS response missing 'CiphertextBlob'".into())
            })?;
        let plain_bytes = b64_decode(plain_b64)?;
        validate_dek_len(&plain_bytes)?;
        let mut plaintext = [0u8; 32];
        plaintext.copy_from_slice(&plain_bytes);
        Ok(DataKey {
            key_id: key_id.to_string(),
            plaintext,
            wrapped: cipher_b64.as_bytes().to_vec(),
        })
    }

    fn wrap_key(&self, key_id: &str, plaintext_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        validate_dek_len(plaintext_dek)?;
        let resp = self.transport.post_target(
            &self.config.endpoint,
            "TrentService.Encrypt",
            &json!({ "KeyId": key_id, "Plaintext": b64_encode(plaintext_dek) }),
        )?;
        let cipher_b64 = resp
            .get("CiphertextBlob")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KmsError::ProviderError("AWS KMS Encrypt response missing 'CiphertextBlob'".into())
            })?;
        Ok(cipher_b64.as_bytes().to_vec())
    }

    fn unwrap_key(&self, _key_id: &str, wrapped_dek: &[u8]) -> Result<Vec<u8>, KmsError> {
        let cipher_b64 = std::str::from_utf8(wrapped_dek).map_err(|_| KmsError::DecryptionFailed)?;
        let resp = self.transport.post_target(
            &self.config.endpoint,
            "TrentService.Decrypt",
            &json!({ "CiphertextBlob": cipher_b64 }),
        )?;
        let plain_b64 = resp
            .get("Plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                KmsError::ProviderError("AWS KMS Decrypt response missing 'Plaintext'".into())
            })?;
        b64_decode(plain_b64)
    }
}
