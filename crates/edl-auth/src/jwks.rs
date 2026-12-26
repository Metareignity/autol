use crate::error::AuthError;
use crate::jwt::{JwtToken, JwtValidation, OidcClaims, HMAC_MIN_KEY_BYTES, RSA_MIN_MODULUS_BITS};
use crate::revocation::RevocationLedger;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

fn key_type_matches_alg(kty: &str, alg: &str) -> bool {
    matches!(
        (kty, alg),
        ("OKP", "EdDSA") | ("RSA", "RS256") | ("oct", "HS256")
    )
}

/// An individual public cryptographic key within a JWKS (JSON Web Key Set).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksKey {
    /// Key ID matching the JWT header `kid`
    pub kid: String,
    /// Key Type ("OKP" for Edwards-curve, "oct" for symmetric, "RSA" for RSA)
    pub kty: String,
    /// Algorithm ("EdDSA", "HS256", or "RS256")
    pub alg: String,
    /// Public key or shared secret material in bytes (or RSA modulus n)
    pub key_bytes: Vec<u8>,
    /// Creation timestamp (seconds since Unix epoch)
    pub created_at: u64,
    /// Expiration timestamp for key rotation (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Optional RSA public exponent for RS256 keys (e.g. 65537)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsa_exponent: Option<Vec<u8>>,
}

impl JwksKey {
    /// Create a new EdDSA Ed25519 JWKS key entry.
    pub fn new_eddsa(kid: impl Into<String>, verifying_key: &VerifyingKey, created_at: u64) -> Self {
        Self {
            kid: kid.into(),
            kty: "OKP".to_string(),
            alg: "EdDSA".to_string(),
            key_bytes: verifying_key.to_bytes().to_vec(),
            created_at,
            expires_at: None,
            rsa_exponent: None,
        }
    }

    /// Create a new symmetric HMAC-SHA256 key entry.
    pub fn new_hmac(kid: impl Into<String>, secret: &[u8], created_at: u64) -> Self {
        Self {
            kid: kid.into(),
            kty: "oct".to_string(),
            alg: "HS256".to_string(),
            key_bytes: secret.to_vec(),
            created_at,
            expires_at: None,
            rsa_exponent: None,
        }
    }

    /// Create a new RS256 RSA JWKS key entry for enterprise identity providers.
    pub fn new_rsa(
        kid: impl Into<String>,
        modulus: &[u8],
        exponent: Option<&[u8]>,
        created_at: u64,
    ) -> Self {
        Self {
            kid: kid.into(),
            kty: "RSA".to_string(),
            alg: "RS256".to_string(),
            key_bytes: modulus.to_vec(),
            created_at,
            expires_at: None,
            rsa_exponent: exponent.map(|e| e.to_vec()),
        }
    }

    /// Verify key metadata, expiry, algorithm consistency, and cryptographic signature only.
    pub(crate) fn verify_signature_and_expiry(
        &self,
        token: &JwtToken,
        current_time: u64,
    ) -> Result<(), AuthError> {
        if !key_type_matches_alg(&self.kty, &self.alg) {
            return Err(AuthError::AlgorithmMismatch {
                token_alg: self.kty.clone(),
                key_alg: self.alg.clone(),
            });
        }
        if token.header.alg != self.alg {
            return Err(AuthError::AlgorithmMismatch {
                token_alg: token.header.alg.clone(),
                key_alg: self.alg.clone(),
            });
        }
        if let Some(exp) = self.expires_at {
            if current_time >= exp {
                return Err(AuthError::KeyExpired {
                    kid: self.kid.clone(),
                    expired_at: exp,
                    current_time,
                });
            }
        }

        match self.alg.as_str() {
            "EdDSA" => {
                let bytes: [u8; 32] = self.key_bytes.as_slice().try_into().map_err(|_| {
                    AuthError::KeyError("Ed25519 public key must be exactly 32 bytes".to_string())
                })?;
                let vk = VerifyingKey::from_bytes(&bytes)
                    .map_err(|e| AuthError::KeyError(format!("Invalid Ed25519 key: {}", e)))?;
                token.verify_ed25519_signature(&vk)
            }
            "HS256" => token.verify_hmac_sha256_signature(&self.key_bytes),
            "RS256" => {
                let default_e = [0x01, 0x00, 0x01]; // 65537
                let e = self.rsa_exponent.as_deref().unwrap_or(&default_e);
                token.verify_rs256_signature(&self.key_bytes, e)
            }
            other => Err(AuthError::UnsupportedAlgorithm(other.to_string())),
        }
    }

    /// Verify a parsed JWT token (signature, key expiry, and strict timestamps) against this key.
    pub fn verify(&self, token: &JwtToken, current_time: u64) -> Result<(), AuthError> {
        self.verify_signature_and_expiry(token, current_time)?;
        token.validate_timestamps(current_time)
    }
}

/// Dynamic, rotating JWKS key cache for zero-trust validation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwksKeySet {
    keys: HashMap<String, JwksKey>,
}

impl JwksKeySet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: JwksKey) {
        self.keys.insert(key.kid.clone(), key);
    }

    pub fn insert_key(&mut self, key: JwksKey) {
        self.insert(key);
    }

    pub fn get(&self, kid: &str) -> Option<&JwksKey> {
        self.keys.get(kid)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Rotates key: sets old key's expiration to `new_key.created_at + grace_period_sec` and inserts new key.
    pub fn rotate_key(&mut self, old_kid: &str, new_key: JwksKey, grace_period_sec: u64) {
        let expiration = new_key.created_at.saturating_add(grace_period_sec);
        if let Some(old) = self.keys.get_mut(old_kid) {
            old.expires_at = Some(expiration);
        }
        self.insert_key(new_key);
    }

    /// Single canonical validation pipeline for raw JWT strings.
    ///
    /// Order of checks (prevents claim/timing oracle leaks on forged tokens):
    /// 1. Non-empty `policy.allowed_algorithms` (no `"none"`).
    /// 2. Size cap, strict unpadded Base64URL, header `alg`/`typ`/`b64`/`crit`.
    /// 3. Header `alg` permitted by `policy.allowed_algorithms`.
    /// 4. Key lookup by `kid`, `kty`/`alg` consistency, key expiry.
    /// 5. Cryptographic signature verification.
    /// 6. Claims validation (`exp`, `nbf`, `iat`, `max_lifetime`, `iss`, `aud`, `sub`, `tenant_id`, `jti`).
    /// 7. Optional `RevocationLedger` `jti` lookup.
    pub fn validate_token_with_policy(
        &self,
        raw_jwt: &str,
        current_time: u64,
        policy: &JwtValidation,
        revocation: Option<&RevocationLedger>,
    ) -> Result<OidcClaims, AuthError> {
        if policy.allowed_algorithms.is_empty() {
            return Err(AuthError::DisallowedAlgorithm {
                alg: "<empty policy>".to_string(),
            });
        }

        let token = JwtToken::parse(raw_jwt)?;

        if !policy
            .allowed_algorithms
            .iter()
            .any(|alg| alg == &token.header.alg)
        {
            return Err(AuthError::DisallowedAlgorithm {
                alg: token.header.alg.clone(),
            });
        }

        let kid = token.header.kid.as_deref().ok_or(AuthError::MissingKeyId)?;
        let key = self.get(kid).ok_or_else(|| AuthError::KeyNotFound {
            kid: kid.to_string(),
        })?;

        // Verify signature and key validity BEFORE inspecting claims.
        key.verify_signature_and_expiry(&token, current_time)?;
        token.validate_claims(current_time, policy)?;

        if let Some(ledger) = revocation {
            if let Some(ref jti) = token.claims.jti {
                if ledger.is_revoked(jti) {
                    let reason = ledger
                        .get(jti)
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| "Revoked".to_string());
                    return Err(AuthError::TokenRevoked {
                        jti: jti.clone(),
                        reason,
                    });
                }
            }
        }

        Ok(token.claims)
    }

    /// Validate a raw JWT string and its tenant isolation against the key set.
    pub fn validate_token(
        &self,
        raw_jwt: &str,
        current_time: u64,
        expected_tenant: Option<&str>,
    ) -> Result<OidcClaims, AuthError> {
        let mut policy = JwtValidation::new();
        if let Some(tenant) = expected_tenant {
            policy = policy.with_tenant(tenant);
        }
        self.validate_token_with_policy(raw_jwt, current_time, &policy, None)
    }

    /// Authenticate an incoming raw Bearer JWT against the cached key set.
    pub fn authenticate(&self, raw_jwt: &str, current_time: u64) -> Result<OidcClaims, AuthError> {
        self.validate_token(raw_jwt, current_time, None)
    }

    /// Validate a raw JWT string and check its unique identifier (jti) against a RevocationLedger.
    pub fn validate_token_with_revocation(
        &self,
        raw_jwt: &str,
        current_time: u64,
        expected_tenant: Option<&str>,
        revocation: &RevocationLedger,
    ) -> Result<OidcClaims, AuthError> {
        let mut policy = JwtValidation::new();
        if let Some(tenant) = expected_tenant {
            policy = policy.with_tenant(tenant);
        }
        self.validate_token_with_policy(raw_jwt, current_time, &policy, Some(revocation))
    }

    /// Parse an RFC 7517 JWKS JSON document (from an OIDC Identity Provider)
    /// and dynamically register or rotate valid signature-verification keys.
    ///
    /// Keys marked for encryption (`"use": "enc"`), non-verify `key_ops`,
    /// unsupported curves, undersized RSA/HMAC keys, or mismatched `kty`/`alg`
    /// pairs are skipped or rejected.
    pub fn import_jwks_json(
        &mut self,
        json_str: &str,
        current_time: u64,
        ttl_sec: Option<u64>,
    ) -> Result<usize, AuthError> {
        let val: serde_json::Value = serde_json::from_str(json_str)
            .map_err(|e| AuthError::JwksParseError(format!("Invalid JWKS JSON: {}", e)))?;

        let keys_arr = val
            .get("keys")
            .and_then(|k| k.as_array())
            .ok_or_else(|| AuthError::JwksParseError("Missing 'keys' array in JWKS".to_string()))?;

        let mut imported = 0;
        let expires_at = ttl_sec.map(|t| current_time.saturating_add(t));

        for k in keys_arr {
            let kid = match k.get("kid").and_then(|v| v.as_str()) {
                Some(k) if !k.is_empty() => k.to_string(),
                _ => continue,
            };

            // RFC 7517 Section 4.2: reject/skip non-signature keys (e.g. "enc").
            if let Some(key_use) = k.get("use").and_then(|v| v.as_str()) {
                if key_use != "sig" {
                    continue;
                }
            }

            // RFC 7517 Section 4.3: if key_ops is specified, "verify" must be permitted.
            if let Some(ops) = k.get("key_ops").and_then(|v| v.as_array()) {
                let allows_verify = ops.iter().any(|op| op.as_str() == Some("verify"));
                if !allows_verify {
                    continue;
                }
            }

            let kty = k.get("kty").and_then(|v| v.as_str()).unwrap_or_default();
            let alg = k.get("alg").and_then(|v| v.as_str()).unwrap_or_default();

            match kty {
                "RSA" => {
                    if !alg.is_empty() && alg != "RS256" {
                        continue;
                    }
                    let n_b64 = k.get("n").and_then(|v| v.as_str()).ok_or_else(|| {
                        AuthError::JwksParseError(format!("RSA key '{}' missing 'n'", kid))
                    })?;
                    let n_bytes = crate::jwt::base64url_decode(n_b64)?;
                    if rsa::BigUint::from_bytes_be(&n_bytes).bits() < RSA_MIN_MODULUS_BITS {
                        return Err(AuthError::KeyError(format!(
                            "RSA key '{}' modulus is below minimum {} bits",
                            kid, RSA_MIN_MODULUS_BITS
                        )));
                    }

                    let e_bytes = if let Some(e_b64) = k.get("e").and_then(|v| v.as_str()) {
                        Some(crate::jwt::base64url_decode(e_b64)?)
                    } else {
                        None
                    };

                    let mut jwks_key =
                        JwksKey::new_rsa(kid, &n_bytes, e_bytes.as_deref(), current_time);
                    jwks_key.expires_at = expires_at;
                    self.insert_key(jwks_key);
                    imported += 1;
                }
                "OKP" => {
                    let crv = k.get("crv").and_then(|v| v.as_str()).unwrap_or_default();
                    if (!alg.is_empty() && alg != "EdDSA")
                        || (!crv.is_empty() && crv != "Ed25519")
                        || (alg.is_empty() && crv != "Ed25519")
                    {
                        continue;
                    }
                    let x_b64 = k.get("x").and_then(|v| v.as_str()).ok_or_else(|| {
                        AuthError::JwksParseError(format!("EdDSA key '{}' missing 'x'", kid))
                    })?;
                    let x_bytes = crate::jwt::base64url_decode(x_b64)?;
                    let slice: [u8; 32] = x_bytes.as_slice().try_into().map_err(|_| {
                        AuthError::KeyError(
                            "Ed25519 public key in 'x' must be 32 bytes".to_string(),
                        )
                    })?;
                    let vk = VerifyingKey::from_bytes(&slice).map_err(|e| {
                        AuthError::KeyError(format!("Invalid Ed25519 key bytes: {}", e))
                    })?;
                    let mut jwks_key = JwksKey::new_eddsa(kid, &vk, current_time);
                    jwks_key.expires_at = expires_at;
                    self.insert_key(jwks_key);
                    imported += 1;
                }
                "oct" => {
                    if !alg.is_empty() && alg != "HS256" {
                        continue;
                    }
                    let k_b64 = k.get("k").and_then(|v| v.as_str()).ok_or_else(|| {
                        AuthError::JwksParseError(format!("HMAC key '{}' missing 'k'", kid))
                    })?;
                    let k_bytes = crate::jwt::base64url_decode(k_b64)?;
                    if k_bytes.len() < HMAC_MIN_KEY_BYTES {
                        return Err(AuthError::KeyError(format!(
                            "HMAC key '{}' is {} bytes; minimum is {} bytes (RFC 7518)",
                            kid,
                            k_bytes.len(),
                            HMAC_MIN_KEY_BYTES
                        )));
                    }
                    let mut jwks_key = JwksKey::new_hmac(kid, &k_bytes, current_time);
                    jwks_key.expires_at = expires_at;
                    self.insert_key(jwks_key);
                    imported += 1;
                }
                _ => {}
            }
        }

        Ok(imported)
    }
}

/// Dynamic OIDC Key Refresher with automated TTL-based rotation intervals.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksRefresher {
    pub last_refresh_at: u64,
    pub refresh_interval_sec: u64,
    pub issuer_url: Option<String>,
}

impl JwksRefresher {
    pub fn new(refresh_interval_sec: u64, issuer_url: Option<String>) -> Self {
        Self {
            last_refresh_at: 0,
            refresh_interval_sec,
            issuer_url,
        }
    }

    pub fn should_refresh(&self, current_time: u64) -> bool {
        current_time >= self.last_refresh_at.saturating_add(self.refresh_interval_sec)
    }

    pub fn record_refresh(&mut self, current_time: u64) {
        self.last_refresh_at = current_time;
    }
}
