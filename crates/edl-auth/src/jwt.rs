use crate::error::AuthError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum accepted raw JWT length in bytes (guards against header/memory DoS).
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Minimum accepted HMAC-SHA256 shared secret length in bytes (RFC 7518 Section 3.2).
pub const HMAC_MIN_KEY_BYTES: usize = 32;

/// Minimum accepted RSA modulus size in bits (NIST SP 800-131A).
pub const RSA_MIN_MODULUS_BITS: usize = 2048;

/// Algorithms permitted by AutoL's JWT verifier. `"none"` is unconditionally rejected.
pub const SUPPORTED_ALGORITHMS: &[&str] = &["EdDSA", "HS256", "RS256"];

/// OpenID Connect (OIDC) JWT claims verified by AutoL Zero-Trust perimeter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcClaims {
    /// Subject identifier (e.g. employee ID or service account)
    pub sub: String,
    /// Issuer (e.g. https://auth.enterprise.internal/realms/autol)
    pub iss: String,
    /// Audience (e.g. edsc-control-plane)
    pub aud: String,
    /// Expiration timestamp (seconds since Unix epoch)
    pub exp: u64,
    /// Not Before timestamp (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    /// Issued At timestamp (optional)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    /// Enterprise user email
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Role memberships assigned in IdP (e.g. ["TreasurySteward", "CFO"])
    #[serde(default)]
    pub roles: Vec<String>,
    /// Tenant identifier for multi-tenant isolation
    pub tenant_id: String,
    /// Unique JWT ID for tracking and instant token revocation
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

/// Validation policy applied after cryptographic signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtValidation {
    /// Allowed JWS algorithms (must be non-empty subset of `SUPPORTED_ALGORITHMS`).
    pub allowed_algorithms: Vec<String>,
    /// Clock-skew leeway in seconds for `exp`, `nbf`, and `iat` checks.
    pub leeway_sec: u64,
    /// Reject tokens expiring in less than or equal to this many seconds from now.
    pub reject_expiring_within_sec: u64,
    /// Reject tokens whose `iat` is in the future beyond `now + leeway_sec`.
    pub validate_iat_not_future: bool,
    /// Optional upper bound on token lifetime (`exp - iat`).
    pub max_token_lifetime_sec: Option<u64>,
    /// Allowed `iss` values (if `Some`, token `iss` must match one entry).
    pub expected_iss: Option<Vec<String>>,
    /// Allowed `aud` values (if `Some`, token `aud` must match one entry).
    pub expected_aud: Option<Vec<String>>,
    /// Expected `tenant_id` for multi-tenant isolation.
    pub expected_tenant: Option<String>,
    /// Expected `sub` value.
    pub expected_sub: Option<String>,
    /// Require a non-empty `jti` claim for revocation tracking.
    pub require_jti: bool,
}

impl Default for JwtValidation {
    fn default() -> Self {
        Self::new()
    }
}

impl JwtValidation {
    /// Construct a strict fail-closed validation policy (zero leeway, all supported algs).
    pub fn new() -> Self {
        Self {
            allowed_algorithms: SUPPORTED_ALGORITHMS
                .iter()
                .map(|alg| (*alg).to_string())
                .collect(),
            leeway_sec: 0,
            reject_expiring_within_sec: 0,
            validate_iat_not_future: true,
            max_token_lifetime_sec: None,
            expected_iss: None,
            expected_aud: None,
            expected_tenant: None,
            expected_sub: None,
            require_jti: false,
        }
    }

    pub fn with_algorithms(mut self, algorithms: &[&str]) -> Self {
        self.allowed_algorithms = algorithms.iter().map(|s| (*s).to_string()).collect();
        self
    }

    pub fn with_leeway(mut self, leeway_sec: u64) -> Self {
        self.leeway_sec = leeway_sec;
        self
    }

    pub fn with_reject_expiring_within(mut self, seconds: u64) -> Self {
        self.reject_expiring_within_sec = seconds;
        self
    }

    pub fn with_issuer(mut self, issuers: &[&str]) -> Self {
        self.expected_iss = Some(issuers.iter().map(|s| (*s).to_string()).collect());
        self
    }

    pub fn with_audience(mut self, audiences: &[&str]) -> Self {
        self.expected_aud = Some(audiences.iter().map(|s| (*s).to_string()).collect());
        self
    }

    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.expected_tenant = Some(tenant.into());
        self
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.expected_sub = Some(subject.into());
        self
    }

    pub fn with_max_lifetime(mut self, max_lifetime_sec: u64) -> Self {
        self.max_token_lifetime_sec = Some(max_lifetime_sec);
        self
    }

    pub fn require_jti(mut self) -> Self {
        self.require_jti = true;
        self
    }
}

/// Standard JWT Header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHeader {
    /// Algorithm identifier ("EdDSA", "HS256", or "RS256")
    pub alg: String,
    /// Type header ("JWT" or "at+jwt")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// Key ID for JWKS key rotation lookup
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Critical header parameters (RFC 7515 Section 4.1.11)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crit: Option<Vec<String>>,
    /// RFC 7797 unencoded payload flag (must not be `false`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b64: Option<bool>,
}

impl JwtHeader {
    /// Validate header security invariants before signature verification.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.alg.eq_ignore_ascii_case("none") || self.alg.is_empty() {
            return Err(AuthError::DisallowedAlgorithm {
                alg: self.alg.clone(),
            });
        }
        if !SUPPORTED_ALGORITHMS.contains(&self.alg.as_str()) {
            return Err(AuthError::UnsupportedAlgorithm(self.alg.clone()));
        }
        if let Some(ref typ) = self.typ {
            if !typ.eq_ignore_ascii_case("JWT") && !typ.eq_ignore_ascii_case("at+jwt") {
                return Err(AuthError::InvalidHeader(format!(
                    "Unsupported typ header '{}'",
                    typ
                )));
            }
        }
        if self.b64 == Some(false) {
            return Err(AuthError::InvalidHeader(
                "Unencoded payload ('b64': false) is not supported".to_string(),
            ));
        }
        if let Some(ref crit) = self.crit {
            if crit.is_empty() {
                return Err(AuthError::InvalidHeader(
                    "'crit' header must not be empty".to_string(),
                ));
            }
            if crit.len() != 1 || crit[0] != "b64" || self.b64.is_none() {
                return Err(AuthError::InvalidHeader(format!(
                    "Unsupported 'crit' header parameters: {:?}",
                    crit
                )));
            }
        }
        Ok(())
    }
}

/// Parsed JWT Token representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtToken {
    pub header: JwtHeader,
    pub claims: OidcClaims,
    pub signature: Vec<u8>,
    pub raw_signed_payload: String,
}

impl JwtToken {
    /// Parse a serialized JWT string (`<header>.<payload>.<signature>`).
    ///
    /// Enforces `MAX_JWT_BYTES`, strictly unpadded canonical Base64URL segments,
    /// and RFC 7515 header security invariants (`alg`, `typ`, `b64`, `crit`).
    pub fn parse(token_str: &str) -> Result<Self, AuthError> {
        if token_str.len() > MAX_JWT_BYTES {
            return Err(AuthError::MalformedJwt(format!(
                "JWT exceeds maximum allowed size of {} bytes",
                MAX_JWT_BYTES
            )));
        }

        let parts: Vec<&str> = token_str.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(AuthError::MalformedJwt(
                "Expected exactly 3 non-empty dot-separated parts in JWT".to_string(),
            ));
        }

        let header_bytes = base64url_decode(parts[0])?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes).map_err(|e| {
            AuthError::MalformedJwt(format!("Failed to deserialize header: {}", e))
        })?;
        header.validate()?;

        let payload_bytes = base64url_decode(parts[1])?;
        let claims: OidcClaims = serde_json::from_slice(&payload_bytes).map_err(|e| {
            AuthError::MalformedJwt(format!("Failed to deserialize claims: {}", e))
        })?;

        let signature = base64url_decode(parts[2])?;
        let raw_signed_payload = format!("{}.{}", parts[0], parts[1]);

        Ok(Self {
            header,
            claims,
            signature,
            raw_signed_payload,
        })
    }

    /// Verify only the EdDSA (Ed25519) cryptographic signature.
    pub(crate) fn verify_ed25519_signature(&self, public_key: &VerifyingKey) -> Result<(), AuthError> {
        if self.header.alg != "EdDSA" {
            return Err(AuthError::UnsupportedAlgorithm(format!(
                "Token uses {}, expected EdDSA",
                self.header.alg
            )));
        }
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| AuthError::SignatureMismatch)?;
        let sig = Signature::from_bytes(&sig_bytes);

        public_key
            .verify(self.raw_signed_payload.as_bytes(), &sig)
            .map_err(|_| AuthError::SignatureMismatch)
    }

    /// Verify an EdDSA (Ed25519) signature and token validity against current time.
    pub fn verify_ed25519(
        &self,
        public_key: &VerifyingKey,
        current_time: u64,
    ) -> Result<&OidcClaims, AuthError> {
        self.verify_ed25519_signature(public_key)?;
        self.validate_timestamps(current_time)?;
        Ok(&self.claims)
    }

    /// Verify only the HMAC-SHA256 cryptographic signature (enforces minimum 32-byte key).
    pub(crate) fn verify_hmac_sha256_signature(&self, secret: &[u8]) -> Result<(), AuthError> {
        if self.header.alg != "HS256" {
            return Err(AuthError::UnsupportedAlgorithm(format!(
                "Token uses {}, expected HS256",
                self.header.alg
            )));
        }
        if secret.len() < HMAC_MIN_KEY_BYTES {
            return Err(AuthError::KeyError(format!(
                "HMAC-SHA256 secret is {} bytes; minimum is {} bytes (RFC 7518)",
                secret.len(),
                HMAC_MIN_KEY_BYTES
            )));
        }
        let expected_mac = hmac_sha256(secret, self.raw_signed_payload.as_bytes());
        if self.signature.len() != 32 || !constant_time_eq(&self.signature, &expected_mac) {
            return Err(AuthError::SignatureMismatch);
        }
        Ok(())
    }

    /// Verify an HMAC-SHA256 signature and token validity against current time.
    pub fn verify_hmac_sha256(
        &self,
        secret: &[u8],
        current_time: u64,
    ) -> Result<&OidcClaims, AuthError> {
        self.verify_hmac_sha256_signature(secret)?;
        self.validate_timestamps(current_time)?;
        Ok(&self.claims)
    }

    /// Minimum accepted RSA modulus size in bits (NIST SP 800-131A).
    pub const RSA_MIN_MODULUS_BITS: usize = RSA_MIN_MODULUS_BITS;

    /// Verify only the RS256 (RSA PKCS#1 v1.5 with SHA-256) cryptographic signature.
    pub(crate) fn verify_rs256_signature(
        &self,
        modulus_bytes: &[u8],
        exponent_bytes: &[u8],
    ) -> Result<(), AuthError> {
        if self.header.alg != "RS256" {
            return Err(AuthError::UnsupportedAlgorithm(format!(
                "Token uses {}, expected RS256",
                self.header.alg
            )));
        }
        let n = rsa::BigUint::from_bytes_be(modulus_bytes);
        let e = rsa::BigUint::from_bytes_be(exponent_bytes);
        if n.bits() < Self::RSA_MIN_MODULUS_BITS {
            return Err(AuthError::KeyError(format!(
                "RSA modulus is {} bits; minimum is {}",
                n.bits(),
                Self::RSA_MIN_MODULUS_BITS
            )));
        }
        let public_key = rsa::RsaPublicKey::new(n, e)
            .map_err(|err| AuthError::KeyError(format!("Invalid RSA public key: {}", err)))?;

        let hashed = Sha256::digest(self.raw_signed_payload.as_bytes());
        public_key
            .verify(rsa::Pkcs1v15Sign::new::<Sha256>(), &hashed, &self.signature)
            .map_err(|_| AuthError::SignatureMismatch)
    }

    /// Verify an RS256 (RSA PKCS#1 v1.5 with SHA-256) signature for enterprise IdPs (Okta, Azure AD, Keycloak).
    pub fn verify_rs256(
        &self,
        modulus_bytes: &[u8],
        exponent_bytes: &[u8],
        current_time: u64,
    ) -> Result<&OidcClaims, AuthError> {
        self.verify_rs256_signature(modulus_bytes, exponent_bytes)?;
        self.validate_timestamps(current_time)?;
        Ok(&self.claims)
    }

    /// Validate expiration and not-before timestamps with zero leeway.
    pub fn validate_timestamps(&self, current_time: u64) -> Result<(), AuthError> {
        self.validate_timestamps_with_policy(current_time, 0, 0, true, None)
    }

    fn validate_timestamps_with_policy(
        &self,
        current_time: u64,
        leeway_sec: u64,
        reject_expiring_within_sec: u64,
        validate_iat_not_future: bool,
        max_token_lifetime_sec: Option<u64>,
    ) -> Result<(), AuthError> {
        if let Some(nbf) = self.claims.nbf {
            if self.claims.exp <= nbf {
                return Err(AuthError::InvalidClaim {
                    claim: "exp",
                    reason: format!("exp ({}) must be greater than nbf ({})", self.claims.exp, nbf),
                });
            }
        }

        let effective_now = current_time
            .saturating_add(reject_expiring_within_sec)
            .saturating_sub(leeway_sec);
        if effective_now >= self.claims.exp {
            return Err(AuthError::ExpiredToken {
                current_time,
                exp: self.claims.exp,
            });
        }

        let max_valid_now = current_time.saturating_add(leeway_sec);
        if let Some(nbf) = self.claims.nbf {
            if max_valid_now < nbf {
                return Err(AuthError::TokenNotYetValid { current_time, nbf });
            }
        }

        if let Some(iat) = self.claims.iat {
            if validate_iat_not_future && iat > max_valid_now {
                return Err(AuthError::InvalidClaim {
                    claim: "iat",
                    reason: format!("issued at ({}) is in the future (now {})", iat, current_time),
                });
            }
            if self.claims.exp <= iat {
                return Err(AuthError::InvalidClaim {
                    claim: "exp",
                    reason: format!("exp ({}) must be greater than iat ({})", self.claims.exp, iat),
                });
            }
            if let Some(max_life) = max_token_lifetime_sec {
                if self.claims.exp.saturating_sub(iat) > max_life {
                    return Err(AuthError::InvalidClaim {
                        claim: "exp",
                        reason: format!(
                            "token lifetime {}s exceeds maximum {}s",
                            self.claims.exp.saturating_sub(iat),
                            max_life
                        ),
                    });
                }
            }
        }

        Ok(())
    }

    /// Validate all configured claims (`exp`, `nbf`, `iat`, `iss`, `aud`, `sub`, `tenant_id`, `jti`).
    pub fn validate_claims(
        &self,
        current_time: u64,
        policy: &JwtValidation,
    ) -> Result<(), AuthError> {
        self.validate_timestamps_with_policy(
            current_time,
            policy.leeway_sec,
            policy.reject_expiring_within_sec,
            policy.validate_iat_not_future,
            policy.max_token_lifetime_sec,
        )?;

        if let Some(ref allowed_iss) = policy.expected_iss {
            if !allowed_iss.iter().any(|iss| iss == &self.claims.iss) {
                return Err(AuthError::IssuerMismatch {
                    token_iss: self.claims.iss.clone(),
                    allowed: allowed_iss.clone(),
                });
            }
        }

        if let Some(ref allowed_aud) = policy.expected_aud {
            if !allowed_aud.iter().any(|aud| aud == &self.claims.aud) {
                return Err(AuthError::AudienceMismatch {
                    token_aud: self.claims.aud.clone(),
                    allowed: allowed_aud.clone(),
                });
            }
        }

        if let Some(ref expected_sub) = policy.expected_sub {
            if self.claims.sub != *expected_sub {
                return Err(AuthError::SubjectMismatch {
                    token_sub: self.claims.sub.clone(),
                    expected: expected_sub.clone(),
                });
            }
        }

        if let Some(ref expected_tenant) = policy.expected_tenant {
            if self.claims.tenant_id != *expected_tenant {
                return Err(AuthError::TenantMismatch {
                    token_tenant: self.claims.tenant_id.clone(),
                    expected_tenant: expected_tenant.clone(),
                });
            }
        }

        if policy.require_jti {
            match self.claims.jti.as_deref() {
                Some(jti) if !jti.trim().is_empty() => {}
                _ => return Err(AuthError::MissingJwtId),
            }
        }

        Ok(())
    }

    /// Create and sign a JWT using an Ed25519 signing key.
    pub fn create_ed25519(
        signing_key: &SigningKey,
        claims: &OidcClaims,
        kid: Option<&str>,
    ) -> Result<String, AuthError> {
        let header = JwtHeader {
            alg: "EdDSA".to_string(),
            typ: Some("JWT".to_string()),
            kid: kid.map(|s| s.to_string()),
            crit: None,
            b64: None,
        };

        let header_json = serde_json::to_vec(&header)
            .map_err(|e| AuthError::KeyError(format!("Header JSON serialization error: {}", e)))?;
        let claims_json = serde_json::to_vec(claims)
            .map_err(|e| AuthError::KeyError(format!("Claims JSON serialization error: {}", e)))?;

        let header_b64 = base64url_encode(&header_json);
        let claims_b64 = base64url_encode(&claims_json);
        let payload = format!("{}.{}", header_b64, claims_b64);

        let signature = signing_key.sign(payload.as_bytes());
        let sig_b64 = base64url_encode(&signature.to_bytes());

        Ok(format!("{}.{}", payload, sig_b64))
    }

    /// Create and sign a JWT using an HMAC-SHA256 secret (enforces minimum 32-byte key).
    pub fn create_hmac_sha256(
        secret: &[u8],
        claims: &OidcClaims,
        kid: Option<&str>,
    ) -> Result<String, AuthError> {
        if secret.len() < HMAC_MIN_KEY_BYTES {
            return Err(AuthError::KeyError(format!(
                "HMAC-SHA256 secret is {} bytes; minimum is {} bytes (RFC 7518)",
                secret.len(),
                HMAC_MIN_KEY_BYTES
            )));
        }
        let header = JwtHeader {
            alg: "HS256".to_string(),
            typ: Some("JWT".to_string()),
            kid: kid.map(|s| s.to_string()),
            crit: None,
            b64: None,
        };

        let header_json = serde_json::to_vec(&header)
            .map_err(|e| AuthError::KeyError(format!("Header JSON serialization error: {}", e)))?;
        let claims_json = serde_json::to_vec(claims)
            .map_err(|e| AuthError::KeyError(format!("Claims JSON serialization error: {}", e)))?;

        let header_b64 = base64url_encode(&header_json);
        let claims_b64 = base64url_encode(&claims_json);
        let payload = format!("{}.{}", header_b64, claims_b64);

        let mac = hmac_sha256(secret, payload.as_bytes());
        let sig_b64 = base64url_encode(&mac);

        Ok(format!("{}.{}", payload, sig_b64))
    }
}

/// Compute HMAC-SHA256 (RFC 2104) via the RustCrypto `hmac` crate.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <hmac::Hmac<Sha256> as hmac::Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    hmac::Mac::update(&mut mac, data);
    hmac::Mac::finalize(mac).into_bytes().into()
}

/// Constant-time byte slice comparison to mitigate timing attacks.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    subtle::ConstantTimeEq::ct_eq(a, b).into()
}

/// RFC 4648 Base64URL encoding (unpadded).
pub fn base64url_encode(data: &[u8]) -> String {
    const CHARSET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut result = String::with_capacity(data.len().div_ceil(3) * 4);
    let (chunks, remainder) = data.as_chunks::<3>();

    for chunk in chunks {
        let b0 = chunk[0] as usize;
        let b1 = chunk[1] as usize;
        let b2 = chunk[2] as usize;

        result.push(CHARSET[b0 >> 2] as char);
        result.push(CHARSET[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        result.push(CHARSET[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        result.push(CHARSET[b2 & 0x3f] as char);
    }

    match remainder.len() {
        1 => {
            let b0 = remainder[0] as usize;
            result.push(CHARSET[b0 >> 2] as char);
            result.push(CHARSET[(b0 & 0x03) << 4] as char);
        }
        2 => {
            let b0 = remainder[0] as usize;
            let b1 = remainder[1] as usize;
            result.push(CHARSET[b0 >> 2] as char);
            result.push(CHARSET[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
            result.push(CHARSET[(b1 & 0x0f) << 2] as char);
        }
        _ => {}
    }

    result
}

/// Strict RFC 4648 / RFC 7515 unpadded Base64URL decoding.
///
/// Rejects padding (`=`), whitespace, non-URL-safe characters, and non-canonical
/// trailing unused bits.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, AuthError> {
    let raw = input.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len() * 3 / 4);

    let decode_char = |c: u8| -> Result<u8, AuthError> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(AuthError::Base64DecodeError(format!(
                "Invalid Base64URL character: {:?}",
                c as char
            ))),
        }
    };

    let (chunks, remainder) = raw.as_chunks::<4>();

    for chunk in chunks {
        let v0 = decode_char(chunk[0])? as u32;
        let v1 = decode_char(chunk[1])? as u32;
        let v2 = decode_char(chunk[2])? as u32;
        let v3 = decode_char(chunk[3])? as u32;

        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        bytes.push(((triple >> 16) & 0xff) as u8);
        bytes.push(((triple >> 8) & 0xff) as u8);
        bytes.push((triple & 0xff) as u8);
    }

    match remainder.len() {
        2 => {
            let v0 = decode_char(remainder[0])? as u32;
            let v1 = decode_char(remainder[1])? as u32;
            if (v1 & 0x0f) != 0 {
                return Err(AuthError::Base64DecodeError(
                    "Non-canonical trailing bits in Base64URL input".to_string(),
                ));
            }
            let double = (v0 << 18) | (v1 << 12);
            bytes.push(((double >> 16) & 0xff) as u8);
        }
        3 => {
            let v0 = decode_char(remainder[0])? as u32;
            let v1 = decode_char(remainder[1])? as u32;
            let v2 = decode_char(remainder[2])? as u32;
            if (v2 & 0x03) != 0 {
                return Err(AuthError::Base64DecodeError(
                    "Non-canonical trailing bits in Base64URL input".to_string(),
                ));
            }
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6);
            bytes.push(((triple >> 16) & 0xff) as u8);
            bytes.push(((triple >> 8) & 0xff) as u8);
        }
        1 => {
            return Err(AuthError::Base64DecodeError(
                "Invalid dangling single Base64URL character".to_string(),
            ));
        }
        _ => {}
    }

    Ok(bytes)
}
