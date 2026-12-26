use thiserror::Error;

/// Domain error types for enterprise authentication and authorization in AutoL.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("Malformed JWT token: {0}")]
    MalformedJwt(String),

    #[error("Invalid JWT header: {0}")]
    InvalidHeader(String),

    #[error("Invalid Base64URL encoding: {0}")]
    Base64DecodeError(String),

    #[error("Token expired: current time {current_time} exceeds expiration {exp}")]
    ExpiredToken { current_time: u64, exp: u64 },

    #[error("Token not yet valid: current time {current_time} is before nbf {nbf}")]
    TokenNotYetValid { current_time: u64, nbf: u64 },

    #[error("Invalid JWT claim '{claim}': {reason}")]
    InvalidClaim { claim: &'static str, reason: String },

    #[error("Cryptographic signature verification failed")]
    SignatureMismatch,

    #[error("Unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("Disallowed signature algorithm: {alg}")]
    DisallowedAlgorithm { alg: String },

    #[error("Algorithm mismatch: token uses '{token_alg}', key requires '{key_alg}'")]
    AlgorithmMismatch { token_alg: String, key_alg: String },

    #[error("Verification key not found for kid: {kid}")]
    KeyNotFound { kid: String },

    #[error("Verification key '{kid}' expired at {expired_at} (current time {current_time})")]
    KeyExpired {
        kid: String,
        expired_at: u64,
        current_time: u64,
    },

    #[error("Missing kid in token header")]
    MissingKeyId,

    #[error("Missing required jti claim for revocation tracking")]
    MissingJwtId,

    #[error("Issuer mismatch: token iss '{token_iss}' is not in allowed set {allowed:?}")]
    IssuerMismatch {
        token_iss: String,
        allowed: Vec<String>,
    },

    #[error("Audience mismatch: token aud '{token_aud}' is not in allowed set {allowed:?}")]
    AudienceMismatch {
        token_aud: String,
        allowed: Vec<String>,
    },

    #[error("Subject mismatch: token sub '{token_sub}' does not match expected '{expected}'")]
    SubjectMismatch {
        token_sub: String,
        expected: String,
    },

    #[error("Tenant mismatch: token tenant {token_tenant} does not match expected {expected_tenant}")]
    TenantMismatch {
        token_tenant: String,
        expected_tenant: String,
    },

    #[error("Missing required enterprise roles: required {required:?}, claims have {present:?}")]
    UnauthorizedRole {
        required: Vec<String>,
        present: Vec<String>,
    },

    #[error("Cryptographic key error: {0}")]
    KeyError(String),

    #[error("Token has been revoked: jti '{jti}', reason: {reason}")]
    TokenRevoked { jti: String, reason: String },

    #[error("JWKS JSON parse error: {0}")]
    JwksParseError(String),
}
