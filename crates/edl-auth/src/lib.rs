#![forbid(unsafe_code)]

//! Enterprise Zero-Trust Identity, OIDC JWT validation, and RBAC authorization for AutoL.

pub mod error;
pub mod jwks;
pub mod jwt;
pub mod rbac;
pub mod revocation;

pub use error::AuthError;
pub use jwks::{JwksKey, JwksKeySet, JwksRefresher};
pub use jwt::{
    base64url_decode, base64url_encode, hmac_sha256, JwtHeader, JwtToken, JwtValidation,
    OidcClaims, HMAC_MIN_KEY_BYTES, MAX_JWT_BYTES, RSA_MIN_MODULUS_BITS, SUPPORTED_ALGORITHMS,
};
pub use rbac::RbacGuard;
pub use revocation::{RevocationEntry, RevocationLedger};
