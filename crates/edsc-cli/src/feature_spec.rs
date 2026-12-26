//! `feature_spec` — Micro-SaaS feature scaffold for the `edsc` CLI.
//!
//! Implements a minimal health-check handler that returns `"OK"`.
//! Extend each `FeatureKind` arm as the product spec evolves.

use thiserror::Error;

// ── Domain error ────────────────────────────────────────────────────────────

/// Errors produced by feature-spec operations.
#[derive(Debug, Error)]
pub enum FeatureSpecError {
    #[error("unknown feature kind: {0}")]
    UnknownKind(String),
}

// ── Feature registry ─────────────────────────────────────────────────────────

/// Variants map 1-to-1 with micro-SaaS feature endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureKind {
    /// Liveness / readiness probe — always replies `"OK"`.
    HealthCheck,
}

impl FeatureKind {
    /// Parse a feature identifier from a raw string slug.
    pub fn from_slug(s: &str) -> Result<Self, FeatureSpecError> {
        match s {
            "health" | "healthcheck" | "health_check" => Ok(Self::HealthCheck),
            other => Err(FeatureSpecError::UnknownKind(other.to_owned())),
        }
    }
}

// ── Executor ─────────────────────────────────────────────────────────────────

/// Execute a feature and return its plain-text reply.
pub fn execute(kind: &FeatureKind) -> &'static str {
    match kind {
        FeatureKind::HealthCheck => "OK",
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_check_replies_ok() {
        let kind = FeatureKind::from_slug("health").expect("parse slug");
        assert_eq!(execute(&kind), "OK");
    }

    #[test]
    fn unknown_slug_is_error() {
        assert!(FeatureKind::from_slug("nonexistent").is_err());
    }
}
