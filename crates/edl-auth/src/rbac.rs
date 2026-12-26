use crate::error::AuthError;
use crate::jwt::OidcClaims;

/// Enterprise Role-Based Access Control (RBAC) guard.
#[derive(Debug, Clone, Copy, Default)]
pub struct RbacGuard;

impl RbacGuard {
    /// Ensure the authenticated subject possesses at least one of the allowed roles.
    pub fn require_any(claims: &OidcClaims, allowed: &[&str]) -> Result<(), AuthError> {
        let has_role = claims.roles.iter().any(|r| allowed.contains(&r.as_str()));
        if !has_role {
            return Err(AuthError::UnauthorizedRole {
                required: allowed.iter().map(|s| s.to_string()).collect(),
                present: claims.roles.clone(),
            });
        }
        Ok(())
    }

    /// Ensure the authenticated subject possesses all required roles.
    pub fn require_all(claims: &OidcClaims, required: &[&str]) -> Result<(), AuthError> {
        let missing: Vec<String> = required
            .iter()
            .filter(|&req| !claims.roles.iter().any(|r| r == req))
            .map(|s| s.to_string())
            .collect();

        if !missing.is_empty() {
            return Err(AuthError::UnauthorizedRole {
                required: missing,
                present: claims.roles.clone(),
            });
        }
        Ok(())
    }

    /// Validate authorization for financial token transitions or allocations.
    /// - Exceeding $100,000 (10,000,000 cents) mandates `TreasurySteward` or `CFO`.
    /// - Exceeding $10,000 (1,000,000 cents) mandates `FinanceManager`, `TreasurySteward`, or `CFO`.
    pub fn validate_spend_authorization(
        claims: &OidcClaims,
        amount_cents: u64,
    ) -> Result<(), AuthError> {
        if amount_cents >= 10_000_000 {
            Self::require_any(claims, &["TreasurySteward", "CFO", "SuperAdmin"])
        } else if amount_cents >= 1_000_000 {
            Self::require_any(
                claims,
                &["FinanceManager", "TreasurySteward", "CFO", "SuperAdmin"],
            )
        } else {
            Ok(())
        }
    }

    /// Validate authorization for Petri Net structural topology mutations or hot-swaps.
    /// Mandates `EnterpriseArchitect` or `ClusterAdmin`.
    pub fn validate_topology_mutation(claims: &OidcClaims) -> Result<(), AuthError> {
        Self::require_any(claims, &["EnterpriseArchitect", "ClusterAdmin", "SuperAdmin"])
    }

    /// Validate authorization to claim and execute a human-in-the-loop task.
    pub fn validate_task_claim(claims: &OidcClaims, required_role: &str) -> Result<(), AuthError> {
        Self::require_any(claims, &[required_role, "ClusterAdmin", "SuperAdmin"])
    }
}
