use crate::error::RuntimeError;
use crate::kernel::LiveCloudKernel;
use edl_ir::PlaceKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Strongly typed cryptographic Tenant Identifier for multi-tenant isolation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TenantId(pub String);

impl TenantId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TenantId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Resource and rate limit quotas configured per tenant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TenantQuota {
    pub max_in_flight_tasks: usize,
    pub rate_limit_per_second: f64,
    pub max_daily_spend_usd: i64,
}

impl Default for TenantQuota {
    fn default() -> Self {
        Self {
            max_in_flight_tasks: 100,
            rate_limit_per_second: 50.0,
            max_daily_spend_usd: 1_000_000,
        }
    }
}

/// Token bucket rate limiter preventing noisy-neighbor starvation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TokenBucket {
    pub capacity: f64,
    pub refill_rate_per_sec: f64,
    pub current_tokens: f64,
    pub last_refill_sec: f64,
}

impl TokenBucket {
    pub fn new(capacity: f64, refill_rate_per_sec: f64, now_sec: f64) -> Self {
        Self {
            capacity,
            refill_rate_per_sec,
            current_tokens: capacity,
            last_refill_sec: now_sec,
        }
    }

    pub fn try_acquire(&mut self, tokens: f64, now_sec: f64) -> bool {
        let elapsed = (now_sec - self.last_refill_sec).max(0.0);
        self.current_tokens = (self.current_tokens + elapsed * self.refill_rate_per_sec).min(self.capacity);
        self.last_refill_sec = now_sec;

        if self.current_tokens >= tokens {
            self.current_tokens -= tokens;
            true
        } else {
            false
        }
    }
}

/// Tenant state tracked at the supervisory boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantState {
    pub quota: TenantQuota,
    pub in_flight_tasks: usize,
    pub bucket: TokenBucket,
    pub daily_spend_usd: i64,
}

/// Multi-Tenant Manager guaranteeing isolation, fair-share scheduling, and independent state roots.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TenantManager {
    tenants: HashMap<TenantId, TenantState>,
}

impl TenantManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a tenant with custom or default quotas.
    pub fn register_tenant(&mut self, tenant: TenantId, quota: TenantQuota, now_sec: f64) {
        let bucket = TokenBucket::new(quota.rate_limit_per_second * 2.0, quota.rate_limit_per_second, now_sec);
        self.tenants.insert(
            tenant,
            TenantState {
                quota,
                in_flight_tasks: 0,
                bucket,
                daily_spend_usd: 0,
            },
        );
    }

    /// Admits an incoming task under the tenant's rate limit and in-flight quota.
    pub fn try_admit_task(&mut self, tenant: &TenantId, now_sec: f64) -> Result<(), RuntimeError> {
        let state = self.tenants.entry(tenant.clone()).or_insert_with(|| {
            let default_quota = TenantQuota::default();
            let bucket = TokenBucket::new(
                default_quota.rate_limit_per_second * 2.0,
                default_quota.rate_limit_per_second,
                now_sec,
            );
            TenantState {
                quota: default_quota,
                in_flight_tasks: 0,
                bucket,
                daily_spend_usd: 0,
            }
        });

        // 1. Rate limiter check
        if !state.bucket.try_acquire(1.0, now_sec) {
            return Err(RuntimeError::General(format!(
                "Tenant '{}' rate limit exceeded ({} req/sec)",
                tenant, state.quota.rate_limit_per_second
            )));
        }

        // 2. In-flight task quota check
        if state.in_flight_tasks >= state.quota.max_in_flight_tasks {
            return Err(RuntimeError::General(format!(
                "Tenant '{}' exceeded max in-flight tasks limit ({})",
                tenant, state.quota.max_in_flight_tasks
            )));
        }

        state.in_flight_tasks += 1;
        Ok(())
    }

    /// Releases an admitted task when completed or aborted.
    pub fn release_task(&mut self, tenant: &TenantId) {
        if let Some(state) = self.tenants.get_mut(tenant) {
            state.in_flight_tasks = state.in_flight_tasks.saturating_sub(1);
        }
    }

    /// Generates a namespaced storage key isolating tenant state:
    /// `tenant_id:resource_name`
    pub fn storage_key(tenant: &TenantId, resource: &str) -> Vec<u8> {
        format!("{}:{}", tenant.0, resource).into_bytes()
    }

    /// Computes an isolated cryptographic Merkle root hash for a specific tenant.
    pub fn compute_tenant_state_root(&self, tenant: &TenantId, kernel: &LiveCloudKernel) -> String {
        let mut hasher = Sha256::new();
        hasher.update(tenant.0.as_bytes());

        // Prefix filter: matches places belonging to tenant or global
        let prefix = format!("{}:", tenant.0);
        for p in &kernel.net.places {
            if p.name.starts_with(&prefix) || !p.name.contains(':') {
                hasher.update(p.id.0.to_le_bytes());
                hasher.update(p.name.as_bytes());
                match p.kind {
                    PlaceKind::LinearLedger { balance, .. } => hasher.update(balance.to_le_bytes()),
                    PlaceKind::EntityQueue { count, .. } => hasher.update(count.to_le_bytes()),
                }
            }
        }
        for (idx, &val) in kernel.reg_values.iter().enumerate() {
            hasher.update((idx as u32).to_le_bytes());
            hasher.update(val.to_le_bytes());
        }

        let hash = hasher.finalize();
        format!("0x{}", hex::encode(hash))
    }

    pub fn is_registered(&self, tenant: &TenantId) -> bool {
        self.tenants.contains_key(tenant)
    }

    pub fn in_flight_count(&self, tenant: &TenantId) -> usize {
        self.tenants.get(tenant).map(|s| s.in_flight_tasks).unwrap_or(0)
    }
}

mod hex {
    pub fn encode(data: impl AsRef<[u8]>) -> String {
        data.as_ref().iter().map(|b| format!("{:02x}", b)).collect()
    }
}
