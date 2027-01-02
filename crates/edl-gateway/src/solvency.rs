use edl_ir::PlaceKind;
use edl_runtime::LiveCloudKernel;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// High-Assurance Financial Solvency Guard for Autonomous Tool Calls
///
/// Prevents AI agents from burning corporate funds beyond authorized limits
/// and guarantees Petri Net constitutional invariants ($Ledger >= floor)
/// are mathematically preserved before tool execution.
#[derive(Debug)]
pub struct SolvencyGuard {
    pub enterprise_name: String,
    session_spend: RwLock<HashMap<String, i128>>,
    unverified_velocity_caps: RwLock<HashMap<String, i128>>,
}

impl SolvencyGuard {
    pub fn new(enterprise_name: &str) -> Self {
        Self {
            enterprise_name: enterprise_name.to_string(),
            session_spend: RwLock::new(HashMap::new()),
            unverified_velocity_caps: RwLock::new(HashMap::new()),
        }
    }

    fn canonical_actor(actor_name: &str) -> String {
        actor_name.trim().to_ascii_lowercase()
    }

    /// Registers a strict compute velocity cap on an unverified actor/tenant
    /// to mitigate triangulation fraud before payment settlement clears.
    pub fn set_unverified_velocity_cap(&self, actor_name: &str, cap: i128) {
        if let Ok(mut map) = self.unverified_velocity_caps.write() {
            map.insert(Self::canonical_actor(actor_name), cap.max(0));
        }
    }

    /// Removes the unverified velocity cap once actor/tenant payment clears.
    pub fn clear_unverified_velocity_cap(&self, actor_name: &str) {
        if let Ok(mut map) = self.unverified_velocity_caps.write() {
            map.remove(&Self::canonical_actor(actor_name));
        }
    }

    /// Evaluates whether an actor has sufficient authorized budget and the enterprise
    /// ledger preserves its floor invariant before executing a paid tool.
    pub fn check_and_deduct_tool_spend(
        &self,
        actor_name: &str,
        spend_cap: Option<&(String, i128)>,
        tool_cost: Option<&(String, i128)>,
        kernel: &Arc<RwLock<LiveCloudKernel>>,
    ) -> Result<(), crate::GatewayError> {
        self.check_and_deduct_tool_spend_inner(actor_name, spend_cap, tool_cost, kernel)
            .map_err(crate::GatewayError::Domain)
    }

    fn check_and_deduct_tool_spend_inner(
        &self,
        actor_name: &str,
        spend_cap: Option<&(String, i128)>,
        tool_cost: Option<&(String, i128)>,
        kernel: &Arc<RwLock<LiveCloudKernel>>,
    ) -> Result<(), String> {
        let canonical_actor = Self::canonical_actor(actor_name);
        if canonical_actor.is_empty() {
            return Err("INVALID_ACTOR_NAME: Actor name cannot be empty".to_string());
        }

        let (cost_ledger, cost_amount) = match tool_cost {
            Some((_, c)) if *c < 0 => {
                return Err(format!(
                    "INVALID_TOOL_COST: Negative tool cost {} is forbidden for actor '{}'",
                    c, canonical_actor
                ));
            }
            Some((l, c)) if *c > 0 => (l.trim_start_matches('$'), *c),
            _ => return Ok(()),
        };

        // Hold session_spend write lock across cap check, kernel deduction, and spend update
        // to eliminate TOCTOU race conditions across concurrent tool invocations.
        let mut spend_lock = self.session_spend.write().map_err(|e| e.to_string())?;

        // 1. Verify unverified velocity cap (triangulation fraud defense) and actor-level spend cap
        let current_spend = spend_lock.get(&canonical_actor).copied().unwrap_or(0);
        let next_spend = current_spend.checked_add(cost_amount).ok_or_else(|| {
            format!(
                "SOLVENCY_OVERFLOW: Spend addition overflow for actor '{}' (current: {}, cost: {})",
                canonical_actor, current_spend, cost_amount
            )
        })?;

        if let Ok(vel_lock) = self.unverified_velocity_caps.read() {
            if let Some(vel_cap) = vel_lock.get(&canonical_actor) {
                if next_spend > *vel_cap {
                    return Err(format!(
                        "UNVERIFIED_VELOCITY_CAP_EXCEEDED: Unverified actor '{}' capped at {} (attempted cumulative spend: {})",
                        canonical_actor, vel_cap, next_spend
                    ));
                }
            }
        }

        if let Some((cap_ledger, cap_limit)) = spend_cap {
            let clean_cap_ledger = cap_ledger.trim_start_matches('$');
            if clean_cap_ledger != cost_ledger {
                return Err(format!(
                    "BUDGET_SEGREGATION_VIOLATION: Actor '{}' is capped to ${}, cannot spend from ${}",
                    canonical_actor, clean_cap_ledger, cost_ledger
                ));
            }
            if next_spend > *cap_limit {
                return Err(format!(
                    "SOLVENCY_CAP_EXCEEDED: Actor '{}' budget cap {} for ${} exceeded with attempted spend {} (current session spend: {})",
                    canonical_actor, cap_limit, clean_cap_ledger, cost_amount, current_spend
                ));
            }
        }

        // 2. Verify and atomically deduct from Enterprise Linear Ledger in Kernel
        {
            let mut k_lock = kernel.write().map_err(|e| e.to_string())?;
            let mut ledger_found = false;

            for place in &k_lock.net.places {
                let clean_place_name = place.name.trim_start_matches('$');
                if clean_place_name == cost_ledger {
                    ledger_found = true;
                    if let PlaceKind::LinearLedger { balance, floor, .. } = &place.kind {
                        let prospective_balance = balance.checked_sub(cost_amount).ok_or_else(|| {
                            format!(
                                "SOLVENCY_UNDERFLOW: Deducting {} from ${} balance {} underflows",
                                cost_amount, cost_ledger, balance
                            )
                        })?;
                        if prospective_balance < *floor {
                            return Err(format!(
                                "CONSTITUTIONAL_FLOOR_VIOLATION: Deducting {} from ${} would result in balance {}, violating invariant floor {}",
                                cost_amount, cost_ledger, prospective_balance, floor
                            ));
                        }
                        break;
                    }
                }
            }

            if !ledger_found {
                return Err(format!(
                    "LEDGER_NOT_FOUND: Cost ledger '${}' not found in enterprise Petri Net places",
                    cost_ledger
                ));
            }
            // Journaled deduction (replayable, counted as operating burn).
            let attribution = k_lock.attribution_for_actor(&canonical_actor);
            k_lock.charge_operating_cost_attributed(cost_ledger, cost_amount, "tool_execution", attribution.as_deref())?;
        }

        // 3. Update session spend accumulator for the canonical actor while still holding write lock
        let entry = spend_lock.entry(canonical_actor.clone()).or_insert(0);
        *entry = entry.checked_add(cost_amount).ok_or_else(|| {
            format!("SOLVENCY_OVERFLOW: Accumulator overflow for actor '{}'", canonical_actor)
        })?;

        Ok(())
    }

    /// Queries current cumulative session spend for an actor
    pub fn get_actor_spend(&self, actor_name: &str) -> i128 {
        let canonical = Self::canonical_actor(actor_name);
        self.session_spend
            .read()
            .ok()
            .and_then(|s| s.get(&canonical).copied())
            .unwrap_or(0)
    }
}
