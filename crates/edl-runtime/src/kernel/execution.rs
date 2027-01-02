#![forbid(unsafe_code)]

use super::{
    deterministic_actor_outcome, DispatchReceipt, LiveCloudKernel, PendingTask, TaskClaim,
    TaskSubmission, MAX_CLAIM_RENEWALS,
};
use crate::error::PrimitiveError;
use crate::wal::WalRecord;
use edl_ast::{ComparisonOp, ProbeSource};
use edl_ir::{ActorSpec, PlaceKind, TransitionId, TransitionTargetKind};
use edl_wasm_guard::WasmDecision;

impl LiveCloudKernel {
    pub fn try_lock_and_dispatch(
        &mut self,
        transition_id: TransitionId,
    ) -> Result<DispatchReceipt, crate::RuntimeError> {
        self.try_lock_and_dispatch_signed(transition_id, None, None)
    }

    pub fn try_lock_and_dispatch_signed(
        &mut self,
        transition_id: TransitionId,
        decision_card: Option<&edl_assurance::HumanDecisionCard>,
        signature_bytes: Option<&[u8; 64]>,
    ) -> Result<DispatchReceipt, crate::RuntimeError> {
        self.try_lock_and_dispatch_signed_inner(transition_id, decision_card, signature_bytes)
            .map_err(crate::RuntimeError::Domain)
    }

    fn try_lock_and_dispatch_signed_inner(
        &mut self,
        transition_id: TransitionId,
        decision_card: Option<&edl_assurance::HumanDecisionCard>,
        signature_bytes: Option<&[u8; 64]>,
    ) -> Result<DispatchReceipt, String> {
        let tid_idx = transition_id.0 as usize;
        let t = self
            .net
            .transitions
            .get(tid_idx)
            .ok_or_else(|| format!("Invalid transition id {}", tid_idx))?
            .clone();

        if self.is_deprecated_intake(&t) {
            return Err(format!(
                "DEPRECATED_INTAKE: transition '{}' would move work into a deprecated workflow",
                t.name
            ));
        }
        if self.is_unselected_variant(&t) {
            return Err(format!(
                "NICHE_ROUTING: transition '{}' is not the variant selected for the next unit of work",
                t.name
            ));
        }
        if let (TransitionTargetKind::Actor(a), Some(task)) = (&t.target, &t.task) {
            let missing: Vec<&str> = task
                .requires
                .iter()
                .filter(|c| !a.capabilities.contains(c))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "CAPABILITY_MISSING: actor '{}' lacks [{}] required by transition '{}'",
                    a.name,
                    missing.join(", "),
                    t.name
                ));
            }
        }

        // 1. Check source place tokens
        if let PlaceKind::EntityQueue { count: 0, .. } =
            self.net.places[t.source_place.0 as usize].kind
        {
            return Err("Source place has no tokens available".to_string());
        }

        // 1b. Check inhibitor arcs
        for inh_pid in &t.inhibitors {
            let count = match self.net.places[inh_pid.0 as usize].kind {
                PlaceKind::EntityQueue { count, .. } => count,
                PlaceKind::LinearLedger { balance, .. } => {
                    if balance > 0 {
                        1
                    } else {
                        0
                    }
                }
            };
            if count > 0 {
                return Err(format!(
                    "Transition is inhibited by place {}",
                    self.net.places[inh_pid.0 as usize].name
                ));
            }
        }

        // 1c. Cryptographic Steward Replay Protection & Nonce Verification
        let decision_card_id = if let Some(card) = decision_card {
            let trimmed_card_id = card.card_id.trim();
            if trimmed_card_id.is_empty() {
                return Err("INVALID_DECISION_CARD: card_id cannot be empty".to_string());
            }
            if card.proposed_spend_usd < 0 {
                return Err(format!(
                    "INVALID_DECISION_CARD: proposed_spend_usd cannot be negative ({})",
                    card.proposed_spend_usd
                ));
            }
            if self.executed_card_ids.contains(trimmed_card_id) {
                return Err(format!(
                    "REPLAY_ATTACK_DETECTED: Decision card '{}' has already been executed",
                    trimmed_card_id
                ));
            }
            if self.in_flight_card_ids.contains(trimmed_card_id) {
                return Err(format!(
                    "REPLAY_ATTACK_DETECTED: Decision card '{}' is currently in-flight",
                    trimmed_card_id
                ));
            }
            if let Some(exp) = card.expires_at_sec {
                if !exp.is_finite() || exp < 0.0 || self.clock_sec > exp {
                    return Err(format!("DECISION_CARD_EXPIRED: Decision card '{}' expired or invalid ttl ({:?}, current clock: {:.2}s)", trimmed_card_id, exp, self.clock_sec));
                }
            }
            Some(trimmed_card_id.to_string())
        } else {
            None
        };

        // 1d. Check actor pool concurrency capacity with closed-loop autoscaling
        if let TransitionTargetKind::Actor(ref a) = t.target {
            let source_queue_len = match self.net.places[t.source_place.0 as usize].kind {
                PlaceKind::EntityQueue { count, .. } => count as f64,
                _ => 1.0,
            };

            let runway_days = self.calculate_solvency_runway_days();

            let active_capacity = if a.scale_policy.is_some() {
                if let Some(scaler) = self.role_autoscalers.get_mut(&a.name) {
                    scaler.compute_desired_workers(source_queue_len, self.clock_sec, runway_days)
                        as u64
                } else if a.shifts > 1 {
                    (a.headcount / a.shifts as u64).max(1)
                } else {
                    a.headcount.max(1)
                }
            } else if a.shifts > 1 {
                (a.headcount / a.shifts as u64).max(1)
            } else if a.headcount == 0 {
                1
            } else {
                a.headcount
            };
            let in_flight = self.actor_in_flight.get(&a.name).copied().unwrap_or(0);
            if in_flight >= active_capacity {
                return Err(format!(
                    "Actor pool '{}' capacity saturated ({}/{} active across {} shifts)",
                    a.name,
                    in_flight,
                    active_capacity,
                    a.shifts.max(1)
                ));
            }

            // Cryptographic Steward Signature Verification
            if self.revoked_stewards.contains(&a.name) {
                return Err(format!(
                    "STEWARD_REVOKED: Cryptographic credentials for steward '{}' have been revoked",
                    a.name
                ));
            }
            if let Some(key) = self.steward_keys.get(&a.name) {
                let card = decision_card.ok_or_else(|| {
                    format!("CRYPTOGRAPHIC_STEWARD_REQUIRED: Transition '{}' requires signed HumanDecisionCard for actor '{}'", t.name, a.name)
                })?;
                let sig = signature_bytes.ok_or_else(|| {
                    format!("CRYPTOGRAPHIC_SIGNATURE_REQUIRED: Missing 64-byte Ed25519 signature for actor '{}'", a.name)
                })?;
                let steward = edl_assurance::HumanStewardDriver::new(*key);
                steward.verify_decision(card, sig).map_err(|e| {
                    format!(
                        "CRYPTOGRAPHIC_SIGNATURE_FAILED for actor '{}': {}",
                        a.name, e
                    )
                })?;
                if !card.approved {
                    return Err(format!(
                        "STEWARD_REJECTED: Actor '{}' explicitly rejected decision card '{}'",
                        a.name, card.card_id
                    ));
                }
            } else if self.strict_steward_mode
                && (self.is_steward_seat(&a.name)
                    || a.driver.contains("steward")
                    || a.level.as_deref() == Some("L10")
                    || a.level
                        .as_deref()
                        .map(|l| l.to_ascii_lowercase().contains("steward"))
                        .unwrap_or(false))
            {
                return Err(format!("STRICT_STEWARD_VIOLATION: L10/Steward actor '{}' has no registered cryptographic key", a.name));
            }
        }

        // 2. Evaluate dynamic spends
        let mut spend_evals = Vec::new();
        for s in &t.spends {
            let amt = s.weight.evaluate(&self.reg_values);
            let place = &self.net.places[s.place.0 as usize];
            if amt < 0 {
                return Err(format!(
                    "NEGATIVE_SPEND_REJECTED: Evaluated spend on {} is negative: {}",
                    place.name, amt
                ));
            }
            if let PlaceKind::LinearLedger { balance, floor, .. } = place.kind {
                // Run Wasm Constitution Pre-Commit Gate if guard is configured
                if let Some(ref guard) = self.wasm_guard {
                    let decision =
                        guard.verify_floor_and_separation_i128(balance, amt, floor, 1, 2)?;
                    match decision {
                        WasmDecision::Permit => {}
                        WasmDecision::SolvencyFloorBreached => {
                            return Err(format!(
                                "WASM_TRAP_01: Solvency Floor Breached on {}",
                                place.name
                            ));
                        }
                        WasmDecision::AdversarialSeparationViolation => {
                            return Err(format!(
                                "WASM_TRAP_02: Adversarial Separation Violation on {}",
                                place.name
                            ));
                        }
                    }
                }

                if balance < amt || (balance - amt) < floor {
                    return Err(format!(
                        "Insufficient balance in {} for spend {}",
                        place.name, amt
                    ));
                }

                // STL Quantitative Invariant Guard: Prevent immediate solvency cliff under continuous operational burn
                if let PlaceKind::LinearLedger { burn_rate_daily, .. } = place.kind {
                    if burn_rate_daily > 0.0 {
                        let rho = edl_controllers::StlRobustnessMetric::solvency_margin_days(
                            balance - amt,
                            floor,
                            burn_rate_daily,
                        );
                        if rho < 0.0 {
                            return Err(format!(
                                "STL_SOLVENCY_VIOLATION: Spend of {} on {} breaches solvency margin (rho = {:.2} days)",
                                amt, place.name, rho
                            ));
                        }
                    }
                }
            }
            spend_evals.push((s.place, amt));
        }

        // Verify steward spend authorization limit if a decision card was provided
        if let Some(card) = decision_card {
            let total_spend: i128 = spend_evals.iter().map(|(_, amt)| *amt).sum();
            if card.proposed_spend_usd < total_spend {
                return Err(format!(
                    "STEWARD_SPEND_LIMIT_EXCEEDED: Decision card '{}' authorized up to ${}, but transition '{}' requires ${}",
                    card.card_id, card.proposed_spend_usd, t.name, total_spend
                ));
            }
        }

        // 3. Evaluate dynamic settles
        let mut settle_evals = Vec::new();
        for st in &t.settles {
            let amt = st.weight.evaluate(&self.reg_values);
            if amt < 0 {
                return Err(format!(
                    "NEGATIVE_SETTLEMENT_REJECTED: Evaluated settlement from {} to {} is negative: {}",
                    self.net.places[st.from_place.0 as usize].name,
                    self.net.places[st.to_place.0 as usize].name,
                    amt
                ));
            }

            let from_place = &self.net.places[st.from_place.0 as usize];
            if let PlaceKind::LinearLedger { balance, floor, .. } = from_place.kind {
                if balance < amt || (balance - amt) < floor {
                    return Err(format!(
                        "Insufficient balance in {} for settlement {} (balance: {}, floor: {})",
                        from_place.name, amt, balance, floor
                    ));
                }
            }
            settle_evals.push((st.from_place, st.to_place, amt));
        }

        // 4. Atomically deduct input token, spends, and escrow settles
        match &mut self.net.places[t.source_place.0 as usize].kind {
            PlaceKind::EntityQueue { count, .. } => *count -= 1,
            PlaceKind::LinearLedger { balance, .. } => *balance -= 1,
        }

        for (pid, amt) in &spend_evals {
            if let PlaceKind::LinearLedger { balance, .. } =
                &mut self.net.places[pid.0 as usize].kind
            {
                *balance -= amt;
            }
        }

        // 2PL Escrow: Deduct settle amounts from from_place atomically at t_start
        for (from_pid, _to_pid, amt) in &settle_evals {
            if let PlaceKind::LinearLedger { balance, .. } =
                &mut self.net.places[from_pid.0 as usize].kind
            {
                *balance -= amt;
            }
        }

        // 4b. Track in-flight actor capacity
        if let TransitionTargetKind::Actor(ref a) = t.target {
            *self.actor_in_flight.entry(a.name.clone()).or_insert(0) += 1;
            if let Some(scaler) = self.role_autoscalers.get_mut(&a.name) {
                scaler.on_task_started();
            }
        }

        // 5. Append WAL
        let wal_spends: Vec<(u32, i128)> = spend_evals.iter().map(|(p, a)| (p.0, *a)).collect();
        self.journal(WalRecord::TokenLocked {
            seq: 0,
            transition_id: transition_id.0,
            source_place: t.source_place.0,
            spends: wal_spends,
            timestamp_sec: self.clock_sec as u64,
        });

        let actor_name = match &t.target {
            TransitionTargetKind::Actor(a) => Some(a.name.clone()),
            _ => None,
        };

        if let Some(ref cid) = decision_card_id {
            self.in_flight_card_ids.insert(cid.clone());
            if let Some(exp) = decision_card.and_then(|c| c.expires_at_sec) {
                self.in_flight_card_expiry.insert(cid.clone(), exp.max(0.0) as u64);
            }
        }

        let effective_ok_place = t.ok_place.or(match t.target {
            edl_ir::TransitionTargetKind::DirectState(pid) => Some(pid),
            _ => None,
        });

        Ok(DispatchReceipt {
            transition_id,
            spends: spend_evals,
            settles: settle_evals,
            ok_place: effective_ok_place,
            err_place: t.err_place,
            actor_name,
            decision_card_id,
            leased_at_sec: Some(self.clock_sec),
        })
    }

    pub fn list_pending_tasks(&self) -> Vec<PendingTask> {
        let mut tasks = Vec::new();
        for (idx, t) in self.net.transitions.iter().enumerate() {
            let available = match self.net.places[t.source_place.0 as usize].kind {
                PlaceKind::EntityQueue { count, .. } => count > 0,
                PlaceKind::LinearLedger { balance, .. } => balance > 0,
            };
            if !available || self.is_deprecated_intake(t) || self.is_unselected_variant(t) {
                continue;
            }
            let inhibited =
                t.inhibitors
                    .iter()
                    .any(|inh_pid| match self.net.places[inh_pid.0 as usize].kind {
                        PlaceKind::EntityQueue { count, .. } => count > 0,
                        PlaceKind::LinearLedger { balance, .. } => balance > 0,
                    });
            if inhibited {
                continue;
            }

            let (actor_name, req_sig) = match &t.target {
                TransitionTargetKind::Actor(a) => {
                    let req = self.steward_keys.contains_key(&a.name)
                        || (self.strict_steward_mode
                            && (self.is_steward_seat(&a.name)
                                || a.driver.contains("steward")
                                || a.level.as_deref() == Some("L10")
                                || a.level
                                    .as_deref()
                                    .map(|l| l.to_ascii_lowercase().contains("steward"))
                                    .unwrap_or(false)));
                    (Some(a.name.clone()), req)
                }
                _ => (None, false),
            };

            let spends = t
                .spends
                .iter()
                .map(|s| {
                    (
                        self.net.places[s.place.0 as usize].name.clone(),
                        s.weight.evaluate(&self.reg_values),
                    )
                })
                .collect();

            tasks.push(PendingTask {
                task_id: idx as u64 + 1,
                transition_id: idx as u32,
                transition_name: t.name.clone(),
                actor_name,
                source_place: self.net.places[t.source_place.0 as usize].name.clone(),
                ok_place: t
                    .ok_place
                    .or(match t.target {
                        edl_ir::TransitionTargetKind::DirectState(pid) => Some(pid),
                        _ => None,
                    })
                    .map(|p| self.net.places[p.0 as usize].name.clone()),
                err_place: t
                    .err_place
                    .map(|p| self.net.places[p.0 as usize].name.clone()),
                spends,
                requires_signature: req_sig,
                revokes: t
                    .ok_place
                    .is_some_and(|ok| self.net.revocations.iter().any(|(pid, _)| *pid == ok)),
            });
        }
        tasks
    }

    pub fn claim_task(&mut self, actor_name: &str) -> Result<TaskClaim, crate::RuntimeError> {
        let lease = self.default_lease_sec();
        self.claim_task_with_ttl(actor_name, lease)
    }

    pub fn claim_task_with_ttl(
        &mut self,
        actor_name: &str,
        ttl_sec: f64,
    ) -> Result<TaskClaim, crate::RuntimeError> {
        self.claim_task_inner(actor_name, None, ttl_sec)
            .map_err(crate::RuntimeError::Domain)
    }

    /// Claims a specific priority-selected pending transition assigned to `actor_name`,
    /// preventing lower-priority queues from starving higher-priority work for the same actor.
    pub fn claim_transition_task(
        &mut self,
        actor_name: &str,
        transition_id: u32,
    ) -> Result<TaskClaim, crate::RuntimeError> {
        let lease = self.default_lease_sec();
        self.claim_task_inner(actor_name, Some(transition_id), lease)
            .map_err(crate::RuntimeError::Domain)
    }

    fn claim_task_inner(
        &mut self,
        actor_name: &str,
        preferred_transition_id: Option<u32>,
        ttl_sec: f64,
    ) -> Result<TaskClaim, String> {
        self.reap_expired_claims();
        let tasks = self.list_pending_tasks();
        let target_task = tasks
            .into_iter()
            .find(|t| {
                t.actor_name.as_deref() == Some(actor_name)
                    && preferred_transition_id.is_none_or(|id| t.transition_id == id)
            })
            .ok_or_else(|| format!("No pending tasks available for actor '{}'", actor_name))?;

        let tid = TransitionId(target_task.transition_id);
        // The lease lasts at least as long as the task's declared SLA (e.g. a one-hour contractor
        // milestone), so an honest worker is never reaped mid-task by the 5-minute default.
        let sla = self.net.transitions[tid.0 as usize]
            .task
            .as_ref()
            .map_or(0.0, |t| t.sla_seconds as f64);
        let ttl_sec = ttl_sec.max(sla);
        let receipt = self.try_lock_and_dispatch(tid)?;

        self.next_task_id += 1;
        let task_id = self.next_task_id;

        let total_spend: i128 = receipt.spends.iter().map(|(_, amt)| *amt).sum();
        let claim = TaskClaim {
            task_id,
            transition_id: target_task.transition_id,
            actor_name: actor_name.to_string(),
            max_spend_usd: total_spend,
            leased_at_sec: self.clock_sec,
            ttl_sec,
        };

        self.active_claims.insert(task_id, (claim.clone(), receipt));
        Ok(claim)
    }

    /// Renews a live lease for its holder, restarting the lease clock. Refused for other actors,
    /// for expired or unknown claims, and after [`MAX_CLAIM_RENEWALS`] renewals.
    pub fn renew_claim(&mut self, task_id: u64, actor_name: &str) -> Result<TaskClaim, crate::RuntimeError> {
        self.renew_claim_inner(task_id, actor_name).map_err(crate::RuntimeError::Domain)
    }

    fn renew_claim_inner(&mut self, task_id: u64, actor_name: &str) -> Result<TaskClaim, String> {
        self.reap_expired_claims();
        let active = &self.active_claims;
        self.claim_renewals.retain(|id, _| active.contains_key(id));
        let now = self.clock_sec;
        let used = self.claim_renewals.get(&task_id).copied().unwrap_or(0);
        let (claim, _) = self
            .active_claims
            .get_mut(&task_id)
            .ok_or_else(|| format!("CLAIM_NOT_ACTIVE: task {} has no live lease (expired or unknown)", task_id))?;
        if claim.actor_name != actor_name {
            return Err(format!("CLAIM_NOT_OWNED: task {} is leased to another actor", task_id));
        }
        let max_renewals = self.net.policy_num("renewals").map_or(MAX_CLAIM_RENEWALS, |v| v as u32);
        if used >= max_renewals {
            return Err(format!(
                "CLAIM_RENEWAL_LIMIT: task {} was already renewed {} times",
                task_id, used
            ));
        }
        claim.leased_at_sec = now;
        let renewed = claim.clone();
        *self.claim_renewals.entry(task_id).or_insert(0) += 1;
        Ok(renewed)
    }

    pub fn reap_expired_claims(&mut self) -> Vec<u64> {
        let now = self.clock_sec;
        let mut expired = Vec::new();
        for (task_id, (claim, _)) in &self.active_claims {
            if now >= (claim.leased_at_sec + claim.ttl_sec) {
                expired.push(*task_id);
            }
        }
        for tid in &expired {
            if let Some((claim, receipt)) = self.active_claims.remove(tid) {
                self.abort_dispatch(&receipt);
                // Missing the lease (the SLA) is a conduct event, whoever held it.
                self.journal(WalRecord::ConductRecorded {
                    seq: 0,
                    actor: claim.actor_name.clone(),
                    kind: "lease_expired".to_string(),
                    timestamp_sec: self.clock_sec as u64,
                });
            }
        }
        expired
    }

    pub fn submit_task(&mut self, submission: TaskSubmission) -> Result<(), crate::RuntimeError> {
        self.submit_task_inner(submission).map_err(crate::RuntimeError::Domain)
    }

    fn submit_task_inner(&mut self, submission: TaskSubmission) -> Result<(), String> {
        self.reap_expired_claims();
        let (claim, receipt) = self
            .active_claims
            .remove(&submission.task_id)
            .ok_or_else(|| format!("Invalid or expired task claim id {}", submission.task_id))?;

        // 1. Ingress membrane: identity & routing invariants
        if submission.transition_id != receipt.transition_id.0 {
            let expected_tid = receipt.transition_id.0;
            self.active_claims
                .insert(submission.task_id, (claim, receipt));
            return Err(format!(
                "Mismatched transition_id: claim has {}, submission has {}",
                expected_tid, submission.transition_id
            ));
        }

        if submission.actor_name != claim.actor_name {
            let expected_actor = claim.actor_name.clone();
            self.active_claims
                .insert(submission.task_id, (claim, receipt));
            return Err(format!(
                "Mismatched actor_name: claim has '{}', submission has '{}'",
                expected_actor, submission.actor_name
            ));
        }

        // 2. Ingress membrane: physical time monotonicity
        if !submission.latency_sec.is_finite() || submission.latency_sec < 0.0 {
            self.active_claims
                .insert(submission.task_id, (claim, receipt));
            return Err(format!(
                "Invalid latency_sec: must be non-negative finite float, got {}",
                submission.latency_sec
            ));
        }

        // 3. Extract optional offboarding target BEFORE wrapping payload in Untrusted<T>
        let revoke_target: Option<String> = submission
            .payload
            .get("revoke_actor")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // 3a. Ingress Untrusted<Value> validation
        let untrusted = edl_assurance::Untrusted::new(submission.payload);
        if let Some(err_msg) = untrusted.inspect().get("error") {
            if !err_msg.is_null() && submission.passed {
                self.active_claims
                    .insert(submission.task_id, (claim, receipt));
                return Err(format!(
                    "Untrusted payload contains error but passed=true: {:?}",
                    err_msg
                ));
            }
        }

        // 3b. Code Elegance Sieve, when the task opts in with the `code_elegance` verify gate
        let elegance_gate = self
            .net
            .transitions
            .get(receipt.transition_id.0 as usize)
            .and_then(|t| t.task.as_ref())
            .is_some_and(|d| d.verify.iter().any(|g| g == "code_elegance"));
        if submission.passed && elegance_gate {
            if let Some(code_val) = untrusted
                .inspect()
                .get("code")
                .or_else(|| untrusted.inspect().get("source"))
            {
                if let Some(code_str) = code_val.as_str() {
                    if let Err(e) = edl_assurance::CodeEleganceSieve::evaluate(code_str, 50, 50) {
                        self.active_claims
                            .insert(submission.task_id, (claim, receipt));
                        return Err(format!("CODE_ELEGANCE_DEFICIT: {}", e));
                    }
                }
            }
        }

        // 4. Totalitarian Proof-of-Execution Verification
        let proof = match submission.proof.as_ref() {
            Some(p) => p,
            None => {
                self.active_claims
                    .insert(submission.task_id, (claim, receipt));
                return Err(
                    "MISSING_PROOF_OF_EXECUTION: Task completion strictly mandates valid ExecutionProof"
                        .to_string(),
                );
            }
        };
        let maker_driver = claim.actor_name.as_str();
        let dual_control_above = self.dual_control_above();
        let dual_control_mandated = receipt.spends.iter().map(|(_, a)| *a).sum::<i128>() > dual_control_above
            || self.strict_steward_mode;

        let verify_res = if submission.passed {
            proof.verify_totalitarian(maker_driver, None, dual_control_mandated)
        } else {
            proof.verify_failure_submission(maker_driver, None)
        };
        if let Err(e) = verify_res {
            self.active_claims
                .insert(submission.task_id, (claim, receipt));
            return Err(format!("TOTALITARIAN_PROOF_REJECTED: {}", e));
        }

        // Independent review: a passed deliverable waits for another actor's approval before
        // it settles (payout); failures settle at once.
        if submission.passed && self.review_required(receipt.transition_id.0, &claim.actor_name) {
            self.pending_reviews.insert(submission.task_id, (claim, receipt, submission.latency_sec));
            return Ok(());
        }

        self.commit_transition_completion_with_target(
            &receipt,
            submission.passed,
            submission.latency_sec,
            revoke_target.as_deref(),
        )?;
        Ok(())
    }

    /// The declared seat of `actor` (the first transition assigned to it).
    pub fn actor_spec(&self, actor: &str) -> Option<&ActorSpec> {
        self.net.transitions.iter().find_map(|t| match &t.target {
            TransitionTargetKind::Actor(a) if a.name == actor => Some(a),
            _ => None,
        })
    }

    /// True when a passed submission of transition `tid` by `actor` needs an independent review:
    /// the task asks for one, or it needs a blind-spot capability `actor` has not proven yet.
    pub fn review_required(&self, tid: u32, actor: &str) -> bool {
        let Some(task) = self.net.transitions.get(tid as usize).and_then(|t| t.task.as_ref()) else { return false };
        if task.review {
            return true;
        }
        let Some(blind) = self.net.blind_spots.as_ref() else { return false };
        task.requires.iter().any(|c| {
            blind.capabilities.contains(c)
                && self.capability_proof.get(actor).and_then(|m| m.get(c)).copied().unwrap_or(0) < blind.proof
        })
    }

    /// An independent review of a pending deliverable. The reviewer must be a different actor
    /// on a different driver than the maker and not revoked; any actor kind may review. An
    /// approval settles the task (payout); a rejection fails it and records conduct. Journaled.
    pub fn review_task(&mut self, task_id: u64, reviewer: &str, approve: bool) -> Result<(), PrimitiveError> {
        let (claim, receipt, latency) =
            self.pending_reviews.get(&task_id).cloned().ok_or(PrimitiveError::NoPendingReview(task_id))?;
        if reviewer == claim.actor_name {
            return Err(PrimitiveError::SelfReview);
        }
        if self.revoked_stewards.contains(reviewer) {
            return Err(PrimitiveError::StewardRevoked(reviewer.into()));
        }
        let reviewer_spec = self.actor_spec(reviewer).ok_or_else(|| PrimitiveError::UnknownReviewer(reviewer.into()))?;
        if self.actor_spec(&claim.actor_name).is_some_and(|m| m.driver == reviewer_spec.driver) {
            return Err(PrimitiveError::SharedDriver { reviewer: reviewer.into(), driver: reviewer_spec.driver.clone() });
        }
        self.pending_reviews.remove(&task_id);
        let ts = self.clock_sec as u64;
        self.journal(WalRecord::ReviewRecorded {
            seq: 0,
            transition_id: receipt.transition_id.0,
            maker: claim.actor_name.clone(),
            reviewer: reviewer.to_string(),
            approved: approve,
            timestamp_sec: ts,
        });
        if !approve {
            self.journal(WalRecord::ConductRecorded {
                seq: 0,
                actor: claim.actor_name.clone(),
                kind: "rejected_by_review".to_string(),
                timestamp_sec: ts,
            });
        }
        self.commit_transition_completion(&receipt, approve, latency)
            .map_err(|e| PrimitiveError::Kernel(e.to_string()))
    }

    pub fn commit_transition_completion(
        &mut self,
        receipt: &DispatchReceipt,
        passed: bool,
        latency_sec: f64,
    ) -> Result<(), crate::RuntimeError> {
        self.commit_transition_completion_with_target(receipt, passed, latency_sec, None)
    }

    pub fn commit_transition_completion_with_target(
        &mut self,
        receipt: &DispatchReceipt,
        passed: bool,
        latency_sec: f64,
        revocation_target: Option<&str>,
    ) -> Result<(), crate::RuntimeError> {
        self.commit_transition_completion_with_target_inner(receipt, passed, latency_sec, revocation_target)
            .map_err(crate::RuntimeError::Domain)
    }

    fn commit_transition_completion_with_target_inner(
        &mut self,
        receipt: &DispatchReceipt,
        passed: bool,
        latency_sec: f64,
        revocation_target: Option<&str>,
    ) -> Result<(), String> {
        if let Some(leased_at) = receipt.leased_at_sec {
            let completion_time = leased_at + latency_sec;
            self.clock_sec = self.clock_sec.max(completion_time);
        } else {
            self.clock_sec += latency_sec;
        }

        // Finalize decision card replay protection
        if let Some(ref cid) = receipt.decision_card_id {
            self.in_flight_card_ids.remove(cid);
            let expires_at_sec = self.in_flight_card_expiry.remove(cid);
            if self.executed_card_ids.insert(cid.clone()) {
                if let Some(exp) = expires_at_sec {
                    self.executed_card_expiry.insert(cid.clone(), exp);
                }
                self.journal(WalRecord::DecisionCardExecuted {
                    seq: 0,
                    card_id: cid.clone(),
                    timestamp_sec: self.clock_sec as u64,
                    expires_at_sec,
                });
            }
            self.prune_expired_cards(self.clock_sec as u64);
        }

        // Release actor in-flight capacity
        if let Some(ref aname) = receipt.actor_name {
            if let Some(c) = self.actor_in_flight.get_mut(aname) {
                *c = c.saturating_sub(1);
            }
            if let Some(scaler) = self.role_autoscalers.get_mut(aname) {
                scaler.on_task_completed();
            }
        }

        let dest_pid = if passed {
            let mut matched_target = None;
            let t = &self.net.transitions[receipt.transition_id.0 as usize];
            for wb in &t.when_branches {
                let current_val = match self.net.places[wb.condition_ledger.0 as usize].kind {
                    PlaceKind::LinearLedger { balance, .. } => balance,
                    PlaceKind::EntityQueue { count, .. } => count as i128,
                };
                let thresh = wb.threshold.evaluate(&self.reg_values);
                let matches = match wb.op {
                    ComparisonOp::Gt => current_val > thresh,
                    ComparisonOp::Gte => current_val >= thresh,
                    ComparisonOp::Lt => current_val < thresh,
                    ComparisonOp::Lte => current_val <= thresh,
                    ComparisonOp::Eq => current_val == thresh,
                    ComparisonOp::Neq => current_val != thresh,
                };
                if matches {
                    matched_target = Some(wb.target_place);
                    break;
                }
            }
            matched_target.or(receipt.ok_place)
        } else {
            receipt
                .err_place
                .or_else(|| Some(self.net.transitions[receipt.transition_id.0 as usize].source_place))
        };

        if let Some(dest) = dest_pid {
            match &mut self.net.places[dest.0 as usize].kind {
                PlaceKind::EntityQueue { count, .. } => *count += 1,
                PlaceKind::LinearLedger { balance, .. } => {
                    let credit = receipt
                        .settles
                        .iter()
                        .find(|(_, to, _)| *to == dest)
                        .map(|(_, _, a)| *a)
                        .unwrap_or(1);
                    *balance += credit;
                }
            }

            // Automatic cryptographic steward key revocation when onboarding/termination hits REVOKED
            // Declared revocations (`!revoke_on`): the named target, or the performer when the
            // declaration allows it. No state name or identity is special-cased.
            let target = self.net.revocations.iter().find(|(pid, _)| *pid == dest).and_then(|(_, performer)| {
                revocation_target.map(str::to_string).or_else(|| performer.then(|| receipt.actor_name.clone()).flatten())
            });
            {
                if let Some(target_actor) = target {
                    self.steward_keys.remove(&target_actor);
                    if self.revoked_stewards.insert(target_actor.clone()) {
                        self.journal(WalRecord::StewardRevoked {
                            seq: 0,
                            actor_name: target_actor,
                            timestamp_sec: self.clock_sec as u64,
                        });
                    }
                }
            }
        }

        // 2PL Resolution: Deposit to target on success, or refund to sender on failure
        let mut wal_settles = Vec::new();
        for (from_pid, to_pid, amt) in &receipt.settles {
            if passed {
                if let PlaceKind::LinearLedger { balance, .. } =
                    &mut self.net.places[to_pid.0 as usize].kind
                {
                    *balance += amt;
                }
                wal_settles.push((from_pid.0, to_pid.0, *amt));
            } else {
                // 2PL Escrow Refund: Return locked settle funds to from_place on failure
                if let PlaceKind::LinearLedger { balance, .. } =
                    &mut self.net.places[from_pid.0 as usize].kind
                {
                    *balance += amt;
                }
            }
        }

        // Update live Bayesian posterior
        if let Some(ref aname) = receipt.actor_name {
            if let Some(post) = self.posteriors.get_mut(aname) {
                post.observe(latency_sec, passed);
            }
        }

        // Append WAL
        self.journal(WalRecord::TransitionSettled {
            seq: 0,
            transition_id: receipt.transition_id.0,
            passed,
            dest_place: dest_pid.map(|p| p.0),
            settles: wal_settles,
            timestamp_sec: self.clock_sec as u64,
        });

        Ok(())
    }

    pub fn abort_dispatch(&mut self, receipt: &DispatchReceipt) {
        if let Some(ref cid) = receipt.decision_card_id {
            self.in_flight_card_ids.remove(cid);
        }
        let t = &self.net.transitions[receipt.transition_id.0 as usize];
        match &mut self.net.places[t.source_place.0 as usize].kind {
            PlaceKind::EntityQueue { count, .. } => *count += 1,
            PlaceKind::LinearLedger { balance, .. } => *balance += 1,
        }
        for (pid, amt) in &receipt.spends {
            if let PlaceKind::LinearLedger { balance, .. } =
                &mut self.net.places[pid.0 as usize].kind
            {
                *balance += amt;
            }
        }
        if let Some(ref aname) = receipt.actor_name {
            if let Some(c) = self.actor_in_flight.get_mut(aname) {
                *c = c.saturating_sub(1);
            }
            if let Some(scaler) = self.role_autoscalers.get_mut(aname) {
                scaler.on_task_completed();
            }
        }
        let wal_spends: Vec<(u32, i128)> = receipt.spends.iter().map(|(p, a)| (p.0, *a)).collect();
        self.journal(WalRecord::DispatchAborted {
            seq: 0,
            transition_id: receipt.transition_id.0,
            source_place: t.source_place.0,
            spends: wal_spends,
            timestamp_sec: self.clock_sec as u64,
        });
    }

    /// Atomically removes an active claim by `task_id` and rolls back its token and escrow.
    pub fn abort_claim(&mut self, task_id: u64) -> Result<(), crate::RuntimeError> {
        self.abort_claim_inner(task_id).map_err(crate::RuntimeError::Domain)
    }

    fn abort_claim_inner(&mut self, task_id: u64) -> Result<(), String> {
        let (_claim, receipt) = self
            .active_claims
            .remove(&task_id)
            .ok_or_else(|| format!("Invalid or expired task claim id {}", task_id))?;
        self.abort_dispatch(&receipt);
        Ok(())
    }

    pub fn apply_operational_burn(&mut self, dt_sec: f64) -> Result<(), crate::RuntimeError> {
        self.apply_operational_burn_inner(dt_sec).map_err(crate::RuntimeError::Domain)
    }

    fn apply_operational_burn_inner(&mut self, dt_sec: f64) -> Result<(), String> {
        self.clock_sec += dt_sec;
        self.reap_expired_claims();
        for scaler in self.role_autoscalers.values_mut() {
            scaler.reap_idle_workers(self.clock_sec);
        }
        let mut wal_burns = Vec::new();
        for (pid_idx, p) in self.net.places.iter_mut().enumerate() {
            if let PlaceKind::LinearLedger {
                balance,
                floor,
                burn_rate_daily,
                ..
            } = &mut p.kind
            {
                if *burn_rate_daily > 0.0 {
                    let pid = pid_idx as u32;
                    let residue = self.burn_residues.entry(pid).or_insert(0.0);
                    let fractional_burn = (*burn_rate_daily * (dt_sec / 86400.0)) + *residue;
                    let burn = fractional_burn.floor() as i128;
                    *residue = fractional_burn - (burn as f64);

                    if burn > 0 {
                        if *balance < burn || (*balance - burn) < *floor {
                            return Err(format!(
                                "SOLVENCY_BREACH: Ledger '{}' burned below floor (bal: {}, burn: {}, floor: {})",
                                p.name, balance, burn, floor
                            ));
                        }
                        *balance -= burn;
                        wal_burns.push((pid, burn));
                    }
                }
            }
        }
        self.journal(WalRecord::OperationalBurnApplied {
            seq: 0,
            dt_sec,
            burns: wal_burns,
            timestamp_sec: self.clock_sec as u64,
        });
        Ok(())
    }

    fn try_dispatch_and_commit(&mut self, tid: TransitionId) -> Result<bool, String> {
        let Ok(receipt) = self.try_lock_and_dispatch(tid) else {
            return Ok(false);
        };
        let (passed, latency) = if let Some(ref aname) = receipt.actor_name {
            if let Some(post) = self.posteriors.get(aname) {
                let pass_p = post.empirical_pass_rate();
                let passed = deterministic_actor_outcome(
                    self.wal.next_seq,
                    tid.0,
                    pass_p.clamp(0.01, 0.99),
                );
                let latency = post.mean_latency().max(0.1);
                (passed, latency)
            } else {
                (true, 1.0)
            }
        } else {
            (true, 0.5)
        };
        self.commit_transition_completion(&receipt, passed, latency)?;
        Ok(true)
    }

    pub fn run_autonomous_cycle(&mut self, max_dispatches: usize) -> Result<usize, crate::RuntimeError> {
        self.run_autonomous_cycle_inner(max_dispatches).map_err(crate::RuntimeError::Domain)
    }

    fn run_autonomous_cycle_inner(&mut self, max_dispatches: usize) -> Result<usize, String> {
        self.reap_expired_claims();
        let mut dispatched_count = 0;

        for tid_idx in 0..self.net.transitions.len() {
            if dispatched_count >= max_dispatches {
                break;
            }
            if self.try_dispatch_and_commit(TransitionId(tid_idx as u32))? {
                dispatched_count += 1;
            }
        }

        for cid in 0..self.net.controllers.len() {
            let _ = self.run_live_controller_tick(cid as u32);
        }

        self.apply_operational_burn(60.0)?;

        Ok(dispatched_count)
    }

    /// Sharded parallel cycle executing independent transition partitions (holon shards)
    /// identified via Bernstein disjointness analysis.
    pub fn run_partitioned_concurrent_cycle(
        &mut self,
        max_dispatches_per_group: usize,
    ) -> Result<usize, crate::RuntimeError> {
        self.run_partitioned_concurrent_cycle_inner(max_dispatches_per_group)
            .map_err(crate::RuntimeError::Domain)
    }

    fn run_partitioned_concurrent_cycle_inner(
        &mut self,
        max_dispatches_per_group: usize,
    ) -> Result<usize, String> {
        self.reap_expired_claims();
        let groups = self.net.partition_disjoint_transition_groups();
        let mut total_dispatches = 0;

        for group in groups {
            let mut dispatched_in_group = 0;
            for tid in group {
                if dispatched_in_group >= max_dispatches_per_group {
                    break;
                }
                if self.try_dispatch_and_commit(tid)? {
                    dispatched_in_group += 1;
                    total_dispatches += 1;
                }
            }
        }

        for cid in 0..self.net.controllers.len() {
            let _ = self.run_live_controller_tick(cid as u32);
        }

        self.apply_operational_burn(60.0)?;

        Ok(total_dispatches)
    }

    /// Evaluates any named raw telemetry probe against current kernel state in O(1).
    pub fn sample_probe(&self, probe_name: &str) -> Option<f64> {
        let probe = self.net.probes.iter().find(|p| p.name == probe_name)?;
        let val = match &probe.source {
            ProbeSource::Ledger(l_name) => {
                let pid = self.net.find_place_by_name(&format!("${}", l_name))?;
                match self.net.places[pid.0 as usize].kind {
                    PlaceKind::LinearLedger { balance, .. } => balance as f64,
                    _ => 0.0,
                }
            }
            ProbeSource::Queue(q_name) => {
                let pid = self.net.find_place_by_name(q_name)?;
                match self.net.places[pid.0 as usize].kind {
                    PlaceKind::EntityQueue { count, .. } => count as f64,
                    _ => 0.0,
                }
            }
            ProbeSource::Register(r_name) => {
                let rid = self.net.find_register_by_name(r_name)?;
                self.reg_values[rid.0 as usize] as f64
            }
            ProbeSource::Actor(aname) => {
                if let Some(post) = self.posteriors.get(aname) {
                    post.empirical_pass_rate()
                } else {
                    0.95
                }
            }
        };
        Some(val)
    }

    pub fn run_live_controller_tick(&mut self, controller_id: u32) -> Result<i128, crate::RuntimeError> {
        self.run_live_controller_tick_inner(controller_id).map_err(crate::RuntimeError::Domain)
    }

    fn run_live_controller_tick_inner(&mut self, controller_id: u32) -> Result<i128, String> {
        let ctrl = self
            .net
            .controllers
            .get(controller_id as usize)
            .ok_or_else(|| format!("Invalid controller id {}", controller_id))?
            .clone();

        let reg_idx = ctrl.target_register.0 as usize;
        let reg_bounds = self.net.registers[reg_idx].clone();

        let probe = self
            .net
            .probes
            .iter()
            .find(|p| p.name == ctrl.probe_name)
            .ok_or_else(|| format!("Controller probe '{}' not found", ctrl.probe_name))?;

        let probe_val = self.sample_probe(&ctrl.probe_name).unwrap_or(0.0);

        // Ensure live_controllers capacity
        if self.live_controllers.len() <= controller_id as usize {
            self.live_controllers
                .resize_with(controller_id as usize + 1, || (&ctrl.algo).into());
        }

        let input = edl_controllers::ControllerInput {
            reading: probe_val,
            target: probe.target,
            current_reg: self.reg_values[reg_idx],
            dt_sec: ctrl.tick_sec,
            bounds: (reg_bounds.min, reg_bounds.max),
        };

        let out = self.live_controllers[controller_id as usize].evaluate(&input);
        let new_val = out.clamped_value;

        self.reg_values[reg_idx] = new_val;

        self.journal(WalRecord::ControllerAdjusted {
            seq: 0,
            controller_id,
            register_id: reg_bounds.id.0,
            new_value: new_val,
            timestamp_sec: self.clock_sec as u64,
        });

        Ok(new_val)
    }

}
