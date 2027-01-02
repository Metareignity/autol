#![forbid(unsafe_code)]

use super::{
    capacity_targets_of, constitutional_fingerprint, is_capacity_ledger, LiveCloudKernel,
};
use crate::migrate::MerkleCheckpoint;
use crate::wal::WalRecord;
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_wasm_guard::WasmConstitutionEngine;
use std::collections::{HashMap, VecDeque};

type InFlightLocks = HashMap<u32, VecDeque<(u32, Vec<(u32, i128)>)>>;

impl LiveCloudKernel {
    pub fn compute_merkle_checkpoint(&self) -> MerkleCheckpoint {
        let mut place_balances = Vec::new();
        let mut total_capital = 0i128;

        for p in &self.net.places {
            let bal = match p.kind {
                PlaceKind::LinearLedger { balance, .. } => {
                    if !is_capacity_ledger(&p.name) {
                        total_capital += balance;
                    }
                    balance
                }
                PlaceKind::EntityQueue { count, .. } => count as i128,
            };
            place_balances.push((p.name.clone(), bal));
        }

        let mut register_values = Vec::new();
        for r in &self.net.registers {
            let val = self.reg_values[r.id.0 as usize];
            register_values.push((r.name.clone(), val));
        }

        let last_seq = self.wal.next_seq.saturating_sub(1);
        let state_root_hash =
            MerkleCheckpoint::compute_root_hash(last_seq, &place_balances, &register_values);

        let mut revoked_stewards: Vec<String> = self.revoked_stewards.iter().cloned().collect();
        revoked_stewards.sort();
        let mut executed_card_ids: Vec<String> = self.executed_card_ids.iter().cloned().collect();
        executed_card_ids.sort();
        let processed_ingress_events: Vec<String> =
            self.processed_ingress_order.iter().cloned().collect();

        MerkleCheckpoint {
            checkpoint_seq: last_seq,
            timestamp_sec: self.clock_sec as u64,
            state_root_hash,
            total_ledger_capital: total_capital,
            place_balances,
            register_values,
            revoked_stewards,
            executed_card_ids,
            processed_ingress_events,
            vitals: self.vitals.clone(),
            last_capacity_refill_day: self.last_capacity_refill_day,
        }
    }

    pub fn with_storage_engine(mut self, engine: std::sync::Arc<edl_storage::StorageEngine>) -> Self {
        self.storage_engine = Some(engine);
        self
    }

    pub fn recover_from_storage(
        engine: std::sync::Arc<edl_storage::StorageEngine>,
        net: CyberneticPetriNet,
        wasm_guard: Option<WasmConstitutionEngine>,
    ) -> Result<Self, crate::RuntimeError> {
        Self::recover_from_storage_inner(engine, net, wasm_guard)
            .map_err(crate::RuntimeError::Domain)
    }

    fn recover_from_storage_inner(
        engine: std::sync::Arc<edl_storage::StorageEngine>,
        net: CyberneticPetriNet,
        wasm_guard: Option<WasmConstitutionEngine>,
    ) -> Result<Self, String> {
        let mut kernel = Self::new(net, wasm_guard).with_storage_engine(engine.clone());
        if let Ok(Some(bytes)) = engine.get(b"checkpoint:latest") {
            if let Ok(checkpoint) = serde_json::from_slice::<MerkleCheckpoint>(&bytes) {
                kernel.apply_merkle_checkpoint(&checkpoint)?;
            }
        }
        Ok(kernel)
    }

    /// Updates `last_checkpoint_seq`, truncates the WAL, and mirrors a previously computed
    /// [`MerkleCheckpoint`] into `storage_engine`. Callers writing a checkpoint file must flush
    /// and atomically rename the checkpoint onto disk **before** calling this so a `SIGKILL`
    /// never pairs an older checkpoint with an already-truncated WAL.
    pub fn compact_wal_after_checkpoint(&mut self, checkpoint: &MerkleCheckpoint) {
        self.last_checkpoint_seq = checkpoint.checkpoint_seq;
        self.wal.truncate();
        if let Some(ref engine) = self.storage_engine {
            let key = format!("checkpoint:{}", checkpoint.checkpoint_seq);
            if let Ok(val) = serde_json::to_vec(checkpoint) {
                let _ = engine.put(key.as_bytes(), &val);
                let _ = engine.put(b"checkpoint:latest", &val);
                let _ = engine.flush_memtable();
            }
        }
    }

    pub fn create_checkpoint_and_compact_wal(&mut self) -> MerkleCheckpoint {
        let checkpoint = self.compute_merkle_checkpoint();
        self.compact_wal_after_checkpoint(&checkpoint);
        checkpoint
    }

    pub fn hot_swap_topology(&mut self, new_net: CyberneticPetriNet) -> Result<String, crate::RuntimeError> {
        self.hot_swap_topology_inner(new_net).map_err(crate::RuntimeError::Domain)
    }

    fn hot_swap_topology_inner(&mut self, mut new_net: CyberneticPetriNet) -> Result<String, String> {
        // 0. Precondition: Zero active in-flight claims
        self.reap_expired_claims();
        if !self.active_claims.is_empty() {
            return Err(format!(
                "HOT_SWAP_ABORTED: Cannot hot swap topology while {} task claims are in-flight! Drain or abort active claims first.",
                self.active_claims.len()
            ));
        }
        self.burn_residues.clear();

        // 1. Sum total linear capital before swap
        let mut old_total_capital = 0i128;
        for p in &self.net.places {
            if let PlaceKind::LinearLedger { balance, .. } = p.kind {
                if !is_capacity_ledger(&p.name) {
                    old_total_capital += balance;
                }
            }
        }

        // 2. Migrate place balances by canonical name
        let old_places_map: HashMap<String, PlaceKind> = self
            .net
            .places
            .iter()
            .map(|p| (p.name.clone(), p.kind.clone()))
            .collect();

        for new_p in &mut new_net.places {
            if let Some(old_kind) = old_places_map.get(&new_p.name) {
                match (&mut new_p.kind, old_kind) {
                    (
                        PlaceKind::LinearLedger {
                            balance: new_bal, ..
                        },
                        PlaceKind::LinearLedger {
                            balance: old_bal, ..
                        },
                    ) => {
                        *new_bal = *old_bal;
                    }
                    (
                        PlaceKind::EntityQueue { count: new_cnt, .. },
                        PlaceKind::EntityQueue { count: old_cnt, .. },
                    ) => {
                        *new_cnt = *old_cnt;
                    }
                    _ => {}
                }
            } else if let PlaceKind::EntityQueue { ref mut count, .. } = new_p.kind {
                // Brand-new workflow states introduced via live morphogenesis start empty
                // so simulation defaults do not inject phantom live work or spend.
                *count = 0;
            }
        }

        // 3. Verify capital conservation proof
        let mut new_total_capital = 0i128;
        for p in &new_net.places {
            if let PlaceKind::LinearLedger { balance, .. } = p.kind {
                if !is_capacity_ledger(&p.name) {
                    new_total_capital += balance;
                }
            }
        }
        if old_total_capital != new_total_capital {
            return Err(format!(
                "HOT_SWAP_ABORTED: Capital conservation failure! Old: {}, New: {}",
                old_total_capital, new_total_capital
            ));
        }

        // 3b. No silent death: work queued in a state the new topology removes must move to a
        //     declared successor (`!migrate`), otherwise the swap is refused before anything changes.
        let mut stranded: Vec<String> = Vec::new();
        for old in &self.net.places {
            let PlaceKind::EntityQueue { count, .. } = old.kind else { continue };
            if count == 0 || new_net.find_place_by_name(&old.name).is_some() {
                continue;
            }
            let target = new_net
                .migrations
                .iter()
                .find(|(from, _)| *from == old.name)
                .and_then(|(_, to)| new_net.find_place_by_name(to));
            match target.map(|pid| &mut new_net.places[pid.0 as usize].kind) {
                Some(PlaceKind::EntityQueue { count: dest, .. }) => *dest += count,
                _ => stranded.push(format!("{} ({count} in flight)", old.name)),
            }
        }
        if !stranded.is_empty() {
            return Err(format!(
                "HOT_SWAP_ABORTED: the new topology removes states that still hold work: {}. Declare `!migrate <removed state> -> <successor>` or drain them first (`!deprecate`).",
                stranded.join(", ")
            ));
        }

        // Capacity ledgers introduced by this topology refill to their declared level (only now
        // that every check has passed, so a refused swap changes nothing).
        for (name, target) in capacity_targets_of(&new_net) {
            self.capacity_targets.entry(name).or_insert(target);
        }

        // 4. Migrate and clamp register values
        let mut new_reg_values = Vec::with_capacity(new_net.registers.len());
        for nr in &new_net.registers {
            let old_val = self
                .net
                .registers
                .iter()
                .position(|r| r.name == nr.name)
                .map(|idx| self.reg_values[idx])
                .unwrap_or(nr.init);
            let clamped = old_val.clamp(nr.min, nr.max);
            new_reg_values.push(clamped);
        }

        // 5. Update state and compact WAL
        self.net = new_net;
        self.reg_values = new_reg_values;

        let checkpoint = self.create_checkpoint_and_compact_wal();
        Ok(checkpoint.state_root_hash)
    }

    /// Computes the canonical SHA-256 hash of the currently running Petri Net topology.
    pub fn topology_hash(&self) -> Result<String, crate::error::RuntimeError> {
        edl_linker::compute_topology_hash(&self.net).map_err(crate::error::RuntimeError::from)
    }

    /// Bootstraps a fresh runtime kernel strictly from a pre-compiled [`VerifiedEnterpriseBundle`].
    pub fn from_verified_bundle(
        bundle: &edl_linker::VerifiedEnterpriseBundle,
        expected_signer: Option<&ed25519_dalek::VerifyingKey>,
    ) -> Result<Self, crate::error::RuntimeError> {
        bundle.verify_integrity(expected_signer)?;
        let wasm_guard = WasmConstitutionEngine::compile_laws(bundle.solvency_floor)
            .map_err(|e| crate::error::RuntimeError::ConstitutionalViolation(e.to_string()))?;
        Ok(Self::new(bundle.net.clone(), Some(wasm_guard)))
    }

    /// Verifies an enterprise design bundle (integrity, proof attestation, optional Ed25519 signature,
    /// and CAS base topology hash), reloads its WASM constitutional guard, and hot-swaps topology.
    pub fn apply_verified_bundle(
        &mut self,
        bundle: &edl_linker::VerifiedEnterpriseBundle,
        expected_signer: Option<&ed25519_dalek::VerifyingKey>,
    ) -> Result<String, crate::error::RuntimeError> {
        bundle.verify_integrity(expected_signer)?;
        if let Some(ref expected_base) = bundle.base_topology_hash {
            let active_hash = self.topology_hash()?;
            if &active_hash != expected_base {
                return Err(crate::error::RuntimeError::TopologyCasMismatch {
                    expected: expected_base.clone(),
                    actual: active_hash,
                });
            }
        }
        // Germline guard (Phase 1): with steward seats declared, a constitutional change (money
        // arcs, ledgers, guards, drivers, actor kinds, verify gates, the seats themselves)
        // applies only once a quorum signed `design:<source hash>`.
        if self.net.stewards.is_some() && constitutional_fingerprint(&self.net) != constitutional_fingerprint(&bundle.net) {
            let action = format!("design:{}", bundle.source_hash);
            if !self.quorum_reached(&action) {
                return Err(crate::error::RuntimeError::QuorumRequired { action });
            }
        }
        let compiled_guard = WasmConstitutionEngine::compile_laws(bundle.solvency_floor)
            .map_err(|e| crate::error::RuntimeError::ConstitutionalViolation(e.to_string()))?;
        let state_root = self
            .hot_swap_topology(bundle.net.clone())
            .map_err(|e| crate::error::RuntimeError::HotSwapRejected(e.to_string()))?;
        self.wasm_guard = Some(compiled_guard);
        Ok(state_root)
    }

    pub fn apply_merkle_checkpoint(&mut self, cp: &MerkleCheckpoint) -> Result<(), crate::RuntimeError> {
        self.apply_merkle_checkpoint_inner(cp).map_err(crate::RuntimeError::Domain)
    }

    fn apply_merkle_checkpoint_inner(&mut self, cp: &MerkleCheckpoint) -> Result<(), String> {
        self.clock_sec = cp.timestamp_sec as f64;
        self.last_checkpoint_seq = cp.checkpoint_seq;
        // The checkpoint covers records up to and including `checkpoint_seq`; the next record
        // must be numbered above it or replay would skip it as already checkpointed.
        self.wal.next_seq = cp.checkpoint_seq + 1;
        for (name, val) in &cp.place_balances {
            if let Some(pid) = self.net.find_place_by_name(name) {
                match &mut self.net.places[pid.0 as usize].kind {
                    PlaceKind::LinearLedger { balance, .. } => *balance = *val,
                    PlaceKind::EntityQueue { count, .. } => *count = *val as u64,
                }
            }
        }
        for (idx, r) in self.net.registers.iter().enumerate() {
            if let Some((_, val)) = cp.register_values.iter().find(|(name, _)| name == &r.name) {
                if idx < self.reg_values.len() {
                    self.reg_values[idx] = *val;
                }
            }
        }
        for actor in &cp.revoked_stewards {
            self.steward_keys.remove(actor);
            self.revoked_stewards.insert(actor.clone());
        }
        for cid in &cp.executed_card_ids {
            self.in_flight_card_ids.remove(cid);
            self.executed_card_ids.insert(cid.clone());
        }
        let cp_day = cp.timestamp_sec / crate::vitals::SECONDS_PER_DAY;
        for eid in &cp.processed_ingress_events {
            self.insert_ingress_event_cached(eid, cp_day);
        }
        self.vitals = cp.vitals.clone();
        self.last_capacity_refill_day = cp.last_capacity_refill_day;
        Ok(())
    }

    pub fn wal_records_after(&self, after_seq: u64) -> Vec<WalRecord> {
        self.wal
            .records
            .iter()
            .filter(|r| r.seq() > after_seq)
            .cloned()
            .collect()
    }

    /// Applies one committed Raft-replicated WAL record on a follower replica idempotently,
    /// advancing vitals, state, clock, and follower WAL sequence cleanly.
    pub fn apply_replicated_record(&mut self, record: &WalRecord) -> Result<(), crate::RuntimeError> {
        self.apply_replicated_record_inner(record).map_err(crate::RuntimeError::Domain)
    }

    fn apply_replicated_record_inner(&mut self, record: &WalRecord) -> Result<(), String> {
        let seq = record.seq();
        if seq <= self.last_checkpoint_seq || seq < self.wal.next_seq {
            return Ok(());
        }
        self.replay_wal_record(record)?;
        self.wal.append_replicated(record);
        Ok(())
    }

    /// Installs a compacted leader checkpoint snapshot on a lagging follower replica and
    /// clears stale WAL entries below the snapshot boundary.
    pub fn apply_snapshot_checkpoint(&mut self, cp: &MerkleCheckpoint) -> Result<(), crate::RuntimeError> {
        self.apply_snapshot_checkpoint_inner(cp).map_err(crate::RuntimeError::Domain)
    }

    fn apply_snapshot_checkpoint_inner(&mut self, cp: &MerkleCheckpoint) -> Result<(), String> {
        if cp.checkpoint_seq <= self.last_checkpoint_seq {
            return Ok(());
        }
        self.apply_merkle_checkpoint(cp)?;
        self.last_checkpoint_seq = cp.checkpoint_seq;
        self.wal.truncate();
        Ok(())
    }

    fn collect_pending_locks(records: &[WalRecord]) -> InFlightLocks {
        let mut pending: InFlightLocks = HashMap::new();
        for record in records {
            match record {
                WalRecord::TokenLocked {
                    transition_id,
                    source_place,
                    spends,
                    ..
                } => {
                    pending
                        .entry(*transition_id)
                        .or_default()
                        .push_back((*source_place, spends.clone()));
                }
                WalRecord::TransitionSettled { transition_id, .. }
                | WalRecord::DispatchAborted { transition_id, .. } => {
                    if let Some(q) = pending.get_mut(transition_id) {
                        let _ = q.pop_front();
                    }
                }
                _ => {}
            }
        }
        pending
    }

    fn restore_locked_token_and_spends(&mut self, src_place: u32, spends: &[(u32, i128)]) {
        if (src_place as usize) < self.net.places.len() {
            match &mut self.net.places[src_place as usize].kind {
                PlaceKind::EntityQueue { count, .. } => *count += 1,
                PlaceKind::LinearLedger { balance, .. } => *balance += 1,
            }
        }
        for (pid, amt) in spends {
            if (*pid as usize) < self.net.places.len() {
                if let PlaceKind::LinearLedger { balance, .. } =
                    &mut self.net.places[*pid as usize].kind
                {
                    *balance += amt;
                }
            }
        }
    }

    /// Reconciles any unmatched in-flight `TokenLocked` WAL records left behind when a previous
    /// leader crashed mid-dispatch by aborting those dispatches cleanly on promotion.
    pub fn reconcile_dangling_replicated_locks(&mut self) -> usize {
        let pending = Self::collect_pending_locks(&self.wal.records);
        let mut recovered = 0usize;
        let now = self.clock_sec as u64;
        for (tid, queue) in pending {
            for (src_place, spends) in queue {
                self.journal(WalRecord::DispatchAborted {
                    seq: 0,
                    transition_id: tid,
                    source_place: src_place,
                    spends: spends.clone(),
                    timestamp_sec: now,
                });
                self.restore_locked_token_and_spends(src_place, &spends);
                recovered += 1;
            }
        }
        recovered
    }

    pub fn replay_wal_record(&mut self, record: &WalRecord) -> Result<(), crate::RuntimeError> {
        self.replay_wal_record_inner(record).map_err(crate::RuntimeError::Domain)
    }

    fn replay_wal_record_inner(&mut self, record: &WalRecord) -> Result<(), String> {
        let (record_seq, timestamp) = match record {
            WalRecord::TokenLocked {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::TransitionSettled {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::DispatchAborted {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::ControllerAdjusted {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::OperationalBurnApplied {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::CapitalDeposited {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::TokenInjected {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::StewardRevoked {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::QuorumApproval {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::ReviewRecorded {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::CostEvidenced {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::CostExceptionRaised {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::ConductRecorded {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::ScheduleFired {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::DecisionCardExecuted {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::IngressEventRecorded {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::PayrollPaid {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::RevenueRecognized {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::HumanIntervention {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::ChargebackDebited {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::OperatingCostCharged {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::ResourceConsumed {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::ResourceReplenished {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::TokensRetired {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
            WalRecord::VariantWeightSet {
                seq, timestamp_sec, ..
            } => (*seq, *timestamp_sec),
        };

        if record_seq <= self.last_checkpoint_seq {
            return Ok(());
        }
        self.vitals.observe(record);
        self.observe_variant(record);

        self.clock_sec = self.clock_sec.max(timestamp as f64);
        if record_seq >= self.wal.next_seq {
            self.wal.next_seq = record_seq + 1;
        }

        match record {
            WalRecord::TokenLocked {
                source_place,
                spends,
                ..
            } => {
                if (*source_place as usize) < self.net.places.len() {
                    match &mut self.net.places[*source_place as usize].kind {
                        PlaceKind::EntityQueue { count, .. } => *count = count.saturating_sub(1),
                        PlaceKind::LinearLedger { balance, .. } => {
                            *balance = balance.saturating_sub(1)
                        }
                    }
                }
                for (pid, amt) in spends {
                    if (*pid as usize) < self.net.places.len() {
                        if let PlaceKind::LinearLedger { balance, .. } =
                            &mut self.net.places[*pid as usize].kind
                        {
                            *balance -= amt;
                        }
                    }
                }
            }
            WalRecord::DispatchAborted {
                source_place,
                spends,
                ..
            } => {
                self.restore_locked_token_and_spends(*source_place, spends);
            }
            WalRecord::TransitionSettled {
                passed,
                dest_place,
                settles,
                ..
            } => {
                if let Some(dest) = dest_place {
                    if (*dest as usize) < self.net.places.len() {
                        match &mut self.net.places[*dest as usize].kind {
                            PlaceKind::EntityQueue { count, .. } => *count += 1,
                            PlaceKind::LinearLedger { balance, .. } => *balance += 1,
                        }
                    }
                }
                if *passed {
                    for (from_pid, to_pid, amt) in settles {
                        if (*from_pid as usize) < self.net.places.len()
                            && (*to_pid as usize) < self.net.places.len()
                        {
                            if let PlaceKind::LinearLedger { balance, .. } =
                                &mut self.net.places[*from_pid as usize].kind
                            {
                                *balance -= amt;
                            }
                            if let PlaceKind::LinearLedger { balance, .. } =
                                &mut self.net.places[*to_pid as usize].kind
                            {
                                *balance += amt;
                            }
                        }
                    }
                }
            }
            WalRecord::ControllerAdjusted {
                register_id,
                new_value,
                ..
            } => {
                if (*register_id as usize) < self.reg_values.len() {
                    self.reg_values[*register_id as usize] = *new_value;
                }
            }
            WalRecord::OperationalBurnApplied { dt_sec, burns, .. } => {
                if !burns.is_empty() {
                    for (pid, burn) in burns {
                        if (*pid as usize) < self.net.places.len() {
                            if let PlaceKind::LinearLedger { balance, .. } =
                                &mut self.net.places[*pid as usize].kind
                            {
                                *balance = balance.saturating_sub(*burn);
                            }
                        }
                    }
                } else {
                    for (pid_idx, p) in self.net.places.iter_mut().enumerate() {
                        if let PlaceKind::LinearLedger {
                            balance,
                            burn_rate_daily,
                            ..
                        } = &mut p.kind
                        {
                            if *burn_rate_daily > 0.0 {
                                let pid = pid_idx as u32;
                                let residue = self.burn_residues.entry(pid).or_insert(0.0);
                                let fractional_burn =
                                    (*burn_rate_daily * (dt_sec / 86400.0)) + *residue;
                                let burn = fractional_burn.floor() as i128;
                                *residue = fractional_burn - (burn as f64);
                                *balance = balance.saturating_sub(burn);
                            }
                        }
                    }
                }
            }
            WalRecord::CapitalDeposited { ledger, amount, .. } => {
                if (*ledger as usize) < self.net.places.len() {
                    if let PlaceKind::LinearLedger { balance, .. } =
                        &mut self.net.places[*ledger as usize].kind
                    {
                        *balance += amount;
                    }
                }
            }
            WalRecord::TokenInjected { place, count, .. } => {
                if (*place as usize) < self.net.places.len() {
                    if let PlaceKind::EntityQueue { count: q_count, .. } =
                        &mut self.net.places[*place as usize].kind
                    {
                        *q_count += count;
                    }
                }
            }
            WalRecord::StewardRevoked { actor_name, .. } => {
                self.steward_keys.remove(actor_name);
                self.revoked_stewards.insert(actor_name.clone());
            }
            WalRecord::QuorumApproval { action, seat, timestamp_sec, .. } => {
                let day = timestamp_sec / crate::vitals::SECONDS_PER_DAY;
                self.prune_approvals(day);
                self.quorum_approvals.entry(action.clone()).or_default().insert(seat.clone());
                self.quorum_approval_day.insert(format!("{action}|{seat}"), day);
            }
            WalRecord::ScheduleFired { place, period, .. } => {
                self.schedule_periods.insert(*place, *period);
            }
            // Applied by `observe_variant`, shared with live journaling.
            WalRecord::ReviewRecorded { .. }
            | WalRecord::ConductRecorded { .. }
            | WalRecord::CostEvidenced { .. }
            | WalRecord::CostExceptionRaised { .. } => {}
            WalRecord::DecisionCardExecuted { card_id, expires_at_sec, timestamp_sec, .. } => {
                self.in_flight_card_ids.remove(card_id);
                self.executed_card_ids.insert(card_id.clone());
                if let Some(exp) = expires_at_sec {
                    self.executed_card_expiry.insert(card_id.clone(), *exp);
                }
                self.prune_expired_cards(*timestamp_sec);
            }
            WalRecord::IngressEventRecorded { event_id, timestamp_sec, .. } => {
                self.insert_ingress_event_cached(event_id, timestamp_sec / crate::vitals::SECONDS_PER_DAY);
            }
            WalRecord::PayrollPaid { ledger, amount, .. }
            | WalRecord::ChargebackDebited { ledger, amount, .. }
            | WalRecord::OperatingCostCharged { ledger, amount, .. }
            | WalRecord::ResourceConsumed { ledger, amount, .. } => {
                if (*ledger as usize) < self.net.places.len() {
                    if let PlaceKind::LinearLedger { balance, .. } =
                        &mut self.net.places[*ledger as usize].kind
                    {
                        *balance -= amount;
                    }
                }
            }
            WalRecord::VariantWeightSet { niche, variant, weight, timestamp_sec, .. } => {
                self.apply_variant_weight(niche, variant, *weight, *timestamp_sec);
            }
            WalRecord::TokensRetired { place, count, .. } => {
                if let Some(PlaceKind::EntityQueue { count: queued, .. }) =
                    self.net.places.get_mut(*place as usize).map(|p| &mut p.kind)
                {
                    *queued = queued.saturating_sub(*count);
                }
            }
            WalRecord::ResourceReplenished { ledger, amount, timestamp_sec, .. } => {
                if (*ledger as usize) < self.net.places.len() {
                    if let PlaceKind::LinearLedger { balance, .. } =
                        &mut self.net.places[*ledger as usize].kind
                    {
                        *balance += amount;
                    }
                }
                let day = *timestamp_sec / crate::vitals::SECONDS_PER_DAY;
                self.last_capacity_refill_day =
                    Some(self.last_capacity_refill_day.map_or(day, |d| d.max(day)));
            }
            // Accounting-only records: their effect is entirely in the vitals ledger.
            WalRecord::RevenueRecognized { .. } | WalRecord::HumanIntervention { .. } => {}
        }
        Ok(())
    }

    pub fn recover_from_disk(
        self,
        checkpoint_path: Option<&std::path::Path>,
        wal_path: Option<&std::path::Path>,
    ) -> Result<Self, crate::RuntimeError> {
        self.recover_from_disk_inner(checkpoint_path, wal_path)
            .map_err(crate::RuntimeError::Domain)
    }

    fn recover_from_disk_inner(
        mut self,
        checkpoint_path: Option<&std::path::Path>,
        wal_path: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        let inputs = crate::wal::load_recovery_inputs(checkpoint_path, wal_path)?;
        if let Some(cp) = &inputs.checkpoint {
            self.apply_merkle_checkpoint(cp)?;
        }

        // Track uncommitted locks to roll them back if severed by crash (Undo phase)
        let pending_locks = Self::collect_pending_locks(&inputs.wal_records);
        for record in &inputs.wal_records {
            self.replay_wal_record(record)?;
        }

        // Crash Recovery Undo: Roll back any in-flight dispatches that never settled before the crash
        for (_tid, queue) in pending_locks {
            for (src_place, spends) in queue {
                self.restore_locked_token_and_spends(src_place, &spends);
            }
        }

        Ok(self)
    }

}
