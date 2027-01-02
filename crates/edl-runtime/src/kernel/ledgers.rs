#![forbid(unsafe_code)]

use super::{
    is_capacity_ledger, CostEvent, CostOutcome, LiveCloudKernel,
};
use crate::error::PrimitiveError;
use crate::wal::WalRecord;
use edl_ir::{PlaceId, PlaceKind, TransitionTargetKind};
use std::collections::HashSet;

impl LiveCloudKernel {
    /// Entity states that no transition consumes from: the tokens they hold are finished work.
    pub fn terminal_places(&self) -> Vec<PlaceId> {
        let consumed: std::collections::HashSet<u32> =
            self.net.transitions.iter().map(|t| t.source_place.0).collect();
        self.net
            .places
            .iter()
            .enumerate()
            .filter(|(i, p)| matches!(p.kind, PlaceKind::EntityQueue { .. }) && !consumed.contains(&(*i as u32)))
            .map(|(i, _)| PlaceId(i as u32))
            .collect()
    }

    /// Erase cycle: removes up to `count` finished-work tokens from a terminal state, journaled
    /// so replay reproduces it. Ledgers and states that still feed a transition are refused
    /// (Evolution Charter: money and live work are never erased). Returns the number retired.
    pub fn retire_tokens(&mut self, place_name: &str, count: u64) -> Result<u64, crate::RuntimeError> {
        self.retire_tokens_inner(place_name, count).map_err(crate::RuntimeError::Domain)
    }

    fn retire_tokens_inner(&mut self, place_name: &str, count: u64) -> Result<u64, String> {
        let pid = self
            .net
            .find_place_by_name(place_name)
            .ok_or_else(|| format!("Place '{}' not found", place_name))?;
        if !self.terminal_places().contains(&pid) {
            return Err(format!(
                "RETIRE_REFUSED: '{}' is a ledger or still feeds a transition; only finished work in terminal states may be erased",
                place_name
            ));
        }
        let PlaceKind::EntityQueue { count: queued, .. } = &mut self.net.places[pid.0 as usize].kind else {
            return Err(format!("RETIRE_REFUSED: '{}' is not an entity state", place_name));
        };
        let retired = count.min(*queued);
        if retired == 0 {
            return Ok(0);
        }
        *queued -= retired;
        self.journal(WalRecord::TokensRetired {
            seq: 0,
            place: pid.0,
            count: retired,
            timestamp_sec: self.clock_sec as u64,
        });
        Ok(retired)
    }

    pub fn inject_tokens(&mut self, place_name: &str, count: u64) -> Result<u64, crate::RuntimeError> {
        self.inject_tokens_inner(place_name, count).map_err(crate::RuntimeError::Domain)
    }

    fn inject_tokens_inner(&mut self, place_name: &str, count: u64) -> Result<u64, String> {
        let pid = self
            .net
            .find_place_by_name(place_name)
            .ok_or_else(|| format!("Place '{}' not found", place_name))?;
        if self.is_deprecated_place(pid) {
            return Err(format!("DEPRECATED_INTAKE: '{}' belongs to a deprecated workflow", place_name));
        }
        match &mut self.net.places[pid.0 as usize].kind {
            PlaceKind::EntityQueue { count: q_count, .. } => {
                *q_count += count;
                let new_count = *q_count;
                self.journal(WalRecord::TokenInjected {
                    seq: 0,
                    place: pid.0,
                    count,
                    timestamp_sec: self.clock_sec as u64,
                });
                Ok(new_count)
            }
            PlaceKind::LinearLedger { .. } => Err(format!(
                "Place '{}' is a LinearLedger, use deposit_capital instead",
                place_name
            )),
        }
    }

    /// Deposits linear capital directly into a financial ledger.
    /// Strictly linear, logged to WAL, and reflected in Merkle root.
    /// Days an ingress event id is remembered (`@policy { idempotency_days }`, default 120).
    /// Events dated older than this are refused at ingress, so forgetting them is safe.
    pub fn idempotency_days(&self) -> u64 {
        self.net.policy_num("idempotency_days").map_or(crate::vitals::VITALS_RETENTION_DAYS, |v| (v as u64).max(1))
    }

    pub fn record_ingress_event(&mut self, event_id: &str) {
        let day = self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY;
        if self.insert_ingress_event_cached(event_id, day) {
            self.journal(WalRecord::IngressEventRecorded {
                seq: 0,
                event_id: event_id.to_string(),
                timestamp_sec: self.clock_sec as u64,
            });
        }
    }

    /// Remembers an ingress event id recorded on `day`, and forgets ids older than the
    /// idempotency window (by age, never by count: a re-sent event inside the window is always
    /// refused, and one dated outside it is refused at ingress as stale).
    pub(super) fn insert_ingress_event_cached(&mut self, event_id: &str, day: u64) -> bool {
        if !self.processed_ingress_events.insert(event_id.to_string()) {
            return false;
        }
        self.processed_ingress_order.push_back(event_id.to_string());
        self.processed_ingress_day.insert(event_id.to_string(), day);
        let cutoff = day.saturating_sub(self.idempotency_days());
        while let Some(oldest) = self.processed_ingress_order.front().cloned() {
            if self.processed_ingress_day.get(&oldest).is_some_and(|d| *d < cutoff) {
                self.processed_ingress_order.pop_front();
                self.processed_ingress_events.remove(&oldest);
                self.processed_ingress_day.remove(&oldest);
            } else {
                break;
            }
        }
        true
    }

    /// Appends a record to the WAL and folds it into the vitals ledger. Every live state change
    /// goes through here so vitals stay a pure function of the journal.
    pub fn journal(&mut self, record: WalRecord) -> u64 {
        self.vitals.observe(&record);
        self.observe_variant(&record);
        self.wal.append(record)
    }

    /// Recognizes revenue from an external payment event (accounting only; balances move via
    /// the accompanying deposit or settlement).
    /// `live` is false for test-mode or simulated payments, which never count as revenue.
    pub fn record_revenue(&mut self, amount: i128, source_event: &str, live: bool) -> Result<(), crate::RuntimeError> {
        self.record_revenue_attributed(amount, source_event, live, None)
    }

    /// [`Self::record_revenue`], attributed to the niche variant (`niche::variant`) whose work
    /// earned it, so variant solvency can be judged (Evolution Charter law 3).
    pub fn record_revenue_attributed(
        &mut self,
        amount: i128,
        source_event: &str,
        live: bool,
        attribution: Option<&str>,
    ) -> Result<(), crate::RuntimeError> {
        self.record_revenue_attributed_inner(amount, source_event, live, attribution)
            .map_err(crate::RuntimeError::Domain)
    }

    fn record_revenue_attributed_inner(
        &mut self,
        amount: i128,
        source_event: &str,
        live: bool,
        attribution: Option<&str>,
    ) -> Result<(), String> {
        if amount < 0 {
            return Err(format!("Revenue cannot be negative: {}", amount));
        }
        let attribution = attribution.and_then(|key| self.known_variant(key));
        self.journal(WalRecord::RevenueRecognized {
            seq: 0,
            amount,
            source_event: source_event.to_string(),
            timestamp_sec: self.clock_sec as u64,
            live,
            attribution,
        });
        Ok(())
    }

    /// Charges a metered operating cost (LLM tokens, tool execution) to a ledger, enforcing its
    /// floor. Journaled so recovery replays the deduction and vitals count it as burn.
    pub fn charge_operating_cost(
        &mut self,
        ledger_name: &str,
        amount: i128,
        category: &str,
    ) -> Result<i128, crate::RuntimeError> {
        self.charge_operating_cost_attributed(ledger_name, amount, category, None)
    }

    /// [`Self::charge_operating_cost`], attributed to the niche variant (`niche::variant`) whose
    /// work incurred it.
    pub fn charge_operating_cost_attributed(
        &mut self,
        ledger_name: &str,
        amount: i128,
        category: &str,
        attribution: Option<&str>,
    ) -> Result<i128, crate::RuntimeError> {
        self.charge_cost_with_evidence(ledger_name, amount, category, attribution, None)
    }

    /// [`Self::charge_operating_cost_attributed`] with the evidence that proves the cost.
    pub fn charge_cost_with_evidence(
        &mut self,
        ledger_name: &str,
        amount: i128,
        category: &str,
        attribution: Option<&str>,
        evidence: Option<crate::wal::CostEvidence>,
    ) -> Result<i128, crate::RuntimeError> {
        self.charge_cost_with_evidence_inner(ledger_name, amount, category, attribution, evidence)
            .map_err(crate::RuntimeError::Domain)
    }

    fn charge_cost_with_evidence_inner(
        &mut self,
        ledger_name: &str,
        amount: i128,
        category: &str,
        attribution: Option<&str>,
        evidence: Option<crate::wal::CostEvidence>,
    ) -> Result<i128, String> {
        if amount < 0 {
            return Err(format!("NEGATIVE_COST_REJECTED: {}", amount));
        }
        let attribution = attribution.and_then(|key| self.known_variant(key));
        let attribution = attribution.as_deref();
        let canonical = if ledger_name.starts_with('$') {
            ledger_name.to_string()
        } else {
            format!("${}", ledger_name)
        };
        let pid = self
            .net
            .find_place_by_name(&canonical)
            .ok_or_else(|| format!("LEDGER_NOT_FOUND: Cost ledger '{}' not found", canonical))?;
        let new_balance = match &mut self.net.places[pid.0 as usize].kind {
            PlaceKind::LinearLedger { balance, floor, .. } => {
                let next = balance
                    .checked_sub(amount)
                    .ok_or_else(|| format!("SOLVENCY_UNDERFLOW: Deducting {} from {} underflows", amount, canonical))?;
                if next < *floor {
                    return Err(format!(
                        "CONSTITUTIONAL_FLOOR_VIOLATION: Deducting {} from {} would result in balance {}, violating invariant floor {}",
                        amount, canonical, next, floor
                    ));
                }
                *balance = next;
                next
            }
            PlaceKind::EntityQueue { .. } => {
                return Err(format!("Place '{}' is not a LinearLedger", canonical))
            }
        };
        self.journal(WalRecord::OperatingCostCharged {
            seq: 0,
            ledger: pid.0,
            amount,
            category: category.to_string(),
            timestamp_sec: self.clock_sec as u64,
            attribution: attribution.map(str::to_string),
            evidence,
        });
        Ok(new_balance)
    }

    /// Debits a customer chargeback from `ledger_name`, enforcing its floor, and journals it so
    /// crash recovery cannot resurrect the lost funds.
    pub fn debit_chargeback(
        &mut self,
        ledger_name: &str,
        amount: i128,
        source_event: &str,
        live: bool,
    ) -> Result<i128, crate::RuntimeError> {
        self.debit_chargeback_inner(ledger_name, amount, source_event, live)
            .map_err(crate::RuntimeError::Domain)
    }

    fn debit_chargeback_inner(
        &mut self,
        ledger_name: &str,
        amount: i128,
        source_event: &str,
        live: bool,
    ) -> Result<i128, String> {
        if amount <= 0 {
            return Err(format!("INVALID_DISPUTE_AMOUNT: Dispute amount must be positive, got {}", amount));
        }
        let pid = self
            .net
            .find_place_by_name(ledger_name)
            .ok_or_else(|| format!("LEDGER_NOT_FOUND: {} missing", ledger_name))?;
        let new_balance = match &mut self.net.places[pid.0 as usize].kind {
            PlaceKind::LinearLedger { balance, floor, .. } => {
                let next = balance
                    .checked_sub(amount)
                    .ok_or_else(|| format!("DISPUTE_RESERVE_UNDERFLOW: {} underflows {}", amount, ledger_name))?;
                if next < *floor {
                    return Err(format!(
                        "DISPUTE_RESERVE_FLOOR_VIOLATION: Deducting {} from {} ({}) breaches floor {}",
                        amount, ledger_name, balance, floor
                    ));
                }
                *balance = next;
                next
            }
            PlaceKind::EntityQueue { .. } => {
                return Err(format!("Place '{}' is not a LinearLedger", ledger_name))
            }
        };
        self.journal(WalRecord::ChargebackDebited {
            seq: 0,
            ledger: pid.0,
            amount,
            source_event: source_event.to_string(),
            timestamp_sec: self.clock_sec as u64,
            live,
        });
        Ok(new_balance)
    }

    /// Remaining capacity above the floor of resource ledger `ledger_name`, if it exists.
    pub fn resource_headroom(&self, ledger_name: &str) -> Option<i128> {
        let pid = self.net.find_place_by_name(ledger_name)?;
        match self.net.places[pid.0 as usize].kind {
            PlaceKind::LinearLedger { balance, floor, .. } => Some(balance - floor),
            PlaceKind::EntityQueue { .. } => None,
        }
    }

    /// Draws `amount` from a capacity ledger, refusing to go below its floor.
    pub fn consume_resource(&mut self, ledger_name: &str, amount: i128) -> Result<i128, crate::RuntimeError> {
        self.consume_resource_attributed(ledger_name, amount, None)
    }

    /// Draws `amount` from a resource ledger on behalf of a variant (`niche::variant`), so a
    /// supplier's bill for that resource can later be split by who used it.
    pub fn consume_resource_attributed(&mut self, ledger_name: &str, amount: i128, attribution: Option<&str>) -> Result<i128, crate::RuntimeError> {
        self.consume_resource_attributed_inner(ledger_name, amount, attribution)
            .map_err(crate::RuntimeError::Domain)
    }

    fn consume_resource_attributed_inner(&mut self, ledger_name: &str, amount: i128, attribution: Option<&str>) -> Result<i128, String> {
        let attribution = attribution.and_then(|k| self.known_variant(k));
        if amount < 0 {
            return Err(format!("NEGATIVE_RESOURCE_DRAW_REJECTED: {}", amount));
        }
        let pid = self
            .net
            .find_place_by_name(ledger_name)
            .ok_or_else(|| format!("RESOURCE_LEDGER_NOT_FOUND: {}", ledger_name))?;
        let new_balance = match &mut self.net.places[pid.0 as usize].kind {
            PlaceKind::LinearLedger { balance, floor, .. } => {
                let next = *balance - amount;
                if next < *floor {
                    return Err(format!(
                        "RESOURCE_EXHAUSTED: {} has {} left above floor, needs {}",
                        ledger_name,
                        *balance - *floor,
                        amount
                    ));
                }
                *balance = next;
                next
            }
            PlaceKind::EntityQueue { .. } => {
                return Err(format!("Place '{}' is not a LinearLedger", ledger_name))
            }
        };
        self.journal(WalRecord::ResourceConsumed {
            seq: 0,
            ledger: pid.0,
            resource: ledger_name.to_string(),
            amount,
            timestamp_sec: self.clock_sec as u64,
            attribution,
        });
        Ok(new_balance)
    }

    /// Records evidence of a cost from any source (supplier usage, invoice, bank or card line).
    /// A reference is charged once: later evidence for it only upgrades its grade, or marks it
    /// disputed when the amount differs (no money moves; the dispute becomes an exception). A
    /// new reference is booked as journaled operating cost split across the variants that
    /// caused it: the named variant, else attributed use of `usage_resource` over the period,
    /// else dispatched work in the period, else overhead. Shares sum exactly (remainder to the
    /// largest). Refused, with nothing charged, if it would breach the ledger's floor.
    pub fn record_cost_event(&mut self, bill: &CostEvent) -> Result<CostOutcome, PrimitiveError> {
        // One charge per reference: later evidence only upgrades its grade or marks a dispute.
        if let Some(known) = self.cost_refs.get(&bill.reference).cloned() {
            let disputed = known.amount != bill.amount;
            if !disputed && bill.grade <= known.grade {
                return Ok(CostOutcome::Unchanged);
            }
            self.journal(WalRecord::CostEvidenced {
                seq: 0,
                reference: bill.reference.clone(),
                grade: bill.grade,
                amount: bill.amount,
                disputed,
                timestamp_sec: self.clock_sec as u64,
            });
            return Ok(if disputed { CostOutcome::Disputed { booked: known.amount, claimed: bill.amount } } else { CostOutcome::Upgraded });
        }
        if bill.reference.trim().is_empty() {
            return Err(PrimitiveError::MissingCostReference);
        }
        if bill.amount <= 0 {
            return Err(PrimitiveError::InvalidBillAmount(bill.amount));
        }
        let ledger = if bill.cost_ledger.starts_with('$') { bill.cost_ledger.clone() } else { format!("${}", bill.cost_ledger) };
        let pid = self.net.find_place_by_name(&ledger).ok_or_else(|| PrimitiveError::LedgerNotFound(ledger.clone()))?;
        if let PlaceKind::LinearLedger { balance, floor, .. } = self.net.places[pid.0 as usize].kind {
            if balance - bill.amount < floor {
                return Err(PrimitiveError::BillBreachesFloor { amount: bill.amount, supplier: bill.supplier.clone(), ledger });
            }
        }
        let (start, end) = (bill.period_start_day, bill.period_end_day.max(bill.period_start_day));
        let mut weights: std::collections::BTreeMap<String, i128> = std::collections::BTreeMap::new();
        if let Some(key) = bill.attribution.as_deref().and_then(|k| self.known_variant(k)) {
            weights.insert(key, 1);
        }
        if weights.is_empty() {
            if let Some(days) = bill.usage_resource.as_ref().and_then(|r| self.resource_usage.get(r)) {
                for (_, by_variant) in days.range(start..=end) {
                    for (k, units) in by_variant {
                        *weights.entry(k.clone()).or_default() += units;
                    }
                }
            }
        }
        if weights.values().all(|w| *w <= 0) {
            weights.clear();
            for (k, days) in &self.variant_daily {
                let units: i128 = days.range(start..=end).map(|(_, s)| s.dispatched as i128).sum();
                if units > 0 {
                    weights.insert(k.clone(), units);
                }
            }
        }
        let total: i128 = weights.values().sum();
        let mut split: Vec<(Option<String>, i128)> = Vec::new();
        if total > 0 {
            for (k, w) in &weights {
                split.push((Some(k.clone()), bill.amount * w / total));
            }
            let assigned: i128 = split.iter().map(|(_, a)| a).sum();
            let top = weights.iter().max_by_key(|(k, w)| (**w, std::cmp::Reverse((*k).clone()))).map(|(k, _)| k.clone());
            if let Some(entry) = split.iter_mut().find(|(k, _)| k.as_ref() == top.as_ref()) {
                entry.1 += bill.amount - assigned;
            }
        } else {
            split.push((None, bill.amount));
        }
        let category = format!("cost:{}", bill.supplier);
        let evidence = crate::wal::CostEvidence { grade: bill.grade, reference: bill.reference.clone(), supplier: bill.supplier.clone() };
        for (k, amount) in split.iter().filter(|(_, a)| *a > 0) {
            self.charge_cost_with_evidence(&ledger, *amount, &category, k.as_deref(), Some(evidence.clone()))
                .map_err(|e| PrimitiveError::Kernel(e.to_string()))?;
        }
        Ok(CostOutcome::Booked(split))
    }

    /// Hands unproven costs to the enterprise: every booked reference not proven by payment
    /// within `proof_days`, or disputed, is journaled once as a cost exception and, when the
    /// design declares a queue (`!cost_exceptions_to`), becomes a token there for its workflows.
    pub fn raise_cost_exceptions(&mut self, today: u64, proof_days: u64) -> Vec<String> {
        let due: Vec<(String, &'static str)> = self
            .cost_refs
            .iter()
            .filter(|(_, c)| !c.raised)
            .filter_map(|(r, c)| {
                if c.disputed {
                    Some((r.clone(), "disputed"))
                } else if c.grade < crate::wal::EvidenceGrade::Paid && today >= c.first_day + proof_days {
                    Some((r.clone(), "unpaid"))
                } else {
                    None
                }
            })
            .collect();
        let queue = self.net.cost_exception_queue.map(|pid| self.net.places[pid.0 as usize].name.clone());
        for (reference, reason) in &due {
            self.journal(WalRecord::CostExceptionRaised {
                seq: 0,
                reference: reference.clone(),
                reason: reason.to_string(),
                timestamp_sec: self.clock_sec as u64,
            });
            if let Some(q) = &queue {
                let _ = self.inject_tokens(q, 1);
            }
        }
        due.into_iter().map(|(r, _)| r).collect()
    }

    /// Drops cost state that can no longer change anything, once per day: daily grade totals
    /// past retention, and references proven by payment, undisputed and booked before the
    /// retention cutoff. Unproven or disputed references are kept until resolved, so late
    /// evidence for them is still matched, never charged twice. Called from the journal path
    /// with the record's day, so live and replayed state prune identically.
    pub(super) fn prune_cost_state(&mut self, day: u64) {
        if day <= self.cost_pruned_day {
            return;
        }
        self.cost_pruned_day = day;
        let cutoff = day.saturating_sub(crate::vitals::VITALS_RETENTION_DAYS);
        self.cost_grade_daily.retain(|d, _| *d >= cutoff);
        self.cost_refs
            .retain(|_, c| !(c.grade == crate::wal::EvidenceGrade::Paid && !c.disputed && c.first_day < cutoff));
    }

    /// How well costs are proven over the `window` days ending `today`: amounts by evidence
    /// grade (unreferenced costs count as estimated), the share proven by payment, and open
    /// exceptions and disputes.
    pub fn cost_evidence_report(&self, today: u64, window: u64) -> serde_json::Value {
        let start = today.saturating_sub(window.max(1) - 1);
        let mut by_grade: std::collections::BTreeMap<String, i128> = std::collections::BTreeMap::new();
        for (_, grades) in self.cost_grade_daily.range(start..=today) {
            for (g, amount) in grades {
                *by_grade.entry(format!("{g:?}").to_ascii_lowercase()).or_default() += amount;
            }
        }
        by_grade.retain(|_, a| *a != 0);
        let total: i128 = by_grade.values().sum();
        let paid = by_grade.get("paid").copied().unwrap_or(0);
        serde_json::json!({
            "window_days": window,
            "by_grade": by_grade,
            "total": total,
            "proven_by_payment_permille": (paid * 1000).checked_div(total).unwrap_or(1000),
            "open_exceptions": self.cost_refs.iter().filter(|(_, c)| c.raised).map(|(r, _)| r.clone()).collect::<Vec<_>>(),
            "disputed": self.cost_refs.iter().filter(|(_, c)| c.disputed).map(|(r, _)| r.clone()).collect::<Vec<_>>(),
        })
    }

    /// Once per day, tops every `$AiCapacity_*` ledger back up to its declared capacity
    /// (subscription quotas reset daily). Returns the number of ledgers refilled.
    pub fn refill_ai_capacity(&mut self) -> usize {
        let today = self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY;
        if self.last_capacity_refill_day.is_some_and(|d| today <= d) {
            return 0;
        }
        let mut targets: Vec<(String, i128)> =
            self.capacity_targets.iter().map(|(k, v)| (k.clone(), *v)).collect();
        targets.sort();
        let mut refilled = 0;
        for (name, target) in targets {
            let Some(pid) = self.net.find_place_by_name(&name) else {
                continue;
            };
            let top_up = match &mut self.net.places[pid.0 as usize].kind {
                PlaceKind::LinearLedger { balance, .. } if *balance < target => {
                    let amount = target - *balance;
                    *balance = target;
                    amount
                }
                _ => continue,
            };
            self.journal(WalRecord::ResourceReplenished {
                seq: 0,
                ledger: pid.0,
                resource: name,
                amount: top_up,
                timestamp_sec: self.clock_sec as u64,
            });
            refilled += 1;
        }
        self.last_capacity_refill_day = Some(today);
        refilled
    }

    /// Records an unplanned manual state edit by a human operator.
    pub fn record_human_intervention(&mut self, kind: &str) {
        self.journal(WalRecord::HumanIntervention {
            seq: 0,
            kind: kind.to_string(),
            timestamp_sec: self.clock_sec as u64,
        });
    }

    pub fn deposit_capital(&mut self, ledger_name: &str, amount: i128) -> Result<i128, crate::RuntimeError> {
        self.deposit_capital_with_source(ledger_name, amount, crate::vitals::CapitalSource::Unspecified)
    }

    /// Deposits capital and records where it came from, so owner funding is never mistaken
    /// for revenue in the vitals ledger.
    pub fn deposit_capital_with_source(
        &mut self,
        ledger_name: &str,
        amount: i128,
        source: crate::vitals::CapitalSource,
    ) -> Result<i128, crate::RuntimeError> {
        self.deposit_capital_with_source_inner(ledger_name, amount, source)
            .map_err(crate::RuntimeError::Domain)
    }

    fn deposit_capital_with_source_inner(
        &mut self,
        ledger_name: &str,
        amount: i128,
        source: crate::vitals::CapitalSource,
    ) -> Result<i128, String> {
        if amount < 0 {
            return Err(format!("Deposit amount cannot be negative: {}", amount));
        }
        let canonical = if ledger_name.starts_with('$') {
            ledger_name.to_string()
        } else {
            format!("${}", ledger_name)
        };
        let pid = self
            .net
            .find_place_by_name(&canonical)
            .ok_or_else(|| format!("Ledger '{}' not found", canonical))?;
        match &mut self.net.places[pid.0 as usize].kind {
            PlaceKind::LinearLedger { balance, .. } => {
                *balance += amount;
                let new_balance = *balance;
                self.journal(WalRecord::CapitalDeposited {
                    seq: 0,
                    ledger: pid.0,
                    amount,
                    timestamp_sec: self.clock_sec as u64,
                    source,
                });
                Ok(new_balance)
            }
            PlaceKind::EntityQueue { .. } => Err(format!(
                "Place '{}' is an EntityQueue, use inject_tokens instead",
                canonical
            )),
        }
    }

    /// Deducts one daily payroll cycle across all unique active actors using their declared
    /// `wage_daily * shifts` from `ledger_name`, preserving the constitutional `floor`.
    pub fn execute_daily_payroll(&mut self, ledger_name: &str) -> Result<i128, crate::RuntimeError> {
        self.execute_daily_payroll_inner(ledger_name).map_err(crate::RuntimeError::Domain)
    }

    fn execute_daily_payroll_inner(&mut self, ledger_name: &str) -> Result<i128, String> {
        let mut seen_actors = HashSet::new();
        let mut total_payroll: i128 = 0;
        let mut attribution: Vec<(String, i128)> = Vec::new();

        for t in &self.net.transitions {
            if let TransitionTargetKind::Actor(ref a) = t.target {
                if seen_actors.insert(a.name.clone()) {
                    let shifts = (a.shifts.max(1)) as i128;
                    let actor_wage = (a.wage_daily as i128)
                        .checked_mul(shifts)
                        .ok_or_else(|| format!("PAYROLL_OVERFLOW: Actor '{}' wage overflow", a.name))?;
                    total_payroll = total_payroll
                        .checked_add(actor_wage)
                        .ok_or_else(|| "PAYROLL_OVERFLOW: Total payroll overflow".to_string())?;
                    // A seat's wage belongs to the variants it serves (split evenly, remainder to
                    // the first); a seat serving no variant is overhead.
                    let served = self.variants_served_by(&a.name);
                    if actor_wage > 0 && !served.is_empty() {
                        let n = served.len() as i128;
                        for (i, key) in served.into_iter().enumerate() {
                            let share = actor_wage / n + if i == 0 { actor_wage % n } else { 0 };
                            attribution.push((key, share));
                        }
                    }
                }
            }
        }

        let canonical = if ledger_name.starts_with('$') {
            ledger_name.to_string()
        } else {
            format!("${}", ledger_name)
        };
        let pid = self
            .net
            .find_place_by_name(&canonical)
            .ok_or_else(|| format!("Ledger '{}' not found", canonical))?;

        match &mut self.net.places[pid.0 as usize].kind {
            PlaceKind::LinearLedger { balance, floor, .. } => {
                let next_balance = balance
                    .checked_sub(total_payroll)
                    .ok_or_else(|| "PAYROLL_UNDERFLOW: Balance underflow".to_string())?;
                if next_balance < *floor {
                    return Err(format!(
                        "PAYROLL_FLOOR_VIOLATION: Deducting daily payroll {} from {} ({}) breaches floor {}",
                        total_payroll, canonical, balance, floor
                    ));
                }
                *balance = next_balance;
                // Journal the deduction: without it, crash recovery would restore the paid wages.
                self.journal(WalRecord::PayrollPaid {
                    seq: 0,
                    ledger: pid.0,
                    amount: total_payroll,
                    timestamp_sec: self.clock_sec as u64,
                    attribution,
                });
                Ok(total_payroll)
            }
            PlaceKind::EntityQueue { .. } => Err(format!("Place '{}' is not a LinearLedger", canonical)),
        }
    }

    /// Directly tunes a control register within its declared [min..max] bounds.
    /// Used by supervisory cybernetic governors.
    pub fn set_register_value(&mut self, reg_name: &str, target_val: i128) -> Result<i128, crate::RuntimeError> {
        self.set_register_value_inner(reg_name, target_val).map_err(crate::RuntimeError::Domain)
    }

    fn set_register_value_inner(&mut self, reg_name: &str, target_val: i128) -> Result<i128, String> {
        let rid = self
            .net
            .find_register_by_name(reg_name)
            .ok_or_else(|| format!("Register '{}' not found", reg_name))?;
        let reg_def = &self.net.registers[rid.0 as usize];
        let clamped = target_val.clamp(reg_def.min, reg_def.max);
        self.reg_values[rid.0 as usize] = clamped;
        self.journal(WalRecord::ControllerAdjusted {
            seq: 0,
            controller_id: u32::MAX, // Supervisory Governor adjustment
            register_id: rid.0,
            new_value: clamped,
            timestamp_sec: self.clock_sec as u64,
        });
        Ok(clamped)
    }


    pub fn total_system_capital(&self) -> i128 {
        self.net
            .places
            .iter()
            .filter(|p| !is_capacity_ledger(&p.name))
            .filter_map(|p| match p.kind {
                PlaceKind::LinearLedger { balance, .. } => Some(balance),
                _ => None,
            })
            .sum()
    }
}
