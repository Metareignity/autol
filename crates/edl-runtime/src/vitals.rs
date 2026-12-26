//! Organism vital signs: a deterministic, per-day accounting of what the enterprise actually did.
//!
//! The ledger is updated only from WAL records ([`VitalsLedger::observe`]), so replaying a WAL
//! reproduces it exactly, and it travels inside Merkle checkpoints so WAL compaction does not
//! erase history. It is the ground truth behind the self-sustainability benchmark: revenue vs.
//! burn, task outcomes, human decisions, and unplanned human interventions.

use crate::wal::WalRecord;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Seconds per vitals bucket.
pub const SECONDS_PER_DAY: u64 = 86_400;
/// Number of daily buckets retained (older days are pruned).
pub const VITALS_RETENTION_DAYS: u64 = 120;

/// Where deposited capital came from. Only payment settlements count toward sustainability;
/// owner injections keep the organism alive but prove nothing about self-sufficiency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CapitalSource {
    /// Recorded before sources were tracked, or by internal plumbing.
    #[default]
    Unspecified,
    /// Founder/operator funding (manual deposit).
    OwnerInjection,
    /// Funds moved as part of settling an external payment (net revenue, tax withholding).
    Settlement,
}

/// Activity totals for one day (or a summed window of days).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DayVitals {
    /// Revenue recognized from live external payment events.
    pub revenue: i128,
    /// Revenue from test-mode/simulated payments. Shown for practice runs; never counts
    /// toward self-sustainability.
    pub simulated_revenue: i128,
    /// Capital injected by the owner/operator.
    pub owner_injection: i128,
    /// Continuous operational burn (infra, tooling) deducted from ledgers.
    pub operational_burn: i128,
    /// Ledger spend locked by dispatched transitions, net of aborted dispatches.
    pub transition_spend: i128,
    /// Workforce payroll paid from ledgers.
    pub payroll: i128,
    /// Tasks that settled successfully.
    pub tasks_passed: u64,
    /// Tasks that settled as failed.
    pub tasks_failed: u64,
    /// Dispatches rolled back (lease expiry, crash undo).
    pub dispatch_aborts: u64,
    /// Dispatches locked.
    pub dispatches: u64,
    /// Human decision cards executed (steward signatures at defined decision points).
    pub decisions_signed: u64,
    /// Unplanned manual state edits by humans (token injection, register overrides, ...).
    pub interventions: u64,
}

impl DayVitals {
    /// Everything that drained the treasury.
    pub fn total_burn(&self) -> i128 {
        self.operational_burn + self.transition_spend.max(0) + self.payroll
    }

    /// Settled tasks of either outcome.
    pub fn tasks_settled(&self) -> u64 {
        self.tasks_passed + self.tasks_failed
    }

    /// True when the organism did any work that day.
    pub fn is_active(&self) -> bool {
        self.tasks_settled() > 0 || self.dispatches > 0
    }

    fn add(&mut self, o: &DayVitals) {
        self.revenue += o.revenue;
        self.simulated_revenue += o.simulated_revenue;
        self.owner_injection += o.owner_injection;
        self.operational_burn += o.operational_burn;
        self.transition_spend += o.transition_spend;
        self.payroll += o.payroll;
        self.tasks_passed += o.tasks_passed;
        self.tasks_failed += o.tasks_failed;
        self.dispatch_aborts += o.dispatch_aborts;
        self.dispatches += o.dispatches;
        self.decisions_signed += o.decisions_signed;
        self.interventions += o.interventions;
    }
}

/// Summary of a trailing window of days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VitalsWindow {
    pub totals: DayVitals,
    /// Days in the window with any recorded activity.
    pub active_days: u64,
    /// Days in the window with any record at all (observation coverage).
    pub observed_days: u64,
    pub window_days: u64,
}

/// Per-day vitals keyed by `timestamp_sec / SECONDS_PER_DAY`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VitalsLedger {
    pub days: BTreeMap<u64, DayVitals>,
    /// Per-day consumption of non-cash resources, keyed by resource ledger name.
    #[serde(default)]
    pub resource_use: BTreeMap<u64, BTreeMap<String, i128>>,
}

impl VitalsLedger {
    pub fn new() -> Self {
        Self::default()
    }

    fn day_mut(&mut self, timestamp_sec: u64) -> &mut DayVitals {
        let day = timestamp_sec / SECONDS_PER_DAY;
        if let Some(&newest) = self.days.keys().next_back() {
            let cutoff = newest.max(day).saturating_sub(VITALS_RETENTION_DAYS);
            self.days.retain(|d, _| *d >= cutoff);
        }
        self.days.entry(day).or_default()
    }

    /// Folds one WAL record into the ledger. Pure function of the record, so live operation
    /// and WAL replay produce identical vitals.
    pub fn observe(&mut self, record: &WalRecord) {
        match record {
            WalRecord::TokenLocked { spends, timestamp_sec, .. } => {
                let d = self.day_mut(*timestamp_sec);
                d.dispatches += 1;
                d.transition_spend += spends.iter().map(|(_, a)| *a).sum::<i128>();
            }
            WalRecord::DispatchAborted { spends, timestamp_sec, .. } => {
                let d = self.day_mut(*timestamp_sec);
                d.dispatch_aborts += 1;
                d.transition_spend -= spends.iter().map(|(_, a)| *a).sum::<i128>();
            }
            WalRecord::TransitionSettled { passed, timestamp_sec, .. } => {
                let d = self.day_mut(*timestamp_sec);
                if *passed {
                    d.tasks_passed += 1;
                } else {
                    d.tasks_failed += 1;
                }
            }
            WalRecord::OperationalBurnApplied { burns, timestamp_sec, .. } => {
                self.day_mut(*timestamp_sec).operational_burn += burns.iter().map(|(_, a)| *a).sum::<i128>();
            }
            WalRecord::CapitalDeposited { amount, source, timestamp_sec, .. } => {
                if *source == CapitalSource::OwnerInjection {
                    self.day_mut(*timestamp_sec).owner_injection += amount;
                }
            }
            WalRecord::PayrollPaid { amount, timestamp_sec, .. } => {
                self.day_mut(*timestamp_sec).payroll += amount;
            }
            WalRecord::RevenueRecognized { amount, timestamp_sec, live, .. } => {
                let d = self.day_mut(*timestamp_sec);
                if *live {
                    d.revenue += amount;
                } else {
                    d.simulated_revenue += amount;
                }
            }
            WalRecord::OperatingCostCharged { amount, timestamp_sec, .. } => {
                self.day_mut(*timestamp_sec).operational_burn += amount;
            }
            WalRecord::ChargebackDebited { amount, timestamp_sec, live, .. } => {
                let d = self.day_mut(*timestamp_sec);
                if *live {
                    d.revenue -= amount;
                } else {
                    d.simulated_revenue -= amount;
                }
            }
            WalRecord::DecisionCardExecuted { timestamp_sec, .. } => {
                self.day_mut(*timestamp_sec).decisions_signed += 1;
            }
            WalRecord::ResourceConsumed { resource, amount, timestamp_sec, .. } => {
                let day = *timestamp_sec / SECONDS_PER_DAY;
                let cutoff = day.saturating_sub(VITALS_RETENTION_DAYS);
                self.resource_use.retain(|d, _| *d >= cutoff);
                *self
                    .resource_use
                    .entry(day)
                    .or_default()
                    .entry(resource.clone())
                    .or_insert(0) += amount;
            }
            WalRecord::HumanIntervention { timestamp_sec, .. } => {
                self.day_mut(*timestamp_sec).interventions += 1;
            }
            WalRecord::ControllerAdjusted { .. }
            | WalRecord::ResourceReplenished { .. }
            | WalRecord::TokensRetired { .. }
            | WalRecord::VariantWeightSet { .. }
            | WalRecord::TokenInjected { .. }
            | WalRecord::StewardRevoked { .. }
            | WalRecord::QuorumApproval { .. }
            | WalRecord::ReviewRecorded { .. }
            | WalRecord::CostEvidenced { .. }
            | WalRecord::ScheduleFired { .. }
            | WalRecord::CostExceptionRaised { .. }
            | WalRecord::ConductRecorded { .. }
            | WalRecord::IngressEventRecorded { .. } => {}
        }
    }

    /// Totals over the explicit day range `first_day..=last_day`.
    pub fn range_totals(&self, first_day: u64, last_day: u64) -> DayVitals {
        let mut totals = DayVitals::default();
        if first_day <= last_day {
            for (_, day) in self.days.range(first_day..=last_day) {
                totals.add(day);
            }
        }
        totals
    }

    /// Resource consumption per resource over the `window_days` days ending at `now_sec`.
    pub fn resource_window(&self, now_sec: u64, window_days: u64) -> BTreeMap<String, i128> {
        let end = now_sec / SECONDS_PER_DAY;
        let start = end.saturating_sub(window_days.saturating_sub(1));
        let mut totals = BTreeMap::new();
        for (_, day) in self.resource_use.range(start..=end) {
            for (name, amount) in day {
                *totals.entry(name.clone()).or_insert(0) += amount;
            }
        }
        totals
    }

    /// Sums the `window_days` days ending at (and including) the day of `now_sec`.
    pub fn window(&self, now_sec: u64, window_days: u64) -> VitalsWindow {
        let end = now_sec / SECONDS_PER_DAY;
        let start = end.saturating_sub(window_days.saturating_sub(1));
        let mut w = VitalsWindow { window_days, ..Default::default() };
        for (_, day) in self.days.range(start..=end) {
            w.totals.add(day);
            w.observed_days += 1;
            if day.is_active() {
                w.active_days += 1;
            }
        }
        w
    }
}
