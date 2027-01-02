//! Synthetic market and long-horizon digital twin (Phase 6): building without customers.
//!
//! A [`MarketSim`] drives a *twin* kernel (an in-memory copy, never the production WAL) through
//! simulated days: customer segments create demand, the kernel routes each unit to a niche
//! variant exactly as in production, each variant's hidden true behaviour decides the outcome,
//! money moves through the kernel's journaled paths, and the production selection pass
//! ([`crate::selection::run_pass`]) judges the variants every day. Segments grow when served
//! well and churn when not. Shocks change a variant's truth mid-run. Everything is seeded and
//! deterministic: the same inputs give the same state root.
//!
//! Twin revenue is booked as live inside the twin so the economic laws act on it; the twin's
//! money never reaches a production kernel.

use crate::selection::{run_pass, PassConfig};
use crate::{CapitalSource, LiveCloudKernel};

/// Deterministic generator (SplitMix64); no external randomness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// True with probability `pct`%.
    pub fn chance(&mut self, pct: u64) -> bool {
        self.next_u64() % 100 < pct
    }
}

/// A variant's hidden true behaviour (what the market experiences).
#[derive(Debug, Clone, PartialEq)]
pub struct VariantTruth {
    pub variant: String,
    pub pass_pct: u64,
    pub cost_per_unit: i128,
    /// Informational: real effort per unit (the twin's clock moves one second per unit).
    pub hours_per_unit: f64,
}

/// A customer segment: demand that grows while served well and churns otherwise.
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    pub name: String,
    /// Units per day now.
    pub demand: u64,
    /// Saturation (logistic cap).
    pub cap: u64,
    /// Pass rate (percent) the segment needs to stay.
    pub min_pass_pct: u64,
    /// Price paid per delivered unit.
    pub price: i128,
    pub growth_pct: u64,
    pub churn_pct: u64,
}

/// A change of a variant's truth on a given day.
#[derive(Debug, Clone, PartialEq)]
pub enum Shock {
    Degrade { day: u64, variant: String, pass_pct: u64 },
    CostSpike { day: u64, variant: String, cost_per_unit: i128 },
}

/// One simulated day.
#[derive(Debug, Clone, PartialEq)]
pub struct DayReport {
    pub day: u64,
    pub units: u64,
    pub passed: u64,
    pub revenue: i128,
    pub cost: i128,
    pub events: Vec<serde_json::Value>,
}

/// The market around one niche.
#[derive(Debug, Clone, PartialEq)]
pub struct MarketSim {
    pub niche: String,
    pub truths: Vec<VariantTruth>,
    pub segments: Vec<Segment>,
    pub shocks: Vec<Shock>,
    /// Ledger receiving revenue and paying unit costs.
    pub treasury: String,
    pub rng: SplitMix64,
    pub total_revenue: i128,
    pub total_cost: i128,
}

impl MarketSim {
    pub fn new(niche: &str, truths: Vec<VariantTruth>, segments: Vec<Segment>, treasury: &str, seed: u64) -> Self {
        Self {
            niche: niche.to_string(),
            truths,
            segments,
            shocks: Vec::new(),
            treasury: treasury.to_string(),
            rng: SplitMix64(seed),
            total_revenue: 0,
            total_cost: 0,
        }
    }

    /// Runs day `day`: demand, routing, outcomes, money, segment dynamics, then the selection pass.
    pub fn run_day(&mut self, k: &mut LiveCloudKernel, day: u64, cfg: &PassConfig) -> Result<DayReport, crate::RuntimeError> {
        self.run_day_inner(k, day, cfg).map_err(crate::RuntimeError::Domain)
    }

    fn run_day_inner(&mut self, k: &mut LiveCloudKernel, day: u64, cfg: &PassConfig) -> Result<DayReport, String> {
        for shock in &self.shocks {
            match shock {
                Shock::Degrade { day: d, variant, pass_pct } if *d == day => {
                    if let Some(t) = self.truths.iter_mut().find(|t| &t.variant == variant) {
                        t.pass_pct = *pass_pct;
                    }
                }
                Shock::CostSpike { day: d, variant, cost_per_unit } if *d == day => {
                    if let Some(t) = self.truths.iter_mut().find(|t| &t.variant == variant) {
                        t.cost_per_unit = *cost_per_unit;
                    }
                }
                _ => {}
            }
        }
        let niche = k.net.niches.iter().find(|n| n.name == self.niche).cloned().ok_or("unknown niche")?;
        let source = k.net.places[niche.source.0 as usize].name.clone();
        let day_start = day as f64 * 86_400.0;
        k.advance_clock(day_start + 60.0)?;
        let units: u64 = self.segments.iter().map(|s| s.demand).sum();
        if units > 0 {
            k.inject_tokens(&source, units)?;
        }
        let mut report = DayReport { day, units, passed: 0, revenue: 0, cost: 0, events: Vec::new() };
        let mut served: Vec<(u64, u64)> = vec![(0, 0); self.segments.len()];
        let mut seg_cursor = 0usize;
        let mut remaining: Vec<u64> = self.segments.iter().map(|s| s.demand).collect();
        for _ in 0..units {
            while remaining[seg_cursor % remaining.len()] == 0 {
                seg_cursor += 1;
            }
            let si = seg_cursor % remaining.len();
            remaining[si] -= 1;
            seg_cursor += 1;
            let tid = k.selected_variant(&niche).ok_or("niche has no routable variant")?;
            let v = niche.variants.iter().find(|v| v.transition == tid).ok_or("routed outside the niche")?;
            let truth = self.truths.iter().find(|t| t.variant == v.name).cloned().ok_or("variant without truth")?;
            let key = format!("{}::{}", niche.name, v.name);
            let receipt = k.try_lock_and_dispatch(tid)?;
            k.charge_operating_cost_attributed(&self.treasury, truth.cost_per_unit, "sim_unit", Some(&key))?;
            self.total_cost += truth.cost_per_unit;
            report.cost += truth.cost_per_unit;
            let ok = self.rng.chance(truth.pass_pct);
            if ok {
                let price = self.segments[si].price;
                k.deposit_capital_with_source(&self.treasury, price, CapitalSource::Settlement)?;
                k.record_revenue_attributed(price, &format!("sim:{day}:{key}"), true, Some(&key))?;
                self.total_revenue += price;
                report.revenue += price;
                report.passed += 1;
            }
            served[si].0 += 1;
            served[si].1 += u64::from(ok);
            // The kernel advances its clock by the reported latency; one second per unit keeps a
            // simulated day inside the day (latency is measured from those timestamps).
            k.commit_transition_completion(&receipt, ok, 1.0)?;
        }
        // Segments: logistic growth while served well, churn otherwise.
        for (s, (n, ok)) in self.segments.iter_mut().zip(&served) {
            if *n == 0 {
                continue;
            }
            if ok * 100 >= s.min_pass_pct * n {
                let room = s.cap.saturating_sub(s.demand);
                s.demand += (s.demand * s.growth_pct / 100).max(1).min(room);
            } else {
                s.demand -= (s.demand * s.churn_pct / 100).max(1).min(s.demand);
            }
        }
        k.advance_clock(day_start + 80_000.0)?;
        report.events = run_pass(k, cfg, day);
        Ok(report)
    }
}
