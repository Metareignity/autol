#![forbid(unsafe_code)]

use super::{CostRef, LiveCloudKernel, VariantHit, VariantStats};
use crate::error::PrimitiveError;
use crate::wal::WalRecord;
use edl_ir::{PlaceId, TransitionId, TransitionTargetKind};
use edl_linker::{LinkedNiche, LinkedTransition, LinkedVariant};

impl LiveCloudKernel {
    /// Entity of a canonical place name: `#Ticket<NEW>` → `Ticket` (ledgers have none).
    fn place_entity(name: &str) -> Option<&str> {
        name.strip_prefix('#')?.split('<').next()
    }

    pub(super) fn is_deprecated_place(&self, pid: PlaceId) -> bool {
        !self.net.deprecated_entities.is_empty()
            && self
                .net
                .places
                .get(pid.0 as usize)
                .and_then(|p| Self::place_entity(&p.name))
                .is_some_and(|e| self.net.deprecated_entities.iter().any(|d| d == e))
    }

    /// True when `t` moves work into a deprecated workflow from outside it. Such transitions
    /// never fire: a deprecated workflow takes no new work, while its own transitions keep
    /// running so in-flight work drains (Evolution Charter law 8).
    pub fn is_deprecated_intake(&self, t: &LinkedTransition) -> bool {
        if self.net.deprecated_entities.is_empty() {
            return false;
        }
        let source_entity = self.net.places.get(t.source_place.0 as usize).and_then(|p| Self::place_entity(&p.name));
        let direct = match t.target {
            TransitionTargetKind::DirectState(pid) => Some(pid),
            _ => None,
        };
        direct
            .into_iter()
            .chain(t.ok_place)
            .chain(t.err_place)
            .chain(t.when_branches.iter().map(|b| b.target_place))
            .any(|pid| {
                self.is_deprecated_place(pid)
                    && self.net.places.get(pid.0 as usize).and_then(|p| Self::place_entity(&p.name)) != source_entity
            })
    }

    /// The variant transition that receives the next unit of work from `niche`'s source:
    /// weighted round-robin over the dispatch counter, interleaved by a multiplicative step so a
    /// 90/10 split alternates rather than running in blocks. Deterministic; `None` if all
    /// weights are zero.
    pub fn selected_variant(&self, niche: &LinkedNiche) -> Option<TransitionId> {
        let weights: Vec<(TransitionId, u64)> =
            niche.variants.iter().map(|v| (v.transition, self.variant_weight(niche, v) as u64)).collect();
        let total: u64 = weights.iter().map(|(_, w)| w).sum();
        if total == 0 {
            return None;
        }
        let n = self.niche_dispatches.get(&niche.name).copied().unwrap_or(0);
        // 2654435761 is odd, hence coprime with every power of two; the modulo spreads slots.
        let mut slot = n.wrapping_mul(2_654_435_761) % total;
        for (tid, w) in weights {
            if slot < w {
                return Some(tid);
            }
            slot -= w;
        }
        None
    }

    /// Effective weight: selection's override when set, otherwise the design weight.
    pub fn variant_weight(&self, niche: &LinkedNiche, v: &LinkedVariant) -> u32 {
        self.variant_weight_overrides
            .get(&format!("{}::{}", niche.name, v.name))
            .copied()
            .unwrap_or(v.weight)
    }

    /// Selection: sets a variant's share of its niche's work, journaled. Refuses unknown
    /// variants and any change that would leave the niche with no routable variant.
    pub fn set_variant_weight(&mut self, niche: &str, variant: &str, weight: u32) -> Result<(), PrimitiveError> {
        let n = self.net.niches.iter().find(|n| n.name == niche).ok_or_else(|| PrimitiveError::UnknownNiche(niche.into()))?;
        if !n.variants.iter().any(|v| v.name == variant) {
            return Err(PrimitiveError::UnknownVariant { niche: niche.into(), variant: variant.into() });
        }
        let remaining: u64 = n
            .variants
            .iter()
            .map(|v| if v.name == variant { weight as u64 } else { self.variant_weight(n, v) as u64 })
            .sum();
        if remaining == 0 {
            return Err(PrimitiveError::NicheEmpty(niche.into()));
        }
        self.apply_variant_weight(niche, variant, weight, self.clock_sec as u64);
        self.journal(WalRecord::VariantWeightSet {
            seq: 0,
            niche: niche.to_string(),
            variant: variant.to_string(),
            weight,
            timestamp_sec: self.clock_sec as u64,
        });
        Ok(())
    }

    /// Records a selection weight (live and on replay). A variant leaving weight 0 is re-admitted:
    /// its runway restarts that day, so it is judged as a newcomer, not by its old losses.
    pub(super) fn apply_variant_weight(&mut self, niche: &str, variant: &str, weight: u32, timestamp_sec: u64) {
        let key = format!("{niche}::{variant}");
        if weight > 0 && self.variant_weight_overrides.get(&key) == Some(&0) {
            self.variant_first_day.insert(key.clone(), timestamp_sec / crate::vitals::SECONDS_PER_DAY);
        }
        self.variant_weight_overrides.insert(key, weight);
    }

    /// A variant's measurements over the `window` days ending `today` (inclusive).
    /// Cost is the variant's attributed money cost over the window (step spends, metered
    /// operating costs, wages), not just step spends, so the cost objective sees every cost.
    pub fn variant_window_stats(&self, key: &str, today: u64, window: u64) -> VariantStats {
        let start = today.saturating_sub(window.max(1) - 1);
        let mut total = VariantStats::default();
        if let Some(days) = self.variant_daily.get(key) {
            for (_, s) in days.range(start..=today) {
                total.add(s);
            }
        }
        if let Some(days) = self.variant_money.get(key) {
            total.cost_total = days.range(start..=today).map(|(_, m)| m.cost).sum();
        }
        total
    }

    fn daily_stats(&mut self, key: &str, day: u64) -> &mut VariantStats {
        let days = self.variant_daily.entry(key.to_string()).or_default();
        let cutoff = day.saturating_sub(crate::vitals::VITALS_RETENTION_DAYS);
        days.retain(|d, _| *d >= cutoff);
        days.entry(day).or_default()
    }

    /// True when `t` competes in a niche but is not the variant selected for the next dispatch.
    pub fn is_unselected_variant(&self, t: &LinkedTransition) -> bool {
        self.net
            .niches
            .iter()
            .find(|n| n.source == t.source_place)
            .is_some_and(|n| n.variants.iter().any(|v| v.transition == t.id) && self.selected_variant(n) != Some(t.id))
    }

    /// Updates niche routing and per-variant measurements from a WAL record. Called for every
    /// journaled and every replayed record, so live and replayed numbers are identical.
    ///
    /// A variant is measured end to end over its region (an actor seat, a workflow or a
    /// department): `dispatched` counts units entering it, `failed` every failed step inside
    /// it, `passed` units that leave it successfully, latency runs from a unit's entry to its
    /// exit (paired first in, first out) and cost sums every step's spend. A single-transition
    /// variant is the special case where entry and exit coincide.
    pub(super) fn observe_variant(&mut self, record: &WalRecord) {
        let day_of = |ts: u64| ts / crate::vitals::SECONDS_PER_DAY;
        // Workforce records (any actor kind, same rules): proof of blind-spot capabilities from
        // approved reviews, and conduct counts.
        match record {
            WalRecord::ReviewRecorded { transition_id, maker, approved: true, .. } => {
                let blind = self.net.blind_spots.as_ref().map(|b| b.capabilities.clone()).unwrap_or_default();
                let caps: Vec<String> = self
                    .net
                    .transitions
                    .get(*transition_id as usize)
                    .and_then(|t| t.task.as_ref())
                    .map(|d| d.requires.iter().filter(|c| blind.contains(c)).cloned().collect())
                    .unwrap_or_default();
                for c in caps {
                    *self.capability_proof.entry(maker.clone()).or_default().entry(c).or_insert(0) += 1;
                }
            }
            WalRecord::ConductRecorded { actor, kind, .. } => {
                *self.conduct.entry(actor.clone()).or_default().entry(kind.clone()).or_insert(0) += 1;
            }
            _ => {}
        }
        match record {
            WalRecord::OperatingCostCharged { amount, evidence, timestamp_sec, .. } => {
                self.total_operating_cost += amount;
                let grade = evidence.as_ref().map_or(crate::wal::EvidenceGrade::Estimated, |e| e.grade);
                *self.cost_grade_daily.entry(day_of(*timestamp_sec)).or_default().entry(grade).or_insert(0) += amount;
                if let Some(e) = evidence {
                    let c = self.cost_refs.entry(e.reference.clone()).or_insert_with(|| CostRef {
                        supplier: e.supplier.clone(),
                        amount: 0,
                        grade: e.grade,
                        first_day: day_of(*timestamp_sec),
                        disputed: false,
                        raised: false,
                    });
                    c.amount += amount;
                    c.grade = c.grade.max(e.grade);
                }
                self.prune_cost_state(day_of(*timestamp_sec));
            }
            WalRecord::CostEvidenced { reference, grade, disputed, .. } => {
                if let Some(c) = self.cost_refs.get_mut(reference) {
                    // Evidence for a different amount proves nothing about the booked one.
                    if *disputed {
                        c.disputed = true;
                    } else if *grade > c.grade {
                        // Move the cost to its new grade in the day it was booked.
                        if let Some(day) = self.cost_grade_daily.get_mut(&c.first_day) {
                            *day.entry(c.grade).or_insert(0) -= c.amount;
                            *day.entry(*grade).or_insert(0) += c.amount;
                        }
                        c.grade = *grade;
                    }
                }
            }
            WalRecord::CostExceptionRaised { reference, .. } => {
                if let Some(c) = self.cost_refs.get_mut(reference) {
                    c.raised = true;
                }
            }
            _ => {}
        }
        if let WalRecord::ResourceConsumed { resource, amount, timestamp_sec, attribution: Some(key), .. } = record {
            let days = self.resource_usage.entry(resource.clone()).or_default();
            *days.entry(day_of(*timestamp_sec)).or_default().entry(key.clone()).or_insert(0) += amount;
            let cutoff = day_of(*timestamp_sec).saturating_sub(crate::vitals::VITALS_RETENTION_DAYS);
            days.retain(|d, _| *d >= cutoff);
        }
        // Department (holon) spend outside any variant region, for holon P&L.
        if let WalRecord::TokenLocked { transition_id, spends, timestamp_sec, .. } = record {
            let cost: i128 = spends.iter().map(|(_, amt)| *amt).sum();
            if cost != 0 && self.variant_of(*transition_id).is_none() {
                if let Some(t) = self.net.transitions.get(*transition_id as usize) {
                    if t.holon != "GLOBAL" && !t.holon.is_empty() {
                        *self.holon_spend.entry(t.holon.clone()).or_default().entry(day_of(*timestamp_sec)).or_insert(0) += cost;
                    }
                }
            }
        }
        if self.net.niches.is_empty() {
            return;
        }
        match record {
            WalRecord::TokenLocked { transition_id, source_place, spends, timestamp_sec, .. } => {
                if let Some(n) = self.net.niches.iter().find(|n| n.source.0 == *source_place) {
                    *self.niche_dispatches.entry(n.name.clone()).or_insert(0) += 1;
                }
                let Some(hit) = self.variant_of(*transition_id) else { return };
                let cost: i128 = spends.iter().map(|(_, amt)| *amt).sum();
                let day = day_of(*timestamp_sec);
                if hit.entry {
                    self.variant_stats.entry(hit.key.clone()).or_default().dispatched += 1;
                    self.daily_stats(&hit.key, day).dispatched += 1;
                    self.variant_first_day.entry(hit.key.clone()).or_insert(day);
                    self.variant_locks.entry(hit.key.clone()).or_default().push_back((*timestamp_sec, 0));
                }
                self.book_variant_money(&hit.key, day, 0, cost);
                self.variant_locks.entry(hit.step_key(*transition_id)).or_default().push_back((*timestamp_sec, cost));
            }
            WalRecord::TransitionSettled { transition_id, passed, dest_place, timestamp_sec, .. } => {
                let Some(hit) = self.variant_of(*transition_id) else { return };
                let (_, cost) = self
                    .variant_locks
                    .get_mut(&hit.step_key(*transition_id))
                    .and_then(|q| q.pop_front())
                    .unwrap_or((*timestamp_sec, 0));
                let left = dest_place.is_none_or(|d| !hit.inside.contains(&PlaceId(d)));
                let mut outcome = VariantStats { cost_total: cost, failed: u64::from(!*passed), ..VariantStats::default() };
                if left {
                    let entered = self
                        .variant_locks
                        .get_mut(&hit.key)
                        .and_then(|q| q.pop_front())
                        .map_or(*timestamp_sec, |(at, _)| at);
                    outcome.passed = u64::from(*passed);
                    outcome.latency_sec_total = timestamp_sec.saturating_sub(entered);
                }
                self.daily_stats(&hit.key, day_of(*timestamp_sec)).add(&outcome);
                self.variant_stats.entry(hit.key).or_default().add(&outcome);
            }
            WalRecord::DispatchAborted { transition_id, .. } => {
                let Some(hit) = self.variant_of(*transition_id) else { return };
                if let Some(q) = self.variant_locks.get_mut(&hit.step_key(*transition_id)) {
                    q.pop_front();
                }
                if hit.entry {
                    if let Some(q) = self.variant_locks.get_mut(&hit.key) {
                        q.pop_front();
                    }
                }
            }
            // Only live revenue counts (simulated payments never do: honest money).
            WalRecord::RevenueRecognized { amount, timestamp_sec, live: true, attribution: Some(key), .. } => {
                self.book_variant_money(key, day_of(*timestamp_sec), *amount, 0);
            }
            WalRecord::OperatingCostCharged { amount, timestamp_sec, attribution: Some(key), .. } => {
                self.book_variant_money(key, day_of(*timestamp_sec), 0, *amount);
            }
            WalRecord::PayrollPaid { attribution, timestamp_sec, .. } => {
                for (key, amount) in attribution {
                    self.book_variant_money(key, day_of(*timestamp_sec), 0, *amount);
                }
            }
            _ => {}
        }
    }

    /// `key` when it names a variant (`niche::variant`) this net declares; external claims about
    /// attribution (payment metadata, tool calls) are untrusted until checked here.
    pub fn known_variant(&self, key: &str) -> Option<String> {
        let (niche, variant) = key.split_once("::")?;
        self.net
            .niches
            .iter()
            .any(|n| n.name == niche && n.variants.iter().any(|v| v.name == variant))
            .then(|| key.to_string())
    }

    /// Variants (`niche::variant`) whose region has a step assigned to `actor`, in niche order.
    pub fn variants_served_by(&self, actor: &str) -> Vec<String> {
        let mut out = Vec::new();
        for n in &self.net.niches {
            for v in &n.variants {
                let region = if v.region.is_empty() { std::slice::from_ref(&v.transition) } else { v.region.as_slice() };
                let serves = region.iter().any(|t| {
                    matches!(&self.net.transitions[t.0 as usize].target, TransitionTargetKind::Actor(a) if a.name == actor)
                });
                if serves {
                    out.push(format!("{}::{}", n.name, v.name));
                }
            }
        }
        out
    }

    /// The variant a live claim works for (cost attribution for work done under a lease).
    pub fn attribution_for_task(&self, task_id: u64) -> Option<String> {
        let (claim, _) = self.active_claims.get(&task_id)?;
        self.variant_of(claim.transition_id).map(|h| h.key)
    }

    /// The variant an actor is working for: only when every live claim it holds serves the same
    /// variant (an actor working for two variants at once cannot be split honestly).
    pub fn attribution_for_actor(&self, actor: &str) -> Option<String> {
        let mut keys = self
            .active_claims
            .values()
            .filter(|(c, _)| c.actor_name == actor)
            .map(|(c, _)| self.variant_of(c.transition_id).map(|h| h.key));
        let first = keys.next()??;
        keys.all(|k| k.as_deref() == Some(first.as_str())).then_some(first)
    }

    /// The variant whose region holds transition `tid`. Keys are names (`niche::variant`), so
    /// measurements survive a topology swap that renumbers places and transitions.
    fn variant_of(&self, tid: u32) -> Option<VariantHit> {
        self.net.niches.iter().find_map(|n| {
            n.variants.iter().find_map(|v| {
                let entry = v.transition.0 == tid;
                // Nets linked before regions existed: the variant is its entry transition.
                (entry || v.region.iter().any(|t| t.0 == tid)).then(|| VariantHit {
                    key: format!("{}::{}", n.name, v.name),
                    entry,
                    inside: v.region_places.clone(),
                })
            })
        })
    }

    fn book_variant_money(&mut self, key: &str, day: u64, revenue: i128, cost: i128) {
        let days = self.variant_money.entry(key.to_string()).or_default();
        let entry = days.entry(day).or_default();
        entry.revenue += revenue;
        entry.cost += cost;
        let cutoff = day.saturating_sub(crate::vitals::VITALS_RETENTION_DAYS);
        days.retain(|d, _| *d >= cutoff);
    }

}
