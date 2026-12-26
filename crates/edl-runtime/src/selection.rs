//! Selection (Evolution Charter laws 1-2): variants are compared on their niche's objective
//! vector; only a variant that is dominated with evidence leaves the routing, and every
//! non-dominated variant stays on the Pareto front (many winners may coexist).
//!
//! Evidence rules:
//! - both variants need at least `min_settled` settled outcomes;
//! - pass rates differ only when their Wilson score intervals do not overlap;
//! - latency and cost differ only beyond a relative margin.

use crate::kernel::{VariantMoney, VariantStats};
use std::collections::BTreeMap;

/// Revenue minus cost over the `window` days ending `today` (Evolution Charter law 3).
pub fn window_margin(days: &BTreeMap<u64, VariantMoney>, today: u64, window: u64) -> i128 {
    let start = today.saturating_sub(window.max(1) - 1);
    days.range(start..=today).map(|(_, m)| m.revenue - m.cost).sum()
}

/// One routable variant as allocation sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationInput {
    pub name: String,
    /// Not enough evidence yet: competes for the exploration share only.
    pub challenger: bool,
    /// Margin over the solvency window.
    pub margin: i128,
}

/// Size by return with bounded exploration (Evolution Charter laws 4-5). Returns weights out of
/// `total` (at least 1 for every input, so no live variant is silently starved):
/// - challengers share `exploration_pct`% equally;
/// - proven variants share the rest in proportion to positive margin (equally if none is
///   positive);
/// - with only one kind present, it takes everything.
pub fn allocate(inputs: &[AllocationInput], total: u32, exploration_pct: u32) -> Vec<(String, u32)> {
    if inputs.is_empty() || total == 0 {
        return Vec::new();
    }
    let (challengers, proven): (Vec<&AllocationInput>, Vec<&AllocationInput>) = inputs.iter().partition(|i| i.challenger);
    let explore = match (challengers.is_empty(), proven.is_empty()) {
        (true, _) => 0,
        (false, true) => total,
        (false, false) => (total * exploration_pct.min(100) / 100).max(challengers.len() as u32),
    };
    let exploit = total.saturating_sub(explore);
    let mut out = Vec::new();
    for c in &challengers {
        out.push((c.name.clone(), (explore / challengers.len() as u32).max(1)));
    }
    let positive: i128 = proven.iter().map(|p| p.margin.max(0)).sum();
    for p in &proven {
        let share = if positive > 0 {
            (exploit as i128 * p.margin.max(0) / positive) as u32
        } else {
            exploit / proven.len() as u32
        };
        out.push((p.name.clone(), share.max(1)));
    }
    out
}

/// Weights a niche's routable variants share after continuous selection.
pub const WEIGHT_TOTAL: u32 = 1000;

/// One routable variant as a continuous selection step sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepInput {
    pub name: String,
    /// Current effective weight (any scale; normalised to [`WEIGHT_TOTAL`]).
    pub weight: u32,
    /// Dominated with evidence by some other variant (laws 1-2).
    pub dominated: bool,
    /// Not enough evidence yet.
    pub challenger: bool,
    /// Return per unit of work over the solvency window ([`margin_per_unit`]).
    pub margin: i128,
}

/// Continuous selection (Evolution Charter laws 1-5): one daily step of every weight towards
/// its target, `rate_pct`% of the way (at least one unit), so a variant is demoted or promoted
/// gradually. Targets out of [`WEIGHT_TOTAL`]:
/// - a dominated variant: zero. It shrinks step by step and, once its share falls below
///   `stop_below` (out of [`WEIGHT_TOTAL`]), it is stopped (weight 0) and its share passes to
///   the others;
/// - the others share the rest: by return when `has_money` and one of them is proven
///   ([`allocate`]), otherwise in their current ratio.
///
/// Returns the new weights (summing to [`WEIGHT_TOTAL`]) in input order; 0 means stopped.
/// Only dominated variants are ever stopped, so at least one variant always keeps routing.
pub fn step_weights(
    inputs: &[StepInput],
    exploration_pct: u32,
    rate_pct: u32,
    stop_below: u32,
    has_money: bool,
) -> Vec<(String, u32)> {
    let n = inputs.len();
    if n == 0 {
        return Vec::new();
    }
    let current = normalise(&inputs.iter().map(|i| i.weight).collect::<Vec<_>>(), WEIGHT_TOTAL);
    // Everyone dominated cannot happen (dominance is a strict order); guard anyway.
    let dominated = |i: usize| inputs[i].dominated && inputs.iter().any(|x| !x.dominated);
    let free: Vec<usize> = (0..n).filter(|&i| !dominated(i)).collect();
    let mut target = vec![0u32; n];
    for (slot, w) in free.iter().zip(normalise(&free.iter().map(|&i| current[i].max(1)).collect::<Vec<_>>(), WEIGHT_TOTAL)) {
        target[*slot] = w;
    }
    if has_money && free.iter().any(|&i| !inputs[i].challenger) {
        let alloc_inputs: Vec<AllocationInput> = free
            .iter()
            .map(|&i| AllocationInput { name: inputs[i].name.clone(), challenger: inputs[i].challenger, margin: inputs[i].margin })
            .collect();
        let shares = allocate(&alloc_inputs, WEIGHT_TOTAL, exploration_pct);
        for (slot, w) in free.iter().zip(normalise(&shares.iter().map(|(_, w)| *w).collect::<Vec<_>>(), WEIGHT_TOTAL)) {
            target[*slot] = w;
        }
    }
    let rate = rate_pct.clamp(1, 100) as i64;
    let mut next: Vec<u32> = (0..n)
        .map(|i| {
            let (c, t) = (current[i] as i64, target[i] as i64);
            let gap = t - c;
            let step = gap * rate / 100;
            let step = if step == 0 { gap.signum() } else { step };
            let w = (c + step).max(0) as u32;
            if dominated(i) && w < stop_below.max(1) {
                0
            } else {
                w.max(1)
            }
        })
        .collect();
    // Rounding residue and stopped shares go to (or come from) the largest routable variant.
    let sum: i64 = next.iter().map(|&w| w as i64).sum();
    let residue = WEIGHT_TOTAL as i64 - sum;
    if residue != 0 {
        let i = (0..n).filter(|&i| next[i] > 0).max_by_key(|&i| (next[i], std::cmp::Reverse(i))).unwrap_or(0);
        next[i] = (next[i] as i64 + residue).max(1) as u32;
    }
    inputs.iter().map(|i| i.name.clone()).zip(next).collect()
}

/// Scales `weights` to sum to `total` (largest remainder, ties to the earlier entry).
fn normalise(weights: &[u32], total: u32) -> Vec<u32> {
    let sum: u64 = weights.iter().map(|&w| w as u64).sum();
    if weights.is_empty() {
        return Vec::new();
    }
    if sum == 0 {
        return normalise(&vec![1; weights.len()], total);
    }
    let mut out: Vec<u32> = weights.iter().map(|&w| (w as u64 * total as u64 / sum) as u32).collect();
    let mut rem: Vec<(u64, usize)> =
        weights.iter().enumerate().map(|(i, &w)| (w as u64 * total as u64 % sum, i)).collect();
    rem.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let short = total - out.iter().sum::<u32>();
    for &(_, i) in rem.iter().take(short as usize) {
        out[i] += 1;
    }
    out
}

/// Survival by solvency with a runway: a variant is bankrupt only after a full window since
/// it first received work, and only if its margin over that window is negative.
pub fn is_bankrupt(first_day: Option<u64>, days: Option<&BTreeMap<u64, VariantMoney>>, today: u64, window: u64) -> bool {
    let Some(first) = first_day else { return false };
    if today < first + window.max(1) {
        return false;
    }
    days.is_some_and(|d| window_margin(d, today, window) < 0)
}
use edl_ast::{ObjectiveDirection, ObjectiveMetric};

/// Thresholds that keep noise from deciding.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SelectionPolicy {
    pub min_settled: u64,
    pub relative_margin: f64,
    /// Normal quantile for the Wilson interval (1.96 ≈ 95%).
    pub z: f64,
    /// Bayesian bound: a pass-rate lead counts only when the posterior probability (Beta(1,1)
    /// prior) that it is real is at least this. Guards the repeated daily look at the data.
    pub min_confidence: f64,
}

impl Default for SelectionPolicy {
    fn default() -> Self {
        Self { min_settled: 30, relative_margin: 0.10, z: 1.96, min_confidence: 0.99 }
    }
}

/// Standard normal CDF (Abramowitz-Stegun 7.1.26, |error| < 1.5e-7). Deterministic.
fn normal_cdf(x: f64) -> f64 {
    let t = 1.0 / (1.0 + 0.327_591_1 * x.abs() / std::f64::consts::SQRT_2);
    let poly = t * (0.254_829_592 + t * (-0.284_496_736 + t * (1.421_413_741 + t * (-1.453_152_027 + t * 1.061_405_429))));
    let erf = 1.0 - poly * (-(x * x) / 2.0).exp();
    if x >= 0.0 {
        0.5 * (1.0 + erf)
    } else {
        0.5 * (1.0 - erf)
    }
}

/// Posterior probability that `a`'s pass rate exceeds `b`'s, with Beta(1,1) priors
/// (normal approximation of the two Beta posteriors).
pub fn prob_better(a_passed: u64, a_n: u64, b_passed: u64, b_n: u64) -> f64 {
    let moments = |s: u64, n: u64| {
        let (alpha, beta) = (s as f64 + 1.0, (n - s.min(n)) as f64 + 1.0);
        let mean = alpha / (alpha + beta);
        (mean, mean * (1.0 - mean) / (alpha + beta + 1.0))
    };
    let ((ma, va), (mb, vb)) = (moments(a_passed, a_n), moments(b_passed, b_n));
    normal_cdf((ma - mb) / (va + vb).sqrt())
}

/// Measured fitness of one variant.
#[derive(Debug, Clone, PartialEq)]
pub struct VariantFitness {
    pub name: String,
    pub settled: u64,
    pub passed: u64,
    pub pass_rate: f64,
    pub pass_low: f64,
    pub pass_high: f64,
    pub latency: f64,
    pub cost: f64,
}

/// Wilson score interval for `passed` successes out of `n`.
fn wilson(passed: u64, n: u64, z: f64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let (n, p) = (n as f64, passed as f64 / n as f64);
    let denom = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let half = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    (((centre - half) / denom).max(0.0), ((centre + half) / denom).min(1.0))
}

pub fn fitness(name: &str, s: &VariantStats, policy: &SelectionPolicy) -> VariantFitness {
    let n = s.settled();
    let per = |total: f64| if n == 0 { 0.0 } else { total / n as f64 };
    let (pass_low, pass_high) = wilson(s.passed, n, policy.z);
    VariantFitness {
        name: name.to_string(),
        settled: n,
        passed: s.passed,
        pass_rate: per(s.passed as f64),
        pass_low,
        pass_high,
        latency: per(s.latency_sec_total as f64),
        cost: per(s.cost_total as f64),
    }
}

/// How `a` compares with `b` on one objective.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Better,
    Worse,
    Indistinguishable,
}

fn compare(a: &VariantFitness, b: &VariantFitness, dir: ObjectiveDirection, metric: ObjectiveMetric, policy: &SelectionPolicy) -> Comparison {
    let higher_is_better = dir == ObjectiveDirection::Maximize;
    let a_higher = match metric {
        ObjectiveMetric::PassRate => {
            let p = prob_better(a.passed, a.settled, b.passed, b.settled);
            if a.pass_low > b.pass_high && p >= policy.min_confidence {
                Some(true)
            } else if a.pass_high < b.pass_low && 1.0 - p >= policy.min_confidence {
                Some(false)
            } else {
                None
            }
        }
        ObjectiveMetric::Latency | ObjectiveMetric::Cost => {
            let (x, y) = if metric == ObjectiveMetric::Latency { (a.latency, b.latency) } else { (a.cost, b.cost) };
            let scale = x.abs().max(y.abs());
            if scale == 0.0 || (x - y).abs() <= policy.relative_margin * scale {
                None
            } else {
                Some(x > y)
            }
        }
    };
    match a_higher {
        None => Comparison::Indistinguishable,
        Some(h) if h == higher_is_better => Comparison::Better,
        Some(_) => Comparison::Worse,
    }
}

/// `a` dominates `b`: both have enough evidence, `a` is nowhere worse and somewhere better.
pub fn dominates(
    a: &VariantFitness,
    b: &VariantFitness,
    objectives: &[(ObjectiveDirection, ObjectiveMetric)],
    policy: &SelectionPolicy,
) -> bool {
    if a.settled < policy.min_settled || b.settled < policy.min_settled || objectives.is_empty() {
        return false;
    }
    let comparisons: Vec<Comparison> = objectives.iter().map(|(d, m)| compare(a, b, *d, *m, policy)).collect();
    !comparisons.contains(&Comparison::Worse) && comparisons.contains(&Comparison::Better)
}

/// Outcome of judging one niche.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NicheVerdict {
    /// Variants no other variant dominates (each may be the best for some segment).
    pub front: Vec<String>,
    /// `(dominated, dominated_by)`.
    pub dominated: Vec<(String, String)>,
    /// Variants without enough settled outcomes to judge.
    pub insufficient: Vec<String>,
}

/// Judges a niche's variants. Deterministic: ties and orderings follow the input order.
pub fn judge_niche(
    objectives: &[(ObjectiveDirection, ObjectiveMetric)],
    variants: &[(String, VariantStats)],
    policy: &SelectionPolicy,
) -> NicheVerdict {
    let fits: Vec<VariantFitness> = variants.iter().map(|(n, s)| fitness(n, s, policy)).collect();
    let mut verdict = NicheVerdict::default();
    for b in &fits {
        if b.settled < policy.min_settled {
            verdict.insufficient.push(b.name.clone());
            verdict.front.push(b.name.clone());
            continue;
        }
        match fits.iter().find(|a| a.name != b.name && dominates(a, b, objectives, policy)) {
            Some(a) => verdict.dominated.push((b.name.clone(), a.name.clone())),
            None => verdict.front.push(b.name.clone()),
        }
    }
    verdict
}

/// Return per unit of work: margin over the solvency window per dispatched unit in that window
/// (x1000, integer). Sizing by *total* margin would compound (more share, more units, more
/// margin, more share); sizing by return per unit does not.
pub fn margin_per_unit(k: &crate::LiveCloudKernel, key: &str, today: u64, window: u64) -> i128 {
    let margin = k.variant_money.get(key).map(|d| window_margin(d, today, window)).unwrap_or(0);
    let units = k.variant_window_stats(key, today, window).dispatched.max(1) as i128;
    margin * 1000 / units
}

/// Fractional-Kelly return signal (x1000): mean daily margin over its variance across the
/// window's days, so steady returns outrank volatile ones with the same mean. Falls back to the
/// mean when there is no variance.
pub fn kelly_score(k: &crate::LiveCloudKernel, key: &str, today: u64, window: u64) -> i128 {
    let start = today.saturating_sub(window.max(1) - 1);
    let days: Vec<f64> = (start..=today)
        .map(|d| k.variant_money.get(key).and_then(|m| m.get(&d)).map_or(0.0, |m| (m.revenue - m.cost) as f64))
        .collect();
    let n = days.len().max(1) as f64;
    let mean = days.iter().sum::<f64>() / n;
    let var = days.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    let score = if var > 0.0 { mean / var } else { mean };
    (score * 1000.0) as i128
}

/// Tunables of one selection pass (the supervisor reads them from the environment).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PassConfig {
    /// Share of work kept for unproven challengers (law 5).
    pub exploration_pct: u32,
    /// Solvency window, also the newborn runway (law 3), in days.
    pub window: u64,
    /// Evidence window for dominance (laws 1-2), in days.
    pub evidence_days: u64,
    /// Share of the gap to its target a weight closes per pass.
    pub rate_pct: u32,
    /// A dominated variant below this share (percent of its niche) is stopped.
    pub stop_pct: u32,
    pub policy: SelectionPolicy,
}

impl Default for PassConfig {
    fn default() -> Self {
        Self { exploration_pct: 10, window: 7, evidence_days: 30, rate_pct: 20, stop_pct: 2, policy: SelectionPolicy::default() }
    }
}

impl PassConfig {
    /// This configuration with declared overrides applied (`lookup` returns a numeric policy).
    /// Evidence requirements never go below the charter's floors.
    pub fn overridden(&self, lookup: impl Fn(&str) -> Option<f64>) -> PassConfig {
        let floor = SelectionPolicy::default();
        let pct = |k: &str, d: u32| lookup(k).map_or(d, |v| v.clamp(0.0, 100.0) as u32);
        let days = |k: &str, d: u64| lookup(k).map_or(d, |v| (v as u64).max(1));
        PassConfig {
            exploration_pct: pct("exploration_pct", self.exploration_pct),
            rate_pct: pct("rate_pct", self.rate_pct).max(1),
            stop_pct: pct("stop_pct", self.stop_pct),
            window: days("solvency_days", self.window),
            evidence_days: days("evidence_days", self.evidence_days),
            policy: SelectionPolicy {
                min_settled: lookup("min_settled").map_or(self.policy.min_settled, |v| v as u64).max(floor.min_settled),
                min_confidence: lookup("min_confidence").unwrap_or(self.policy.min_confidence).max(floor.min_confidence),
                ..self.policy
            },
        }
    }
}

/// One selection pass over every niche of `k` on kernel day `today` (Evolution Charter laws
/// 1-6): bankrupt variants are stopped, expired stopped variants are reborn, and every routable
/// weight moves one continuous step. All weight changes go through the kernel's journaled
/// `set_variant_weight`, so a pass is replayable. Pure apart from the kernel: the caller decides
/// when a pass runs and where the returned records are audited.
pub fn run_pass(k: &mut crate::LiveCloudKernel, cfg: &PassConfig, today: u64) -> Vec<serde_json::Value> {
    use serde_json::json;
    let PassConfig { exploration_pct, window, evidence_days, rate_pct, stop_pct, policy } = *cfg;
    let mut events = Vec::new();
    let niches = k.net.niches.clone();
    for niche in &niches {
        // A niche may override selection tunables (`policy:`), never below the evidence floors.
        let PassConfig { exploration_pct, window, evidence_days, rate_pct, stop_pct, policy } =
            PassConfig { exploration_pct, window, evidence_days, rate_pct, stop_pct, policy }.overridden(|key| niche.policy_num(key));
        let variants: Vec<(String, crate::VariantStats)> = niche
            .variants
            .iter()
            .map(|v| (v.name.clone(), k.variant_window_stats(&format!("{}::{}", niche.name, v.name), today, evidence_days)))
            .collect();
        // A niche may declare its own newborn runway (law 6).
        let window = niche.runway_days.unwrap_or(window).max(1);
        let capacity = niche.capacity.map_or(usize::MAX, |c| c.max(1) as usize);

        // Survival by solvency (law 3): bankruptcy is death, not demotion, so it is the one
        // discrete exit. A bankrupt variant leaves the routing; if it is the last routable
        // variant the niche itself is insolvent and is escalated instead.
        for v in &niche.variants {
            let key = format!("{}::{}", niche.name, v.name);
            if k.variant_weight(niche, v) == 0
                || !is_bankrupt(k.variant_first_day.get(&key).copied(), k.variant_money.get(&key), today, window)
            {
                continue;
            }
            let margin = k.variant_money.get(&key).map(|d| window_margin(d, today, window)).unwrap_or(0);
            let event = match k.set_variant_weight(&niche.name, &v.name, 0) {
                Ok(()) => "SELECTION_BANKRUPT",
                Err(_) => "NICHE_INSOLVENT",
            };
            events.push(json!({
                "event": event,
                "niche": niche.name,
                "demoted": v.name,
                "window_days": window,
                "margin": margin,
            }));
        }

        // Rebirth: a stopped or bankrupt variant whose evidence (outcomes and money) has fully
        // aged out re-enters at the exploration share and proves itself again from a fresh
        // runway, so a niche never freezes on one winner.
        let evidence_start = today.saturating_sub(evidence_days - 1);
        let floor = (WEIGHT_TOTAL * exploration_pct / 100 / niche.variants.len().max(1) as u32).max(1);
        for (name, window_stats) in &variants {
            let key = format!("{}::{}", niche.name, name);
            let recent_money = k
                .variant_money
                .get(&key)
                .is_some_and(|d| d.range(evidence_start..=today).any(|(_, m)| m.revenue != 0 || m.cost != 0));
            let routable_now = niche.variants.iter().filter(|v| k.variant_weight(niche, v) > 0).count();
            if k.variant_weight_overrides.get(&key) != Some(&0) || window_stats.dispatched > 0 || recent_money || routable_now >= capacity {
                continue;
            }
            if k.set_variant_weight(&niche.name, name, floor).is_ok() {
                events.push(json!({
                    "event": "SELECTION_READMITTED",
                    "niche": niche.name,
                    "readmitted": name,
                    "weight": floor,
                    "evidence_window_days": evidence_days,
                }));
            }
        }

        // Carrying capacity (law 7): when more variants route work than the niche holds, the
        // weakest are stopped: dominated first, then lowest return, then lowest pass rate.
        let mut routable: Vec<&edl_linker::LinkedVariant> =
            niche.variants.iter().filter(|v| k.variant_weight(niche, v) > 0).collect();
        if routable.len() > capacity {
            let routable_stats: Vec<(String, crate::VariantStats)> =
                variants.iter().filter(|(n, _)| routable.iter().any(|v| &v.name == n)).cloned().collect();
            let verdict = judge_niche(&niche.objectives, &routable_stats, &policy);
            let rank = |v: &edl_linker::LinkedVariant| {
                let key = format!("{}::{}", niche.name, v.name);
                let dominated = verdict.dominated.iter().any(|(l, _)| l == &v.name);
                let margin = margin_per_unit(k, &key, today, window);
                let return_first = niche.policy_choice(&k.net, "squeeze_rule") == Some("return_first");
                let pass = variants.iter().find(|(n, _)| n == &v.name).map(|(n, st)| fitness(n, st, &policy).pass_rate).unwrap_or(0.0);
                // Declared squeeze rule: dominance first (default), or return first.
                let dominated_key = if return_first { std::cmp::Reverse(false) } else { std::cmp::Reverse(dominated) };
                (dominated_key, margin, (pass * 1e6) as i64, k.variant_weight(niche, v), std::cmp::Reverse(dominated))
            };
            routable.sort_by_key(|v| rank(v));
            while routable.len() > capacity {
                let weakest = routable.remove(0);
                if k.set_variant_weight(&niche.name, &weakest.name, 0).is_ok() {
                    events.push(json!({
                        "event": "SELECTION_SQUEEZED",
                        "niche": niche.name,
                        "stopped": weakest.name,
                        "capacity": capacity,
                    }));
                }
            }
        }

        // Continuous selection (laws 1-5): every routable variant's weight moves a step
        // towards its target each day. A dominated variant shrinks gradually and is stopped
        // once its share falls below the stop threshold; size by return applies only once
        // real money exists.
        let routable: Vec<&edl_linker::LinkedVariant> =
            niche.variants.iter().filter(|v| k.variant_weight(niche, v) > 0).collect();
        if routable.len() < 2 {
            continue;
        }

        let routable_stats: Vec<(String, crate::VariantStats)> =
            variants.iter().filter(|(n, _)| routable.iter().any(|v| &v.name == n)).cloned().collect();
        let verdict = judge_niche(&niche.objectives, &routable_stats, &policy);
        // Every dispatch books a (possibly zero) cost entry; only real amounts count.
        let has_money = routable.iter().any(|v| {
            k.variant_money
                .get(&format!("{}::{}", niche.name, v.name))
                .is_some_and(|d| d.values().any(|m| m.revenue != 0 || m.cost != 0))
        });
        let inputs: Vec<StepInput> = routable
            .iter()
            .map(|v| {
                let key = format!("{}::{}", niche.name, v.name);
                StepInput {
                    name: v.name.clone(),
                    weight: k.variant_weight(niche, v),
                    dominated: verdict.dominated.iter().any(|(loser, _)| loser == &v.name),
                    challenger: verdict.insufficient.contains(&v.name),
                    // Declared allocation rule: return per unit (default) or fractional Kelly.
                    margin: if niche.policy_choice(&k.net, "allocation_rule") == Some("kelly") {
                        kelly_score(k, &key, today, window)
                    } else {
                        margin_per_unit(k, &key, today, window)
                    },
                }
            })
            .collect();
        let next = step_weights(&inputs, exploration_pct, rate_pct, WEIGHT_TOTAL * stop_pct / 100, has_money);
        let before_total: u64 = inputs.iter().map(|i| i.weight as u64).sum();
        // The same shares in another scale (design 3:1 versus 750:250) is no change.
        let same_shares = inputs
            .iter()
            .zip(&next)
            .all(|(i, (_, a))| i.weight as u64 * WEIGHT_TOTAL as u64 == *a as u64 * before_total);
        if same_shares {
            continue;
        }
        // Raise the survivors first so a stop never leaves the niche momentarily empty.
        let mut ordered: Vec<&(String, u32)> = next.iter().collect();
        ordered.sort_by_key(|(_, w)| std::cmp::Reverse(*w));
        for (name, w) in ordered {
            let _ = k.set_variant_weight(&niche.name, name, *w);
        }
        let stats = |name: &str| {
            variants.iter().find(|(n, _)| n == name).map(|(n, s)| {
                let f = fitness(n, s, &policy);
                json!({"settled": f.settled, "pass_rate": f.pass_rate, "latency": f.latency, "cost": f.cost})
            })
        };
        events.push(json!({
            "event": "SELECTION_STEPPED",
            "niche": niche.name,
            "front": verdict.front,
            "dominated": verdict
                .dominated
                .iter()
                .map(|(loser, winner)| json!({"variant": loser, "by": winner, "loser": stats(loser), "winner": stats(winner)}))
                .collect::<Vec<_>>(),
            "weights": inputs
                .iter()
                .zip(&next)
                .map(|(i, (_, a))| json!({"variant": i.name, "before": i.weight, "after": a}))
                .collect::<Vec<_>>(),
            "rate_pct": rate_pct,
            "has_money": has_money,
        }));
        for ((name, w), input) in next.iter().zip(&inputs) {
            if *w == 0 {
                events.push(json!({
                    "event": "SELECTION_STOPPED",
                    "niche": niche.name,
                    "stopped": name,
                    "last_weight": input.weight,
                    "stop_pct": stop_pct,
                    "dominated_by": verdict.dominated.iter().find(|(l, _)| l == name).map(|(_, wnr)| wnr),
                }));
            }
        }
    }
    events
}

/// Headless view of every niche (Pareto front, verdict, weights, evidence, money, regions) on
/// kernel day `today`, judged exactly as [`run_pass`] would judge it. Read-only.
pub fn niche_report(k: &crate::LiveCloudKernel, cfg: &PassConfig, today: u64) -> serde_json::Value {
    use serde_json::json;
    let niches: Vec<serde_json::Value> = k
        .net
        .niches
        .iter()
        .map(|niche| {
            let window = niche.runway_days.unwrap_or(cfg.window).max(1);
            let total: u64 = niche.variants.iter().map(|v| k.variant_weight(niche, v) as u64).sum();
            let stats: Vec<(String, crate::VariantStats)> = niche
                .variants
                .iter()
                .map(|v| (v.name.clone(), k.variant_window_stats(&format!("{}::{}", niche.name, v.name), today, cfg.evidence_days)))
                .collect();
            let routable: Vec<(String, crate::VariantStats)> = stats
                .iter()
                .filter(|(n, _)| niche.variants.iter().any(|v| &v.name == n && k.variant_weight(niche, v) > 0))
                .cloned()
                .collect();
            let verdict = judge_niche(&niche.objectives, &routable, &cfg.policy);
            let variants: Vec<serde_json::Value> = niche
                .variants
                .iter()
                .zip(&stats)
                .map(|(v, (_, s))| {
                    let key = format!("{}::{}", niche.name, v.name);
                    let weight = k.variant_weight(niche, v);
                    let f = fitness(&v.name, s, &cfg.policy);
                    json!({
                        "variant": v.name,
                        "entry": k.net.transitions[v.transition.0 as usize].name,
                        "region_transitions": v.region.len().max(1),
                        "weight": weight,
                        "share_permille": (weight as u64 * 1000).checked_div(total).unwrap_or(0),
                        "stopped": weight == 0,
                        "evidence": { "dispatched": s.dispatched, "passed": s.passed, "failed": s.failed, "settled": f.settled,
                                      "pass_rate": f.pass_rate, "pass_low": f.pass_low, "pass_high": f.pass_high,
                                      "latency": f.latency, "cost": f.cost },
                        "parent": v.parent,
                        "margin": k.variant_money.get(&key).map(|d| window_margin(d, today, window)).unwrap_or(0),
                        "first_day": k.variant_first_day.get(&key),
                        "bankrupt": is_bankrupt(k.variant_first_day.get(&key).copied(), k.variant_money.get(&key), today, window),
                    })
                })
                .collect();
            json!({
                "niche": niche.name,
                "source": k.net.places[niche.source.0 as usize].name,
                "capacity": niche.capacity,
                "runway_days": window,
                "objectives": niche.objectives,
                "front": verdict.front,
                "dominated": verdict.dominated.iter().map(|(l, w)| json!({ "variant": l, "by": w })).collect::<Vec<_>>(),
                "insufficient_evidence": verdict.insufficient,
                "variants": variants,
            })
        })
        .collect();
    json!({ "day": today, "evidence_window_days": cfg.evidence_days, "solvency_window_days": cfg.window, "niches": niches })
}

/// Department (holon) P&L over the `window` days ending `today` (Phase 4): each department's
/// revenue and cost are those of the variants it runs (a variant belongs to the department
/// holding most of its region) plus spend on its own steps outside any variant. Variants
/// spanning no department are reported as `unassigned`; `reconciles` checks that departments
/// plus unassigned add up to every variant's money exactly. Read-only.
pub fn holon_report(k: &crate::LiveCloudKernel, today: u64, window: u64) -> serde_json::Value {
    use serde_json::json;
    use std::collections::BTreeMap;
    let start = today.saturating_sub(window.max(1) - 1);
    let money = |key: &str| {
        k.variant_money.get(key).map_or((0i128, 0i128), |d| {
            d.range(start..=today).fold((0, 0), |(r, c), (_, m)| (r + m.revenue, c + m.cost))
        })
    };
    let mut depts: BTreeMap<String, (i128, i128, i128, Vec<String>)> = BTreeMap::new();
    let (mut unassigned_rev, mut unassigned_cost, mut all_rev, mut all_cost) = (0i128, 0i128, 0i128, 0i128);
    for n in &k.net.niches {
        for v in &n.variants {
            let key = format!("{}::{}", n.name, v.name);
            let (rev, cost) = money(&key);
            all_rev += rev;
            all_cost += cost;
            let region = if v.region.is_empty() { std::slice::from_ref(&v.transition) } else { v.region.as_slice() };
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for t in region {
                *counts.entry(k.net.transitions[t.0 as usize].holon.as_str()).or_default() += 1;
            }
            let home = counts
                .iter()
                .filter(|(h, _)| **h != "GLOBAL" && !h.is_empty())
                .max_by_key(|(h, c)| (**c, std::cmp::Reverse(**h)))
                .map(|(h, _)| h.to_string());
            match home {
                Some(h) => {
                    let e = depts.entry(h).or_default();
                    e.0 += rev;
                    e.1 += cost;
                    e.3.push(key);
                }
                None => {
                    unassigned_rev += rev;
                    unassigned_cost += cost;
                }
            }
        }
    }
    for (h, days) in &k.holon_spend {
        depts.entry(h.clone()).or_default().2 += days.range(start..=today).map(|(_, c)| *c).sum::<i128>();
    }
    let assigned: (i128, i128) = depts.values().fold((0, 0), |(r, c), d| (r + d.0, c + d.1));
    let rows: Vec<serde_json::Value> = depts
        .iter()
        .map(|(h, (rev, cost, own, variants))| {
            json!({
                "holon": h,
                "revenue": rev,
                "variant_cost": cost,
                "own_spend": own,
                "margin": rev - cost - own,
                "solvent": rev - cost - own >= 0,
                "variants": variants,
            })
        })
        .collect();
    json!({
        "day": today,
        "window_days": window,
        "holons": rows,
        "unassigned": { "revenue": unassigned_rev, "cost": unassigned_cost },
        "reconciles": assigned.0 + unassigned_rev == all_rev && assigned.1 + unassigned_cost == all_cost,
    })
}
