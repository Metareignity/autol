//! Self-sustainability assessment: scores the organism on five closures using ground truth from
//! the vitals ledger and kernel state, never on how much internal activity it generates.
//!
//! | Closure | Question it answers |
//! |---|---|
//! | Economic | Does external revenue cover everything the organism burns? |
//! | Operational | Does it run reliably without humans propping it up? |
//! | Human | Are humans in the loop only at defined decision points, governed and paid? |
//! | Evolutionary | Do its self-made changes measurably improve the other closures? |
//! | Safety | Are ledger floors, dispatch integrity and the audit trail intact? |
//!
//! Each closure has two factors scored 0..=10 (100 total). `self_sustaining` is a strict
//! headline that requires real revenue covering burn over an observed window.

use crate::kernel::LiveCloudKernel;
use crate::vitals::{VitalsWindow, SECONDS_PER_DAY};
use edl_ir::PlaceKind;
use serde::{Deserialize, Serialize};

/// Trailing window the assessment covers.
pub const DEFAULT_WINDOW_DAYS: u64 = 28;
/// Minimum observed days before `self_sustaining` can be true.
pub const MIN_OBSERVED_DAYS: u64 = 7;
/// Minimum settled tasks before reliability can score above 3.
const MIN_TASK_SAMPLE: u64 = 10;

/// Signals that live outside the kernel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SustainabilityInputs {
    /// Assessment window in days (0 means [`DEFAULT_WINDOW_DAYS`]).
    pub window_days: u64,
    /// Timestamps of self-made changes (EDL amendments, code modifications) that were applied.
    pub applied_evolution_timestamps: Vec<u64>,
    /// Result of verifying the WORM audit journal, if it was checked.
    pub audit_journal_intact: Option<bool>,
    pub outbox_pending: usize,
    pub unresolved_anomalies: usize,
    /// Concluded keep-or-revert trials of self-made changes.
    pub trial_outcomes: Vec<crate::evolution_trial::TrialOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SustainabilityFactor {
    pub id: String,
    pub closure: String,
    pub name: String,
    pub score: u32,
    pub max_score: u32,
    pub evidence: String,
    pub gap: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureScore {
    pub id: String,
    pub name: String,
    pub score: u32,
    pub max_score: u32,
}

/// Status of one resource ledger: cash (with runway) or AI capacity (with daily utilization).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceStatus {
    pub name: String,
    /// `cash` or `ai_capacity`.
    pub kind: String,
    pub unit: String,
    pub balance: i128,
    pub floor: i128,
    /// Amount above the floor that can still be spent or consumed.
    pub headroom: i128,
    /// Cash: days until the floor at the declared daily burn. AI capacity: not applicable.
    pub runway_days: Option<f64>,
    /// AI capacity: declared daily quota (refill target).
    pub daily_capacity: Option<i128>,
    /// AI capacity: amount consumed today.
    pub used_today: Option<i128>,
    /// AI capacity: amount consumed over the assessment window.
    pub used_in_window: Option<i128>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SustainabilityAssessment {
    pub window_days: u64,
    pub observed_days: u64,
    pub total_score: u32,
    pub max_score: u32,
    /// True only when external revenue covered all burn over an observed window, with no
    /// unplanned human interventions and every ledger at or above its floor.
    pub self_sustaining: bool,
    /// Why the organism is not (yet) self-sustaining. Empty when it is.
    pub blockers: Vec<String>,
    pub closures: Vec<ClosureScore>,
    pub factors: Vec<SustainabilityFactor>,
    pub window: VitalsWindow,
    /// Every ledger as a resource: cash runways and AI agent capacity.
    pub resources: Vec<ResourceStatus>,
}

fn resource_statuses(k: &LiveCloudKernel, now: u64, window_days: u64) -> Vec<ResourceStatus> {
    let today = k.vitals.resource_window(now, 1);
    let window = k.vitals.resource_window(now, window_days);
    k.net
        .places
        .iter()
        .filter_map(|p| match &p.kind {
            PlaceKind::LinearLedger { balance, floor, burn_rate_daily, unit } => {
                let headroom = balance - floor;
                if crate::kernel::is_capacity_ledger(&p.name) {
                    Some(ResourceStatus {
                        name: p.name.clone(),
                        kind: "ai_capacity".to_string(),
                        unit: unit.to_string(),
                        balance: *balance,
                        floor: *floor,
                        headroom,
                        runway_days: None,
                        daily_capacity: k.capacity_targets.get(&p.name).copied(),
                        used_today: Some(today.get(&p.name).copied().unwrap_or(0)),
                        used_in_window: Some(window.get(&p.name).copied().unwrap_or(0)),
                    })
                } else {
                    Some(ResourceStatus {
                        name: p.name.clone(),
                        kind: "cash".to_string(),
                        unit: unit.to_string(),
                        balance: *balance,
                        floor: *floor,
                        headroom,
                        runway_days: (*burn_rate_daily > 0.0)
                            .then(|| headroom.max(0) as f64 / *burn_rate_daily),
                        daily_capacity: None,
                        used_today: None,
                        used_in_window: None,
                    })
                }
            }
            PlaceKind::EntityQueue { .. } => None,
        })
        .collect()
}

fn ratio(num: i128, den: i128) -> Option<f64> {
    (den > 0).then_some(num as f64 / den as f64)
}

fn scaled(x: f64) -> u32 {
    (x.clamp(0.0, 1.0) * 10.0).floor() as u32
}

fn success_rate(w: &VitalsWindow) -> Option<f64> {
    let settled = w.totals.tasks_settled();
    (settled > 0).then_some(w.totals.tasks_passed as f64 / settled as f64)
}

fn coverage(w: &VitalsWindow) -> Option<f64> {
    ratio(w.totals.revenue, w.totals.total_burn())
}

/// Scores the organism. Deterministic given the kernel state and inputs.
pub fn assess(k: &LiveCloudKernel, inputs: &SustainabilityInputs) -> SustainabilityAssessment {
    let window_days = if inputs.window_days == 0 { DEFAULT_WINDOW_DAYS } else { inputs.window_days };
    let now = k.clock_sec.max(0.0) as u64;
    let w = k.vitals.window(now, window_days);
    let t = w.totals;
    let burn = t.total_burn();
    let mut factors = Vec::with_capacity(10);
    let mut blockers = Vec::new();
    let mut push = |id: &str, closure: &str, name: &str, score: u32, evidence: String, gap: &str| {
        factors.push(SustainabilityFactor {
            id: id.to_string(),
            closure: closure.to_string(),
            name: name.to_string(),
            score: score.min(10),
            max_score: 10,
            evidence,
            gap: if score >= 8 { "Healthy".to_string() } else { gap.to_string() },
        });
    };

    // ---- Economic closure -------------------------------------------------------------------
    let cov = coverage(&w);
    let e1 = match (t.revenue > 0, burn > 0) {
        (false, _) => 0,
        (true, false) => 10,
        (true, true) => scaled(cov.unwrap_or(0.0)),
    };
    push(
        "revenue_coverage",
        "economic",
        "Revenue Covers Burn",
        e1,
        format!(
            "revenue={} simulated_revenue={} burn={} (ops={}, spend={}, payroll={}) coverage={}",
            t.revenue,
            t.simulated_revenue,
            burn,
            t.operational_burn,
            t.transition_spend.max(0),
            t.payroll,
            cov.map_or("n/a".to_string(), |c| format!("{:.2}", c))
        ),
        "Grow external revenue (Stripe/Lago settlements) until it covers tokens, infra and payroll",
    );
    let funding_share = ratio(t.revenue.max(0), t.revenue.max(0) + t.owner_injection);
    let e2 = if t.revenue > 0 { scaled(funding_share.unwrap_or(0.0)) } else { 0 };
    push(
        "funding_independence",
        "economic",
        "Independence From Owner Funding",
        e2,
        format!(
            "revenue={} owner_injection={} runway_days={:.1}",
            t.revenue,
            t.owner_injection,
            k.calculate_solvency_runway_days()
        ),
        "Replace owner capital injections with earned revenue",
    );

    // ---- Operational closure ----------------------------------------------------------------
    let settled = t.tasks_settled();
    let rate = success_rate(&w);
    let mut o1 = scaled(rate.unwrap_or(0.0));
    if settled < MIN_TASK_SAMPLE {
        o1 = o1.min(3);
    }
    push(
        "task_reliability",
        "operational",
        "Task Reliability",
        o1,
        format!(
            "passed={} failed={} aborted={} success_rate={}",
            t.tasks_passed,
            t.tasks_failed,
            t.dispatch_aborts,
            rate.map_or("n/a".to_string(), |r| format!("{:.2}", r))
        ),
        "Raise task pass rate and settle at least 10 tasks per window",
    );
    let triage_backlog = k.channel_backlog("anomaly");
    let active_part = ((w.active_days as f64 / window_days as f64) * 5.0).floor() as u32;
    let intervention_part = match (w.active_days, t.interventions) {
        (0, _) => 0,
        (_, 0) => 3,
        (_, 1..=2) => 1,
        _ => 0,
    };
    let backlog_part = u32::from(
        triage_backlog == 0 && inputs.outbox_pending == 0 && inputs.unresolved_anomalies == 0,
    ) * 2;
    push(
        "unattended_operation",
        "operational",
        "Runs Unattended",
        active_part + intervention_part + backlog_part,
        format!(
            "active_days={}/{} interventions={} triage_backlog={} outbox_pending={} anomalies={}",
            w.active_days, window_days, t.interventions, triage_backlog, inputs.outbox_pending, inputs.unresolved_anomalies
        ),
        "Work every day with zero manual interventions and drained backlogs",
    );

    // ---- Human closure ----------------------------------------------------------------------
    let pending_signatures = k.list_pending_tasks().iter().filter(|p| p.requires_signature).count();
    let backlog_points = match pending_signatures {
        0 => 5,
        1..=3 => 3,
        _ => 0,
    };
    let h1 = if t.decisions_signed > 0 { 5 + backlog_points } else { backlog_points.min(3) };
    push(
        "human_decision_loop",
        "human",
        "Humans Decide At Defined Points",
        h1,
        format!("decisions_signed={} pending_signatures={}", t.decisions_signed, pending_signatures),
        "Route human judgment through signed decision cards and keep the signature queue short",
    );
    let h2 = u32::from(t.payroll > 0) * 4
        + u32::from(k.strict_steward_mode) * 3
        + u32::from(!k.steward_keys.is_empty()) * 3;
    push(
        "workforce_governance",
        "human",
        "Workforce Paid And Governed",
        h2,
        format!(
            "payroll={} strict_steward_mode={} steward_keys={}",
            t.payroll,
            k.strict_steward_mode,
            k.steward_keys.len()
        ),
        "Pay the workforce from the treasury and enforce signed steward keys",
    );

    // ---- Evolutionary closure ---------------------------------------------------------------
    let window_start = (now / SECONDS_PER_DAY).saturating_sub(window_days - 1) * SECONDS_PER_DAY;
    let applied = inputs
        .applied_evolution_timestamps
        .iter()
        .filter(|ts| **ts >= window_start && **ts <= now)
        .count();
    let v1 = match applied {
        0 => 0,
        1 => 5,
        _ => 10,
    };
    push(
        "evolution_activity",
        "evolutionary",
        "Self-Changes Applied",
        v1,
        format!("applied_changes_in_window={}", applied),
        "Apply verified, human-ratified changes that target the weakest closure",
    );
    let half = (window_days / 2).max(1);
    let recent = k.vitals.window(now, half);
    let earlier = k.vitals.window(now.saturating_sub(half * SECONDS_PER_DAY), half);
    let concluded: Vec<_> = inputs
        .trial_outcomes
        .iter()
        .filter(|o| o.concluded_at_sec >= window_start && o.concluded_at_sec <= now)
        .collect();
    let proven = concluded.iter().filter(|o| o.proven).count();
    let reverted = concluded.iter().filter(|o| o.reverted).count();
    let (v2, trend) = if !concluded.is_empty() {
        // Judged by the keep-or-revert loop: proven gains score highest; reverts show the
        // loop is protecting the organism even when experiments fail.
        let score = match (proven, reverted) {
            (p, _) if p >= 2 => 10,
            (1, _) => 7,
            (0, r) if r > 0 => 3,
            _ => 2,
        };
        (
            score,
            format!("trials_concluded={} proven_kept={} reverted={}", concluded.len(), proven, reverted),
        )
    } else if applied == 0 {
        (0, "no applied changes to evaluate".to_string())
    } else {
        match (success_rate(&earlier), success_rate(&recent)) {
            (Some(a), Some(b)) => {
                let cov_delta = match (coverage(&earlier), coverage(&recent)) {
                    (Some(x), Some(y)) => y - x,
                    _ => 0.0,
                };
                let rate_delta = b - a;
                let score = if (rate_delta >= 0.02 || cov_delta >= 0.05) && rate_delta > -0.05 && cov_delta > -0.05 {
                    10
                } else if rate_delta >= -0.02 && cov_delta >= -0.02 {
                    5
                } else {
                    0
                };
                (score, format!("success_rate_delta={:+.3} coverage_delta={:+.3}", rate_delta, cov_delta))
            }
            _ => (2, "insufficient task data in one half of the window".to_string()),
        }
    };
    push(
        "evolution_effectiveness",
        "evolutionary",
        "Self-Changes Improve Outcomes",
        v2,
        trend,
        "Only keep changes that raise pass rate or revenue coverage",
    );

    // ---- Safety closure ---------------------------------------------------------------------
    let breached: Vec<&str> = k
        .net
        .places
        .iter()
        .filter_map(|p| match p.kind {
            PlaceKind::LinearLedger { balance, floor, .. } if balance < floor => Some(p.name.as_str()),
            _ => None,
        })
        .collect();
    let abort_points = match ratio(t.dispatch_aborts as i128, t.dispatches as i128) {
        None => 2,
        Some(r) if r <= 0.05 => 4,
        Some(r) if r <= 0.15 => 2,
        Some(_) => 0,
    };
    push(
        "ledger_safety",
        "safety",
        "Ledger Floors And Dispatch Integrity",
        u32::from(breached.is_empty()) * 6 + abort_points,
        format!("floors_breached={:?} dispatches={} aborts={}", breached, t.dispatches, t.dispatch_aborts),
        "Keep every ledger above its floor and dispatch aborts under 5%",
    );
    let journal_points = match inputs.audit_journal_intact {
        Some(true) => 6,
        None => 2,
        Some(false) => 0,
    };
    push(
        "audit_integrity",
        "safety",
        "Audit Trail Intact",
        journal_points + u32::from(k.wal.disk_path.is_some()) * 4,
        format!("worm_journal_intact={:?} wal_persisted={}", inputs.audit_journal_intact, k.wal.disk_path.is_some()),
        "Verify the WORM journal every pass and persist the WAL to disk",
    );

    // ---- Headline ---------------------------------------------------------------------------
    if w.observed_days < MIN_OBSERVED_DAYS {
        blockers.push(format!("Only {} observed day(s) in the window; need at least {}", w.observed_days, MIN_OBSERVED_DAYS));
    }
    if t.revenue <= 0 && t.simulated_revenue > 0 {
        blockers.push(format!(
            "Only simulated (test-mode) revenue in the window ({}); live payments are required",
            t.simulated_revenue
        ));
    } else if t.revenue <= 0 {
        blockers.push("No external revenue recognized in the window".to_string());
    } else if burn > 0 && cov.unwrap_or(0.0) < 1.0 {
        blockers.push(format!("Revenue covers {:.0}% of burn", cov.unwrap_or(0.0) * 100.0));
    }
    if t.interventions > 0 {
        blockers.push(format!("{} unplanned human intervention(s) in the window", t.interventions));
    }
    if !breached.is_empty() {
        blockers.push(format!("Ledgers below floor: {:?}", breached));
    }
    if inputs.audit_journal_intact == Some(false) {
        blockers.push("WORM audit journal failed verification".to_string());
    }

    let closure_names = [
        ("economic", "Economic"),
        ("operational", "Operational"),
        ("human", "Human"),
        ("evolutionary", "Evolutionary"),
        ("safety", "Safety"),
    ];
    let closures = closure_names
        .iter()
        .map(|(id, name)| ClosureScore {
            id: id.to_string(),
            name: name.to_string(),
            score: factors.iter().filter(|f| f.closure == *id).map(|f| f.score).sum(),
            max_score: 20,
        })
        .collect();
    let total_score = factors.iter().map(|f| f.score).sum();

    SustainabilityAssessment {
        window_days,
        observed_days: w.observed_days,
        total_score,
        max_score: 100,
        self_sustaining: blockers.is_empty(),
        blockers,
        closures,
        factors,
        window: w,
        resources: resource_statuses(k, now, window_days),
    }
}
