#![forbid(unsafe_code)]

mod execution;
mod governance;
mod ledgers;
mod persistence;
mod variants;

use crate::bayesian::LiveActorPosterior;
use crate::wal::WalJournal;
use edl_ast::*;
use edl_ir::*;
use edl_linker::*;
use edl_wasm_guard::WasmConstitutionEngine;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingTask {
    pub task_id: u64,
    pub transition_id: u32,
    pub transition_name: String,
    pub actor_name: Option<String>,
    pub source_place: String,
    pub ok_place: Option<String>,
    pub err_place: Option<String>,
    pub spends: Vec<(String, i128)>,
    pub requires_signature: bool,
    /// Completing the task reaches a declared revoking state (`!revoke_on`).
    #[serde(default)]
    pub revokes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskClaim {
    pub task_id: u64,
    pub transition_id: u32,
    pub actor_name: String,
    pub max_spend_usd: i128,
    pub leased_at_sec: f64,
    #[serde(default = "default_claim_ttl")]
    pub ttl_sec: f64,
}

fn default_claim_ttl() -> f64 {
    300.0
}

/// Lease renewals allowed per claim. With the lease sized to the task's SLA, work can be held
/// for at most `(1 + MAX_CLAIM_RENEWALS) x SLA` before it returns to the queue, so a claimant
/// cannot sit on work indefinitely.
pub const MAX_CLAIM_RENEWALS: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskSubmission {
    pub task_id: u64,
    pub transition_id: u32,
    pub actor_name: String,
    pub passed: bool,
    pub latency_sec: f64,
    pub payload: serde_json::Value,
    pub signature_hex: Option<String>,
    #[serde(default)]
    pub proof: Option<edl_assurance::ExecutionProof>,
}

#[derive(Debug, Clone)]
pub struct DispatchReceipt {
    pub transition_id: TransitionId,
    pub spends: Vec<(PlaceId, i128)>,
    pub settles: Vec<(PlaceId, PlaceId, i128)>,
    pub ok_place: Option<PlaceId>,
    pub err_place: Option<PlaceId>,
    pub actor_name: Option<String>,
    pub decision_card_id: Option<String>,
    pub leased_at_sec: Option<f64>,
}

#[derive(Debug)]
pub struct LiveCloudKernel {

    pub net: CyberneticPetriNet,
    pub reg_values: Vec<i128>,
    pub posteriors: HashMap<String, LiveActorPosterior>,
    pub wasm_guard: Option<WasmConstitutionEngine>,
    pub wal: WalJournal,
    pub clock_sec: f64,
    pub live_controllers: Vec<edl_controllers::AnyController>,
    pub actor_in_flight: HashMap<String, u64>,
    pub role_autoscalers: HashMap<String, edl_controllers::RoleAutoscaler>,
    pub steward_keys: HashMap<String, ed25519_dalek::VerifyingKey>,
    pub revoked_stewards: HashSet<String>,
    /// Verified steward approvals per governed action (journaled `QuorumApproval`).
    pub quorum_approvals: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    /// Passed submissions waiting for an independent review (task id -> claim, receipt, latency).
    pub pending_reviews: std::collections::BTreeMap<u64, (TaskClaim, DispatchReceipt, f64)>,
    /// Approved reviews per actor and blind-spot capability (derived from `ReviewRecorded`).
    pub capability_proof: std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>,
    /// Conduct events per actor and kind (derived from `ConductRecorded`).
    pub conduct: std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>>,
    pub strict_steward_mode: bool,
    pub next_task_id: u64,
    pub active_claims: HashMap<u64, (TaskClaim, DispatchReceipt)>,
    pub executed_card_ids: HashSet<String>,
    pub in_flight_card_ids: HashSet<String>,
    pub processed_ingress_events: HashSet<String>,
    pub processed_ingress_order: VecDeque<String>,
    /// Day each processed ingress event id was recorded (ids are forgotten only after the
    /// idempotency window; stale-dated events are refused at ingress).
    pub processed_ingress_day: HashMap<String, u64>,
    /// Expiry of executed decision cards that have one (pruned once expired).
    pub executed_card_expiry: HashMap<String, u64>,
    /// Expiry of in-flight decision cards (carried to the executed record).
    pub in_flight_card_expiry: HashMap<String, u64>,
    /// Last period each declared schedule reached, by place (derived from `ScheduleFired`).
    pub schedule_periods: HashMap<u32, u64>,
    /// Day of each steward approval (`action|seat`); approvals expire after `approval_days`.
    pub quorum_approval_day: std::collections::BTreeMap<String, u64>,
    pub last_checkpoint_seq: u64,
    pub burn_residues: HashMap<u32, f64>,
    pub storage_engine: Option<std::sync::Arc<edl_storage::StorageEngine>>,
    /// Per-day vital signs derived from WAL records (see [`crate::vitals`]).
    pub vitals: crate::vitals::VitalsLedger,
    /// Declared capacity of each `$AiCapacity_*` ledger (its daily refill target).
    pub capacity_targets: HashMap<String, i128>,
    /// Lease renewals used per active claim (see [`LiveCloudKernel::renew_claim`]).
    pub claim_renewals: HashMap<u64, u32>,
    /// Day index of the last capacity refill (None before the first).
    pub last_capacity_refill_day: Option<u64>,
    /// Dispatches taken from each niche's source place; drives deterministic variant routing.
    /// Rebuilt from `TokenLocked` records on replay.
    pub niche_dispatches: HashMap<String, u64>,
    /// Outcomes, latency and cost per variant (`niche::variant`), derived from the WAL.
    pub variant_stats: HashMap<String, VariantStats>,
    /// In-flight units per variant (`niche::variant`: entry time) and steps
    /// (`niche::variant#transition`: lock time, cost), FIFO, for end-to-end latency and cost.
    pub variant_locks: HashMap<String, VecDeque<(u64, i128)>>,
    /// Weights set by selection (`niche::variant`), overriding design weights; journaled.
    pub variant_weight_overrides: HashMap<String, u32>,
    /// Per variant, per day: live attributed revenue and incurred cost (retention-bounded).
    pub variant_money: HashMap<String, std::collections::BTreeMap<u64, VariantMoney>>,
    /// Day each variant first received work (start of its runway); restarted on re-admission.
    pub variant_first_day: HashMap<String, u64>,
    /// Per variant, per day: the same measurements as `variant_stats` (retention-bounded), so
    /// selection judges recent evidence and a changed variant is not buried by its history.
    pub variant_daily: HashMap<String, std::collections::BTreeMap<u64, VariantStats>>,
    /// Per resource ledger, per day: units each variant consumed (from attributed
    /// `ResourceConsumed`), used to split supplier bills by actual use.
    pub resource_usage: HashMap<String, std::collections::BTreeMap<u64, std::collections::BTreeMap<String, i128>>>,
    /// Booked cost references and their best evidence (derived from the journal).
    pub cost_refs: std::collections::BTreeMap<String, CostRef>,
    /// All journaled operating cost, referenced or not (derived from the journal).
    pub total_operating_cost: i128,
    /// Per day: operating cost by evidence grade, for the cost report (retention-bounded).
    pub cost_grade_daily: std::collections::BTreeMap<u64, std::collections::BTreeMap<crate::wal::EvidenceGrade, i128>>,
    /// Last day cost state was pruned (driven by record timestamps, so replay prunes alike).
    pub cost_pruned_day: u64,
    /// Per department (holon), per day: spend on its own steps outside any variant region.
    pub holon_spend: HashMap<String, std::collections::BTreeMap<u64, i128>>,
}

/// The constitutional content of a net (Tier 3, mirroring the EDL tier rules): ledgers and their
/// floors; transitions carrying money arcs, guards or verify gates; every actor seat's kind and
/// driver; and the steward seats. Names, not ids, so renumbering alone is no change.
pub fn constitutional_fingerprint(net: &CyberneticPetriNet) -> Vec<String> {
    let place = |p: PlaceId| net.places.get(p.0 as usize).map_or_else(|| p.0.to_string(), |pl| pl.name.clone());
    let mut out: Vec<String> = net
        .places
        .iter()
        .filter_map(|p| match &p.kind {
            PlaceKind::LinearLedger { floor, unit, .. } => Some(format!("ledger {} floor {floor} unit {unit:?}", p.name)),
            PlaceKind::EntityQueue { .. } => None,
        })
        .collect();
    let mut actors = std::collections::BTreeSet::new();
    for t in &net.transitions {
        if let TransitionTargetKind::Actor(a) = &t.target {
            actors.insert(format!("actor {} {:?} driver {}", a.name, a.kind, a.driver));
        }
        let verify = t.task.as_ref().map(|d| d.verify.join(",")).unwrap_or_default();
        // Only transitions with constitutional content: money arcs, guards, verify gates.
        if t.spends.is_empty() && t.settles.is_empty() && t.guard.is_none() && verify.is_empty() {
            continue;
        }
        let spends: Vec<String> = t.spends.iter().map(|s| format!("{}={:?}", place(s.place), s.weight)).collect();
        let settles: Vec<String> = t.settles.iter().map(|s| format!("{:?}", s)).collect();
        out.push(format!("t {} spends {spends:?} settles {settles:?} guard {:?} verify {verify}", t.name, t.guard));
    }
    out.extend(actors);
    if let Some(st) = &net.stewards {
        out.push(format!("stewards {:?} quorum {}", st.seats, st.quorum));
    }
    out.sort();
    out
}

/// One booked cost reference and its best evidence so far.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CostRef {
    pub supplier: String,
    pub amount: i128,
    pub grade: crate::wal::EvidenceGrade,
    pub first_day: u64,
    pub disputed: bool,
    /// Already handed to the enterprise as a cost exception.
    pub raised: bool,
}

/// What a piece of cost evidence did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CostOutcome {
    /// A new reference, charged and split as listed.
    Booked(Vec<(Option<String>, i128)>),
    /// A known reference proven at a higher grade.
    Upgraded,
    /// Nothing new.
    Unchanged,
    /// A known reference claimed at a different amount (marked disputed, no money moved).
    Disputed { booked: i128, claimed: i128 },
}

/// Evidence of a cost from any source (supplier usage, invoice, bank or card line); see
/// `LiveCloudKernel::record_cost_event`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CostEvent {
    /// External reference shared by every piece of evidence for the same cost.
    pub reference: String,
    pub grade: crate::wal::EvidenceGrade,
    pub supplier: String,
    /// Variant the cost belongs to, when the source knows it (else split by use or work).
    pub attribution: Option<String>,
    /// Ledger paying the bill (e.g. `$Treasury`, `$CloudInfra`).
    pub cost_ledger: String,
    pub amount: i128,
    /// Kernel days covered by the bill (inclusive).
    pub period_start_day: u64,
    pub period_end_day: u64,
    /// Resource ledger whose attributed use splits the bill (e.g. `$AiCapacity_claude`).
    pub usage_resource: Option<String>,
}

/// Where a transition sits in a niche variant (see `LiveCloudKernel::observe_variant`).
#[derive(Debug)]
struct VariantHit {
    key: String,
    /// The variant's entry transition (a unit of work enters here).
    entry: bool,
    /// Places still inside the variant's region.
    inside: Vec<PlaceId>,
}

impl VariantHit {
    /// Lock queue of one step inside the variant (the unit queue is keyed by `key` alone).
    fn step_key(&self, tid: u32) -> String {
        format!("{}#{}", self.key, tid)
    }
}

/// One day of a variant's money: live revenue attributed to it and costs it incurred.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VariantMoney {
    pub revenue: i128,
    pub cost: i128,
}

/// Measured performance of one niche variant (Evolution Charter: fitness from the ledger only).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VariantStats {
    pub dispatched: u64,
    pub passed: u64,
    pub failed: u64,
    pub latency_sec_total: u64,
    pub cost_total: i128,
}

impl VariantStats {
    pub fn settled(&self) -> u64 {
        self.passed + self.failed
    }

    fn add(&mut self, other: &VariantStats) {
        self.dispatched += other.dispatched;
        self.passed += other.passed;
        self.failed += other.failed;
        self.latency_sec_total += other.latency_sec_total;
        self.cost_total += other.cost_total;
    }
}

/// Ledgers named `$AiCapacity_<provider>` hold AI agent capacity (e.g. CLI calls per day for
/// agy, codex, claude). They are resources, not capital: excluded from capital totals and
/// conservation checks, consumed per execution, and refilled daily to their declared level.
pub const AI_CAPACITY_PREFIX: &str = "$AiCapacity_";

/// True for non-cash resource ledgers that must not be summed with money.
pub fn is_capacity_ledger(name: &str) -> bool {
    name.starts_with(AI_CAPACITY_PREFIX)
}

fn sanitize_provider_id(provider: &str) -> String {
    provider
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// The call-capacity ledger name for an AI provider (`codex` -> `$AiCapacity_codex`,
/// `claude-agent-teams` -> `$AiCapacity_claude_agent_teams`).
pub fn ai_capacity_ledger(provider: &str) -> String {
    format!("{}{}", AI_CAPACITY_PREFIX, sanitize_provider_id(provider))
}

/// The token-capacity ledger name for an AI provider (`agy` -> `$AiCapacity_agy_tokens`).
/// Shares `AI_CAPACITY_PREFIX`, so it is excluded from USD capital and refilled daily.
pub fn ai_tokens_ledger(provider: &str) -> String {
    format!("{}{}_tokens", AI_CAPACITY_PREFIX, sanitize_provider_id(provider))
}

fn capacity_targets_of(net: &CyberneticPetriNet) -> HashMap<String, i128> {
    net.places
        .iter()
        .filter(|p| is_capacity_ledger(&p.name))
        .filter_map(|p| match p.kind {
            PlaceKind::LinearLedger { balance, .. } => Some((p.name.clone(), balance)),
            PlaceKind::EntityQueue { .. } => None,
        })
        .collect()
}

impl LiveCloudKernel {
    pub fn new(net: CyberneticPetriNet, wasm_guard: Option<WasmConstitutionEngine>) -> Self {
        let capacity_targets = capacity_targets_of(&net);
        let reg_values: Vec<i128> = net.registers.iter().map(|r| r.init).collect();
        let live_controllers: Vec<edl_controllers::AnyController> =
            net.controllers.iter().map(|c| (&c.algo).into()).collect();

        let mut posteriors = HashMap::new();
        // Initialize priors for all actors in the net
        for t in &net.transitions {
            if let TransitionTargetKind::Actor(ref a) = t.target {
                if !posteriors.contains_key(&a.name) {
                    let (alpha, beta) = match a.pass {
                        DistSpec::Beta { alpha, beta } => (alpha, beta),
                        _ => (9.0, 1.0),
                    };
                    let (mu, sigma) = match a.latency {
                        DistSpec::LogNormal { mu, sigma } => (mu, sigma),
                        _ => (2.0, 0.5),
                    };
                    posteriors.insert(
                        a.name.clone(),
                        LiveActorPosterior::new(&a.name, alpha, beta, mu, sigma),
                    );
                }
            }
        }

        let mut role_autoscalers = HashMap::new();
        for t in &net.transitions {
            if let TransitionTargetKind::Actor(ref a) = t.target {
                if !role_autoscalers.contains_key(&a.name) {
                    let policy = a.effective_scale_policy();
                    role_autoscalers.insert(
                        a.name.clone(),
                        edl_controllers::RoleAutoscaler::new(a.name.clone(), policy),
                    );
                }
            }
        }

        Self {
            net,
            reg_values,
            posteriors,
            wasm_guard,
            wal: WalJournal::new(),
            clock_sec: 0.0,
            live_controllers,
            actor_in_flight: HashMap::new(),
            role_autoscalers,
            steward_keys: HashMap::new(),
            revoked_stewards: HashSet::new(),
            quorum_approvals: std::collections::BTreeMap::new(),
            pending_reviews: std::collections::BTreeMap::new(),
            capability_proof: std::collections::BTreeMap::new(),
            conduct: std::collections::BTreeMap::new(),
            strict_steward_mode: false,
            next_task_id: 0,
            active_claims: HashMap::new(),
            executed_card_ids: HashSet::new(),
            in_flight_card_ids: HashSet::new(),
            processed_ingress_events: HashSet::new(),
            processed_ingress_order: VecDeque::new(),
            processed_ingress_day: HashMap::new(),
            executed_card_expiry: HashMap::new(),
            in_flight_card_expiry: HashMap::new(),
            quorum_approval_day: std::collections::BTreeMap::new(),
            schedule_periods: HashMap::new(),
            last_checkpoint_seq: 0,
            burn_residues: HashMap::new(),
            storage_engine: None,
            vitals: crate::vitals::VitalsLedger::new(),
            capacity_targets,
            last_capacity_refill_day: None,
            niche_dispatches: HashMap::new(),
            variant_stats: HashMap::new(),
            variant_locks: HashMap::new(),
            variant_weight_overrides: HashMap::new(),
            variant_money: HashMap::new(),
            variant_first_day: HashMap::new(),
            variant_daily: HashMap::new(),
            holon_spend: HashMap::new(),
            resource_usage: HashMap::new(),
            cost_refs: std::collections::BTreeMap::new(),
            total_operating_cost: 0,
            cost_grade_daily: std::collections::BTreeMap::new(),
            cost_pruned_day: 0,
            claim_renewals: HashMap::new(),
        }
    }

    /// Creates a kernel configured for live production daemon startup (zero synthetic
    /// Monte Carlo backlog seeds, only single `#EnterpriseLifecycle<GENESIS_DORMANT>` if present).
    pub fn new_live(net: CyberneticPetriNet, wasm_guard: Option<WasmConstitutionEngine>) -> Self {
        let mut k = Self::new(net, wasm_guard);
        k.initialize_live_genesis();
        k
    }

    /// Clears synthetic Monte Carlo `100`-token simulation seeds from operational queues so a cold
    /// production daemon starts clean without phantom incidents, whistleblowers, or terminations.
    /// Live boot: every queue starts empty except the declared live marking (`~fsm ... start: N`).
    pub fn initialize_live_genesis(&mut self) {
        let marking = self.net.live_marking.clone();
        for (i, p) in self.net.places.iter_mut().enumerate() {
            if let PlaceKind::EntityQueue { ref mut count, .. } = p.kind {
                *count = marking.iter().find(|(pid, _)| pid.0 as usize == i).map_or(0, |(_, n)| *n);
            }
        }
    }

}

/// Computes a deterministic pseudo-random outcome based on state sequence and transition id.
/// Eliminates OS entropy dependencies and guarantees 100% reproducible execution traces.
fn deterministic_actor_outcome(seq: u64, tid: u32, pass_p: f64) -> bool {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hasher.update(tid.to_le_bytes());
    let hash = hasher.finalize();
    let sample =
        u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]]) as f64 / (u32::MAX as f64);
    sample < pass_p
}
