use crate::error::PrimitiveError;
use crate::bayesian::LiveActorPosterior;
use crate::migrate::MerkleCheckpoint;
use crate::wal::{WalJournal, WalRecord};
use edl_ast::*;
use edl_ir::*;
use edl_linker::*;
use edl_wasm_guard::{WasmConstitutionEngine, WasmDecision};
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
    pub proof: Option<edl_drivers::ExecutionProof>,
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

    /// Spend above which work needs dual control: `@policy { dual_control_above }`, else 1000.
    pub fn dual_control_above(&self) -> i128 {
        self.net.policy_num("dual_control_above").map_or(1000, |v| v as i128)
    }

    /// Default lease when a claim names none: `@policy { lease_sec }`, else 300 s.
    pub fn default_lease_sec(&self) -> f64 {
        self.net.policy_num("lease_sec").unwrap_or(300.0)
    }

    /// Runway of the ledgers declared `role: operating` (the shortest); 100 days when the design
    /// declares none.
    pub fn calculate_solvency_runway_days(&self) -> f64 {
        let mut days = f64::INFINITY;
        for p in self.net.places.iter().filter(|p| self.net.ledger_roles.get(&p.name) == Some(&edl_ast::LedgerRole::Operating)) {
            if let PlaceKind::LinearLedger { balance, floor, burn_rate_daily, .. } = &p.kind {
                days = days.min(edl_controllers::StlRobustnessMetric::solvency_margin_days(*balance, *floor, *burn_rate_daily));
            }
        }
        if days.is_finite() { days } else { 100.0 }
    }

    /// Bytes a steward seat signs to approve `action` (domain-separated).
    pub fn quorum_payload(action: &str) -> Vec<u8> {
        [b"autol-quorum-v1:".as_slice(), action.as_bytes()].concat()
    }

    /// Records a steward seat's approval of `action` after verifying its Ed25519 signature with
    /// the seat's registered key. Refused for undeclared or revoked seats, seats without a key,
    /// and bad signatures. Journaled; returns the number of distinct approving seats.
    pub fn approve(&mut self, action: &str, seat: &str, signature: &[u8; 64]) -> Result<usize, PrimitiveError> {
        use ed25519_dalek::Verifier;
        let stewards = self.net.stewards.as_ref().ok_or(PrimitiveError::NoStewards)?;
        if !stewards.seats.iter().any(|s| s == seat) {
            return Err(PrimitiveError::NotASteward(seat.into()));
        }
        if self.revoked_stewards.contains(seat) {
            return Err(PrimitiveError::StewardRevoked(seat.into()));
        }
        let key = self.steward_keys.get(seat).ok_or_else(|| PrimitiveError::StewardKeyMissing(seat.into()))?;
        let sig = ed25519_dalek::Signature::from_bytes(signature);
        key.verify(&Self::quorum_payload(action), &sig).map_err(|_| PrimitiveError::QuorumSignatureInvalid(seat.into()))?;
        if self.quorum_approvals.get(action).is_some_and(|s| s.contains(seat)) {
            return Ok(self.quorum_approvals[action].len());
        }
        self.prune_approvals(self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY);
        self.quorum_approvals.entry(action.to_string()).or_default().insert(seat.to_string());
        self.quorum_approval_day.insert(format!("{action}|{seat}"), self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY);
        self.journal(WalRecord::QuorumApproval {
            seq: 0,
            action: action.to_string(),
            seat: seat.to_string(),
            timestamp_sec: self.clock_sec as u64,
        });
        Ok(self.quorum_approvals[action].len())
    }

    /// True when `quorum` distinct, unrevoked, currently declared seats approved `action`.
    /// Always false without `@stewards`.
    pub fn quorum_reached(&self, action: &str) -> bool {
        let Some(stewards) = self.net.stewards.as_ref() else { return false };
        let approvals = self.quorum_approvals.get(action);
        let today = self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY;
        let fresh = |seat: &str| {
            self.quorum_approval_day.get(&format!("{action}|{seat}")).is_none_or(|d| today < d + self.approval_days())
        };
        let valid = stewards
            .seats
            .iter()
            .filter(|s| !self.revoked_stewards.contains(*s) && approvals.is_some_and(|a| a.contains(*s)) && fresh(s))
            .count();
        valid >= stewards.quorum.max(1) as usize
    }

    /// Places mapped to a declared channel, in declaration order.
    pub fn channel_places(&self, name: &str) -> Vec<String> {
        self.net
            .channels
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, pid)| self.net.places[pid.0 as usize].name.clone())
            .collect()
    }

    /// True when any place of the channel holds a token.
    /// Work waiting along a channel's workflow: tokens in the channel state and every state
    /// on its chain of declared `ok` transitions, except the last (where work rests).
    pub fn channel_backlog(&self, name: &str) -> u64 {
        let Some(&(_, start)) = self.net.channels.iter().find(|(n, _)| n == name) else {
            return 0;
        };
        let chain = self.ok_chain(start);
        let mut states = vec![start];
        states.extend(chain.iter().filter_map(|t| self.net.transitions[t.0 as usize].ok_place));
        states.pop();
        states.iter().map(|p| self.queue_count(*p)).sum()
    }

    /// The chain of declared transitions from `start`, following each first `ok` exit (at most
    /// 16 hops, never revisiting a state).
    pub fn ok_chain(&self, start: PlaceId) -> Vec<TransitionId> {
        let mut out = Vec::new();
        let mut seen = vec![start];
        let mut at = start;
        while out.len() < 16 {
            let Some(t) = self.net.transitions.iter().find(|t| t.source_place == at && t.ok_place.is_some_and(|p| !seen.contains(&p))) else {
                break;
            };
            out.push(t.id);
            at = t.ok_place.unwrap_or(at);
            seen.push(at);
        }
        out
    }

    pub fn channel_active(&self, name: &str) -> bool {
        self.net.channels.iter().any(|(n, pid)| n == name && self.queue_count(*pid) > 0)
    }

    fn queue_count(&self, pid: PlaceId) -> u64 {
        match self.net.places.get(pid.0 as usize).map(|p| &p.kind) {
            Some(PlaceKind::EntityQueue { count, .. }) => *count,
            _ => 0,
        }
    }

    /// Sensing primitive: each declared `@sense` rule whose conditions all hold (counts and
    /// idleness from the marking, signals from `signals`) places one token in its target,
    /// journaled. Rules are evaluated in declaration order against the live marking, so a rule
    /// that seeds a state makes later rules over that state see it. Returns the places seeded.
    pub fn evaluate_senses(&mut self, signals: &std::collections::BTreeSet<String>) -> Vec<String> {
        let mut seeded = Vec::new();
        for rule in self.net.senses.clone() {
            let holds = rule.conds.iter().all(|c| match c {
                edl_linker::LinkedCond::Count(pid, n) => self.queue_count(*pid) >= *n,
                edl_linker::LinkedCond::Active(pid) => self.queue_count(*pid) > 0,
                edl_linker::LinkedCond::Idle(pids) => pids.iter().all(|p| self.queue_count(*p) == 0),
                edl_linker::LinkedCond::Signal(name) => signals.contains(name),
            });
            if !holds {
                continue;
            }
            let name = self.net.places[rule.target.0 as usize].name.clone();
            if self.inject_tokens(&name, 1).is_ok() {
                seeded.push(name);
            }
        }
        seeded
    }

    /// The clock primitive: for each declared schedule whose period boundary has passed since
    /// it last fired, places one token in its target (journaled). The first observation only
    /// records the baseline, so a restart or a fresh boot never fires a backlog. Returns the
    /// places fired.
    pub fn fire_schedules(&mut self) -> Vec<String> {
        let now = self.clock_sec.max(0.0) as u64;
        let mut fired = Vec::new();
        for (pid, period_sec) in self.net.schedules.clone() {
            let period = now / period_sec.max(1);
            let last = self.schedule_periods.get(&pid.0).copied();
            if last.is_some_and(|l| period <= l) {
                continue;
            }
            let injected = last.is_some();
            let name = self.net.places[pid.0 as usize].name.clone();
            if injected && self.inject_tokens(&name, 1).is_err() {
                continue;
            }
            self.schedule_periods.insert(pid.0, period);
            self.journal(WalRecord::ScheduleFired { seq: 0, place: pid.0, period, injected, timestamp_sec: now });
            if injected {
                fired.push(name);
            }
        }
        fired
    }

    /// Days a steward approval stays valid (`@policy { approval_days }`, default 30).
    pub fn approval_days(&self) -> u64 {
        self.net.policy_num("approval_days").map_or(30, |v| (v as u64).max(1))
    }

    /// Forgets approvals older than the approval window (journal path, by record day).
    fn prune_approvals(&mut self, day: u64) {
        let window = self.approval_days();
        let stale: Vec<String> = self.quorum_approval_day.iter().filter(|(_, d)| day >= **d + window).map(|(k, _)| k.clone()).collect();
        for key in stale {
            self.quorum_approval_day.remove(&key);
            if let Some((action, seat)) = key.split_once('|') {
                if let Some(seats) = self.quorum_approvals.get_mut(action) {
                    seats.remove(seat);
                    if seats.is_empty() {
                        self.quorum_approvals.remove(action);
                    }
                }
            }
        }
    }

    /// Forgets executed decision cards whose expiry has passed (they are refused anyway).
    fn prune_expired_cards(&mut self, now_sec: u64) {
        let expired: Vec<String> = self.executed_card_expiry.iter().filter(|(_, e)| now_sec > **e).map(|(k, _)| k.clone()).collect();
        for cid in expired {
            self.executed_card_expiry.remove(&cid);
            self.executed_card_ids.remove(&cid);
        }
    }

    /// Recall: revokes `actor` (any kind, steward or not) once a quorum approved
    /// `recall:<actor>`. A revoked actor can no longer receive work or approve. Journaled.
    pub fn recall(&mut self, actor: &str) -> Result<(), PrimitiveError> {
        let action = format!("recall:{actor}");
        if !self.quorum_reached(&action) {
            return Err(PrimitiveError::RecallNeedsQuorum { actor: actor.into(), action });
        }
        self.steward_keys.remove(actor);
        if self.revoked_stewards.insert(actor.to_string()) {
            self.journal(WalRecord::StewardRevoked { seq: 0, actor_name: actor.to_string(), timestamp_sec: self.clock_sec as u64 });
        }
        Ok(())
    }

    /// True when `actor` holds a declared steward seat.
    pub fn is_steward_seat(&self, actor: &str) -> bool {
        self.net.stewards.as_ref().is_some_and(|s| s.seats.iter().any(|x| x == actor))
    }

    pub fn register_steward_key(&mut self, actor_name: &str, key: ed25519_dalek::VerifyingKey) {
        self.revoked_stewards.remove(actor_name);
        self.steward_keys.insert(actor_name.to_string(), key);
    }

    pub fn advance_clock(&mut self, new_clock_sec: f64) -> Result<(), String> {
        if new_clock_sec < self.clock_sec {
            return Err(format!(
                "CLOCK_ROLLBACK_REJECTED: Cannot roll kernel clock backward from {} to {}",
                self.clock_sec, new_clock_sec
            ));
        }
        self.clock_sec = new_clock_sec;
        Ok(())
    }

    /// Entity of a canonical place name: `#Ticket<NEW>` → `Ticket` (ledgers have none).
    fn place_entity(name: &str) -> Option<&str> {
        name.strip_prefix('#')?.split('<').next()
    }

    fn is_deprecated_place(&self, pid: PlaceId) -> bool {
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
    fn apply_variant_weight(&mut self, niche: &str, variant: &str, weight: u32, timestamp_sec: u64) {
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
    fn observe_variant(&mut self, record: &WalRecord) {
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

    pub fn try_lock_and_dispatch(
        &mut self,
        transition_id: TransitionId,
    ) -> Result<DispatchReceipt, String> {
        self.try_lock_and_dispatch_signed(transition_id, None, None)
    }

    pub fn try_lock_and_dispatch_signed(
        &mut self,
        transition_id: TransitionId,
        decision_card: Option<&edl_drivers::HumanDecisionCard>,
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
                let steward = edl_drivers::HumanStewardDriver::new(*key);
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

    pub fn claim_task(&mut self, actor_name: &str) -> Result<TaskClaim, String> {
        let lease = self.default_lease_sec();
        self.claim_task_with_ttl(actor_name, lease)
    }

    pub fn claim_task_with_ttl(
        &mut self,
        actor_name: &str,
        ttl_sec: f64,
    ) -> Result<TaskClaim, String> {
        self.claim_task_inner(actor_name, None, ttl_sec)
    }

    /// Claims a specific priority-selected pending transition assigned to `actor_name`,
    /// preventing lower-priority queues from starving higher-priority work for the same actor.
    pub fn claim_transition_task(
        &mut self,
        actor_name: &str,
        transition_id: u32,
    ) -> Result<TaskClaim, String> {
        let lease = self.default_lease_sec();
        self.claim_task_inner(actor_name, Some(transition_id), lease)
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
    pub fn renew_claim(&mut self, task_id: u64, actor_name: &str) -> Result<TaskClaim, String> {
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

    pub fn submit_task(&mut self, submission: TaskSubmission) -> Result<(), String> {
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
        let untrusted = edl_drivers::Untrusted::new(submission.payload);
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
                    if let Err(e) = edl_drivers::CodeEleganceSieve::evaluate(code_str, 50, 50) {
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
        self.commit_transition_completion(&receipt, approve, latency).map_err(PrimitiveError::Kernel)
    }

    pub fn commit_transition_completion(
        &mut self,
        receipt: &DispatchReceipt,
        passed: bool,
        latency_sec: f64,
    ) -> Result<(), String> {
        self.commit_transition_completion_with_target(receipt, passed, latency_sec, None)
    }

    pub fn commit_transition_completion_with_target(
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
    pub fn abort_claim(&mut self, task_id: u64) -> Result<(), String> {
        let (_claim, receipt) = self
            .active_claims
            .remove(&task_id)
            .ok_or_else(|| format!("Invalid or expired task claim id {}", task_id))?;
        self.abort_dispatch(&receipt);
        Ok(())
    }

    pub fn apply_operational_burn(&mut self, dt_sec: f64) -> Result<(), String> {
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

    pub fn run_autonomous_cycle(&mut self, max_dispatches: usize) -> Result<usize, String> {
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

    pub fn run_live_controller_tick(&mut self, controller_id: u32) -> Result<i128, String> {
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

    /// Injects discrete task or entity tokens directly into a queue place.
    /// Logged to WAL and fully recoverable.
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
    pub fn retire_tokens(&mut self, place_name: &str, count: u64) -> Result<u64, String> {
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

    pub fn inject_tokens(&mut self, place_name: &str, count: u64) -> Result<u64, String> {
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
    fn insert_ingress_event_cached(&mut self, event_id: &str, day: u64) -> bool {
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
    pub fn record_revenue(&mut self, amount: i128, source_event: &str, live: bool) -> Result<(), String> {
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
    ) -> Result<i128, String> {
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
    ) -> Result<i128, String> {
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
    pub fn consume_resource(&mut self, ledger_name: &str, amount: i128) -> Result<i128, String> {
        self.consume_resource_attributed(ledger_name, amount, None)
    }

    /// Draws `amount` from a resource ledger on behalf of a variant (`niche::variant`), so a
    /// supplier's bill for that resource can later be split by who used it.
    pub fn consume_resource_attributed(&mut self, ledger_name: &str, amount: i128, attribution: Option<&str>) -> Result<i128, String> {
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
                .map_err(PrimitiveError::Kernel)?;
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
    fn prune_cost_state(&mut self, day: u64) {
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

    pub fn deposit_capital(&mut self, ledger_name: &str, amount: i128) -> Result<i128, String> {
        self.deposit_capital_with_source(ledger_name, amount, crate::vitals::CapitalSource::Unspecified)
    }

    /// Deposits capital and records where it came from, so owner funding is never mistaken
    /// for revenue in the vitals ledger.
    pub fn deposit_capital_with_source(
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
    pub fn execute_daily_payroll(&mut self, ledger_name: &str) -> Result<i128, String> {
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
    pub fn set_register_value(&mut self, reg_name: &str, target_val: i128) -> Result<i128, String> {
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

    pub fn hot_swap_topology(&mut self, mut new_net: CyberneticPetriNet) -> Result<String, String> {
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
            .map_err(crate::error::RuntimeError::HotSwapRejected)?;
        self.wasm_guard = Some(compiled_guard);
        Ok(state_root)
    }

    pub fn apply_merkle_checkpoint(&mut self, cp: &MerkleCheckpoint) -> Result<(), String> {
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
    pub fn apply_replicated_record(&mut self, record: &WalRecord) -> Result<(), String> {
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
    pub fn apply_snapshot_checkpoint(&mut self, cp: &MerkleCheckpoint) -> Result<(), String> {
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

    pub fn replay_wal_record(&mut self, record: &WalRecord) -> Result<(), String> {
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
}

type InFlightLocks = HashMap<u32, std::collections::VecDeque<(u32, Vec<(u32, i128)>)>>;

impl LiveCloudKernel {
    pub fn recover_from_disk(
        mut self,
        checkpoint_path: Option<&std::path::Path>,
        wal_path: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        if let Some(cp_p) = checkpoint_path {
            if cp_p.exists() {
                let cp_str = std::fs::read_to_string(cp_p)
                    .map_err(|e| format!("Failed to read checkpoint: {}", e))?;
                let cp: MerkleCheckpoint = serde_json::from_str(&cp_str)
                    .map_err(|e| format!("Invalid checkpoint JSON: {}", e))?;
                self.apply_merkle_checkpoint(&cp)?;
            }
        }

        if let Some(w_p) = wal_path {
            if w_p.exists() {
                let bytes = std::fs::read(w_p).map_err(|e| format!("Failed to read WAL: {}", e))?;
                let scan = crate::wal::scan_wal(&bytes).map_err(|e| e.to_string())?;
                if scan.needs_rewrite() {
                    // Keep the damaged original for forensics, then rewrite the WAL with only valid
                    // records so later appends never land behind a torn record.
                    let quarantine = crate::wal::quarantine_path(w_p);
                    std::fs::copy(w_p, &quarantine)
                        .map_err(|e| format!("Failed to quarantine damaged WAL: {}", e))?;
                    WalJournal::rewrite_file(w_p, &scan.valid_lines)
                        .map_err(|e| format!("Failed to rewrite repaired WAL: {}", e))?;
                    eprintln!(
                        "[WAL RECOVERY] Repaired WAL: dropped {} zero bytes{}; kept {} records; original kept at {}",
                        scan.nul_bytes_dropped,
                        if scan.torn_tail_discarded { ", discarded incomplete final record" } else { "" },
                        scan.valid_lines.len(),
                        quarantine.display()
                    );
                }

                // Track uncommitted locks to roll them back if severed by crash (Undo phase)
                let pending_locks = Self::collect_pending_locks(&scan.records);
                for record in &scan.records {
                    self.replay_wal_record(record)?;
                }

                // Crash Recovery Undo: Roll back any in-flight dispatches that never settled before the crash
                for (_tid, queue) in pending_locks {
                    for (src_place, spends) in queue {
                        self.restore_locked_token_and_spends(src_place, &spends);
                    }
                }
            }
        }

        Ok(self)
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
