use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ParamValue {
    Fixed(i128),
    Register(String),
    Complement { base: i128, reg: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DistSpec {
    LogNormal { mu: f64, sigma: f64 },
    Beta { alpha: f64, beta: f64 },
    Gamma { shape: f64, scale: f64 },
}

impl DistSpec {
    pub fn alpha(&self) -> f64 {
        match self {
            Self::Beta { alpha, .. } => *alpha,
            _ => 1.0,
        }
    }

    pub fn beta(&self) -> f64 {
        match self {
            Self::Beta { beta, .. } => *beta,
            _ => 1.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DistBlock {
    pub latency: DistSpec,
    pub pass: DistSpec,
    pub cost: DistSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActorKind {
    Ai,
    Human,
    Machine,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActorEvolutionDecl {
    #[serde(default)]
    pub promote_to: Option<String>,
    #[serde(default)]
    pub pass_rate_threshold: Option<f64>,
    #[serde(default)]
    pub min_completed_tasks: Option<u64>,
    #[serde(default)]
    pub skill_synthesis: bool,
    #[serde(default)]
    pub strategy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ScalingSignalDecl {
    QueueDepth(String),
    PendingReviews(String),
    IncidentAlerts(String),
    ArrivalRate { target_latency_sec: f64 },
    Fixed(u32),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoleScalePolicy {
    pub min_workers: u32,
    pub max_workers: u32,
    #[serde(default = "default_target_batch")]
    pub target_batch_size: f64,
    #[serde(default = "default_scale_step")]
    pub scale_up_step: u32,
    #[serde(default = "default_cooldown")]
    pub cooldown_sec: f64,
    #[serde(default)]
    pub signal: Option<ScalingSignalDecl>,
    #[serde(default)]
    pub max_spend_rate_hourly_usd: Option<f64>,
}

fn default_target_batch() -> f64 {
    2.0
}

fn default_scale_step() -> u32 {
    1
}

fn default_cooldown() -> f64 {
    180.0
}

impl RoleScalePolicy {
    pub fn fixed(n: u32) -> Self {
        let count = n.max(1);
        Self {
            min_workers: count,
            max_workers: count,
            target_batch_size: 1.0,
            scale_up_step: 1,
            cooldown_sec: 0.0,
            signal: Some(ScalingSignalDecl::Fixed(count)),
            max_spend_rate_hourly_usd: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActorDecl {
    pub name: String,
    pub kind: ActorKind,
    pub driver: String,
    pub headcount: u64,
    pub wage_daily: u64,
    pub level: Option<String>,
    pub shifts: u8,
    pub dist: DistBlock,
    pub line: usize,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub persistence: bool,
    #[serde(default)]
    pub spend_cap: Option<(String, i128)>,
    #[serde(default)]
    pub accounts: Vec<String>,
    #[serde(default)]
    pub contract: Option<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub team: Option<String>,
    #[serde(default)]
    pub scope: Vec<String>,
    #[serde(default)]
    pub reports_to: Option<String>,
    #[serde(default)]
    pub evolution: Option<ActorEvolutionDecl>,
    #[serde(default)]
    pub scale_policy: Option<RoleScalePolicy>,
}

impl ActorDecl {
    pub fn effective_scale_policy(&self) -> RoleScalePolicy {
        self.scale_policy.clone().unwrap_or_else(|| {
            RoleScalePolicy::fixed(self.headcount.max(1) as u32)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerDecl {
    pub name: String,
    pub unit: String,
    pub init: i128,
    pub floor: i128,
    pub burn_rate_daily: f64,
    /// Declared purpose (`role: operating`); runway and capital read roles, never names.
    #[serde(default)]
    pub role: Option<LedgerRole>,
    pub line: usize,
}

/// What a ledger is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerRole {
    /// Spending money: runway is measured on it.
    Operating,
    /// Capital held back.
    Reserve,
    /// Owed to the enterprise; not yet capital.
    Receivable,
    /// Owed by the enterprise.
    Payable,
    /// Money that left (paid out, written off, rounding).
    Sink,
    /// Tax withheld from revenue (a liability, not income).
    Tax,
    /// Held against disputes and chargebacks.
    Escrow,
}

impl LedgerRole {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "operating" => Self::Operating,
            "reserve" => Self::Reserve,
            "receivable" => Self::Receivable,
            "payable" => Self::Payable,
            "sink" => Self::Sink,
            "tax" => Self::Tax,
            "escrow" => Self::Escrow,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Operating => "operating",
            Self::Reserve => "reserve",
            Self::Receivable => "receivable",
            Self::Payable => "payable",
            Self::Sink => "sink",
            Self::Tax => "tax",
            Self::Escrow => "escrow",
        }
    }

    /// True when the ledger holds the enterprise's own money (escrow is restricted but owned;
    /// receivables, payables, tax and sinks are not).
    pub fn is_capital(role: Option<Self>) -> bool {
        matches!(role, None | Some(Self::Operating) | Some(Self::Reserve) | Some(Self::Escrow))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityDecl {
    pub name: String,
    pub fields: Vec<(String, String)>,
    /// Optional sensitivity tags per field (e.g. `@pii`, `@phi`, `@cui`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub field_tags: std::collections::BTreeMap<String, Vec<String>>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsmDecl {
    pub entity: String,
    pub states: Vec<String>,
    /// Live starting marking: tokens in the first state when a live enterprise boots.
    #[serde(default)]
    pub start: u64,
    /// Declared end states (`end: [DONE, FAILED]`): work rests there; every other state needs an
    /// exit.
    #[serde(default)]
    pub ends: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionDecl {
    pub name: String,
    pub invariant_ledger: String,
    pub invariant_floor: i128,
    pub audit_sep_actor_a: String,
    pub audit_sep_actor_b: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ProbeSource {
    Ledger(String),
    Actor(String),
    Queue(String),
    Register(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeDecl {
    pub name: String,
    pub source: ProbeSource,
    pub target: Option<f64>,
    pub window_sec: Option<f64>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterDecl {
    pub name: String,
    pub unit: String,
    pub init: i128,
    pub min: i128,
    pub max: i128,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlAlgorithm {
    Pid {
        kp: f64,
        ki: f64,
        kd: f64,
    },
    FractionalKelly {
        fraction: f64,
    },
    Aimd {
        additive_step: i64,
        multiplicative_factor: f64,
        threshold: f64,
    },
    BangBang {
        low_threshold: f64,
        high_threshold: f64,
        on_value: i64,
        off_value: i64,
    },
    Cppi {
        multiplier: f64,
        floor_fraction: f64,
    },
    Kalman {
        q: f64,
        r: f64,
    },
    ThompsonSampling {
        alpha: f64,
        beta: f64,
    },
    Lqr {
        a: f64,
        b: f64,
        q: f64,
        r: f64,
    },
    SlidingMode {
        surface_c: f64,
        switching_gain: f64,
        boundary_layer: f64,
    },
    SimulatedAnnealing {
        initial_temp: f64,
        cooling_rate: f64,
    },
    Custom {
        name: String,
        params: std::collections::HashMap<String, f64>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ControllerDecl {
    pub name: String,
    pub tick_sec: f64,
    pub reads_probe: String,
    pub writes_register: String,
    pub algo: ControlAlgorithm,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutateDecl {
    pub name: String,
    pub engine: String,
    pub schedule_sec: f64,
    pub sim_runs: usize,
    pub min_pareto_gain_pct: f64,
    pub targets: Vec<String>,
    pub forbids: Vec<String>,
    pub shocks: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StateRef {
    pub entity: String,
    pub state: String,
}

impl std::fmt::Display for StateRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "#{}<{}>", self.entity, self.state)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionTarget {
    Actor(String),
    State(StateRef),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendClause {
    pub ledger: String,
    pub amount: ParamValue,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardClause {
    pub constitution: String,
    pub invariant_ident: String,
    pub line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettleKind {
    Settle,
    SettleNet,
    Refill,
    RefillCmp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettleClause {
    pub kind: SettleKind,
    pub from_ledger: String,
    pub to_ledger: String,
    pub amount: ParamValue,
    pub line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComparisonOp {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
    Neq,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WhenBranch {
    pub condition_ledger: String,
    pub op: ComparisonOp,
    pub threshold: ParamValue,
    pub target: StateRef,
    pub line: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskDomain {
    SoftwareEngineering,
    SecurityAndAssurance,
    SiteReliability,
    ProductAndDesign,
    CustomerOperations,
    GoToMarket,
    RevenueOperations,
    GovernanceAndLegal,
}

impl TaskDomain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SoftwareEngineering => "SoftwareEngineering",
            Self::SecurityAndAssurance => "SecurityAndAssurance",
            Self::SiteReliability => "SiteReliability",
            Self::ProductAndDesign => "ProductAndDesign",
            Self::CustomerOperations => "CustomerOperations",
            Self::GoToMarket => "GoToMarket",
            Self::RevenueOperations => "RevenueOperations",
            Self::GovernanceAndLegal => "GovernanceAndLegal",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TaskCategory {
    ArchitectureDesign,
    SystemsProgramming,
    FeatureImplementation,
    UnitTestSuite,
    ClippyAndRefactor,
    RegressionAndFuzzing,
    FormalProofVerification,
    VulnerabilityTriage,
    CryptographicAudit,
    SecretScrubbing,
    IncidentMitigation,
    LogTelemetryAnalysis,
    AutomatedRollback,
    ChaosDrill,
    SupportTicketTriage,
    CustomerDeescalation,
    UsageMeteringAudit,
    InvoiceReconciliation,
    DualControlRatification,
    SlaBreachInvestigation,
    CapitalAllocation,
}

impl TaskCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ArchitectureDesign => "ArchitectureDesign",
            Self::SystemsProgramming => "SystemsProgramming",
            Self::FeatureImplementation => "FeatureImplementation",
            Self::UnitTestSuite => "UnitTestSuite",
            Self::ClippyAndRefactor => "ClippyAndRefactor",
            Self::RegressionAndFuzzing => "RegressionAndFuzzing",
            Self::FormalProofVerification => "FormalProofVerification",
            Self::VulnerabilityTriage => "VulnerabilityTriage",
            Self::CryptographicAudit => "CryptographicAudit",
            Self::SecretScrubbing => "SecretScrubbing",
            Self::IncidentMitigation => "IncidentMitigation",
            Self::LogTelemetryAnalysis => "LogTelemetryAnalysis",
            Self::AutomatedRollback => "AutomatedRollback",
            Self::ChaosDrill => "ChaosDrill",
            Self::SupportTicketTriage => "SupportTicketTriage",
            Self::CustomerDeescalation => "CustomerDeescalation",
            Self::UsageMeteringAudit => "UsageMeteringAudit",
            Self::InvoiceReconciliation => "InvoiceReconciliation",
            Self::DualControlRatification => "DualControlRatification",
            Self::SlaBreachInvestigation => "SlaBreachInvestigation",
            Self::CapitalAllocation => "CapitalAllocation",
        }
    }

    pub fn default_domain(&self) -> TaskDomain {
        match self {
            Self::ArchitectureDesign
            | Self::SystemsProgramming
            | Self::FeatureImplementation
            | Self::UnitTestSuite
            | Self::ClippyAndRefactor
            | Self::RegressionAndFuzzing => TaskDomain::SoftwareEngineering,

            Self::FormalProofVerification
            | Self::VulnerabilityTriage
            | Self::CryptographicAudit
            | Self::SecretScrubbing => TaskDomain::SecurityAndAssurance,

            Self::IncidentMitigation
            | Self::LogTelemetryAnalysis
            | Self::AutomatedRollback
            | Self::ChaosDrill => TaskDomain::SiteReliability,

            Self::SupportTicketTriage
            | Self::CustomerDeescalation => TaskDomain::CustomerOperations,

            Self::UsageMeteringAudit
            | Self::InvoiceReconciliation => TaskDomain::RevenueOperations,

            Self::DualControlRatification
            | Self::SlaBreachInvestigation
            | Self::CapitalAllocation => TaskDomain::GovernanceAndLegal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DifficultyBand {
    D1Routine,   // Trivial tasks (Clippy, docs, formatting)
    D2Scoped,    // Unit tests, bug reproduction
    D3Component, // Feature implementation, API endpoints
    D4Subsystem, // Memory safety, lock-free arenas, consensus
    D5Pinnacle,  // Mathematical proofs, TLA+, genesis keys
}

impl DifficultyBand {
    pub fn score(&self) -> f64 {
        match self {
            Self::D1Routine => 0.2,
            Self::D2Scoped => 0.4,
            Self::D3Component => 0.6,
            Self::D4Subsystem => 0.8,
            Self::D5Pinnacle => 1.0,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::D1Routine => "D1_Routine",
            Self::D2Scoped => "D2_Scoped",
            Self::D3Component => "D3_Component",
            Self::D4Subsystem => "D4_Subsystem",
            Self::D5Pinnacle => "D5_Pinnacle",
        }
    }

    pub fn from_f64(val: f64) -> Self {
        if val <= 0.25 {
            Self::D1Routine
        } else if val <= 0.45 {
            Self::D2Scoped
        } else if val <= 0.65 {
            Self::D3Component
        } else if val <= 0.85 {
            Self::D4Subsystem
        } else {
            Self::D5Pinnacle
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AccuracyTier {
    Standard,  // 90% pass tolerance
    High,      // 95% pass tolerance
    Strict,    // 98% pass tolerance
    Critical,  // 99.9% zero-defect tolerance
}

impl AccuracyTier {
    pub fn threshold(&self) -> f64 {
        match self {
            Self::Standard => 0.90,
            Self::High => 0.95,
            Self::Strict => 0.98,
            Self::Critical => 0.999,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::High => "High",
            Self::Strict => "Strict",
            Self::Critical => "Critical",
        }
    }

    pub fn from_f64(val: f64) -> Self {
        if val < 0.92 {
            Self::Standard
        } else if val < 0.97 {
            Self::High
        } else if val < 0.995 {
            Self::Strict
        } else {
            Self::Critical
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskTier {
    Low,       // Blast radius isolated to tests / docs
    Medium,    // Internal service interfaces
    High,      // Core database or distributed state
    Critical,  // Sovereign treasury or production deployment
}

impl RiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    pub fn weight(&self) -> f64 {
        match self {
            Self::Low => 1.0,
            Self::Medium => 2.0,
            Self::High => 5.0,
            Self::Critical => 10.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskSpecDecl {
    pub task_type: String,
    pub domain: Option<TaskDomain>,
    pub category: Option<TaskCategory>,
    pub difficulty: DifficultyBand,
    pub accuracy: AccuracyTier,
    pub risk: RiskTier,
    pub sla_seconds: Option<u64>,
    pub budget_usd: Option<f64>,
    #[serde(default)]
    pub verify: Vec<String>,
    #[serde(default)]
    pub min_tests: Option<u32>,
    /// Capabilities the assigned actor must declare in `skills:` (checker E1101; kernel-enforced).
    #[serde(default)]
    pub requires: Vec<String>,
    /// `review: independent`: a passed submission pays out only after an independent approval.
    #[serde(default)]
    pub review: bool,
    /// `call: "name"`: a built-in primitive the task performs (seat driver `primitive`).
    #[serde(default)]
    pub call: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransitionDecl {
    pub source: StateRef,
    pub target: TransitionTarget,
    pub spends: Vec<SpendClause>,
    pub guards: Vec<GuardClause>,
    pub ok_target: Option<StateRef>,
    pub err_target: Option<StateRef>,
    pub settles: Vec<SettleClause>,
    pub inhibitors: Vec<StateRef>,
    pub when_branches: Vec<WhenBranch>,
    #[serde(default)]
    pub task: Option<TaskSpecDecl>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HolonDecl {
    pub name: String,
    pub in_ports: Vec<StateRef>,
    pub out_ports: Vec<StateRef>,
    pub ledgers: Vec<LedgerDecl>,
    pub entities: Vec<EntityDecl>,
    pub fsms: Vec<FsmDecl>,
    pub constitutions: Vec<ConstitutionDecl>,
    pub probes: Vec<ProbeDecl>,
    pub registers: Vec<RegisterDecl>,
    pub controllers: Vec<ControllerDecl>,
    pub mutations: Vec<MutateDecl>,
    pub actors: Vec<ActorDecl>,
    pub transitions: Vec<TransitionDecl>,
    pub holons: Vec<HolonDecl>,
    pub port_wires: Vec<PortWireDecl>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortWireDecl {
    pub from_holon: String,
    pub to_holon: String,
    pub line: usize,
}

/// Direction of a niche objective.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectiveDirection {
    Maximize,
    Minimize,
}

/// Metric a niche objective measures, computed from the WAL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectiveMetric {
    PassRate,
    Latency,
    Cost,
}

impl ObjectiveMetric {
    pub fn as_str(&self) -> &'static str {
        match self {
            ObjectiveMetric::PassRate => "pass_rate",
            ObjectiveMetric::Latency => "latency",
            ObjectiveMetric::Cost => "cost",
        }
    }
}

/// One competing way of doing a niche's job: the transition from the niche's source state to
/// `target`, receiving `weight` of the niche's work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantDecl {
    pub name: String,
    pub target: TransitionTarget,
    pub weight: u32,
    /// Lineage: the variant this one was derived from (`from parent`), possibly retired.
    #[serde(default)]
    pub parent: Option<String>,
    pub line: usize,
}

/// `@niche Name on #Entity<STATE> { objectives: [...] variant ... }` (Evolution Charter laws 1-5).
/// A declared tunable: a number or a list of names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicyValue {
    Number(f64),
    List(Vec<String>),
}

/// Declared tunables by key (`@policy { ... }`, niche `policy: { ... }`).
pub type Policy = std::collections::BTreeMap<String, PolicyValue>;

/// Canonical `{ key: value, ... }` text of a policy.
pub fn policy_to_edl(p: &Policy) -> String {
    let entries: Vec<String> = p
        .iter()
        .map(|(k, v)| match v {
            PolicyValue::Number(n) => format!("{k}: {n}"),
            PolicyValue::List(items) => format!("{k}: [{}]", items.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", ")),
        })
        .collect();
    format!("{{ {} }}", entries.join(", "))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NicheDecl {
    pub name: String,
    pub source: StateRef,
    pub objectives: Vec<(ObjectiveDirection, ObjectiveMetric)>,
    pub variants: Vec<VariantDecl>,
    /// Carrying capacity: at most this many variants route work at once.
    #[serde(default)]
    pub capacity: Option<u32>,
    /// Days a newborn variant has to reach solvency (overrides the global solvency window).
    #[serde(default)]
    pub runway_days: Option<u64>,
    /// Per-niche overrides of selection tunables.
    #[serde(default)]
    pub policy: Policy,
    pub line: usize,
}

impl NicheDecl {
    /// Canonical EDL text (used by both the formatter and `EnterpriseAst::to_edl`).
    pub fn to_edl(&self, indent: &str) -> String {
        let objectives = self
            .objectives
            .iter()
            .map(|(d, m)| {
                let dir = match d {
                    ObjectiveDirection::Maximize => "maximize",
                    ObjectiveDirection::Minimize => "minimize",
                };
                format!("{dir} {}", m.as_str())
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut out = format!("{indent}@niche {} on {} {{\n{indent}    objectives: [{objectives}]\n", self.name, self.source);
        if let Some(c) = self.capacity {
            out.push_str(&format!("{indent}    capacity: {c}\n"));
        }
        if let Some(r) = self.runway_days {
            out.push_str(&format!("{indent}    runway: {r} days\n"));
        }
        if !self.policy.is_empty() {
            out.push_str(&format!("{indent}    policy: {}\n", policy_to_edl(&self.policy)));
        }
        for v in &self.variants {
            let target = match &v.target {
                TransitionTarget::Actor(a) => format!("*{a}"),
                TransitionTarget::State(s) => s.to_string(),
            };
            let lineage = v.parent.as_ref().map(|p| format!(" from {p}")).unwrap_or_default();
            out.push_str(&format!("{indent}    variant {}: {target} weight {}{lineage}\n", v.name, v.weight));
        }
        out.push_str(&format!("{indent}}}"));
        out
    }
}

/// Workflow lifecycle (Evolution Charter law 8, "no silent death").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LifecycleDecl {
    /// `!deprecate #Entity`: no new work enters the entity's workflow; in-flight work drains.
    Deprecate { entity: String, line: usize },
    /// `!migrate #Old<X> -> #New<Y>`: on a live swap, tokens in a removed state move here.
    Migrate { from: StateRef, to: StateRef, line: usize },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnterpriseAst {
    pub name: String,
    pub ledgers: Vec<LedgerDecl>,
    pub entities: Vec<EntityDecl>,
    pub fsms: Vec<FsmDecl>,
    pub constitutions: Vec<ConstitutionDecl>,
    pub probes: Vec<ProbeDecl>,
    pub registers: Vec<RegisterDecl>,
    pub controllers: Vec<ControllerDecl>,
    pub mutations: Vec<MutateDecl>,
    pub actors: Vec<ActorDecl>,
    pub transitions: Vec<TransitionDecl>,
    pub holons: Vec<HolonDecl>,
    pub port_wires: Vec<PortWireDecl>,
    #[serde(default)]
    pub lifecycle: Vec<LifecycleDecl>,
    #[serde(default)]
    pub niches: Vec<NicheDecl>,
    /// Steward seats and their quorum (Evolution Charter law 11: any actor kind).
    #[serde(default)]
    pub stewards: Option<StewardsDecl>,
    #[serde(default)]
    pub blind_spots: Option<BlindSpotsDecl>,
    #[serde(default)]
    pub fair_pay: Option<FairPayDecl>,
    /// `!revoke_on #State<X> [performer]`: states whose arrival revokes an actor.
    #[serde(default)]
    pub revocations: Vec<RevocationDecl>,
    /// `!cost_exceptions_to #State<X>`: queue for unproven or disputed costs.
    #[serde(default)]
    pub cost_exceptions_to: Option<StateRef>,
    /// `@policy { ... }`: declared design-level tunables.
    #[serde(default)]
    pub policy: Policy,
    /// `@every N unit -> #State<X>`: the clock primitive.
    #[serde(default)]
    pub schedules: Vec<ScheduleDecl>,
    /// `!channel name -> #State<X>`: outlets the runtime writes to by name.
    #[serde(default)]
    pub channels: Vec<ChannelDecl>,
    /// `@sense #Target<X> when ...`: declared sensing rules.
    #[serde(default)]
    pub senses: Vec<SenseDecl>,
    /// `@priority [#A, #B | #C]`: work order by entity (tiers, highest first).
    #[serde(default)]
    pub priority: Vec<Vec<String>>,
    /// `@ingress tool "event" -> action or ...`: where verified external events go.
    #[serde(default)]
    pub ingress: Vec<IngressRoute>,
    /// `@egress #S<X> -> tool "action" { ... }`: outbound actions caused by reaching a state.
    #[serde(default)]
    pub egress: Vec<EgressDecl>,
    /// `@decision #S<X> { ... }`: single-pass decision model gate attached to a state.
    #[serde(default)]
    pub decisions: Vec<DecisionDecl>,
    /// `@compliance [HIPAA, FDA_21CFR11, ...]`: additive vertical profiles layered on the
    /// compulsory universal compliance baseline.
    #[serde(default)]
    pub compliance_profiles: Vec<String>,
    pub line: usize,
}

/// Question kind for a declarative `@decision` gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionQuestionType {
    Bool,
    Choice(Vec<String>),
}

/// Single rubric question inside `@decision { questions: { ... } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionQuestionDecl {
    pub key: String,
    pub kind: DecisionQuestionType,
}

/// `@decision #S<X> { driver: "mammoth-1", questions: { ... }, escalate_band: [0.35, 0.75], on_reject: #S<Y> }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionDecl {
    pub state: StateRef,
    pub driver: String,
    pub questions: Vec<DecisionQuestionDecl>,
    #[serde(default)]
    pub escalate_band: Option<(f64, f64)>,
    #[serde(default)]
    pub on_reject: Option<StateRef>,
    pub line: usize,
}

impl DecisionDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        let qs = self
            .questions
            .iter()
            .map(|q| match &q.kind {
                DecisionQuestionType::Bool => format!("{}: bool", q.key),
                DecisionQuestionType::Choice(choices) => {
                    let list = choices
                        .iter()
                        .map(|c| format!("\"{c}\""))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{}: [{list}]", q.key)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut parts = vec![
            format!("driver: \"{}\"", self.driver),
            format!("questions: {{ {qs} }}"),
        ];
        if let Some((lo, hi)) = self.escalate_band {
            parts.push(format!("escalate_band: [{lo}, {hi}]"));
        }
        if let Some(ref rej) = self.on_reject {
            parts.push(format!("on_reject: {rej}"));
        }
        format!("{indent}@decision {} {{ {} }}", self.state, parts.join(", "))
    }
}

/// A field value of an outbound action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EgressValue {
    Text(String),
    Number(f64),
    /// A property of the task that reached the state (`task_id`, `transition`, `actor`,
    /// `source`, `spend`).
    Ref(String),
}

/// `@egress #S<X> -> tool "action" { key: value, ... }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EgressDecl {
    pub state: StateRef,
    pub tool: String,
    pub action: String,
    pub fields: Vec<(String, EgressValue)>,
    pub line: usize,
}

impl EgressDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        let fields = self
            .fields
            .iter()
            .map(|(k, v)| match v {
                EgressValue::Text(t) => format!("{k}: \"{t}\""),
                EgressValue::Number(n) => format!("{k}: {n}"),
                EgressValue::Ref(r) => format!("{k}: {r}"),
            })
            .collect::<Vec<_>>();
        let body = if fields.is_empty() { String::new() } else { format!(" {{ {} }}", fields.join(", ")) };
        format!("{indent}@egress {} -> {} \"{}\"{body}", self.state, self.tool, self.action)
    }
}

/// One alternative of an ingress route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteAction {
    /// One token into the state.
    Inject(StateRef),
    /// Fire the transition `from -> to` (or the first one leaving `from`); `tolerant` (`try`)
    /// swallows a refused firing.
    Advance { from: StateRef, to: Option<StateRef>, tolerant: bool },
    /// One token into the channel's state.
    Channel(String),
    /// Accept the event and do nothing.
    Nothing,
}

impl RouteAction {
    pub fn to_edl(&self) -> String {
        match self {
            Self::Inject(s) => s.to_string(),
            Self::Advance { from, to, tolerant } => {
                let t = to.as_ref().map(|t| format!(" -> {t}")).unwrap_or_default();
                format!("{}advance {from}{t}", if *tolerant { "try " } else { "" })
            }
            Self::Channel(c) => format!("channel {c}"),
            Self::Nothing => "nothing".to_string(),
        }
    }
}

/// `@ingress tool "event" -> a or b ...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressRoute {
    pub tool: String,
    pub event: String,
    pub actions: Vec<RouteAction>,
    pub line: usize,
}

impl IngressRoute {
    pub fn to_edl(&self, indent: &str) -> String {
        let actions = self.actions.iter().map(RouteAction::to_edl).collect::<Vec<_>>().join(" or ");
        format!("{indent}@ingress {} \"{}\" -> {actions}", self.tool, self.event)
    }
}

/// `!channel name -> #State<X>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDecl {
    pub name: String,
    pub state: StateRef,
    pub line: usize,
}

/// One condition of a sensing rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SenseCond {
    /// At least `at_least` tokens in `state`.
    Count { state: StateRef, at_least: u64 },
    /// At least one token in the state.
    Active(StateRef),
    /// No token in any of the states.
    Idle(Vec<StateRef>),
    /// A runtime signal (e.g. `staging_unhealthy`).
    Signal(String),
}

impl SenseCond {
    pub fn to_edl(&self) -> String {
        match self {
            Self::Count { state, at_least } => format!("count({state}) >= {at_least}"),
            Self::Active(s) => format!("active({s})"),
            Self::Idle(states) => format!("idle({})", states.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(", ")),
            Self::Signal(n) => format!("signal({n})"),
        }
    }
}

/// `@sense #Target<X> when c1 and c2 ...`: one token into `target` when all conditions hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenseDecl {
    pub target: StateRef,
    pub conds: Vec<SenseCond>,
    pub line: usize,
}

impl SenseDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        let conds = self.conds.iter().map(SenseCond::to_edl).collect::<Vec<_>>().join(" and ");
        format!("{indent}@sense {} when {conds}", self.target)
    }
}

/// Canonical text of a priority declaration.
pub fn priority_to_edl(tiers: &[Vec<String>], indent: &str) -> String {
    let tiers: Vec<String> = tiers.iter().map(|t| t.iter().map(|e| format!("#{e}")).collect::<Vec<_>>().join(" | ")).collect();
    format!("{indent}@priority [{}]", tiers.join(", "))
}

/// `@every N unit -> #State<X>`: one token in `target` on every `period_sec` boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleDecl {
    pub period_sec: u64,
    pub target: StateRef,
    pub line: usize,
}

impl ScheduleDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        let (n, unit) = match self.period_sec {
            p if p % 86_400 == 0 => (p / 86_400, "days"),
            p if p % 3_600 == 0 => (p / 3_600, "hours"),
            p => (p / 60, "minutes"),
        };
        format!("{indent}@every {n} {unit} -> {}", self.target)
    }
}

/// Reaching `state` revokes the actor the submission names; with `performer`, the actor that
/// performed the step when none is named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationDecl {
    pub state: StateRef,
    pub performer: bool,
    pub line: usize,
}

impl RevocationDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        format!("{indent}!revoke_on {}{}", self.state, if self.performer { " performer" } else { "" })
    }
}

/// `@blind_spots { capabilities: [...] proof: N }`: tasks needing one of these capabilities
/// are independently reviewed until the actor has N approved reviews for it (any actor kind).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSpotsDecl {
    pub capabilities: Vec<String>,
    pub proof: u64,
    pub line: usize,
}

impl BlindSpotsDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        let caps = self.capabilities.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", ");
        format!("{indent}@blind_spots {{ capabilities: [{caps}] proof: {} }}", self.proof)
    }
}

/// `@fair_pay { min_hourly_usd: X }`: no task is priced below X per hour of its SLA.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FairPayDecl {
    pub min_hourly_usd: f64,
    pub line: usize,
}

impl FairPayDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        format!("{indent}@fair_pay {{ min_hourly_usd: {} }}", self.min_hourly_usd)
    }
}

/// `@stewards { seats: [*a, *b, *c] quorum: 2 }`: recall and constitutional changes need
/// signed approvals from `quorum` independent seats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StewardsDecl {
    pub seats: Vec<String>,
    pub quorum: u32,
    pub line: usize,
}

impl StewardsDecl {
    pub fn to_edl(&self, indent: &str) -> String {
        let seats = self.seats.iter().map(|s| format!("*{s}")).collect::<Vec<_>>().join(", ");
        format!("{indent}@stewards {{ seats: [{seats}] quorum: {} }}", self.quorum)
    }
}

impl EnterpriseAst {
    /// Recursively flattens nested holonic hierarchy into canonical flat holons
    pub fn all_holons_flattened(&self) -> Vec<HolonDecl> {
        let mut result = Vec::new();
        for h in &self.holons {
            h.collect_flattened("", &mut result);
        }
        result
    }

    /// Recursively collects all DEVS port wires across root and nested holons
    pub fn all_port_wires(&self) -> Vec<PortWireDecl> {
        let mut result = self.port_wires.clone();
        for h in &self.holons {
            h.collect_port_wires("", &mut result);
        }
        result
    }

    /// Flattens the entire fractal enterprise tree into a canonical flat EnterpriseAst
    /// with lexical scoping for ledgers, registers, probes, controllers, constitutions, and actors.
    pub fn canonicalize_fractal_tree(&self) -> EnterpriseAst {
        let mut all_ledgers = HashMap::new();
        let mut all_registers = HashMap::new();
        let mut all_probes = HashMap::new();
        let mut all_controllers = HashMap::new();
        let mut all_constitutions = HashMap::new();
        let mut all_actors = HashMap::new();
        let mut all_entities = self.entities.clone();
        let mut all_fsms = self.fsms.clone();
        let mut all_mutations: Vec<(Vec<String>, MutateDecl)> = Vec::new();
        let mut root_transitions = Vec::new();
        let all_port_wires = self.all_port_wires();

        // Register top-level items
        for l in &self.ledgers {
            all_ledgers.insert((Vec::<String>::new(), l.name.clone()), l.clone());
        }
        for r in &self.registers {
            all_registers.insert((Vec::<String>::new(), r.name.clone()), r.clone());
        }
        for p in &self.probes {
            all_probes.insert((Vec::<String>::new(), p.name.clone()), p.clone());
        }
        for c in &self.controllers {
            all_controllers.insert((Vec::<String>::new(), c.name.clone()), c.clone());
        }
        for cn in &self.constitutions {
            all_constitutions.insert((Vec::<String>::new(), cn.name.clone()), cn.clone());
        }
        for a in &self.actors {
            all_actors.insert((Vec::<String>::new(), a.name.clone()), a.clone());
        }
        for m in &self.mutations {
            all_mutations.push((Vec::<String>::new(), m.clone()));
        }
        for t in &self.transitions {
            root_transitions.push((Vec::<String>::new(), t.clone()));
        }

        // Recursively register items in holons
        #[allow(clippy::too_many_arguments)]
        fn collect_holon_items(
            h: &HolonDecl,
            path: Vec<String>,
            all_ledgers: &mut HashMap<(Vec<String>, String), LedgerDecl>,
            all_registers: &mut HashMap<(Vec<String>, String), RegisterDecl>,
            all_probes: &mut HashMap<(Vec<String>, String), ProbeDecl>,
            all_controllers: &mut HashMap<(Vec<String>, String), ControllerDecl>,
            all_constitutions: &mut HashMap<(Vec<String>, String), ConstitutionDecl>,
            all_actors: &mut HashMap<(Vec<String>, String), ActorDecl>,
            all_entities: &mut Vec<EntityDecl>,
            all_fsms: &mut Vec<FsmDecl>,
            all_mutations: &mut Vec<(Vec<String>, MutateDecl)>,
        ) {
            let mut curr_path = path;
            curr_path.push(h.name.clone());

            for l in &h.ledgers {
                all_ledgers.insert((curr_path.clone(), l.name.clone()), l.clone());
            }
            for r in &h.registers {
                all_registers.insert((curr_path.clone(), r.name.clone()), r.clone());
            }
            for p in &h.probes {
                all_probes.insert((curr_path.clone(), p.name.clone()), p.clone());
            }
            for c in &h.controllers {
                all_controllers.insert((curr_path.clone(), c.name.clone()), c.clone());
            }
            for cn in &h.constitutions {
                all_constitutions.insert((curr_path.clone(), cn.name.clone()), cn.clone());
            }
            for a in &h.actors {
                all_actors.insert((curr_path.clone(), a.name.clone()), a.clone());
            }
            all_entities.extend(h.entities.clone());
            all_fsms.extend(h.fsms.clone());
            for m in &h.mutations {
                all_mutations.push((curr_path.clone(), m.clone()));
            }

            for sub in &h.holons {
                collect_holon_items(
                    sub,
                    curr_path.clone(),
                    all_ledgers,
                    all_registers,
                    all_probes,
                    all_controllers,
                    all_constitutions,
                    all_actors,
                    all_entities,
                    all_fsms,
                    all_mutations,
                );
            }
        }

        for h in &self.holons {
            collect_holon_items(
                h,
                Vec::new(),
                &mut all_ledgers,
                &mut all_registers,
                &mut all_probes,
                &mut all_controllers,
                &mut all_constitutions,
                &mut all_actors,
                &mut all_entities,
                &mut all_fsms,
                &mut all_mutations,
            );
        }

        let canonical_name = |path: &[String], name: &str| -> String {
            if path.is_empty() {
                name.to_string()
            } else {
                format!("{}_{}", path.join("_"), name)
            }
        };

        let ledger_keys: HashSet<(Vec<String>, String)> = all_ledgers.keys().cloned().collect();
        let register_keys: HashSet<(Vec<String>, String)> = all_registers.keys().cloned().collect();
        let probe_keys: HashSet<(Vec<String>, String)> = all_probes.keys().cloned().collect();
        let actor_keys: HashSet<(Vec<String>, String)> = all_actors.keys().cloned().collect();
        let constitution_keys: HashSet<(Vec<String>, String)> =
            all_constitutions.keys().cloned().collect();
        let controller_keys: HashSet<(Vec<String>, String)> =
            all_controllers.keys().cloned().collect();

        let resolve_scoped =
            |keys: &HashSet<(Vec<String>, String)>, path: &[String], name: &str| -> String {
                if name.contains('.') {
                    let parts: Vec<&str> = name.split('.').collect();
                    if let Some((item_name, prefix)) = parts.split_last() {
                        let item_path: Vec<String> =
                            prefix.iter().map(|s| s.to_string()).collect();
                        if keys.contains(&(item_path.clone(), (*item_name).to_string())) {
                            return canonical_name(&item_path, item_name);
                        }
                    }
                }
                for i in (0..=path.len()).rev() {
                    let sub_path = &path[..i];
                    if keys.contains(&(sub_path.to_vec(), name.to_string())) {
                        return canonical_name(sub_path, name);
                    }
                }
                let matches: Vec<&(Vec<String>, String)> =
                    keys.iter().filter(|(_, n)| n == name).collect();
                if matches.len() == 1 {
                    return canonical_name(&matches[0].0, name);
                }
                name.to_string()
            };

        let resolve_ledger = |path: &[String], name: &str| resolve_scoped(&ledger_keys, path, name);
        let resolve_register =
            |path: &[String], name: &str| resolve_scoped(&register_keys, path, name);
        let resolve_probe = |path: &[String], name: &str| resolve_scoped(&probe_keys, path, name);
        let resolve_actor = |path: &[String], name: &str| resolve_scoped(&actor_keys, path, name);
        let resolve_constitution =
            |path: &[String], name: &str| resolve_scoped(&constitution_keys, path, name);
        let resolve_controller =
            |path: &[String], name: &str| resolve_scoped(&controller_keys, path, name);

        let resolve_param = |path: &[String], p: &ParamValue| -> ParamValue {
            match p {
                ParamValue::Fixed(v) => ParamValue::Fixed(*v),
                ParamValue::Register(r) => ParamValue::Register(resolve_register(path, r)),
                ParamValue::Complement { base, reg } => ParamValue::Complement {
                    base: *base,
                    reg: resolve_register(path, reg),
                },
            }
        };

        let resolve_transition = |path: &[String], mut t: TransitionDecl| -> TransitionDecl {
            if let TransitionTarget::Actor(ref a) = t.target {
                t.target = TransitionTarget::Actor(resolve_actor(path, a));
            }
            for s in &mut t.spends {
                s.ledger = resolve_ledger(path, &s.ledger);
                s.amount = resolve_param(path, &s.amount);
            }
            for st in &mut t.settles {
                st.from_ledger = resolve_ledger(path, &st.from_ledger);
                st.to_ledger = resolve_ledger(path, &st.to_ledger);
                st.amount = resolve_param(path, &st.amount);
            }
            for g in &mut t.guards {
                g.constitution = resolve_constitution(path, &g.constitution);
            }
            for wb in &mut t.when_branches {
                wb.condition_ledger = resolve_ledger(path, &wb.condition_ledger);
                wb.threshold = resolve_param(path, &wb.threshold);
            }
            t
        };

        let resolve_mutation_ref = |path: &[String], s: &str| -> String {
            if let Some(target) = s.strip_prefix("^controller.") {
                format!("^controller.{}", resolve_controller(path, target))
            } else if let Some(target) = s.strip_prefix("^register.") {
                format!("^register.{}", resolve_register(path, target))
            } else if let Some(target) = s.strip_prefix("!constitution.") {
                format!("!constitution.{}", resolve_constitution(path, target))
            } else if let Some(target) = s.strip_prefix("$ledger.") {
                format!("$ledger.{}", resolve_ledger(path, target))
            } else {
                s.to_string()
            }
        };

        // Canonical lists - sorted deterministically: root items (depth 0) first, then by hierarchy and name
        let mut sorted_ledgers: Vec<_> = all_ledgers.into_iter().collect();
        sorted_ledgers.sort_by(|a, b| {
            (a.0 .0.len(), &a.0 .0, &a.0 .1).cmp(&(b.0 .0.len(), &b.0 .0, &b.0 .1))
        });
        let mut canonical_ledgers = Vec::new();
        for ((path, _), mut l) in sorted_ledgers {
            l.name = canonical_name(&path, &l.name);
            canonical_ledgers.push(l);
        }
        canonical_ledgers.sort_by(|a, b| a.name.cmp(&b.name));

        let mut sorted_registers: Vec<_> = all_registers.into_iter().collect();
        sorted_registers.sort_by(|a, b| {
            (a.0 .0.len(), &a.0 .0, &a.0 .1).cmp(&(b.0 .0.len(), &b.0 .0, &b.0 .1))
        });
        let mut canonical_registers = Vec::new();
        for ((path, _), mut r) in sorted_registers {
            r.name = canonical_name(&path, &r.name);
            canonical_registers.push(r);
        }
        canonical_registers.sort_by(|a, b| a.name.cmp(&b.name));

        let mut sorted_probes: Vec<_> = all_probes.into_iter().collect();
        sorted_probes.sort_by(|a, b| {
            (a.0 .0.len(), &a.0 .0, &a.0 .1).cmp(&(b.0 .0.len(), &b.0 .0, &b.0 .1))
        });
        let mut canonical_probes = Vec::new();
        for ((path, _), mut p) in sorted_probes {
            p.name = canonical_name(&path, &p.name);
            p.source = match p.source {
                ProbeSource::Ledger(l) => ProbeSource::Ledger(resolve_ledger(&path, &l)),
                ProbeSource::Actor(a) => ProbeSource::Actor(resolve_actor(&path, &a)),
                ProbeSource::Queue(q) => ProbeSource::Queue(q),
                ProbeSource::Register(r) => ProbeSource::Register(resolve_register(&path, &r)),
            };
            canonical_probes.push(p);
        }
        canonical_probes.sort_by(|a, b| a.name.cmp(&b.name));

        let mut sorted_controllers: Vec<_> = all_controllers.into_iter().collect();
        sorted_controllers.sort_by(|a, b| {
            (a.0 .0.len(), &a.0 .0, &a.0 .1).cmp(&(b.0 .0.len(), &b.0 .0, &b.0 .1))
        });
        let mut canonical_controllers = Vec::new();
        for ((path, _), mut c) in sorted_controllers {
            c.name = canonical_name(&path, &c.name);
            c.reads_probe = resolve_probe(&path, &c.reads_probe);
            c.writes_register = resolve_register(&path, &c.writes_register);
            canonical_controllers.push(c);
        }
        canonical_controllers.sort_by(|a, b| a.name.cmp(&b.name));

        let mut sorted_constitutions: Vec<_> = all_constitutions.into_iter().collect();
        sorted_constitutions.sort_by(|a, b| {
            (a.0 .0.len(), &a.0 .0, &a.0 .1).cmp(&(b.0 .0.len(), &b.0 .0, &b.0 .1))
        });
        let mut canonical_constitutions = Vec::new();
        for ((path, _), mut cn) in sorted_constitutions {
            cn.name = canonical_name(&path, &cn.name);
            cn.invariant_ledger = resolve_ledger(&path, &cn.invariant_ledger);
            cn.audit_sep_actor_a = resolve_actor(&path, &cn.audit_sep_actor_a);
            cn.audit_sep_actor_b = resolve_actor(&path, &cn.audit_sep_actor_b);
            canonical_constitutions.push(cn);
        }
        canonical_constitutions.sort_by(|a, b| a.name.cmp(&b.name));

        let mut sorted_actors: Vec<_> = all_actors.into_iter().collect();
        sorted_actors.sort_by(|a, b| {
            (a.0 .0.len(), &a.0 .0, &a.0 .1).cmp(&(b.0 .0.len(), &b.0 .0, &b.0 .1))
        });
        let mut canonical_actors = Vec::new();
        for ((path, _), mut a) in sorted_actors {
            a.name = canonical_name(&path, &a.name);
            canonical_actors.push(a);
        }
        canonical_actors.sort_by(|a, b| a.name.cmp(&b.name));

        let mut canonical_mutations = Vec::new();
        for (path, mut m) in all_mutations {
            m.name = canonical_name(&path, &m.name);
            m.targets = m
                .targets
                .into_iter()
                .map(|t| resolve_mutation_ref(&path, &t))
                .collect();
            m.forbids = m
                .forbids
                .into_iter()
                .map(|f| resolve_mutation_ref(&path, &f))
                .collect();
            canonical_mutations.push(m);
        }

        let mut canonical_root_transitions = Vec::new();
        for (path, t) in root_transitions {
            canonical_root_transitions.push(resolve_transition(&path, t));
        }

        // Recursively build canonical flattened holons
        fn build_canonical_holons(
            h: &HolonDecl,
            path: Vec<String>,
            resolve_transition: &impl Fn(&[String], TransitionDecl) -> TransitionDecl,
            canonical_name: &impl Fn(&[String], &str) -> String,
            out: &mut Vec<HolonDecl>,
        ) {
            let mut curr_path = path;
            curr_path.push(h.name.clone());
            let canonical_h_name = curr_path.join("_");

            let mut resolved_transitions = Vec::new();
            for t in &h.transitions {
                resolved_transitions.push(resolve_transition(&curr_path, t.clone()));
            }

            let mut resolved_actors = Vec::new();
            for a in &h.actors {
                let mut a_clone = a.clone();
                a_clone.name = canonical_name(&curr_path, &a.name);
                resolved_actors.push(a_clone);
            }

            out.push(HolonDecl {
                name: canonical_h_name,
                in_ports: h.in_ports.clone(),
                out_ports: h.out_ports.clone(),
                ledgers: Vec::new(),
                entities: Vec::new(),
                fsms: Vec::new(),
                constitutions: Vec::new(),
                probes: Vec::new(),
                registers: Vec::new(),
                controllers: Vec::new(),
                mutations: Vec::new(),
                actors: resolved_actors,
                transitions: resolved_transitions,
                holons: Vec::new(),
                port_wires: Vec::new(),
                line: h.line,
            });

            for sub in &h.holons {
                build_canonical_holons(
                    sub,
                    curr_path.clone(),
                    resolve_transition,
                    canonical_name,
                    out,
                );
            }
        }

        let mut canonical_flattened_holons = Vec::new();
        for h in &self.holons {
            build_canonical_holons(
                h,
                Vec::new(),
                &resolve_transition,
                &canonical_name,
                &mut canonical_flattened_holons,
            );
        }

        EnterpriseAst {
            name: self.name.clone(),
            ledgers: canonical_ledgers,
            entities: all_entities,
            fsms: all_fsms,
            constitutions: canonical_constitutions,
            probes: canonical_probes,
            registers: canonical_registers,
            controllers: canonical_controllers,
            mutations: canonical_mutations,
            actors: canonical_actors,
            transitions: canonical_root_transitions,
            holons: canonical_flattened_holons,
            port_wires: all_port_wires,
            lifecycle: self.lifecycle.clone(),
            niches: self.niches.clone(),
            stewards: self.stewards.clone(),
            blind_spots: self.blind_spots.clone(),
            fair_pay: self.fair_pay.clone(),
            revocations: self.revocations.clone(),
            cost_exceptions_to: self.cost_exceptions_to.clone(),
            policy: self.policy.clone(),
            schedules: self.schedules.clone(),
            channels: self.channels.clone(),
            senses: self.senses.clone(),
            priority: self.priority.clone(),
            ingress: self.ingress.clone(),
            egress: self.egress.clone(),
            decisions: self.decisions.clone(),
            compliance_profiles: self.compliance_profiles.clone(),
            line: self.line,
        }
    }
}

impl HolonDecl {
    pub fn collect_flattened(&self, prefix: &str, out: &mut Vec<HolonDecl>) {
        let canonical_name = if prefix.is_empty() {
            self.name.clone()
        } else {
            format!("{}_{}", prefix, self.name)
        };
        out.push(HolonDecl {
            name: canonical_name.clone(),
            in_ports: self.in_ports.clone(),
            out_ports: self.out_ports.clone(),
            ledgers: Vec::new(),
            entities: Vec::new(),
            fsms: Vec::new(),
            constitutions: Vec::new(),
            probes: Vec::new(),
            registers: Vec::new(),
            controllers: Vec::new(),
            mutations: Vec::new(),
            actors: self.actors.clone(),
            transitions: self.transitions.clone(),
            holons: Vec::new(),
            port_wires: Vec::new(),
            line: self.line,
        });
        for sub in &self.holons {
            sub.collect_flattened(&canonical_name, out);
        }
    }

    pub fn collect_port_wires(&self, prefix: &str, out: &mut Vec<PortWireDecl>) {
        let canonical_prefix = if prefix.is_empty() {
            self.name.clone()
        } else {
            format!("{}_{}", prefix, self.name)
        };
        for wire in &self.port_wires {
            let from = if wire.from_holon.contains('.') || wire.from_holon.contains('_') {
                wire.from_holon.replace('.', "_")
            } else {
                format!("{}_{}", canonical_prefix, wire.from_holon)
            };
            let to = if wire.to_holon.contains('.') || wire.to_holon.contains('_') {
                wire.to_holon.replace('.', "_")
            } else {
                format!("{}_{}", canonical_prefix, wire.to_holon)
            };
            out.push(PortWireDecl {
                from_holon: from,
                to_holon: to,
                line: wire.line,
            });
        }
        for sub in &self.holons {
            sub.collect_port_wires(&canonical_prefix, out);
        }
    }

    pub fn collect_actors_recursive(&self, out: &mut Vec<ActorDecl>) {
        out.extend(self.actors.clone());
        for h in &self.holons {
            h.collect_actors_recursive(out);
        }
    }
}

impl EnterpriseAst {
    pub fn all_actors(&self) -> &[ActorDecl] {
        &self.actors
    }

    pub fn total_fte_headcount(&self) -> u64 {
        self.actors
            .iter()
            .filter(|a| {
                a.kind == ActorKind::Human
                    && !a.driver.contains("tvc")
                    && !a.driver.contains("vendor")
            })
            .map(|a| a.headcount)
            .sum()
    }

    pub fn total_tvc_headcount(&self) -> u64 {
        self.actors
            .iter()
            .filter(|a| {
                a.kind == ActorKind::Human
                    && (a.driver.contains("tvc") || a.driver.contains("vendor"))
            })
            .map(|a| a.headcount)
            .sum()
    }

    pub fn total_human_headcount(&self) -> u64 {
        self.actors
            .iter()
            .filter(|a| a.kind == ActorKind::Human)
            .map(|a| a.headcount)
            .sum()
    }

    pub fn total_daily_payroll(&self) -> u128 {
        self.actors
            .iter()
            .filter(|a| a.kind == ActorKind::Human)
            .map(|a| (a.headcount as u128) * (a.wage_daily as u128))
            .sum()
    }

    /// Lossless unparsing / pretty-printing from in-memory AST to canonical EDL code.
    pub fn to_edl(&self) -> String {
        let mut out = Vec::new();
        out.push(format!("@enterprise {} {{", self.name));

        if !self.ledgers.is_empty() {
            out.push("    // Financial Ledgers".to_string());
            for l in &self.ledgers {
                out.push(l.to_edl());
            }
            out.push(String::new());
        }

        if !self.entities.is_empty() || !self.fsms.is_empty() {
            out.push("    // Workflow Entities & FSMs".to_string());
            for e in &self.entities {
                out.push(e.to_edl());
            }
            for f in &self.fsms {
                out.push(f.to_edl());
            }
            out.push(String::new());
        }

        if !self.constitutions.is_empty() {
            out.push("    // Constitutions & Governance".to_string());
            for c in &self.constitutions {
                out.push(c.to_edl());
            }
            out.push(String::new());
        }

        if !self.registers.is_empty() || !self.probes.is_empty() {
            out.push("    // Registers & Probes".to_string());
            for r in &self.registers {
                out.push(r.to_edl());
            }
            for p in &self.probes {
                out.push(p.to_edl());
            }
            out.push(String::new());
        }

        if !self.controllers.is_empty() {
            out.push("    // Cybernetic Controllers".to_string());
            for c in &self.controllers {
                out.push(c.to_edl());
            }
            out.push(String::new());
        }

        if !self.actors.is_empty() {
            out.push("    // Autonomous Workforce Roles".to_string());
            for a in &self.actors {
                out.push(a.to_edl());
            }
            out.push(String::new());
        }

        if let Some(st) = &self.stewards {
            out.push("    // Steward Seats".to_string());
            out.push(st.to_edl("    "));
            out.push(String::new());
        }
        if !self.channels.is_empty() || !self.senses.is_empty() || !self.priority.is_empty() {
            out.push("    // Channels, Sensing & Priority".to_string());
            for c in &self.channels {
                out.push(format!("    !channel {} -> {}", c.name, c.state));
            }
            for s in &self.senses {
                out.push(s.to_edl("    "));
            }
            if !self.priority.is_empty() {
                out.push(priority_to_edl(&self.priority, "    "));
            }
            out.push(String::new());
        }
        if !self.ingress.is_empty() {
            out.push("    // Ingress Routes".to_string());
            for r in &self.ingress {
                out.push(r.to_edl("    "));
            }
            out.push(String::new());
        }
        if !self.egress.is_empty() {
            out.push("    // Egress Actions".to_string());
            for e in &self.egress {
                out.push(e.to_edl("    "));
            }
            out.push(String::new());
        }
        if !self.decisions.is_empty() {
            out.push("    // Decision Gates".to_string());
            for d in &self.decisions {
                out.push(d.to_edl("    "));
            }
            out.push(String::new());
        }
        if !self.compliance_profiles.is_empty() {
            out.push(format!(
                "    @compliance [{}]",
                self.compliance_profiles.join(", ")
            ));
            out.push(String::new());
        }
        if !self.schedules.is_empty() {
            out.push("    // Schedules".to_string());
            for sc in &self.schedules {
                out.push(sc.to_edl("    "));
            }
            out.push(String::new());
        }
        if !self.policy.is_empty() {
            out.push("    // Policy".to_string());
            out.push(format!("    @policy {}", policy_to_edl(&self.policy)));
            out.push(String::new());
        }
        if !self.revocations.is_empty() || self.cost_exceptions_to.is_some() {
            out.push("    // Revocations & Queues".to_string());
            for r in &self.revocations {
                out.push(r.to_edl("    "));
            }
            if let Some(q) = &self.cost_exceptions_to {
                out.push(format!("    !cost_exceptions_to {q}"));
            }
            out.push(String::new());
        }
        if self.blind_spots.is_some() || self.fair_pay.is_some() {
            out.push("    // Workforce Rules".to_string());
            if let Some(b) = &self.blind_spots {
                out.push(b.to_edl("    "));
            }
            if let Some(f) = &self.fair_pay {
                out.push(f.to_edl("    "));
            }
            out.push(String::new());
        }

        if !self.niches.is_empty() {
            out.push("    // Niches & Competing Variants".to_string());
            for n in &self.niches {
                out.push(n.to_edl("    "));
            }
            out.push(String::new());
        }

        if !self.lifecycle.is_empty() {
            out.push("    // Workflow Lifecycle".to_string());
            for l in &self.lifecycle {
                out.push(match l {
                    LifecycleDecl::Deprecate { entity, .. } => format!("    !deprecate #{}", entity),
                    LifecycleDecl::Migrate { from, to, .. } => format!("    !migrate {} -> {}", from, to),
                });
            }
            out.push(String::new());
        }

        if !self.transitions.is_empty() {
            out.push("    // State Transitions & Workflow Routing".to_string());
            for t in &self.transitions {
                out.push(t.to_edl());
            }
            out.push(String::new());
        }

        out.push("}".to_string());
        out.join("\n")
    }
}

impl ParamValue {
    pub fn to_edl(&self) -> String {
        match self {
            ParamValue::Fixed(n) => n.to_string(),
            ParamValue::Register(r) => format!("^register.{}", r),
            ParamValue::Complement { base, reg } => format!("{} - ^register.{}", base, reg),
        }
    }
}

impl DistSpec {
    pub fn to_edl(&self) -> String {
        match self {
            DistSpec::LogNormal { mu, sigma } => format!("LogNormal({:.2}, {:.2})", mu, sigma),
            DistSpec::Beta { alpha, beta } => format!("Beta({:.2}, {:.2})", alpha, beta),
            DistSpec::Gamma { shape, scale } => format!("Gamma({:.2}, {:.2})", shape, scale),
        }
    }
}

impl ActorKind {
    pub fn to_edl(&self) -> &'static str {
        match self {
            ActorKind::Ai => "*ai",
            ActorKind::Human => "*human",
            ActorKind::Machine => "*machine",
        }
    }
}

impl ComparisonOp {
    pub fn to_edl(&self) -> &'static str {
        match self {
            ComparisonOp::Gt => ">",
            ComparisonOp::Gte => ">=",
            ComparisonOp::Lt => "<",
            ComparisonOp::Lte => "<=",
            ComparisonOp::Eq => "==",
            ComparisonOp::Neq => "!=",
        }
    }
}

impl ProbeSource {
    pub fn to_edl(&self) -> String {
        match self {
            ProbeSource::Ledger(l) => format!("${}", l),
            ProbeSource::Actor(a) => format!("*{}", a),
            ProbeSource::Queue(q) => q.clone(),
            ProbeSource::Register(r) => format!("^register.{}", r),
        }
    }
}

impl ControlAlgorithm {
    pub fn to_edl(&self) -> (&'static str, String) {
        match self {
            ControlAlgorithm::Pid { kp, ki, kd } => (
                "PID",
                format!("gains: {{ kp: {:.2}, ki: {:.2}, kd: {:.2} }}", kp, ki, kd),
            ),
            ControlAlgorithm::FractionalKelly { fraction } => (
                "Kelly",
                format!("fraction: {:.2}", fraction),
            ),
            ControlAlgorithm::Aimd {
                additive_step,
                multiplicative_factor,
                threshold,
            } => (
                "AIMD",
                format!(
                    "aimd: {{ step: {}, backoff: {:.2}, threshold: {:.2} }}",
                    additive_step, multiplicative_factor, threshold
                ),
            ),
            ControlAlgorithm::BangBang {
                low_threshold,
                high_threshold,
                on_value,
                off_value,
            } => (
                "BangBang",
                format!(
                    "thresholds: {{ low: {:.2}, high: {:.2}, on: {}, off: {} }}",
                    low_threshold, high_threshold, on_value, off_value
                ),
            ),
            ControlAlgorithm::Cppi {
                multiplier,
                floor_fraction,
            } => (
                "CPPI",
                format!(
                    "cppi: {{ multiplier: {:.2}, floor_fraction: {:.2} }}",
                    multiplier, floor_fraction
                ),
            ),
            _ => (
                "PID",
                "gains: { kp: 0.10, ki: 0.01, kd: 0.05 }".to_string(),
            ),
        }
    }
}

impl TransitionTarget {
    pub fn to_edl(&self) -> String {
        match self {
            TransitionTarget::Actor(a) => format!("*{}", a),
            TransitionTarget::State(s) => s.to_string(),
        }
    }
}

impl LedgerDecl {
    pub fn to_edl(&self) -> String {
        let burn = if self.burn_rate_daily > 0.0 { format!(", burn_rate_daily: {:.0}", self.burn_rate_daily) } else { String::new() };
        let role = self.role.map(|r| format!(", role: {}", r.as_str())).unwrap_or_default();
        format!("    $ledger {}<{}> {{ init: {}, floor: {}{burn}{role} }}", self.name, self.unit, self.init, self.floor)
    }
}

impl EntityDecl {
    pub fn to_edl(&self) -> String {
        let fields = self
            .fields
            .iter()
            .map(|(n, t)| {
                if let Some(tags) = self.field_tags.get(n) {
                    if !tags.is_empty() {
                        let suffix = tags
                            .iter()
                            .map(|tag| format!("@{tag}"))
                            .collect::<Vec<_>>()
                            .join(" ");
                        return format!("{}: {} {}", n, t, suffix);
                    }
                }
                format!("{}: {}", n, t)
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!("    #entity {} {{ {} }}", self.name, fields)
    }
}

impl FsmDecl {
    pub fn to_edl(&self) -> String {
        let states = self.states.join(" -> ");
        let start = if self.start > 0 { format!(" start: {}", self.start) } else { String::new() };
        let ends = if self.ends.is_empty() { String::new() } else { format!(" end: [{}]", self.ends.join(", ")) };
        format!("    ~fsm #{}: [{}]{start}{ends}", self.entity, states)
    }
}

impl ConstitutionDecl {
    pub fn to_edl(&self) -> String {
        format!(
            "    !constitution {} {{\n        invariant: ${} >= {}\n        audit_sep: *{}.driver != *{}.driver\n    }}",
            self.name,
            self.invariant_ledger,
            self.invariant_floor,
            self.audit_sep_actor_a,
            self.audit_sep_actor_b
        )
    }
}

impl RegisterDecl {
    pub fn to_edl(&self) -> String {
        format!(
            "    ^register {}<{}> {{ init: {}, bounds: [{}..{}] }}",
            self.name, self.unit, self.init, self.min, self.max
        )
    }
}

impl ProbeDecl {
    pub fn to_edl(&self) -> String {
        let mut props = Vec::new();
        if let Some(t) = self.target {
            props.push(format!("target: {:.0}", t));
        }
        if let Some(w) = self.window_sec {
            props.push(format!("window_sec: {:.0}", w));
        }
        let props_str = if props.is_empty() {
            String::new()
        } else {
            format!(", {}", props.join(", "))
        };
        format!(
            "    ^probe {} {{ source: {}{} }}",
            self.name,
            self.source.to_edl(),
            props_str
        )
    }
}

impl ControllerDecl {
    pub fn to_edl(&self) -> String {
        let (kind, param_block) = self.algo.to_edl();
        format!(
            "    ^controller {} [{}] {{\n        tick_sec: {:.1}\n        reads: ^probe.{}\n        writes: ^register.{}\n        {}\n    }}",
            self.name, kind, self.tick_sec, self.reads_probe, self.writes_register, param_block
        )
    }
}

impl ActorDecl {
    pub fn to_edl(&self) -> String {
        let level_str = self
            .level
            .as_ref()
            .map(|l| format!("        level: \"{}\"\n", l))
            .unwrap_or_default();
        let ws_str = self
            .workspace
            .as_ref()
            .map(|w| format!("        workspace: \"{}\"\n", w))
            .unwrap_or_default();
        let persist_str = if self.persistence {
            "        persistence: durable\n".to_string()
        } else {
            String::new()
        };
        let tools_str = if !self.allow_tools.is_empty() {
            let joined = self
                .allow_tools
                .iter()
                .map(|t| format!("\"{}\"", t))
                .collect::<Vec<_>>()
                .join(", ");
            format!("        allow_tools: [{}]\n", joined)
        } else {
            String::new()
        };
        let deny_str = if !self.deny_tools.is_empty() {
            let joined = self
                .deny_tools
                .iter()
                .map(|t| format!("\"{}\"", t))
                .collect::<Vec<_>>()
                .join(", ");
            format!("        deny_tools: [{}]\n", joined)
        } else {
            String::new()
        };
        let cap_str = self
            .spend_cap
            .as_ref()
            .map(|(ledger, cap)| format!("        spend_cap: ${} => {}\n", ledger.trim_start_matches('$'), cap))
            .unwrap_or_default();
        let accounts_str = if !self.accounts.is_empty() {
            let joined = self
                .accounts
                .iter()
                .map(|a| format!("\"{}\"", a))
                .collect::<Vec<_>>()
                .join(", ");
            format!("        accounts: [{}]\n", joined)
        } else {
            String::new()
        };
        let contract_str = self
            .contract
            .as_ref()
            .map(|c| format!("        contract: \"{}\"\n", c))
            .unwrap_or_default();
        let skills_str = if !self.skills.is_empty() {
            let joined = self
                .skills
                .iter()
                .map(|s| format!("\"{}\"", s))
                .collect::<Vec<_>>()
                .join(", ");
            format!("        skills: [{}]\n", joined)
        } else {
            String::new()
        };
        let team_str = self
            .team
            .as_ref()
            .map(|t| format!("        team: \"{}\"\n", t))
            .unwrap_or_default();
        let reports_str = self
            .reports_to
            .as_ref()
            .map(|r| format!("        reports_to: *{}\n", r.trim_start_matches('*')))
            .unwrap_or_default();
        let scope_str = if !self.scope.is_empty() {
            let joined = self
                .scope
                .iter()
                .map(|s| format!("\"{}\"", s))
                .collect::<Vec<_>>()
                .join(", ");
            format!("        scope: [{}]\n", joined)
        } else {
            String::new()
        };
        let evolution_str = if let Some(ref evo) = self.evolution {
            let mut parts = Vec::new();
            if let Some(ref p) = evo.promote_to {
                parts.push(format!("promote_to: *{}", p.trim_start_matches('*')));
            }
            if let Some(thresh) = evo.pass_rate_threshold {
                parts.push(format!("pass_rate_threshold: {:.2}", thresh));
            }
            if let Some(tasks) = evo.min_completed_tasks {
                parts.push(format!("min_completed_tasks: {}", tasks));
            }
            if evo.skill_synthesis {
                parts.push("skill_synthesis: true".to_string());
            }
            if let Some(ref strat) = evo.strategy {
                parts.push(format!("strategy: \"{}\"", strat));
            }
            format!("        evolution: {{ {} }}\n", parts.join(", "))
        } else {
            String::new()
        };

        let scale_str = if let Some(ref scale) = self.scale_policy {
            let mut parts = vec![
                format!("min: {}", scale.min_workers),
                format!("max: {}", scale.max_workers),
            ];
            if let Some(ref sig) = scale.signal {
                match sig {
                    ScalingSignalDecl::QueueDepth(q) => parts.push(format!("driver: QueueDepth(\"{}\")", q)),
                    ScalingSignalDecl::PendingReviews(r) => parts.push(format!("driver: PendingReviews(\"{}\")", r)),
                    ScalingSignalDecl::IncidentAlerts(a) => parts.push(format!("driver: IncidentAlerts(\"{}\")", a)),
                    ScalingSignalDecl::ArrivalRate { target_latency_sec } => parts.push(format!("driver: ArrivalRate({:.1})", target_latency_sec)),
                    ScalingSignalDecl::Fixed(n) => parts.push(format!("driver: Fixed({})", n)),
                }
            }
            if (scale.target_batch_size - 2.0).abs() > 0.01 {
                parts.push(format!("target_queue_per_worker: {:.1}", scale.target_batch_size));
            }
            if scale.scale_up_step > 1 {
                parts.push(format!("scale_up_step: {}", scale.scale_up_step));
            }
            if (scale.cooldown_sec - 180.0).abs() > 0.01 {
                parts.push(format!("cooldown_sec: {:.0}", scale.cooldown_sec));
            }
            if let Some(max_cost) = scale.max_spend_rate_hourly_usd {
                parts.push(format!("max_cost_rate_usd_hr: {:.2}", max_cost));
            }
            format!("        scale: {{ {} }}\n", parts.join(", "))
        } else {
            String::new()
        };

        format!(
            "    {} {} {{\n        headcount: {}\n        shifts: {}\n        wage_daily: {}\n{}{}{}{}{}{}{}{}{}{}{}{}{}{}        driver: \"{}\"\n        ~dist {{\n            latency: {},\n            pass: {},\n            cost: {}\n        }}\n    }}",
            self.kind.to_edl(),
            self.name,
            self.headcount,
            self.shifts,
            self.wage_daily,
            level_str,
            team_str,
            reports_str,
            scope_str,
            evolution_str,
            scale_str,
            ws_str,
            persist_str,
            tools_str,
            deny_str,
            cap_str,
            accounts_str,
            contract_str,
            skills_str,
            self.driver,
            self.dist.latency.to_edl(),
            self.dist.pass.to_edl(),
            self.dist.cost.to_edl(),
        )
    }
}

impl TransitionDecl {
    pub fn to_edl(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!("    {} -> {}", self.source, self.target.to_edl()));
        if let Some(ref t) = self.task {
            let mut parts = Vec::new();
            parts.push(format!("difficulty: {}", t.difficulty.as_str()));
            parts.push(format!("accuracy: {}", t.accuracy.as_str()));
            parts.push(format!("risk: {}", t.risk.as_str()));
            if let Some(d) = t.domain {
                parts.push(format!("domain: {}", d.as_str()));
            }
            if let Some(c) = t.category {
                parts.push(format!("category: {}", c.as_str()));
            }
            if let Some(sla) = t.sla_seconds {
                parts.push(format!("sla_seconds: {}", sla));
            }
            if let Some(b) = t.budget_usd {
                parts.push(format!("budget_usd: {:.2}", b));
            }
            if !t.verify.is_empty() {
                let joined = t.verify.iter().map(|v| format!("\"{}\"", v)).collect::<Vec<_>>().join(", ");
                parts.push(format!("verify: [{}]", joined));
            }
            if let Some(m) = t.min_tests {
                parts.push(format!("min_tests: {}", m));
            }
            if !t.requires.is_empty() {
                let joined = t.requires.iter().map(|r| format!("\"{}\"", r)).collect::<Vec<_>>().join(", ");
                parts.push(format!("requires: [{}]", joined));
            }
            if t.review {
                parts.push("review: independent".to_string());
            }
            if let Some(c) = &t.call {
                parts.push(format!("call: \"{c}\""));
            }
            lines.push(format!("        task: \"{}\" {{ {} }}", t.task_type, parts.join(", ")));
        }
        for s in &self.spends {
            lines.push(format!(
                "        spend: ${} => {}",
                s.ledger,
                s.amount.to_edl()
            ));
        }
        if let Some(ref ok) = self.ok_target {
            lines.push(format!("        ok: -> {}", ok));
        }
        if let Some(ref err) = self.err_target {
            lines.push(format!("        err: ?escalate -> {}", err));
        }
        for inh in &self.inhibitors {
            lines.push(format!("        inhibited_by: {}", inh));
        }
        for set in &self.settles {
            let verb = match set.kind {
                SettleKind::Settle => "settle:",
                SettleKind::SettleNet => "settle_net:",
                SettleKind::Refill => "refill:",
                SettleKind::RefillCmp => "refill_cmp:",
            };
            lines.push(format!(
                "        {} ${} => ${} ({})",
                verb,
                set.from_ledger,
                set.to_ledger,
                set.amount.to_edl()
            ));
        }
        if !self.when_branches.is_empty() {
            let branches = self
                .when_branches
                .iter()
                .map(|b| {
                    format!(
                        "${} {} {} => {}",
                        b.condition_ledger,
                        b.op.to_edl(),
                        b.threshold.to_edl(),
                        b.target
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("        when: [ {} ]", branches));
        }
        lines.join("\n")
    }
}
