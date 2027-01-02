#![forbid(unsafe_code)]

mod dispatch;
mod governance;
mod observability;
mod trials;
mod workspace_and_signals;

use ed25519_dalek::SigningKey;
use edl_ast::EnterpriseAst;
use edl_compliance::WormAuditJournal;
use edl_assurance::ExecutionProof;
use edl_designer::WorkflowProposalRecord;
use edl_gateway::{
    ActorCapabilityRegistry, EgressHttpTransport, Gateway, OutboxDrainReport, SolvencyGuard,
};
use edl_runtime::{LiveCloudKernel, PendingTask, TaskClaim, WorkspaceSandboxManager};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use super::driver_backend::TaskWorkerBackend;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorTickReport {
    pub reaped_claims: usize,
    pub executed_tasks: usize,
    pub failed_tasks: usize,
    pub skipped_human_tasks: usize,
    pub anomalies_healed: usize,
    pub topologies_hot_swapped: usize,
    pub directives_sensed: usize,
    pub outbox_report: OutboxDrainReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkFactor {
    pub id: String,
    /// Closure this factor belongs to (economic, operational, human, evolutionary, safety).
    #[serde(default)]
    pub closure: String,
    pub name: String,
    pub score: u32,
    pub max_score: u32,
    pub evidence: String,
    pub gap: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnterpriseBenchmarkReport {
    pub enterprise_name: String,
    pub total_score: u32,
    pub max_score: u32,
    pub grade: String,
    pub factors: Vec<BenchmarkFactor>,
    /// Strict headline: external revenue covered all burn over an observed window with no
    /// unplanned human interventions and no ledger below its floor.
    #[serde(default)]
    pub self_sustaining: bool,
    /// Reasons the organism is not yet self-sustaining.
    #[serde(default)]
    pub blockers: Vec<String>,
    #[serde(default)]
    pub closures: Vec<edl_runtime::ClosureScore>,
    #[serde(default)]
    pub window_days: u64,
    #[serde(default)]
    pub observed_days: u64,
    /// Every ledger as a resource: cash runways and AI agent capacity (agy, codex, claude, ...).
    #[serde(default)]
    pub resources: Vec<edl_runtime::ResourceStatus>,
}

/// Unattended Production Autonomous Runtime & Self-Healing Supervisor.
///
/// Orchestrates real task claims -> sandboxed execution -> proof verification ->
/// transactional outbox delivery -> anomaly triage & verified EDL hot-swap -> WORM compliance.
#[derive(Debug)]
pub struct AutonomousRuntimeSupervisor {
    pub kernel: Arc<RwLock<LiveCloudKernel>>,
    pub gateway: Arc<Gateway>,
    pub outbox_transport: Arc<dyn EgressHttpTransport>,
    pub worker_backend: Arc<dyn TaskWorkerBackend>,
    pub workspace_mgr: WorkspaceSandboxManager,
    pub audit_journal: Arc<RwLock<WormAuditJournal>>,
    pub ast: Arc<RwLock<EnterpriseAst>>,
    pub active_edl_source: Arc<RwLock<String>>,
    pub evolution_history: Arc<RwLock<Vec<WorkflowProposalRecord>>>,
    pub capability_registry: Arc<RwLock<ActorCapabilityRegistry>>,
    pub solvency_guard: Arc<SolvencyGuard>,
    pub audit_signing_key: SigningKey,
    pub auto_hot_swap_healing: bool,
    pub active_edl_path: Option<PathBuf>,
    last_burn_instant: Arc<RwLock<std::time::Instant>>,
    last_sentinel_instant: Arc<RwLock<Option<std::time::Instant>>>,
    founder_pending_since: Arc<RwLock<Option<std::time::Instant>>>,
    seen_external_failures: Arc<RwLock<std::collections::HashSet<String>>>,
    /// Keep-or-revert trials for self-made topology changes.
    pub evolution_trials: Arc<RwLock<super::evolution_trials::TrialBook>>,
    /// Reversible safety pause set shared with `/api/v1/ai/actors/{name}/pause|resume`.
    pub paused_actors: Arc<RwLock<std::collections::HashSet<String>>>,
    last_deploy_probe: Arc<RwLock<Option<std::time::Instant>>>,
    /// GitOps reconcile to the design repository (None unless EDSC_DESIGN_SYNC=1).
    pub design_sync: Option<super::design_sync::DesignSyncConfig>,
    pub design_sync_state: Arc<RwLock<super::design_sync::DesignSyncState>>,
    design_sync_state_path: Option<PathBuf>,
    last_design_poll: Arc<RwLock<Option<std::time::Instant>>>,
    last_pr_hygiene: Arc<RwLock<Option<std::time::Instant>>>,
    last_autonomy_run: Arc<RwLock<Option<std::time::Instant>>>,
    /// (kernel day, automatic merges that day) for the charter's daily limit.
    autonomy_merges: Arc<RwLock<(u64, u32)>>,
    /// Kernel day of the last erase cycle (`None` until the first tick records the start day).
    last_erase_day: Arc<RwLock<Option<u64>>>,
    /// Kernel day of the last selection pass (same first-tick rule).
    last_selection_day: Arc<RwLock<Option<u64>>>,
    /// Engineered mutation (`EDSC_MUTATION=1`); None disables proposals.
    pub mutation: Option<super::mutation::MutationConfig>,
    pub mutation_book: Arc<RwLock<super::mutation::MutationBook>>,
    mutation_book_path: Option<PathBuf>,
    last_mutation_day: Arc<RwLock<Option<u64>>>,
    async_dispatch: AsyncDispatchState,
    /// Shared Raft leadership flag (`None` in single-node mode, which acts as leader).
    cluster_is_leader: Option<Arc<AtomicBool>>,
}

#[derive(Debug)]
struct AsyncDispatchState {
    in_flight_count: Arc<AtomicUsize>,
    active_ws_paths: Arc<Mutex<HashSet<PathBuf>>>,
    draining: Arc<AtomicBool>,
    done_tx: tokio::sync::mpsc::UnboundedSender<ExecutedWorkItem>,
    done_rx: Arc<Mutex<tokio::sync::mpsc::UnboundedReceiver<ExecutedWorkItem>>>,
    done_notify: Arc<tokio::sync::Notify>,
}

impl AsyncDispatchState {
    fn new() -> Self {
        let (done_tx, done_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            in_flight_count: Arc::new(AtomicUsize::new(0)),
            active_ws_paths: Arc::new(Mutex::new(HashSet::new())),
            draining: Arc::new(AtomicBool::new(false)),
            done_tx,
            done_rx: Arc::new(Mutex::new(done_rx)),
            done_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

struct ClaimedWorkItem {
    task: PendingTask,
    claim: TaskClaim,
    actor_name: String,
    actor_decl: edl_ast::ActorDecl,
    ws_path: PathBuf,
}

#[derive(Debug)]
enum ExecutedWorkItem {
    AbortedInfra {
        claim: TaskClaim,
        actor_name: String,
        actor_decl: Box<edl_ast::ActorDecl>,
        ws_path: PathBuf,
        reason: String,
    },
    ReadyToCommit {
        claim: TaskClaim,
        actor_name: String,
        actor_decl: Box<edl_ast::ActorDecl>,
        ws_path: PathBuf,
        ok_place: Option<String>,
        passed: bool,
        latency_sec: f64,
        payload: Value,
        proof: Option<Box<ExecutionProof>>,
        notes: String,
    },
}

#[derive(Clone)]
struct ExecutionContext {
    kernel: Arc<RwLock<LiveCloudKernel>>,
    gateway: Arc<Gateway>,
    worker_backend: Arc<dyn TaskWorkerBackend>,
    audit_journal: Arc<RwLock<WormAuditJournal>>,
    ast: Arc<RwLock<EnterpriseAst>>,
    capability_registry: Arc<RwLock<ActorCapabilityRegistry>>,
    audit_signing_key: SigningKey,
}

/// Minimum interval between Coolify deployment polls for code trials.
const DEPLOY_PROBE_INTERVAL_SEC: u64 = 300;

impl AutonomousRuntimeSupervisor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kernel: Arc<RwLock<LiveCloudKernel>>,
        gateway: Arc<Gateway>,
        outbox_transport: Arc<dyn EgressHttpTransport>,
        worker_backend: Arc<dyn TaskWorkerBackend>,
        workspace_mgr: WorkspaceSandboxManager,
        audit_journal: Arc<RwLock<WormAuditJournal>>,
        ast: EnterpriseAst,
        active_edl_source: String,
        audit_signing_key: SigningKey,
    ) -> Self {
        let registry = ActorCapabilityRegistry::from_enterprise_ast(&ast);
        let ent_name = ast.name.clone();
        Self {
            kernel,
            gateway,
            outbox_transport,
            worker_backend,
            workspace_mgr,
            audit_journal,
            ast: Arc::new(RwLock::new(ast)),
            active_edl_source: Arc::new(RwLock::new(active_edl_source)),
            evolution_history: Arc::new(RwLock::new(Vec::new())),
            capability_registry: Arc::new(RwLock::new(registry)),
            solvency_guard: Arc::new(SolvencyGuard::new(&ent_name)),
            audit_signing_key,
            auto_hot_swap_healing: true,
            active_edl_path: None,
            last_burn_instant: Arc::new(RwLock::new(std::time::Instant::now())),
            last_sentinel_instant: Arc::new(RwLock::new(None)),
            founder_pending_since: Arc::new(RwLock::new(None)),
            seen_external_failures: Arc::new(RwLock::new(std::collections::HashSet::new())),
            paused_actors: Arc::new(RwLock::new(std::collections::HashSet::new())),
            evolution_trials: Arc::new(RwLock::new(super::evolution_trials::TrialBook::load(
                None,
                super::evolution_trials::TrialConfig::default(),
            ))),
            last_deploy_probe: Arc::new(RwLock::new(None)),
            design_sync: super::design_sync::DesignSyncConfig::from_env(),
            design_sync_state: Arc::new(RwLock::new(super::design_sync::DesignSyncState::default())),
            design_sync_state_path: None,
            last_design_poll: Arc::new(RwLock::new(None)),
            last_pr_hygiene: Arc::new(RwLock::new(None)),
            last_autonomy_run: Arc::new(RwLock::new(None)),
            autonomy_merges: Arc::new(RwLock::new((0, 0))),
            last_erase_day: Arc::new(RwLock::new(None)),
            last_selection_day: Arc::new(RwLock::new(None)),
            mutation: super::mutation::MutationConfig::from_env(),
            mutation_book: Arc::new(RwLock::new(super::mutation::MutationBook::default())),
            mutation_book_path: None,
            last_mutation_day: Arc::new(RwLock::new(None)),
            async_dispatch: AsyncDispatchState::new(),
            cluster_is_leader: None,
        }
    }

    pub fn in_flight_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.async_dispatch.in_flight_count)
    }

    pub fn in_flight_count(&self) -> usize {
        self.async_dispatch.in_flight_count.load(Ordering::Acquire)
    }

    pub fn mark_draining(&self) {
        self.async_dispatch.draining.store(true, Ordering::Release);
    }

    pub fn with_cluster_leadership(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cluster_is_leader = Some(flag);
        self
    }

    /// Shares the live capability registry with `Gateway` and HTTP `/mcp` so hot-swaps apply everywhere immediately.
    pub fn with_capability_registry(
        mut self,
        registry: Arc<RwLock<ActorCapabilityRegistry>>,
    ) -> Self {
        self.capability_registry = registry;
        self
    }

    /// Shares the solvency guard with `Gateway` and HTTP `/mcp`.
    pub fn with_solvency_guard(mut self, guard: Arc<SolvencyGuard>) -> Self {
        self.solvency_guard = guard;
        self
    }

    pub fn is_cluster_leader(&self) -> bool {
        self.cluster_is_leader
            .as_ref()
            .is_none_or(|f| f.load(Ordering::Acquire))
    }

    pub fn with_active_edl_path(mut self, path: Option<PathBuf>) -> Self {
        // Trials persist next to the active EDL so pending judgements survive restarts.
        let trial_log = path
            .as_ref()
            .and_then(|p| p.parent())
            .map(|dir| dir.join("evolution_trials.jsonl"));
        self.evolution_trials = Arc::new(RwLock::new(super::evolution_trials::TrialBook::load(
            trial_log,
            super::evolution_trials::TrialConfig::default(),
        )));
        self.design_sync_state_path = path
            .as_ref()
            .and_then(|p| p.parent())
            .map(|dir| dir.join("design_sync.json"));
        self.design_sync_state = Arc::new(RwLock::new(super::design_sync::DesignSyncState::load(
            &self.design_sync_state_path,
        )));
        self.mutation_book_path = path.as_deref().and_then(super::mutation::book_path);
        self.mutation_book = Arc::new(RwLock::new(super::mutation::MutationBook::load(&self.mutation_book_path)));
        self.active_edl_path = path;
        self
    }

    /// Overrides the mutation configuration (tests, or explicit wiring).
    pub fn with_mutation(mut self, cfg: Option<super::mutation::MutationConfig>) -> Self {
        self.mutation = cfg;
        self
    }

    /// Overrides the design sync configuration (tests, or explicit wiring).
    pub fn with_design_sync(mut self, cfg: Option<super::design_sync::DesignSyncConfig>) -> Self {
        self.design_sync = cfg;
        self
    }

    /// Files a department report token into the first existing place and captures an anomaly,
    /// logging loudly if the topology has neither (escalations must never vanish).
    /// Files an escalation into the first declared channel that maps to a state (and captures it
    /// as an anomaly). Channels are names; the design maps them to states.
    fn escalate(&self, channels: &[&str], source: &str, detail: &str) {
        let captured = self
            .gateway
            .anomaly_resolver
            .detect_and_capture(&self.kernel, edl_gateway::FailureCategory::NovelRuntimeAnomaly, source, detail)
            .is_ok();
        let filed = self.kernel.write().is_ok_and(|mut k| {
            let place = channels.iter().flat_map(|c| k.channel_places(c)).next();
            place.is_some_and(|p| k.inject_tokens(&p, 1).is_ok())
        });
        if !captured && !filed {
            eprintln!("[{}] ESCALATION NOT FILED (no triage/report places): {}", source, detail);
        }
    }


    fn record_audit_with(
        journal: &Arc<RwLock<WormAuditJournal>>,
        signing_key: &SigningKey,
        kernel_clock_sec: u64,
        event_type: &str,
        actor: &str,
        payload: &Value,
    ) {
        const DEFAULT_SENSITIVE_FIELDS: &[&str] = &[
            "email",
            "phone",
            "ssn",
            "password",
            "secret",
            "token",
            "api_key",
            "address",
            "dob",
            "credit_card",
            "card_number",
            "cvv",
        ];
        // WORM audit timestamps must always use real UTC Unix epoch seconds (matching HTTP
        // compliance routes in router.rs), never the Petri Net simulation clock (kernel.clock_sec),
        // which otherwise creates ~57-year gaps and corrupts Type II continuity reporting.
        let wall_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut enriched = payload.clone();
        if let Some(obj) = enriched.as_object_mut() {
            obj.entry("kernel_clock_sec".to_string())
                .or_insert_with(|| json!(kernel_clock_sec));
        }
        let subject_ref = enriched
            .get("subject_ref")
            .and_then(Value::as_str)
            .unwrap_or(actor);
        if let Ok(mut guard) = journal.write() {
            guard.append_scrubbed(
                wall_ts,
                event_type,
                actor,
                &enriched.to_string(),
                DEFAULT_SENSITIVE_FIELDS,
                subject_ref,
                Some(signing_key),
            );
        }
    }


    fn record_audit(&self, ts: u64, event_type: &str, actor: &str, payload: &Value) {
        Self::record_audit_with(
            &self.audit_journal,
            &self.audit_signing_key,
            ts,
            event_type,
            actor,
            payload,
        );
    }
}

#[cfg(test)]
mod audit_timestamp_tests {
    use super::*;

    #[test]
    fn record_audit_with_uses_wall_clock_utc_and_preserves_kernel_clock() {
        let journal = Arc::new(RwLock::new(WormAuditJournal::new()));
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let payload = json!({ "detail": "sim-clock test" });

        AutonomousRuntimeSupervisor::record_audit_with(
            &journal,
            &key,
            131_886,
            "SUPERVISOR_TEST",
            "supervisor",
            &payload,
        );

        let g = journal.read().expect("read journal");
        let rec = &g.records()[0];
        assert!(
            rec.timestamp_sec >= 1_700_000_000,
            "expected UTC Unix epoch, got sim clock {}",
            rec.timestamp_sec
        );
        let parsed: Value = serde_json::from_str(&rec.payload_json).expect("valid payload json");
        assert_eq!(parsed["kernel_clock_sec"], 131_886);
        assert_eq!(parsed["detail"], "sim-clock test");
    }
}
