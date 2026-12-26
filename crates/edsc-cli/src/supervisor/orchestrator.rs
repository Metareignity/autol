#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use edl_ast::EnterpriseAst;
use edl_compliance::WormAuditJournal;
use edl_drivers::ExecutionProof;
use edl_designer::{
    AnomalyDiagnosticInput, CompileOptions, DesignerCompiler, DiagnosticEdlGenerator,
    WorkflowProposalRecord, WorkflowTier,
};
use edl_gateway::{
    ActorCapabilityRegistry, EgressDispatchRequest, EgressHttpTransport, Gateway,
    OutboxDrainReport, ResolutionStatus, SolvencyGuard,
};
use edl_runtime::{
    LiveCloudKernel, PendingTask, TaskClaim, TaskSubmission, WorkspaceSandboxManager,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use super::driver_backend::{ProductionDriverBackend, TaskWorkerBackend};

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

    /// Enforced duplicate control over the organism's own open PRs (every 10 minutes): for each
    /// repo in `EDSC_GITEA_{CORE,DESIGN}_REPO_URL`, closes duplicates of the same goal and keeps
    /// the newest. Only PRs authored by the token's own account are considered. Returns closures.
    pub fn run_pr_hygiene(&self) -> usize {
        use super::pr_hygiene::{duplicates_to_close, retired_to_close, OpenPr};
        let Some(token) = ProductionDriverBackend::env_non_empty(&["GITEA_ACCESS_TOKEN"]) else {
            return 0;
        };
        {
            let Ok(mut last) = self.last_pr_hygiene.write() else { return 0 };
            if last.is_some_and(|t| t.elapsed().as_secs() < 600) {
                return 0;
            }
            *last = Some(std::time::Instant::now());
        }
        let auth = format!("Authorization: token {}", token);
        let json = |url: &str| -> Option<serde_json::Value> {
            serde_json::from_str(&Self::probe_get_json(url, Some(&auth))?).ok()
        };
        let mut closed = 0;
        for key in ["EDSC_GITEA_CORE_REPO_URL", "EDSC_GITEA_DESIGN_REPO_URL"] {
            let Some((base, repo)) = ProductionDriverBackend::env_non_empty(&[key])
                .and_then(|u| super::design_sync::DesignSyncConfig::split_repo_url(&u))
            else {
                continue;
            };
            let Some(bot) = json(&format!("{base}/api/v1/user"))
                .and_then(|u| u.get("login").and_then(|l| l.as_str()).map(str::to_string))
            else {
                continue;
            };
            let api = format!("{base}/api/v1/repos/{repo}");
            let Some(list) = json(&format!("{api}/pulls?state=open&limit=50")) else { continue };
            let prs: Vec<OpenPr> = list
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["user"]["login"].as_str() == Some(bot.as_str()))
                .filter_map(|p| {
                    let number = p["number"].as_u64()?;
                    let files = json(&format!("{api}/pulls/{number}/files"))?
                        .as_array()?
                        .iter()
                        .filter_map(|f| f["filename"].as_str().map(str::to_string))
                        .collect();
                    Some(OpenPr {
                        number,
                        author: bot.clone(),
                        title: p["title"].as_str().unwrap_or_default().to_string(),
                        files,
                    })
                })
                .collect();
            let retired = retired_to_close(&prs, &bot).into_iter().map(|n| {
                (n, "Closed automatically by PR hygiene: `skills/` is retired; role rules live in the EDL (`scope:`, `verify:`, workflows).".to_string())
            });
            let duplicates = duplicates_to_close(&prs, &bot).into_iter().filter(|(d, _)| {
                !retired_to_close(&prs, &bot).contains(d)
            }).map(|(dup, keep)| {
                (dup, format!(
                    "Closed automatically by PR hygiene: same files and goal as #{keep}, which is kept. \
                     Push further work to #{keep}'s branch instead of opening a new PR."
                ))
            });
            for (dup, reason) in retired.chain(duplicates).collect::<Vec<_>>() {
                let note = json!({ "body": reason }).to_string();
                let _ = Self::gitea_call("POST", &format!("{api}/issues/{dup}/comments"), &token, Some(&note));
                if Self::gitea_call("PATCH", &format!("{api}/pulls/{dup}"), &token, Some(r#"{"state":"closed"}"#))
                    .is_some_and(|c| (200..300).contains(&c))
                {
                    closed += 1;
                }
            }
        }
        closed
    }

    /// Merge actor (charter §5.1): every 10 minutes, classifies each open PR mechanically and
    /// merges it only when [`super::autonomy::decide`] returns `AutoMerge` (clean Tier 1).
    /// Requires `EDSC_AUTONOMY=1` and a separate merge identity (`EDSC_GITEA_MERGE_TOKEN`), so an
    /// agent's token can never merge its own change. Every automatic merge is journaled.
    pub fn run_autonomous_merges(&self) -> usize {
        use super::autonomy::{classify_change, decide, frozen_by_env, MergeContext, MergeDecision, GOVERNING_EDLS};
        let enabled = ProductionDriverBackend::env_non_empty(&["EDSC_AUTONOMY"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        let (Some(agent_token), Some(merge_token)) = (
            ProductionDriverBackend::env_non_empty(&["GITEA_ACCESS_TOKEN"]),
            ProductionDriverBackend::env_non_empty(&["EDSC_GITEA_MERGE_TOKEN"]),
        ) else {
            return 0;
        };
        if !enabled {
            return 0;
        }
        {
            let Ok(mut last) = self.last_autonomy_run.write() else { return 0 };
            if last.is_some_and(|t| t.elapsed().as_secs() < 600) {
                return 0;
            }
            *last = Some(std::time::Instant::now());
        }
        let (agent_auth, merge_auth) =
            (format!("Authorization: token {agent_token}"), format!("Authorization: token {merge_token}"));
        let json = |url: &str, auth: &str| -> Option<Value> {
            serde_json::from_str(&Self::probe_get_json(url, Some(auth))?).ok()
        };
        let frozen = frozen_by_env();
        let open_trials = self
            .evolution_trials
            .read()
            .map(|b| b.trials.iter().filter(|t| t.status == super::evolution_trials::TrialStatus::Pending).count() as u32)
            .unwrap_or(u32::MAX);
        let now = self.kernel.read().map(|k| k.clock_sec.max(0.0) as u64).unwrap_or(0);
        let day = now / edl_runtime::vitals::SECONDS_PER_DAY;
        let mut merged = 0;
        for key in ["EDSC_GITEA_CORE_REPO_URL", "EDSC_GITEA_DESIGN_REPO_URL"] {
            let Some((base, repo)) = ProductionDriverBackend::env_non_empty(&[key])
                .and_then(|u| super::design_sync::DesignSyncConfig::split_repo_url(&u))
            else {
                continue;
            };
            let Some(merger) = json(&format!("{base}/api/v1/user"), &merge_auth)
                .and_then(|u| u["login"].as_str().map(str::to_string))
            else {
                continue;
            };
            let api = format!("{base}/api/v1/repos/{repo}");
            let Some(list) = json(&format!("{api}/pulls?state=open&limit=50"), &agent_auth) else { continue };
            for pr in list.as_array().into_iter().flatten() {
                let (Some(number), Some(head), Some(author)) =
                    (pr["number"].as_u64(), pr["head"]["sha"].as_str(), pr["user"]["login"].as_str())
                else {
                    continue;
                };
                let files: Vec<String> = json(&format!("{api}/pulls/{number}/files"), &agent_auth)
                    .and_then(|f| f.as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|f| f["filename"].as_str().map(str::to_string))
                    .collect();
                let edl_pair = files.iter().find(|f| GOVERNING_EDLS.contains(&f.as_str())).and_then(|path| {
                    let base_sha = pr["base"]["sha"].as_str()?;
                    let raw = |r: &str| Self::probe_get_json(&format!("{api}/raw/{path}?ref={r}"), Some(&agent_auth));
                    Some((raw(base_sha)?, raw(head)?))
                });
                let class = classify_change(&files, edl_pair.as_ref().map(|(o, n)| (o.as_str(), n.as_str())));
                let ci_green = json(&format!("{api}/commits/{head}/status"), &agent_auth)
                    .is_some_and(|s| s["state"].as_str() == Some("success"));
                let merges_today = self
                    .autonomy_merges
                    .read()
                    .map(|m| if m.0 == day { m.1 } else { 0 })
                    .unwrap_or(u32::MAX);
                let decision = decide(&MergeContext {
                    tier: class.tier,
                    ci_green,
                    is_duplicate: false, // duplicates are closed by PR hygiene before they get here
                    author: author.to_string(),
                    merger: merger.clone(),
                    automatic_merges_today: merges_today,
                    open_trials_in_department: open_trials,
                    frozen,
                });
                if decision != MergeDecision::AutoMerge {
                    continue;
                }
                let body = r#"{"Do":"merge","delete_branch_after_merge":true}"#;
                if Self::gitea_call("POST", &format!("{api}/pulls/{number}/merge"), &merge_token, Some(body))
                    .is_some_and(|c| (200..300).contains(&c))
                {
                    merged += 1;
                    if let Ok(mut m) = self.autonomy_merges.write() {
                        *m = if m.0 == day { (day, m.1 + 1) } else { (day, 1) };
                    }
                    self.record_audit(
                        now,
                        "AUTONOMY_MERGE",
                        &merger,
                        &json!({
                            "repo": repo,
                            "pr": number,
                            "head": head,
                            "author": author,
                            "tier": class.tier as u8,
                            "reasons": class.reasons,
                        }),
                    );
                }
            }
        }
        merged
    }

    /// Erase cycle (Evolution Charter law 10), once per kernel day: retires finished-work tokens
    /// from terminal states (journaled), removes stale agent worktrees, trims the consciousness
    /// log, and records one summary in the WORM audit journal. The first tick only records the
    /// start day, so a restart never erases. `EDSC_ERASE_CYCLE=0` disables it.
    pub fn run_erase_cycle(&self) -> Option<Value> {
        self.erase_cycle_inner(true)
    }

    fn erase_cycle_inner(&self, gated: bool) -> Option<Value> {
        let disabled = ProductionDriverBackend::env_non_empty(&["EDSC_ERASE_CYCLE"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no"));
        if disabled {
            return None;
        }
        let now = self.kernel.read().ok()?.clock_sec.max(0.0) as u64;
        let today = now / edl_runtime::vitals::SECONDS_PER_DAY;
        if gated {
            let mut last = self.last_erase_day.write().ok()?;
            match *last {
                None => {
                    *last = Some(today);
                    return None;
                }
                Some(d) if d >= today => return None,
                _ => *last = Some(today),
            }
        }

        // 1. Finished work leaves the net; the WAL keeps the history.
        let mut retired = serde_json::Map::new();
        if let Ok(mut k) = self.kernel.write() {
            let terminal: Vec<(String, u64)> = k
                .terminal_places()
                .into_iter()
                .filter_map(|pid| {
                    let p = &k.net.places[pid.0 as usize];
                    match p.kind {
                        edl_ir::PlaceKind::EntityQueue { count, .. } if count > 0 => Some((p.name.clone(), count)),
                        _ => None,
                    }
                })
                .collect();
            for (name, count) in terminal {
                if let Ok(n) = k.retire_tokens(&name, count) {
                    retired.insert(name, json!(n));
                }
            }
        }

        // 2. Agent worktrees older than the retention window.
        let keep_days = self
            .kernel
            .read()
            .map(|k| Self::tunable(&k.net, "erase_worktree_days", 3.0).max(0.0) as u64)
            .unwrap_or(3);
        let worktrees_removed = Self::remove_stale_worktrees(
            &self.workspace_mgr.base_root.join("worktrees"),
            std::time::Duration::from_secs(keep_days * edl_runtime::vitals::SECONDS_PER_DAY),
        );

        // 3. The consciousness log keeps its most recent lines.
        let log_lines_dropped = Self::trim_log(&self.workspace_mgr.base_root.join("consciousness.jsonl"), 5_000, 2_000);

        let summary = json!({
            "day": today,
            "tokens_retired": retired,
            "worktrees_removed": worktrees_removed,
            "log_lines_dropped": log_lines_dropped,
        });
        self.record_audit(now, "ERASE_CYCLE", "supervisor", &summary);
        Some(summary)
    }

    /// Engineered mutation, once per kernel day (never on the first tick): records every
    /// variant with enough evidence in the MAP-Elites archive, then for each niche due a
    /// proposal asks the archive for its planned mutation (a verified EDL diff) and, when design
    /// sync is configured, opens it as a design-repo pull request. Returns one record per
    /// proposal, each also written to the WORM audit journal.
    pub fn run_mutation(&self) -> Vec<Value> {
        self.mutation_inner(true)
    }

    fn mutation_inner(&self, gated: bool) -> Vec<Value> {
        use edl_designer::mutation::{cell, Behaviour, Elite};
        let Some(cfg) = self.mutation else { return Vec::new() };
        let Some(today) = self.kernel.read().ok().map(|k| k.clock_sec.max(0.0) as u64 / edl_runtime::vitals::SECONDS_PER_DAY)
        else {
            return Vec::new();
        };
        if gated {
            let Ok(mut last) = self.last_mutation_day.write() else { return Vec::new() };
            match *last {
                None => {
                    *last = Some(today);
                    return Vec::new();
                }
                Some(d) if d >= today => return Vec::new(),
                _ => *last = Some(today),
            }
        }
        let Some(sel) = self.kernel.read().ok().map(|k| Self::selection_config(&k.net)) else { return Vec::new() };
        let cfg = super::mutation::MutationConfig {
            interval_days: self
                .kernel
                .read()
                .ok()
                .and_then(|k| k.net.policy_num("mutation_interval_days"))
                .map_or(cfg.interval_days, |v| (v as u64).max(1)),
        };
        let Ok(mut book) = self.mutation_book.write() else { return Vec::new() };
        if let Ok(k) = self.kernel.read() {
            for niche in &k.net.niches {
                for v in &niche.variants {
                    let s = k.variant_window_stats(&format!("{}::{}", niche.name, v.name), today, sel.evidence_days);
                    if s.settled() < sel.policy.min_settled {
                        continue;
                    }
                    let f = edl_runtime::selection::fitness(&v.name, &s, &sel.policy);
                    let behaviour = Behaviour { pass_rate: f.pass_rate, latency_sec: f.latency, cost: f.cost, settled: f.settled };
                    book.archive.insert(Elite {
                        niche: niche.name.clone(),
                        variant: v.name.clone(),
                        parent: v.parent.clone(),
                        cell: cell(&behaviour),
                        behaviour,
                        day: today,
                    });
                }
            }
        }
        let source = self.active_edl_source.read().map(|s| s.clone()).unwrap_or_default();
        let Ok(design) = edl_parser::parse_edl(&source) else { return Vec::new() };
        let token = ProductionDriverBackend::env_non_empty(&["GITEA_ACCESS_TOKEN"]);
        let mut events = Vec::new();

        // Judge earlier proposals once their variant has had an evidence window: still routing
        // with enough evidence = kept, stopped = reverted. Outcomes feed the genome.
        if let Ok(k) = self.kernel.read() {
            for p in book.proposals.iter_mut().filter(|p| p.outcome.is_none() && today >= p.day + sel.evidence_days) {
                let Some(n) = k.net.niches.iter().find(|n| n.name == p.niche) else { continue };
                let Some(v) = n.variants.iter().find(|v| v.name == p.variant) else { continue };
                let key = format!("{}::{}", n.name, v.name);
                if k.variant_weight(n, v) == 0 {
                    p.outcome = Some(false);
                } else if k.variant_window_stats(&key, today, sel.evidence_days).settled() >= sel.policy.min_settled {
                    p.outcome = Some(true);
                }
            }
        }
        let judged: Vec<(String, String, bool)> = book
            .proposals
            .iter()
            .filter(|p| p.outcome.is_some())
            .map(|p| (p.niche.clone(), p.operator.kind().to_string(), p.outcome == Some(true)))
            .collect();
        let mut own = edl_designer::mutation::SharedGenome::default();
        for (niche, kind, kept) in &judged {
            if let Some(n) = design.niches.iter().find(|n| &n.name == niche) {
                own.record(kind, &n.objectives, *kept);
            }
        }
        book.genome = own;
        let min_evidence = self.kernel.read().ok().and_then(|k| k.net.policy_num("planner_min_evidence")).unwrap_or(10.0) as u64;
        if book.select_strategies(min_evidence) {
            events.push(json!({ "event": "PLANNER_STRATEGIES_STEPPED", "weights": book.planner_weights }));
        }
        let genome_dir = ProductionDriverBackend::env_non_empty(&["EDSC_GENOME_DIR"]).map(PathBuf::from);
        let tenant = design.name.clone();
        super::mutation::publish_genome(genome_dir.as_deref(), &tenant, &book.genome);
        let genome = super::mutation::pooled_genome(genome_dir.as_deref(), &tenant, &book.genome);

        for niche in design.niches.iter().map(|n| n.name.clone()).collect::<Vec<_>>() {
            if !book.due(&niche, today, &cfg) {
                continue;
            }
            // Speciation (Phase 7): a niche at capacity whose routable variants are all
            // solvent spawns a niche on its downstream work; otherwise mutate within it.
            let saturated_and_solvent = self.kernel.read().ok().is_some_and(|k| {
                let Some(n) = k.net.niches.iter().find(|n| n.name == niche) else { return false };
                let routable: Vec<_> = n.variants.iter().filter(|v| k.variant_weight(n, v) > 0).collect();
                let solvent = routable.iter().all(|v| {
                    let key = format!("{}::{}", n.name, v.name);
                    k.variant_money.get(&key).is_some_and(|d| {
                        d.values().any(|m| m.revenue != 0) && edl_runtime::selection::window_margin(d, today, sel.window) >= 0
                    })
                });
                n.capacity.is_some_and(|c| routable.len() >= c as usize) && solvent
            });
            let planned = if saturated_and_solvent {
                edl_designer::mutation::speciation_site(&design, &niche).and_then(|op| edl_designer::mutation::propose(&design, &op).ok())
            } else {
                None
            };
            // Planner strategies compete: the book rotates between them by share.
            let strategy = book.next_strategy();
            let planned = planned.map(|m| (m, None)).or_else(|| {
                let m = if book.archive.niche_elites(&niche).next().is_none() && strategy == edl_designer::PlannerStrategy::Gap {
                    book.archive.plan_with_genome(&design, &niche, &genome)
                } else {
                    book.archive.plan_with(strategy, &design, &niche, &genome)
                };
                m.map(|m| (m, Some(strategy.name().to_string())))
            });
            let Some((mut m, strategy)) = planned else { continue };
            // Propose a minimal diff of the live text (formatting kept) when provably equivalent.
            if let Some(patched) = edl_parser::parse_edl(&m.edl)
                .ok()
                .and_then(|mutated| edl_designer::mutation::minimal_patch(&source, &design, &mutated))
            {
                m.edl = patched;
            }
            let branch = super::mutation::branch_name(&m, today);
            let pr_opened = match (&self.design_sync, &token) {
                (Some(ds), Some(tok)) => Self::open_design_pr(ds, tok, &branch, &m),
                _ => false,
            };
            book.last_proposal_day.insert(niche.clone(), today);
            book.proposals.push(super::mutation::ProposalRecord {
                day: today,
                niche: niche.clone(),
                operator: m.operator.clone(),
                variant: m.variant.clone(),
                branch: pr_opened.then(|| branch.clone()),
                pr_opened,
                outcome: None,
                strategy: strategy.clone(),
            });
            events.push(json!({
                "event": "MUTATION_PROPOSED",
                "niche": niche,
                "operator": m.operator.kind(),
                "detail": m.operator,
                "variant": m.variant,
                "pr_opened": pr_opened,
                "branch": branch,
            }));
        }
        book.save(&self.mutation_book_path);
        drop(book);
        for e in &events {
            self.record_audit(today * edl_runtime::vitals::SECONDS_PER_DAY, "MUTATION_PROPOSED", "supervisor", e);
        }
        events
    }

    /// Pushes `m`'s design to a new branch of the design repo and opens a pull request.
    fn open_design_pr(ds: &super::design_sync::DesignSyncConfig, token: &str, branch: &str, m: &edl_designer::Mutation) -> bool {
        let contents = format!("{}/api/v1/repos/{}/contents/{}", ds.api_base, ds.repo, ds.edl_path);
        let auth = format!("Authorization: token {token}");
        let Some(sha) = Self::probe_get_json(&format!("{contents}?ref={}", ds.branch), Some(&auth))
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v["sha"].as_str().map(str::to_string))
        else {
            return false;
        };
        let title = format!("mutation({}): {} -> {}", m.operator.niche(), m.operator.kind(), m.variant);
        let put = json!({
            "content": super::mutation::base64(m.edl.as_bytes()),
            "sha": sha,
            "branch": ds.branch,
            "new_branch": branch,
            "message": title,
        });
        if !matches!(Self::gitea_call("PUT", &contents, token, Some(&put.to_string())), Some(200 | 201)) {
            return false;
        }
        let pr = json!({
            "head": branch,
            "base": ds.branch,
            "title": title,
            "body": format!("Engineered mutation proposed by the supervisor (MAP-Elites plan).\n\nOperator: `{}`\nNew variant: `{}`\n\nThe design was re-parsed, verified and linked before this PR was opened. Selection judges the variant on evidence once merged.", serde_json::to_string(&m.operator).unwrap_or_default(), m.variant),
        });
        matches!(
            Self::gitea_call("POST", &format!("{}/api/v1/repos/{}/pulls", ds.api_base, ds.repo), token, Some(&pr.to_string())),
            Some(200 | 201)
        )
    }

    /// A tunable: the design's `@policy` value, else the default.
    pub fn tunable(net: &edl_linker::CyberneticPetriNet, key: &str, default: f64) -> f64 {
        net.policy_num(key).unwrap_or(default)
    }

    /// Selection tunables for `net` (design policy, else defaults).
    pub fn selection_config(net: &edl_linker::CyberneticPetriNet) -> edl_runtime::selection::PassConfig {
        let t = |key: &str, default: f64| Self::tunable(net, key, default);
        let base = edl_runtime::selection::PassConfig {
            exploration_pct: t("exploration_pct", 10.0).clamp(0.0, 100.0) as u32,
            window: (t("solvency_days", 7.0) as u64).max(1),
            evidence_days: (t("evidence_days", 30.0) as u64).max(1),
            rate_pct: (t("rate_pct", 20.0) as u32).clamp(1, 100),
            stop_pct: (t("stop_pct", 2.0) as u32).min(100),
            policy: edl_runtime::selection::SelectionPolicy::default(),
        };
        // Evidence floors and design overrides (min_settled, min_confidence).
        base.overridden(|key| match key {
            "min_settled" | "min_confidence" => net.policy_num(key),
            _ => None,
        })
    }

    /// Primitive calls the active design declares (`call:` on tasks).
    pub fn declared_calls(&self) -> std::collections::BTreeSet<String> {
        self.kernel
            .read()
            .map(|k| k.net.transitions.iter().filter_map(|t| t.task.as_ref()?.call.clone()).collect())
            .unwrap_or_default()
    }

    /// The executor for primitive seats: every pending task assigned to a seat with driver
    /// `primitive` runs its declared call in-process and settles (passed unless the call
    /// failed). Returns the calls run. The design's schedule decides when they run.
    pub fn run_primitive_tasks(&self) -> Vec<String> {
        let mut ran = Vec::new();
        loop {
            let next = self.kernel.read().ok().and_then(|k| {
                k.list_pending_tasks().into_iter().find_map(|p| {
                    let t = &k.net.transitions[p.transition_id as usize];
                    let primitive = matches!(&t.target, edl_ir::TransitionTargetKind::Actor(a) if a.driver == "primitive");
                    let call = t.task.as_ref()?.call.clone()?;
                    primitive.then_some((t.id, call))
                })
            });
            let Some((tid, call)) = next else { break };
            let Ok(receipt) = self.kernel.write().map(|mut k| k.try_lock_and_dispatch(tid)) else { break };
            let Ok(receipt) = receipt else { break };
            let passed = match call.as_str() {
                "erase_cycle" => self.erase_cycle_inner(false).is_some(),
                "selection_pass" => {
                    self.selection_inner(false);
                    true
                }
                "mutation_proposals" => {
                    self.mutation_inner(false);
                    true
                }
                // Polled departments: the schedule decides, so their own throttles are reset.
                "pr_hygiene" => {
                    if let Ok(mut last) = self.last_pr_hygiene.write() {
                        *last = None;
                    }
                    self.run_pr_hygiene();
                    true
                }
                "autonomous_merges" => {
                    if let Ok(mut last) = self.last_autonomy_run.write() {
                        *last = None;
                    }
                    self.run_autonomous_merges();
                    true
                }
                "design_sync" => {
                    if let Ok(mut last) = self.last_design_poll.write() {
                        *last = None;
                    }
                    self.run_design_sync();
                    true
                }
                "evolution_trials" => {
                    self.run_evolution_trials();
                    true
                }
                "sense_pass" => {
                    self.run_sense_pass();
                    true
                }
                _ => false,
            };
            if let Ok(mut k) = self.kernel.write() {
                let _ = k.commit_transition_completion(&receipt, passed, 1.0);
            }
            ran.push(call);
        }
        ran
    }

    /// Selection (Evolution Charter laws 1-5), once per kernel day: judges every niche's variants
    /// on its objective vector over the evidence window and moves each weight one continuous
    /// step (journaled): variants dominated *with evidence* shrink and are stopped below the stop
    /// threshold, the Pareto front grows, by return once money exists. Bankruptcy stops a
    /// variant outright.
    /// Returns one record per step or exit, each also written to the WORM audit journal.
    pub fn run_selection(&self) -> Vec<Value> {
        self.selection_inner(true)
    }

    fn selection_inner(&self, gated: bool) -> Vec<Value> {
        let Some((now, cfg)) = self.kernel.read().ok().map(|k| (k.clock_sec.max(0.0) as u64, Self::selection_config(&k.net))) else {
            return Vec::new();
        };
        let today = now / edl_runtime::vitals::SECONDS_PER_DAY;
        if gated {
            let Ok(mut last) = self.last_selection_day.write() else { return Vec::new() };
            match *last {
                None => {
                    *last = Some(today);
                    return Vec::new();
                }
                Some(d) if d >= today => return Vec::new(),
                _ => *last = Some(today),
            }
        }
        let Ok(mut k) = self.kernel.write() else { return Vec::new() };
        let mut events = edl_runtime::selection::run_pass(&mut k, &cfg, today);
        // Cost evidence (daily): references not proven by payment within
        // `@policy { cost_proof_days }` (default 45), or disputed, go to the enterprise's own workflows.
        let proof_days = (Self::tunable(&k.net, "cost_proof_days", 45.0) as u64).max(1);
        for reference in k.raise_cost_exceptions(today, proof_days) {
            events.push(json!({ "event": "COST_EXCEPTION", "reference": reference }));
        }
        drop(k);
        for record in &events {
            let event = record["event"].as_str().unwrap_or("SELECTION_STEPPED");
            self.record_audit(now, event, "supervisor", record);
        }
        events
    }

    /// Removes agent worktrees not modified within `older_than`, through git (worktree and
    /// branch) when the worktree records its repository, otherwise by deleting the directory.
    fn remove_stale_worktrees(dir: &std::path::Path, older_than: std::time::Duration) -> usize {
        let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
        let mut removed = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            let stale = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > older_than);
            if !path.is_dir() || !stale {
                continue;
            }
            let meta: Option<Value> = std::fs::read_to_string(path.join(".autol_worktree.json"))
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok());
            if let Some((repo, branch)) = meta.as_ref().and_then(|m| Some((m["repo_root"].as_str()?, m["branch_name"].as_str()?))) {
                let git = |args: &[&str]| {
                    std::process::Command::new("git").args(args).current_dir(repo).output().is_ok_and(|o| o.status.success())
                };
                let _ = git(&["worktree", "remove", "--force", &path.to_string_lossy()]);
                let _ = git(&["branch", "-D", branch]);
                let _ = git(&["worktree", "prune"]);
            }
            if !path.exists() || std::fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// Keeps the last `keep` lines of `path` once it exceeds `max` lines. Returns lines dropped.
    fn trim_log(path: &std::path::Path, max: usize, keep: usize) -> usize {
        let Ok(text) = std::fs::read_to_string(path) else { return 0 };
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() <= max {
            return 0;
        }
        let dropped = lines.len() - keep;
        let body = lines[dropped..].join("\n") + "\n";
        if edl_storage::write_atomic(path, body.as_bytes()).is_ok() {
            dropped
        } else {
            0
        }
    }

    fn gitea_call(method: &str, url: &str, token: &str, body: Option<&str>) -> Option<u16> {
        Self::api_call(method, url, &format!("Authorization: token {}", token), body)
    }

    /// One GitOps reconcile pass: if the design repo's main has a new commit for the design EDL,
    /// compile and hot-swap it (the evolution trial then judges it). Returns the applied SHA.
    pub fn run_design_sync(&self) -> Option<String> {
        use super::design_sync::{decide, parse_latest_sha, DesignSyncDecision};
        let cfg = self.design_sync.as_ref()?;
        {
            let mut last = self.last_design_poll.write().ok()?;
            if last.is_some_and(|t| t.elapsed().as_secs() < cfg.interval_sec) {
                return None;
            }
            *last = Some(std::time::Instant::now());
        }
        let auth = ProductionDriverBackend::env_non_empty(&["GITEA_ACCESS_TOKEN"])
            .map(|t| format!("Authorization: token {}", t));
        let sha = parse_latest_sha(&Self::probe_get_json(&cfg.latest_commit_url(), auth.as_deref())?)?;
        let design = Self::probe_get_json(&cfg.raw_file_url(&sha), auth.as_deref())?;
        let live = self.active_edl_source.read().map(|s| s.clone()).unwrap_or_default();
        let decision = decide(&*self.design_sync_state.read().ok()?, &sha, &design, &live, edl_checker::RULESET_VERSION);
        let remember = |applied: bool| {
            if let Ok(mut st) = self.design_sync_state.write() {
                if applied {
                    st.last_applied_sha = Some(sha.clone());
                } else {
                    st.reject(&sha, edl_checker::RULESET_VERSION);
                }
                st.save(&self.design_sync_state_path);
            }
        };
        match decision {
            DesignSyncDecision::Skip => None,
            DesignSyncDecision::RecordOnly => {
                remember(true);
                None
            }
            DesignSyncDecision::Apply => {
                let opts = CompileOptions {
                    require_byzantine_liveness: false,
                    monte_carlo_runs: 0,
                    ..CompileOptions::default()
                };
                let bundle = match DesignerCompiler::compile_bundle(&design, &opts) {
                    Ok(b) => b,
                    Err(e) => {
                        remember(false);
                        self.escalate(
                            &["design_escalated", "report_filed"],
                            "design_sync",
                            &format!("Design commit {} on {} does not compile: {}", sha, cfg.repo, e),
                        );
                        return None;
                    }
                };
                let now = self.kernel.read().map(|k| k.clock_sec.max(0.0) as u64).unwrap_or(0);
                let record = WorkflowProposalRecord {
                    id: format!("design-sync-{}", &sha[..sha.len().min(12)]),
                    proposer: "design_sync".to_string(),
                    title: format!("Reconcile to {}@{}", cfg.repo, &sha[..sha.len().min(7)]),
                    rationale: format!("{} changed on {} main", cfg.edl_path, cfg.repo),
                    tier: WorkflowTier::Tier2InterDepartmental,
                    status: "DESIGN_SYNCED".to_string(),
                    edl_fragment: String::new(),
                    canary_report: None,
                    timestamp_sec: now,
                    new_state_root: None,
                };
                // Hot-swap refuses while claims are in flight; the next poll retries.
                self.apply_hot_swap_bundle(&design, &bundle, Some(record)).ok()?;
                remember(true);
                Some(sha)
            }
        }
    }

    fn revert_topology(&self, trial_id: &str, previous_edl: &str, reason: &str) -> bool {
        let opts = CompileOptions {
            require_byzantine_liveness: false,
            monte_carlo_runs: 0,
            ..CompileOptions::default()
        };
        let Ok(bundle) = DesignerCompiler::compile_bundle(previous_edl, &opts) else {
            return false;
        };
        let now = self.kernel.read().map(|k| k.clock_sec.max(0.0) as u64).unwrap_or(0);
        let record = WorkflowProposalRecord {
            id: format!("evo-revert-{}", trial_id),
            proposer: "evolution_trials".to_string(),
            title: format!("Auto-revert {}", trial_id),
            rationale: reason.to_string(),
            tier: WorkflowTier::Tier1LocalCraft,
            status: "AUTO_REVERTED".to_string(),
            edl_fragment: String::new(),
            canary_report: None,
            timestamp_sec: now,
            new_state_root: None,
        };
        // Hot-swap refuses while claims are in flight; the trial stays pending and retries.
        if self.apply_hot_swap_bundle(previous_edl, &bundle, Some(record)).is_err() {
            return false;
        }
        if let Ok(mut book) = self.evolution_trials.write() {
            book.mark_reverted(trial_id, previous_edl, reason, now);
        }
        // The design (repo main) still holds the reverted change: hand it back to design.
        self.escalate(
            &["design_escalated", "report_filed"],
            "evolution_trials",
            &format!("Topology change reverted by trial {} ({}); fix or revert it in the design repo", trial_id, reason),
        );
        true
    }

    /// The commit currently deployed: `EDSC_DEPLOYED_COMMIT` / Coolify's `SOURCE_COMMIT` for this
    /// process, otherwise the newest finished Coolify deployment (polled at most every 5 min).
    fn observe_deployed_commit(&self) -> Option<String> {
        if let Some(c) = ProductionDriverBackend::env_non_empty(&["EDSC_DEPLOYED_COMMIT", "SOURCE_COMMIT"]) {
            return Some(c);
        }
        let (deploy_url, token, app) = (
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_DEPLOY_URL"])?,
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_API_TOKEN"])?,
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_APP_UUID"])?,
        );
        {
            let mut last = self.last_deploy_probe.write().ok()?;
            if last.is_some_and(|t| t.elapsed().as_secs() < DEPLOY_PROBE_INTERVAL_SEC) {
                return None;
            }
            *last = Some(std::time::Instant::now());
        }
        let api = deploy_url.trim_end_matches("/deploy").trim_end_matches('/');
        let body = Self::probe_get_json(
            &format!("{}/deployments/applications/{}", api, app),
            Some(&format!("Authorization: Bearer {}", token)),
        )?;
        Self::parse_latest_finished_commit(&body)
    }

    /// Commit of the newest successfully finished deployment in a Coolify deployments listing.
    pub fn parse_latest_finished_commit(body: &str) -> Option<String> {
        let val: Value = serde_json::from_str(body).ok()?;
        let arr = val
            .as_array()
            .or_else(|| val.get("deployments").and_then(|v| v.as_array()))?;
        arr.iter()
            .find(|d| {
                let st = d.get("status").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                matches!(st.as_str(), "finished" | "success" | "succeeded" | "done")
            })
            .and_then(|d| d.get("commit").and_then(|v| v.as_str()))
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty() && c != "HEAD")
    }

    /// Sends one Coolify API request with curl; returns the HTTP status code.
    fn coolify_call(method: &str, url: &str, token: &str, body: Option<&str>) -> Option<u16> {
        Self::api_call(method, url, &format!("Authorization: Bearer {}", token), body)
    }

    /// Sends one HTTP API request using the pooled client; returns the status code.
    fn api_call(method: &str, url: &str, auth_header: &str, body: Option<&str>) -> Option<u16> {
        let m = reqwest::Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes()).ok()?;
        let mut headers = Vec::new();
        if let Some((k, v)) = auth_header.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        } else if !auth_header.trim().is_empty() {
            headers.push(("Authorization".to_string(), auth_header.trim().to_string()));
        }
        if body.is_some() {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        let body_bytes = body.map(|s| s.as_bytes().to_vec());
        crate::http_client::request_text(m, url, &headers, body_bytes, Duration::from_secs(20))
            .ok()
            .map(|(code, _)| code)
    }

    /// Rolls a failed code trial back: pins the Coolify app to the previous commit and redeploys,
    /// then escalates a `git revert` of the bad commit so `main` stops reintroducing it.
    fn revert_deployment(&self, trial_id: &str, previous: &str, bad: &str, reason: &str) -> bool {
        let now = self.kernel.read().map(|k| k.clock_sec.max(0.0) as u64).unwrap_or(0);
        let coolify = (
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_DEPLOY_URL"]),
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_API_TOKEN"]),
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_APP_UUID"]),
        );
        let redeployed = match coolify {
            (Some(deploy_url), Some(token), Some(app)) => {
                let api = deploy_url.trim_end_matches("/deploy").trim_end_matches('/');
                let pin_body = json!({ "git_commit_sha": previous }).to_string();
                let pinned = Self::coolify_call("PATCH", &format!("{}/applications/{}", api, app), &token, Some(&pin_body))
                    .is_some_and(|c| (200..300).contains(&c));
                pinned
                    // Coolify's /deploy is POST-only; GET answers 405.
                    && Self::coolify_call("POST", &format!("{}/deploy?uuid={}&force=true", api, app), &token, None)
                        .is_some_and(|c| (200..300).contains(&c))
            }
            _ => false,
        };
        let detail = if redeployed {
            format!(
                "Code trial {trial_id} failed ({reason}). Coolify app pinned to {previous} and redeployed. \
                 Land `git revert {bad}` on main, then reset the app's git_commit_sha to HEAD."
            )
        } else {
            format!(
                "Code trial {trial_id} failed ({reason}). Automatic redeploy unavailable: \
                 revert commit {bad} (`git revert {bad}`) and redeploy {previous}."
            )
        };
        let captured = self
            .gateway
            .anomaly_resolver
            .detect_and_capture(
                &self.kernel,
                edl_gateway::FailureCategory::NovelRuntimeAnomaly,
                "evolution_trials",
                &detail,
            )
            .is_ok();
        let filed = self.kernel.write().is_ok_and(|mut k| {
            let place = ["code_escalated", "report_filed"].iter().flat_map(|c| k.channel_places(c)).next();
            place.is_some_and(|p| k.inject_tokens(&p, 1).is_ok())
        });
        if !captured && !filed {
            // The topology has no triage/report places: never let a revert request vanish.
            eprintln!("[EVOLUTION TRIAL] ESCALATION NOT FILED (no triage/report places): {}", detail);
        }
        if let Ok(mut hist) = self.evolution_history.write() {
            hist.push(WorkflowProposalRecord {
                id: format!("evo-code-revert-{}", trial_id),
                proposer: "evolution_trials".to_string(),
                title: format!("Revert commit {}", bad),
                rationale: detail.clone(),
                tier: WorkflowTier::Tier1LocalCraft,
                status: if redeployed { "CODE_REVERTED".to_string() } else { "CODE_REVERT_ESCALATED".to_string() },
                edl_fragment: String::new(),
                canary_report: None,
                timestamp_sec: now,
                new_state_root: None,
            });
        }
        if let Ok(mut book) = self.evolution_trials.write() {
            book.mark_code_reverted(trial_id, redeployed, &detail, now);
        }
        redeployed
    }

    /// Shares an externally owned trial book (e.g. with the HTTP benchmark route).
    pub fn with_evolution_trials(
        mut self,
        trials: Arc<RwLock<super::evolution_trials::TrialBook>>,
    ) -> Self {
        self.evolution_trials = trials;
        self
    }

    /// Shares the API's reversible safety pause set with the task-claim loop.
    pub fn with_paused_actors(
        mut self,
        paused: Arc<RwLock<std::collections::HashSet<String>>>,
    ) -> Self {
        self.paused_actors = paused;
        self
    }

    /// One pass of the keep-or-revert loop: open a trial for any topology change since the last
    /// pass, judge trials whose window has passed, and roll back changes that did not improve
    /// outcomes. Returns the number of reverts performed.
    pub fn run_evolution_trials(&self) -> usize {
        let current_edl = self
            .active_edl_source
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        if current_edl.trim().is_empty() {
            return 0;
        }
        let deployed_commit = self.observe_deployed_commit();
        // Declared trial lengths (`@policy { trial_days, trial_max_days }`) take precedence.
        if let (Ok(k), Ok(mut book)) = (self.kernel.read(), self.evolution_trials.write()) {
            if let Some(d) = k.net.policy_num("trial_days") {
                book.config.eval_days = (d as u64).max(1);
            }
            if let Some(d) = k.net.policy_num("trial_max_days") {
                book.config.max_days = (d as u64).max(book.config.eval_days);
            }
        }
        let actions = {
            let Ok(k) = self.kernel.read() else { return 0 };
            let now = k.clock_sec.max(0.0) as u64;
            let Ok(mut book) = self.evolution_trials.write() else { return 0 };
            book.observe(&current_edl, now);
            if let Some(ref commit) = deployed_commit {
                book.observe_deployment(commit, now);
            }
            book.evaluate(&k.vitals, now, &current_edl)
        };
        let mut reverted = 0;
        for action in actions {
            match action {
                super::evolution_trials::TrialAction::Revert { trial_id, previous_edl, reason } => {
                    if self.revert_topology(&trial_id, &previous_edl, &reason) {
                        reverted += 1;
                    }
                }
                super::evolution_trials::TrialAction::RevertDeployment {
                    trial_id,
                    previous_commit,
                    bad_commit,
                    reason,
                } => {
                    if self.revert_deployment(&trial_id, &previous_commit, &bad_commit, &reason) {
                        reverted += 1;
                    }
                }
            }
        }
        reverted
    }

    pub fn with_shared_evolution_state(
        mut self,
        active_edl_source: Arc<RwLock<String>>,
        evolution_history: Arc<RwLock<Vec<WorkflowProposalRecord>>>,
    ) -> Self {
        self.active_edl_source = active_edl_source;
        self.evolution_history = evolution_history;
        self
    }

    /// Actor tasks claimed per wave, i.e. concurrent agent processes: `EDSC_MAX_PARALLEL_AGENTS`
    /// (default 4, minimum 1). Size it to host memory (~250 MB per CLI agent).
    pub fn max_parallel_agents() -> usize {
        ProductionDriverBackend::env_non_empty(&["EDSC_MAX_PARALLEL_AGENTS"])
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4)
            .max(1)
    }

    /// Claim order: safety first, then customers, money and product, then internal change, and
    /// governance reviews last so they cannot starve the work that earns revenue.
    /// Rank of a task by the design's `@priority` tiers (entity of its source state; unlisted
    /// entities after all tiers).
    fn task_priority(tiers: &[Vec<String>], task: &PendingTask) -> usize {
        let entity = task.source_place.split('#').nth(1).and_then(|r| r.split('<').next()).unwrap_or("");
        tiers.iter().position(|t| t.iter().any(|e| e == entity)).unwrap_or(tiers.len())
    }


    fn execution_context(&self) -> ExecutionContext {
        ExecutionContext {
            kernel: Arc::clone(&self.kernel),
            gateway: Arc::clone(&self.gateway),
            worker_backend: Arc::clone(&self.worker_backend),
            audit_journal: Arc::clone(&self.audit_journal),
            ast: Arc::clone(&self.ast),
            capability_registry: Arc::clone(&self.capability_registry),
            audit_signing_key: self.audit_signing_key.clone(),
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

    fn execute_claimed_item(
        ctx: &ExecutionContext,
        item: ClaimedWorkItem,
        now_sec: f64,
    ) -> ExecutedWorkItem {
        let outcome = ctx.worker_backend.execute_task(
            &item.task,
            &item.claim,
            &item.ws_path,
            &item.actor_decl.driver,
        );
        // Every CLI agent run, passed or failed, consumes one call of that provider's capacity;
        // any reported token usage (CLI or direct LLM) also consumes from `$AiCapacity_<provider>_tokens`.
        let cli_provider_opt = outcome
            .output_payload
            .get("cli_provider")
            .and_then(|v| v.as_str());
        let token_provider_opt = cli_provider_opt.or_else(|| {
            outcome
                .output_payload
                .get("llm_provider")
                .and_then(|v| v.as_str())
        });
        let total_tokens = outcome
            .output_payload
            .get("total_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if cli_provider_opt.is_some() || (token_provider_opt.is_some() && total_tokens > 0) {
            if let Ok(mut k) = ctx.kernel.write() {
                let attribution = k.attribution_for_task(item.claim.task_id);
                if let Some(provider) = cli_provider_opt {
                    let ledger = edl_runtime::ai_capacity_ledger(provider);
                    if k.resource_headroom(&ledger).is_some() {
                        let _ = k.consume_resource_attributed(&ledger, 1, attribution.as_deref());
                    }
                }
                if total_tokens > 0 {
                    if let Some(provider) = token_provider_opt {
                        let tok_ledger = edl_runtime::ai_tokens_ledger(provider);
                        if let Some(headroom) = k.resource_headroom(&tok_ledger) {
                            let draw = (total_tokens as i128).min(headroom.max(0));
                            if draw > 0 {
                                let _ = k.consume_resource_attributed(
                                    &tok_ledger,
                                    draw,
                                    attribution.as_deref(),
                                );
                            }
                        }
                    }
                }
            }
        }
        let mut effective_passed = outcome.passed;
        let mut effective_payload = outcome.output_payload.clone();

        // What leaves the enterprise: the agent's own request plus, when the work passed, the
        // design's declared actions for the state it reached.
        let mut egress_requests: Vec<EgressDispatchRequest> =
            outcome.egress_request.iter().cloned().collect();
        if outcome.passed {
            if let Ok(k) = ctx.kernel.read() {
                egress_requests.extend(super::egress::declared_egress(&k.net, &item.task, &item.claim));
            }
        }
        for egress_req in &egress_requests {
            let tool_allowed = ctx
                .capability_registry
                .read()
                .map(|reg| {
                    reg.is_tool_action_allowed_for(
                        &item.actor_name,
                        &egress_req.target_tool,
                        &egress_req.action,
                    )
                })
                .unwrap_or(false);
            if !tool_allowed {
                effective_passed = false;
                let deny_reason = format!(
                    "RBAC_CAPABILITY_DENIED: Actor '{}' is not permitted to invoke tool '{}'",
                    item.actor_name, egress_req.target_tool
                );
                effective_payload["error"] = json!(deny_reason);
                let _ = ctx.gateway.anomaly_resolver.detect_and_capture(
                    &ctx.kernel,
                    edl_gateway::FailureCategory::EgressViolationOrTimeout,
                    &item.actor_name,
                    &deny_reason,
                );
                Self::record_audit_with(
                    &ctx.audit_journal,
                    &ctx.audit_signing_key,
                    now_sec as u64,
                    "SUPERVISOR_CAPABILITY_DENIED",
                    &item.actor_name,
                    &json!({ "tool": egress_req.target_tool, "task_id": item.claim.task_id }),
                );
            } else {
                // Evaluate inline @decision policy gate when confidence is reported by the worker.
                let decision_confidence = effective_payload
                    .get("confidence")
                    .and_then(Value::as_f64)
                    .unwrap_or(1.0);
                let gate_state = item.task.source_place.as_str();
                match ctx.gateway.evaluate_decision_gate(gate_state, decision_confidence) {
                    edl_gateway::DecisionGateOutcome::Allow => {
                        if let Err(e) = ctx.gateway.handle_egress_queued(egress_req, now_sec, 3) {
                            let _ = ctx.gateway.anomaly_resolver.detect_and_capture(
                                &ctx.kernel,
                                edl_gateway::FailureCategory::EgressViolationOrTimeout,
                                &egress_req.target_tool,
                                &e.to_string(),
                            );
                        }
                    }
                    edl_gateway::DecisionGateOutcome::Escalate { state_key, confidence, band } => {
                        effective_passed = false;
                        let reason = format!(
                            "DECISION_GATE_ESCALATED: '{}' confidence {:.3} in band [{:.3}, {:.3}]",
                            state_key, confidence, band.0, band.1
                        );
                        effective_payload["error"] = json!(reason);
                        let _ = ctx.gateway.anomaly_resolver.detect_and_capture(
                            &ctx.kernel,
                            edl_gateway::FailureCategory::NovelRuntimeAnomaly,
                            &item.actor_name,
                            &reason,
                        );
                        Self::record_audit_with(
                            &ctx.audit_journal,
                            &ctx.audit_signing_key,
                            now_sec as u64,
                            "DECISION_GATE_ESCALATED",
                            &item.actor_name,
                            &json!({ "state_key": state_key, "confidence": confidence, "task_id": item.claim.task_id }),
                        );
                    }
                    edl_gateway::DecisionGateOutcome::Reject { state_key, confidence } => {
                        effective_passed = false;
                        let reason = format!(
                            "DECISION_GATE_REJECTED: '{}' confidence {:.3}",
                            state_key, confidence
                        );
                        effective_payload["error"] = json!(reason);
                        Self::record_audit_with(
                            &ctx.audit_journal,
                            &ctx.audit_signing_key,
                            now_sec as u64,
                            "DECISION_GATE_REJECTED",
                            &item.actor_name,
                            &json!({ "state_key": state_key, "confidence": confidence, "task_id": item.claim.task_id }),
                        );
                    }
                }
            }
        }

        let strict_mandated = ctx
            .kernel
            .read()
            .map(|k| k.strict_steward_mode || item.claim.max_spend_usd > k.dual_control_above())
            .unwrap_or(false);
        let mut effective_proof = outcome.proof.clone();
        if effective_proof.is_none() {
            return ExecutedWorkItem::AbortedInfra {
                claim: item.claim,
                actor_name: item.actor_name,
                actor_decl: Box::new(item.actor_decl),
                ws_path: item.ws_path,
                reason: outcome.mitigation_notes,
            };
        }
        if strict_mandated && effective_passed {
            if let Some(ExecutionProof::Single(maker_single)) = effective_proof.clone() {
                let peer_actor_opt = ctx.ast.read().ok().and_then(|ast_g| {
                    ast_g
                        .all_actors()
                        .iter()
                        .find(|a| {
                            a.name != item.actor_name
                                && a.driver != item.actor_decl.driver
                                && !ProductionDriverBackend::is_pickup_driver(&a.driver)
                        })
                        .cloned()
                });
                let (checker_name, checker_driver) = match peer_actor_opt {
                    Some(p) => (p.name, p.driver),
                    None => (
                        "adversarial_peer_auditor".to_string(),
                        if item.actor_decl.driver == "codex" {
                            "claude".to_string()
                        } else {
                            "codex".to_string()
                        },
                    ),
                };
                let mut checker_claim = item.claim.clone();
                checker_claim.actor_name = checker_name.clone();
                let peer_outcome = ctx.worker_backend.execute_task(
                    &item.task,
                    &checker_claim,
                    &item.ws_path,
                    &checker_driver,
                );
                if !peer_outcome.passed {
                    effective_passed = false;
                    effective_payload["error"] = json!("ADVERSARIAL_CHECKER_REJECTED");
                } else if let Some(ExecutionProof::Single(checker_single)) = peer_outcome.proof {
                    effective_proof = Some(ExecutionProof::AdversarialDualControl {
                        maker_actor: item.actor_name.clone(),
                        maker_proof: maker_single,
                        checker_actor: checker_name,
                        checker_proof: checker_single,
                        opposing_kpi_pair: ("Velocity".to_string(), "Defect_Elimination".to_string()),
                    });
                }
            }
        }

        let mut notes = outcome.mitigation_notes;
        if effective_passed {
            let verify = ctx
                .kernel
                .read()
                .ok()
                .and_then(|k| {
                    k.net
                        .transitions
                        .iter()
                        .find(|t| t.id.0 == item.claim.transition_id)
                        .and_then(|t| t.task.as_ref().map(|d| d.verify.clone()))
                })
                .unwrap_or_default();
            if let Err(violation) =
                super::task_gates::enforce(&item.ws_path, &item.actor_decl.scope, &verify)
            {
                effective_passed = false;
                effective_payload["error"] = json!("TASK_GATE_VIOLATION");
                effective_payload["gate_violation"] = json!(violation);
                notes = format!("{notes} | TASK_GATE_VIOLATION: {violation}");
            }
        }

        ExecutedWorkItem::ReadyToCommit {
            claim: item.claim,
            actor_name: item.actor_name,
            actor_decl: Box::new(item.actor_decl),
            ws_path: item.ws_path,
            ok_place: item.task.ok_place,
            passed: effective_passed,
            latency_sec: outcome.latency_sec,
            payload: effective_payload,
            proof: effective_proof.map(Box::new),
            notes,
        }
    }

    fn release_active_workspace(&self, ws_path: &PathBuf) {
        if let Ok(mut active) = self.async_dispatch.active_ws_paths.lock() {
            active.remove(ws_path);
        }
    }

    fn commit_executed_item(
        &self,
        res: ExecutedWorkItem,
        now_sec: f64,
        report: &mut SupervisorTickReport,
    ) -> Result<(), String> {
        match res {
            ExecutedWorkItem::AbortedInfra {
                claim,
                actor_name,
                actor_decl,
                ws_path,
                reason,
            } => {
                let _ = self.kernel.write().map(|mut k| {
                    let _ = k.abort_claim(claim.task_id);
                });
                let _ = self.workspace_mgr.cleanup_workspace(&ws_path, &actor_decl);
                self.release_active_workspace(&ws_path);
                let _ = self.gateway.anomaly_resolver.detect_and_capture(
                    &self.kernel,
                    edl_gateway::FailureCategory::EgressViolationOrTimeout,
                    &actor_name,
                    &reason,
                );
                self.record_audit(
                    now_sec as u64,
                    "SUPERVISOR_TASK_ABORTED_INFRA",
                    &actor_name,
                    &json!({
                        "task_id": claim.task_id,
                        "transition_id": claim.transition_id,
                        "reason": reason,
                    }),
                );
                report.failed_tasks += 1;
            }
            ExecutedWorkItem::ReadyToCommit {
                claim,
                actor_name,
                actor_decl,
                ws_path,
                ok_place,
                passed,
                latency_sec,
                payload,
                proof,
                notes,
            } => {
                let usage_audit = json!({
                    "provider": payload.get("cli_provider").or_else(|| payload.get("llm_provider")).cloned().unwrap_or(serde_json::Value::Null),
                    "duration_ms": payload.get("duration_ms").cloned().unwrap_or(serde_json::Value::Null),
                    "prompt_tokens": payload.get("prompt_tokens").cloned().unwrap_or(serde_json::Value::Null),
                    "completion_tokens": payload.get("completion_tokens").cloned().unwrap_or(serde_json::Value::Null),
                    "total_tokens": payload.get("total_tokens").cloned().unwrap_or(serde_json::Value::Null),
                    "reported_cost_micros": payload.get("reported_cost_micros").cloned().unwrap_or(serde_json::Value::Null),
                });
                let submit_res = {
                    let mut k = self.kernel.write().map_err(|e| e.to_string())?;
                    k.submit_task(TaskSubmission {
                        task_id: claim.task_id,
                        transition_id: claim.transition_id,
                        actor_name: actor_name.clone(),
                        passed,
                        latency_sec,
                        payload,
                        signature_hex: None,
                        proof: proof.map(|p| *p),
                    })
                };
                if passed && submit_res.is_ok() {
                    if let Some(ref okp) = ok_place {
                        let committed = self
                            .kernel
                            .read()
                            .is_ok_and(|k| k.channel_places("design_committed").iter().any(|p| p == okp));
                        if committed {
                            let candidate_edl_opt = [
                                "skill_workflow.edl",
                                "amendment.edl",
                                "workflow.edl",
                                "edl/autosaas_micro_1k.edl",
                                "edl/autol_enterprise.edl",
                            ]
                            .iter()
                            .find_map(|fname| {
                                std::fs::read_to_string(ws_path.join(fname))
                                    .ok()
                                    .filter(|s| !s.trim().is_empty())
                            });
                            let mut hot_swapped_root = None;
                            if let Some(edl_text) = candidate_edl_opt {
                                let merged = if edl_text.contains("enterprise ") {
                                    edl_text
                                } else {
                                    let base = self
                                        .active_edl_source
                                        .read()
                                        .map(|s| s.clone())
                                        .unwrap_or_default();
                                    if let Some(pos) = base.rfind('}') {
                                        format!("{}\n{}\n}}", &base[..pos], edl_text)
                                    } else {
                                        edl_text
                                    }
                                };
                                if let Ok(bundle) = DesignerCompiler::compile_bundle(
                                    &merged,
                                    &CompileOptions::default(),
                                ) {
                                    hot_swapped_root = self
                                        .apply_hot_swap_bundle(&merged, &bundle, None)
                                        .ok();
                                }
                            }
                            let is_hot_swapped = hot_swapped_root.is_some();
                            let new_root = hot_swapped_root.or_else(|| {
                                self.kernel
                                    .read()
                                    .ok()
                                    .map(|k| k.compute_merkle_checkpoint().state_root_hash)
                            });
                            if let Ok(mut hist) = self.evolution_history.write() {
                                hist.push(WorkflowProposalRecord {
                                    id: format!("evo-task-{}", claim.task_id),
                                    proposer: actor_name.clone(),
                                    title: format!("{} -> {}", claim.transition_id, okp),
                                    rationale: notes.clone(),
                                    tier: WorkflowTier::Tier1LocalCraft,
                                    status: if is_hot_swapped {
                                        format!("{}_HOT_SWAPPED", okp)
                                    } else {
                                        okp.clone()
                                    },
                                    edl_fragment: String::new(),
                                    canary_report: None,
                                    timestamp_sec: now_sec as u64,
                                    new_state_root: new_root,
                                });
                            }
                        }
                    }
                }
                let _ = self.workspace_mgr.cleanup_workspace(&ws_path, &actor_decl);
                self.release_active_workspace(&ws_path);

                match submit_res {
                    Ok(()) => {
                        if passed {
                            report.executed_tasks += 1;
                        } else {
                            report.failed_tasks += 1;
                        }
                        self.record_audit(
                            now_sec as u64,
                            if passed {
                                "SUPERVISOR_TASK_COMMITTED"
                            } else {
                                "SUPERVISOR_TASK_FAILED"
                            },
                            &actor_name,
                            &json!({
                                "task_id": claim.task_id,
                                "transition_id": claim.transition_id,
                                "usage": usage_audit,
                                "notes": notes,
                            }),
                        );
                    }
                    Err(err) => {
                        report.failed_tasks += 1;
                        let _ = self.gateway.anomaly_resolver.detect_and_capture(
                            &self.kernel,
                            edl_gateway::FailureCategory::KernelTransitionRejection,
                            &actor_name,
                            &err,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn drain_async_completions(
        &self,
        now_sec: f64,
        report: &mut SupervisorTickReport,
    ) -> Result<(), String> {
        let mut ready = Vec::new();
        if let Ok(mut rx) = self.async_dispatch.done_rx.lock() {
            while let Ok(item) = rx.try_recv() {
                ready.push(item);
            }
        }
        for res in ready {
            self.commit_executed_item(res, now_sec, report)?;
        }
        Ok(())
    }

    fn prepare_tick_and_list_pending(
        &self,
    ) -> Result<(Vec<PendingTask>, f64, String, SupervisorTickReport), String> {
        if let Ok(mut k) = self.kernel.write() {
            k.refill_ai_capacity();
        }
        let declared = self.declared_calls();
        if !declared.contains("design_sync") {
            self.run_design_sync();
        }
        if !declared.contains("evolution_trials") {
            self.run_evolution_trials();
        }
        if !declared.contains("pr_hygiene") {
            self.run_pr_hygiene();
        }
        if !declared.contains("autonomous_merges") {
            self.run_autonomous_merges();
        }
        if let Ok(mut k) = self.kernel.write() {
            k.fire_schedules();
        }
        self.run_primitive_tasks();
        if !declared.contains("selection_pass") {
            self.run_selection();
        }
        if !declared.contains("mutation_proposals") {
            self.run_mutation();
        }
        if !declared.contains("erase_cycle") {
            self.run_erase_cycle();
        }
        let mut report = SupervisorTickReport::default();

        let (mut pending, now_sec, tiers) = {
            let mut k = self.kernel.write().map_err(|e| e.to_string())?;
            report.reaped_claims = k.reap_expired_claims().len();
            (k.list_pending_tasks(), k.clock_sec, k.net.priority.clone())
        };
        pending.sort_by_key(|t| Self::task_priority(&tiers, t));

        let ent_name = self
            .ast
            .read()
            .map(|a| a.name.clone())
            .unwrap_or_else(|_| "AutoSaasCorp".to_string());
        Ok((pending, now_sec, ent_name, report))
    }

    fn claim_wave_from_pending(
        &self,
        pending: Vec<PendingTask>,
        ent_name: &str,
        max_tasks: usize,
        batch_cap: usize,
        handled: &mut usize,
        report: &mut SupervisorTickReport,
    ) -> Result<(Vec<ClaimedWorkItem>, Vec<PendingTask>), String> {
        let mut claimed_batch: Vec<ClaimedWorkItem> = Vec::new();
        let mut deferred: Vec<PendingTask> = Vec::new();
        let mut wave_ws_paths: HashSet<PathBuf> = HashSet::new();

        for task in pending {
            if *handled >= max_tasks {
                break;
            }
            if task.requires_signature {
                report.skipped_human_tasks += 1;
                continue;
            }

            let Some(ref actor_name) = task.actor_name else {
                let tid = edl_ir::TransitionId(task.transition_id);
                let mut k = self.kernel.write().map_err(|e| e.to_string())?;
                if let Ok(receipt) = k.try_lock_and_dispatch(tid) {
                    if k.commit_transition_completion(&receipt, true, 0.05).is_ok() {
                        report.executed_tasks += 1;
                        *handled += 1;
                    }
                }
                continue;
            };

            if self.async_dispatch.draining.load(Ordering::Acquire) || claimed_batch.len() >= batch_cap {
                deferred.push(task);
                continue;
            }
            if self
                .paused_actors
                .read()
                .is_ok_and(|s| s.contains(actor_name.as_str()))
            {
                deferred.push(task);
                continue;
            }

            let actor_decl_opt = {
                let ast_guard = self.ast.read().map_err(|e| e.to_string())?;
                ast_guard
                    .all_actors()
                    .iter()
                    .find(|a| &a.name == actor_name)
                    .cloned()
            };
            let Some(actor_decl) = actor_decl_opt else {
                continue;
            };
            if ProductionDriverBackend::is_pickup_driver(&actor_decl.driver)
                || actor_decl.driver == "primitive"
            {
                report.skipped_human_tasks += 1;
                continue;
            }
            if !self.worker_backend.has_available_capacity(&actor_decl.driver) {
                deferred.push(task);
                continue;
            }

            let claim_res = {
                let mut k = self.kernel.write().map_err(|e| e.to_string())?;
                k.claim_transition_task(actor_name, task.transition_id)
            };
            let claim = match claim_res {
                Ok(c) => c,
                Err(_) => {
                    deferred.push(task);
                    continue;
                }
            };

            let ws_path = match self.provision_task_workspace_with_git(
                ent_name,
                &actor_decl,
                claim.task_id as u32,
            ) {
                Ok(p) => p,
                Err(e) => {
                    let _ = self.kernel.write().map(|mut k| {
                        let _ = k.abort_claim(claim.task_id);
                    });
                    let _ = self.gateway.anomaly_resolver.detect_and_capture(
                        &self.kernel,
                        edl_gateway::FailureCategory::KernelTransitionRejection,
                        actor_name,
                        &format!("Workspace provision error: {}", e),
                    );
                    report.failed_tasks += 1;
                    *handled += 1;
                    continue;
                }
            };

            let ws_in_use = !wave_ws_paths.insert(ws_path.clone())
                || self
                    .async_dispatch
                    .active_ws_paths
                    .lock()
                    .is_ok_and(|g| g.contains(&ws_path));
            if ws_in_use {
                let _ = self.kernel.write().map(|mut k| {
                    let _ = k.abort_claim(claim.task_id);
                });
                deferred.push(task);
                continue;
            }

            if let Ok(mut active) = self.async_dispatch.active_ws_paths.lock() {
                active.insert(ws_path.clone());
            }

            let actor_name_owned = actor_name.clone();
            claimed_batch.push(ClaimedWorkItem {
                task,
                claim,
                actor_name: actor_name_owned,
                actor_decl,
                ws_path,
            });
            *handled += 1;
        }

        Ok((claimed_batch, deferred))
    }

    fn finish_tick_housekeeping(
        &self,
        now_sec: f64,
        report: &mut SupervisorTickReport,
    ) -> Result<(), String> {
        let (healed, swapped) = self.process_captured_anomalies()?;
        report.anomalies_healed = healed;
        report.topologies_hot_swapped = swapped;

        if !self.declared_calls().contains("sense_pass") {
            report.directives_sensed = self.run_sense_pass().len();
        }

        self.run_sentinel_consciousness_pass();

        report.outbox_report = self
            .gateway
            .outbox
            .drain_ready(self.outbox_transport.as_ref(), now_sec)?;

        let burn_dt_sec = if ProductionDriverBackend::env_non_empty(&["EDSC_REALTIME_BURN"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        {
            let mut last = self.last_burn_instant.write().map_err(|e| e.to_string())?;
            let now_inst = std::time::Instant::now();
            let dt = now_inst.duration_since(*last).as_secs_f64().clamp(0.1, 300.0);
            *last = now_inst;
            dt
        } else {
            60.0
        };
        {
            let mut k = self.kernel.write().map_err(|e| e.to_string())?;
            for cid in 0..k.net.controllers.len() {
                let _ = k.run_live_controller_tick(cid as u32);
            }
            let _ = k.apply_operational_burn(burn_dt_sec);
        }

        Ok(())
    }

    /// Non-blocking supervisory step used by the live cloud daemon: commits any previously
    /// finished async agent leases, dispatches new claims onto the shared Tokio worker pool
    /// up to `EDSC_MAX_PARALLEL_AGENTS`, and returns immediately without stalling on slow agents.
    pub fn tick_async_step(&self, max_tasks: usize) -> Result<SupervisorTickReport, String> {
        if !self.is_cluster_leader() {
            return Ok(SupervisorTickReport::default());
        }
        let (pending, now_sec, ent_name, mut report) = self.prepare_tick_and_list_pending()?;
        self.drain_async_completions(now_sec, &mut report)?;

        let max_parallel = Self::max_parallel_agents();
        let available_slots = max_parallel.saturating_sub(self.in_flight_count());
        let mut handled = 0usize;
        let (claimed_batch, _) = self.claim_wave_from_pending(
            pending,
            &ent_name,
            max_tasks,
            available_slots,
            &mut handled,
            &mut report,
        )?;

        let ctx = self.execution_context();
        let rt = crate::http_client::shared_runtime();
        for item in claimed_batch {
            let ctx_cloned = ctx.clone();
            let done_tx = self.async_dispatch.done_tx.clone();
            let in_flight = Arc::clone(&self.async_dispatch.in_flight_count);
            let active_ws = Arc::clone(&self.async_dispatch.active_ws_paths);
            let done_notify = Arc::clone(&self.async_dispatch.done_notify);
            let ws_fallback = item.ws_path.clone();
            in_flight.fetch_add(1, Ordering::AcqRel);
            rt.spawn_blocking(move || {
                let res = Self::execute_claimed_item(&ctx_cloned, item, now_sec);
                let send_ok = done_tx.send(res).is_ok();
                if !send_ok {
                    if let Ok(mut g) = active_ws.lock() {
                        g.remove(&ws_fallback);
                    }
                }
                in_flight.fetch_sub(1, Ordering::AcqRel);
                done_notify.notify_waiters();
            });
        }

        self.finish_tick_housekeeping(now_sec, &mut report)?;
        Ok(report)
    }

    /// Marks the supervisor as draining (halting new claims) and waits up to `max_wait` for
    /// in-flight async agent tasks to complete and commit cleanly before checkpointing.
    pub fn drain_in_flight(&self, max_wait: Duration) -> Result<SupervisorTickReport, String> {
        self.mark_draining();
        let deadline = std::time::Instant::now() + max_wait;
        let mut report = SupervisorTickReport::default();

        crate::http_client::block_on(async {
            while self.in_flight_count() > 0 {
                let now = std::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let notified = self.async_dispatch.done_notify.notified();
                let remaining = deadline.saturating_duration_since(now);
                let _ = tokio::time::timeout(remaining.min(Duration::from_millis(200)), notified)
                    .await;
            }
        });

        let now_sec = self.kernel.read().map(|k| k.clock_sec).unwrap_or(0.0);
        self.drain_async_completions(now_sec, &mut report)?;
        Ok(report)
    }

    /// Executes one full unattended supervisory cycle synchronously (claims and waits for all waves):
    /// 1) Reap expired worker leases
    /// 2) Execute incident/triage/routine tasks via worker backend + sandbox + proofs
    /// 3) Heal captured unknown anomalies via formal synthesis + canary + optional hot-swap
    /// 4) Drain transactional outbox over SSRF-pinned transport
    /// 5) Run closed-loop controllers + operational burn
    pub fn tick_once(&self, max_tasks: usize) -> Result<SupervisorTickReport, String> {
        if !self.is_cluster_leader() {
            return Ok(SupervisorTickReport::default());
        }
        let (pending, now_sec, ent_name, mut report) = self.prepare_tick_and_list_pending()?;
        let mut handled = 0usize;
        let mut remaining_pending = pending;
        let max_parallel = Self::max_parallel_agents();
        let ctx = self.execution_context();

        while !remaining_pending.is_empty() && handled < max_tasks {
            let (claimed_batch, deferred) = self.claim_wave_from_pending(
                remaining_pending,
                &ent_name,
                max_tasks,
                max_parallel,
                &mut handled,
                &mut report,
            )?;

            if claimed_batch.is_empty() {
                break;
            }

            let executed_results: Vec<ExecutedWorkItem> = if claimed_batch.len() <= 1 {
                claimed_batch
                    .into_iter()
                    .map(|item| Self::execute_claimed_item(&ctx, item, now_sec))
                    .collect()
            } else {
                std::thread::scope(|scope| {
                    let handles: Vec<_> = claimed_batch
                        .into_iter()
                        .map(|item| scope.spawn(|| Self::execute_claimed_item(&ctx, item, now_sec)))
                        .collect();
                    handles
                        .into_iter()
                        .filter_map(|h| h.join().ok())
                        .collect()
                })
            };

            for res in executed_results {
                self.commit_executed_item(res, now_sec, &mut report)?;
            }
            remaining_pending = deferred;
        }

        self.finish_tick_housekeeping(now_sec, &mut report)?;
        Ok(report)
    }

    fn any_place_active(k: &LiveCloudKernel, places: &[&str]) -> bool {
        places.iter().any(|p| Self::place_count(k, p) > 0)
    }

    fn place_count(k: &LiveCloudKernel, place_name: &str) -> u64 {
        k.net
            .find_place_by_name(place_name)
            .map(|pid| match k.net.places[pid.0 as usize].kind {
                edl_ir::PlaceKind::EntityQueue { count, .. } => count,
                edl_ir::PlaceKind::LinearLedger { balance, .. } => balance.max(0) as u64,
            })
            .unwrap_or(0)
    }

    /// Probes an HTTP health endpoint with a short timeout, returning `None` if no URL is configured.
    pub fn probe_health_url(url_opt: Option<&str>) -> Option<bool> {
        let url = url_opt?.trim();
        if url.is_empty() {
            return None;
        }
        Some(crate::http_client::get_text(url, None).is_some())
    }

    fn probe_get_json(url: &str, auth_header: Option<&str>) -> Option<String> {
        super::design_sync::http_get(url, auth_header)
    }

    /// Parses Gitea `/api/v1/repos/<owner>/<repo>/actions/tasks` JSON and returns
    /// `Some((run_id, workflow_name, detail))` if the newest completed run failed.
    pub fn parse_latest_gitea_actions_failure(
        body: &str,
        repo_slug: &str,
    ) -> Option<(u64, String, String)> {
        let val: Value = serde_json::from_str(body).ok()?;
        let runs = val.get("workflow_runs")?.as_array()?;
        let latest_completed = runs.iter().find(|r| {
            let status = r
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let conclusion = r
                .get("conclusion")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            status == "completed" || !conclusion.is_empty()
        })?;
        let conclusion = latest_completed
            .get("conclusion")
            .or_else(|| latest_completed.get("status"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(
            conclusion.as_str(),
            "failure" | "error" | "timed_out" | "cancelled"
        ) {
            return None;
        }
        let id = latest_completed.get("id").and_then(|v| v.as_u64())?;
        let run_num = latest_completed
            .get("run_number")
            .and_then(|v| v.as_u64())
            .unwrap_or(id);
        let wf = latest_completed
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("workflow")
            .to_string();
        let sha = latest_completed
            .get("head_sha")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let short_sha = &sha[..sha.len().min(8)];
        let detail = format!(
            "Gitea Actions '{}' run#{} failed ({}) on {}@{}",
            wf, run_num, conclusion, repo_slug, short_sha
        );
        Some((id, wf, detail))
    }

    /// Parses Coolify `/api/v1/deployments/applications/<uuid>` JSON and returns
    /// `Some((deployment_uuid, detail))` if the newest finished deployment failed.
    pub fn parse_latest_coolify_failure(body: &str) -> Option<(String, String)> {
        let val: Value = serde_json::from_str(body).ok()?;
        let arr = val
            .as_array()
            .or_else(|| val.get("deployments").and_then(|v| v.as_array()))?;
        let newest_terminal = arr.iter().find(|d| {
            let st = d
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            !matches!(st.as_str(), "" | "in_progress" | "queued" | "pending")
        })?;
        let status = newest_terminal
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if status != "failed" {
            return None;
        }
        let uuid = newest_terminal
            .get("deployment_uuid")
            .or_else(|| newest_terminal.get("uuid"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let commit = newest_terminal
            .get("commit")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let short_sha = &commit[..commit.len().min(8)];
        let detail = format!(
            "Coolify deployment {} failed at commit {}",
            uuid, short_sha
        );
        Some((uuid, detail))
    }

    /// Returns true for infrastructure, credential, or external CI/deploy failures that
    /// cannot be solved truthfully by injecting a synthetic local EDL fragment alone.
    pub fn is_external_infra_or_driver_blocker(source: &str, error_detail: &str) -> bool {
        let s = source.to_ascii_lowercase();
        let d = error_detail.to_ascii_lowercase();
        s.starts_with("gitea_actions:")
            || s == "coolify_deploy"
            || d.contains("fail-closed: live ai required")
            || d.contains("api_key")
            || d.contains("oauth")
    }

    fn collect_external_ci_and_deploy_failures(&self) -> Vec<(String, String, &'static str)> {
        let mut found = Vec::new();
        if let (Some(gitea_base), Some(gitea_tok)) = (
            ProductionDriverBackend::env_non_empty(&["GITEA_MCP_URL"]),
            ProductionDriverBackend::env_non_empty(&["GITEA_ACCESS_TOKEN"]),
        ) {
            let base = gitea_base.trim_end_matches('/');
            let auth = format!("Authorization: token {}", gitea_tok);
            let mut repos = Vec::new();
            if let Some(core_url) =
                ProductionDriverBackend::env_non_empty(&["EDSC_GITEA_CORE_REPO_URL"])
            {
                if let Some((_, slug)) = super::design_sync::DesignSyncConfig::split_repo_url(&core_url)
                {
                    repos.push((slug, "code_escalated"));
                }
            }
            if let Some(design_url) =
                ProductionDriverBackend::env_non_empty(&["EDSC_GITEA_DESIGN_REPO_URL"])
            {
                if let Some((_, slug)) =
                    super::design_sync::DesignSyncConfig::split_repo_url(&design_url)
                {
                    repos.push((slug, "design_escalated"));
                }
            }
            for (repo, esc_place) in repos {
                let url = format!("{}/api/v1/repos/{}/actions/tasks?limit=3", base, repo);
                if let Some(body) = Self::probe_get_json(&url, Some(&auth)) {
                    if let Some((run_id, _wf, detail)) =
                        Self::parse_latest_gitea_actions_failure(&body, &repo)
                    {
                        let key = format!("gitea_actions:{}:{}", repo, run_id);
                        found.push((key, detail, esc_place));
                    }
                }
            }
        }
        if let (Some(deploy_url), Some(api_tok), Some(app_uuid)) = (
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_DEPLOY_URL"]),
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_API_TOKEN"]),
            ProductionDriverBackend::env_non_empty(&["EDSC_COOLIFY_APP_UUID"]),
        ) {
            let api_base = deploy_url
                .trim_end_matches("/deploy")
                .trim_end_matches('/');
            let url = format!("{}/deployments/applications/{}", api_base, app_uuid);
            let auth = format!("Authorization: Bearer {}", api_tok);
            if let Some(body) = Self::probe_get_json(&url, Some(&auth)) {
                if let Some((dep_uuid, detail)) = Self::parse_latest_coolify_failure(&body) {
                    let key = format!("coolify_deploy:{}", dep_uuid);
                    found.push((key, detail, "code_escalated"));
                }
            }
        }
        found
    }

    /// Timestamps of evolution records whose change was actually applied.
    pub fn applied_evolution_timestamps(history: &[WorkflowProposalRecord]) -> Vec<u64> {
        history
            .iter()
            .filter(|r| r.status.contains("COMMITTED") || r.status.starts_with("HOT_SWAPPED"))
            .map(|r| r.timestamp_sec)
            .collect()
    }

    /// Computes the self-sustainability benchmark (five closures, 0..=100) from the kernel's
    /// vitals ledger and live state. See [`edl_runtime::sustainability`].
    pub fn compute_enterprise_benchmark(
        k: &LiveCloudKernel,
        inputs: &edl_runtime::SustainabilityInputs,
    ) -> EnterpriseBenchmarkReport {
        let a = edl_runtime::assess_sustainability(k, inputs);
        let grade = match a.total_score {
            95..=100 => "A+",
            85..=94 => "A",
            75..=84 => "B",
            60..=74 => "C",
            45..=59 => "D",
            _ => "F",
        }
        .to_string();
        EnterpriseBenchmarkReport {
            enterprise_name: k.net.name.clone(),
            total_score: a.total_score,
            max_score: a.max_score,
            grade,
            factors: a
                .factors
                .into_iter()
                .map(|f| BenchmarkFactor {
                    id: f.id,
                    closure: f.closure,
                    name: f.name,
                    score: f.score,
                    max_score: f.max_score,
                    evidence: f.evidence,
                    gap: f.gap,
                })
                .collect(),
            self_sustaining: a.self_sustaining,
            blockers: a.blockers,
            closures: a.closures,
            window_days: a.window_days,
            observed_days: a.observed_days,
            resources: a.resources,
        }
    }

    /// Cross-department Sentinel & Consciousness observer: monitors staging health, degraded actor
    /// pass rates, pending founder approvals, and solvency runway, persists `OBSERVATIONS.md` +
    /// `consciousness.jsonl` for shared worker context, and files `#CloudIncident` / `#DepartmentReport`
    /// when systemic issues appear.
    pub fn run_sentinel_consciousness_pass(&self) -> usize {
        let enabled = ProductionDriverBackend::env_non_empty(&[
            "EDSC_SENTINEL_CONSCIOUSNESS",
            "EDSC_AUTONOMOUS_COMPANY",
        ])
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        if !enabled {
            return 0;
        }
        let cadence_sec = ProductionDriverBackend::env_non_empty(&["EDSC_SENTINEL_CADENCE_SEC"])
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(30)
            .max(10);

        if let Ok(last_guard) = self.last_sentinel_instant.read() {
            if let Some(prev) = *last_guard {
                if prev.elapsed().as_secs() < cadence_sec {
                    return 0;
                }
            }
        }

        // Production health is gated by CI's health-gated deploy; the sentinel watches staging.
        let staging_url = ProductionDriverBackend::env_non_empty(&["EDSC_STAGING_HEALTH_URL"]);
        let staging_healthy = Self::probe_health_url(staging_url.as_deref());

        let mut actions = 0usize;
        let Ok(k) = self.kernel.write() else {
            return 0;
        };
        let self_sustained = k.channel_active("self_sustained");

        let now_sec = k.clock_sec as u64;
        let runway_days = k.calculate_solvency_runway_days();
        let pending_all = k.list_pending_tasks();
        let founder_pending: Vec<String> = pending_all
            .iter()
            .filter(|t| t.requires_signature)
            .map(|t| format!("task#{} ({})", t.task_id, t.source_place))
            .collect();
        let degraded_actors: Vec<String> = k
            .posteriors
            .iter()
            .filter_map(|(name, post)| {
                let total = post.beta_alpha + post.beta_beta;
                let mean = if total > 0.0 {
                    post.beta_alpha / total
                } else {
                    1.0
                };
                if post.welford_n >= 2 && mean < 0.85 {
                    Some(format!("{}={:.0}%", name, mean * 100.0))
                } else {
                    None
                }
            })
            .collect();

        // Seeding rules (incidents, amendments, code modifications, requisitions, reports,
        // accountability) are declared `@sense` rules, evaluated by `run_sense_pass`.

        let outbox_pending = self
            .gateway
            .outbox
            .list_entries()
            .iter()
            .filter(|e| e.status == edl_gateway::OutboxStatus::Pending)
            .count();
        let anomaly_incidents = self.gateway.anomaly_resolver.incident_count();
        let applied_evolution_timestamps = self
            .evolution_history
            .read()
            .map(|h| Self::applied_evolution_timestamps(&h))
            .unwrap_or_default();
        let audit_journal_intact = self
            .audit_journal
            .read()
            .ok()
            .map(|j| j.verify_integrity().is_ok());
        let benchmark = Self::compute_enterprise_benchmark(
            &k,
            &edl_runtime::SustainabilityInputs {
                window_days: 0,
                applied_evolution_timestamps,
                audit_journal_intact,
                outbox_pending,
                unresolved_anomalies: anomaly_incidents,
                trial_outcomes: self
                    .evolution_trials
                    .read()
                    .map(|b| b.outcomes())
                    .unwrap_or_default(),
            },
        );
        drop(k);

        let external_failures = self.collect_external_ci_and_deploy_failures();
        let mut external_failure_notes = Vec::new();
        for (key, detail, esc_place) in &external_failures {
            external_failure_notes.push(detail.clone());
            let already_seen = self
                .seen_external_failures
                .read()
                .map(|s| s.contains(key))
                .unwrap_or(false);
            if !already_seen && self_sustained {
                if let Ok(mut seen) = self.seen_external_failures.write() {
                    seen.insert(key.clone());
                }
                let src = if key.starts_with("gitea_actions:") {
                    key.rsplit_once(':').map(|(prefix, _)| prefix).unwrap_or("gitea_actions")
                } else {
                    "coolify_deploy"
                };
                let _ = self.gateway.anomaly_resolver.detect_and_capture(
                    &self.kernel,
                    edl_gateway::FailureCategory::EgressViolationOrTimeout,
                    src,
                    detail,
                );
                if let Ok(mut kw) = self.kernel.write() {
                    let target = [*esc_place, "report_filed"].iter().flat_map(|c| kw.channel_places(c)).next();
                    if let Some(target) = target {
                        if !Self::any_place_active(&kw, &[target.as_str()]) && kw.inject_tokens(&target, 1).is_ok() {
                            actions += 1;
                        }
                    }
                }
            }
        }

        let weakest = benchmark
            .factors
            .iter()
            .min_by_key(|f| f.score)
            .map(|f| format!("{}={}/10", f.id, f.score))
            .unwrap_or_else(|| "none".to_string());
        let obs_summary = format!(
            "ts={} | benchmark={}/100 ({}) | weakest={} | runway={:.1}d | staging={:?} | degraded=[{}] | ci_deploy_failures=[{}] | founder_pending=[{}] | outbox_pending={}",
            now_sec,
            benchmark.total_score,
            benchmark.grade,
            weakest,
            runway_days,
            staging_healthy,
            degraded_actors.join(", "),
            external_failure_notes.join("; "),
            founder_pending.join(", "),
            outbox_pending
        );
        let _ = std::fs::create_dir_all(&self.workspace_mgr.base_root);
        let _ = std::fs::write(
            self.workspace_mgr.base_root.join("OBSERVATIONS.md"),
            format!("# Organizational Consciousness Snapshot\n{}\n", obs_summary),
        );
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.workspace_mgr.base_root.join("consciousness.jsonl"))
        {
            use std::io::Write;
            let _ = writeln!(
                f,
                "{}",
                json!({
                    "ts": now_sec,
                    "benchmark_score": benchmark.total_score,
                    "benchmark_grade": benchmark.grade,
                    "weakest_factor": weakest,
                    "runway_days": runway_days,
                    "staging_healthy": staging_healthy,
                    "degraded_actors": degraded_actors,
                    "ci_deploy_failures": external_failure_notes,
                    "founder_pending": founder_pending,
                    "outbox_pending": outbox_pending,
                    "actions_injected": actions,
                })
            );
        }

        if !founder_pending.is_empty() {
            let founder_alert_already_queued = self
                .gateway
                .outbox
                .list_entries()
                .iter()
                .any(|e| {
                    e.status == edl_gateway::OutboxStatus::Pending
                        && e.target_tool == "email"
                        && e.body.get("action").and_then(|v| v.as_str())
                            == Some("send_founder_escalation")
                });
            if !founder_alert_already_queued {
                if let (Some(alert_url), Some(to), Some(unsub)) = (
                    ProductionDriverBackend::env_non_empty(&[
                        "EDSC_FOUNDER_ALERT_URL",
                        "EDSC_EMAIL_API_URL",
                    ]),
                    ProductionDriverBackend::env_non_empty(&["EDSC_EMAIL_DEFAULT_TO"]),
                    ProductionDriverBackend::env_non_empty(&["EDSC_UNSUBSCRIBE_URL"]),
                ) {
                    let body = format!(
                        "[AutoL Founder Action Required] {} pending signature(s): {}\nBenchmark: {}/100 ({})\nApprove via POST /api/v1/tasks/submit with Ed25519 signature or `edsc sign`.",
                        founder_pending.len(),
                        founder_pending.join(", "),
                        benchmark.total_score,
                        benchmark.grade,
                    );
                    let req = EgressDispatchRequest {
                        transition_id: 0,
                        target_tool: "email".to_string(),
                        action: "send_founder_escalation".to_string(),
                        payload: json!({
                            "endpoint": alert_url,
                            "to": to,
                            "unsubscribe_url": unsub,
                            "body": body,
                            "action": "send_founder_escalation",
                            "subject": format!("[AutoL Founder Action Required] {} pending signature(s)", founder_pending.len()),
                            "pending_tasks": founder_pending,
                            "benchmark_score": benchmark.total_score,
                            "instruction": "Approve via POST /api/v1/tasks/submit with Ed25519 signature or `edsc sign`.",
                        }),
                        max_spend_usd: None,
                        actor_name: Some("sentinel_consciousness".to_string()),
                    };
                    let _ = self.gateway.handle_egress_queued(&req, now_sec as f64, 3);
                }
            }
        }

        if let Ok(mut last_guard) = self.last_sentinel_instant.write() {
            *last_guard = Some(std::time::Instant::now());
        }
        self.record_audit(
            now_sec,
            "SENTINEL_CONSCIOUSNESS_OBSERVED",
            "sentinel_consciousness",
            &json!({
                "summary": obs_summary,
                "actions_injected": actions,
            }),
        );
        actions
    }


    /// Provisions a task workspace, upgrading code/design roles to an isolated Git worktree
    /// backed by the configured Gitea repository (`EDSC_GITEA_CORE_REPO_URL` / `EDSC_GITEA_DESIGN_REPO_URL`).
    fn provision_task_workspace_with_git(
        &self,
        enterprise: &str,
        actor: &edl_ast::ActorDecl,
        task_id: u32,
    ) -> Result<PathBuf, edl_runtime::RuntimeError> {
        let raw_fallback = self
            .workspace_mgr
            .provision_workspace(enterprise, actor, task_id)?;
        let multi_instance = actor.headcount > 1;
        let fallback_ws = if multi_instance {
            let scoped = raw_fallback.join(format!("task_{}", task_id));
            let _ = std::fs::create_dir_all(&scoped);
            scoped
        } else {
            raw_fallback
        };

        let (repo_slug, repo_url_opt) = match actor.name.as_str() {
            // autol-core is both the product this company sells and the runtime it runs on.
            "autol_core_maintainer" | "worktree_mutation_verifier" | "builder_engineer" => (
                "autol-core",
                ProductionDriverBackend::env_non_empty(&["EDSC_GITEA_CORE_REPO_URL"]),
            ),
            "enterprise_design_architect" | "formal_proof_auditor" => (
                "enterprise-design",
                ProductionDriverBackend::env_non_empty(&["EDSC_GITEA_DESIGN_REPO_URL"]),
            ),
            _ => return Ok(fallback_ws),
        };

        let Some(repo_url) = repo_url_opt else {
            return Ok(fallback_ws);
        };

        let repo_root = self
            .workspace_mgr
            .base_root
            .parent()
            .unwrap_or(&self.workspace_mgr.base_root)
            .join("repos")
            .join(repo_slug);

        if let Some(parent) = repo_root.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        // Serialize shared repo clone/fetch + index recovery across concurrent worker tasks so
        // overlapping `git fetch` / `git clone` calls never corrupt `.git/index`.
        static GIT_REPO_SYNC_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> =
            std::sync::OnceLock::new();
        let _repo_guard = GIT_REPO_SYNC_LOCK
            .get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let git_index_path = repo_root.join(".git").join("index");
        if git_index_path.exists()
            && std::fs::metadata(&git_index_path).is_ok_and(|m| m.len() == 0)
        {
            let _ = std::fs::remove_file(&git_index_path);
            let _ = std::process::Command::new("git")
                .args(["read-tree", "HEAD"])
                .current_dir(&repo_root)
                .status();
        }

        let run_git_sync = || {
            if repo_root.join(".git").exists() {
                std::process::Command::new("git")
                    .args(["fetch", "origin", "main"])
                    .current_dir(&repo_root)
                    .status()
                    .is_ok_and(|s| s.success())
            } else {
                std::process::Command::new("git")
                    .arg("clone")
                    .arg(&repo_url)
                    .arg(&repo_root)
                    .status()
                    .is_ok_and(|s| s.success())
            }
        };
        let sync_ok = if run_git_sync() {
            true
        } else {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            run_git_sync()
        };
        if !sync_ok {
            return Ok(fallback_ws);
        }

        let branch = format!("autol/task-{}-{}", task_id, actor.name);
        match self
            .workspace_mgr
            .provision_git_worktree(&repo_root, &branch, "origin/main")
        {
            Ok(wt_path) => Ok(wt_path),
            Err(_) => Ok(fallback_ws),
        }
    }

    /// Synthesizes, formally verifies (`edl-proof` + canary simulation), optionally hot-swaps,
    /// and resolves any `Captured` incidents inside `gateway.anomaly_resolver`.
    fn apply_hot_swap_bundle(
        &self,
        merged_edl: &str,
        bundle: &edl_linker::VerifiedEnterpriseBundle,
        record: Option<WorkflowProposalRecord>,
    ) -> Result<String, String> {
        let root = {
            let mut k = self.kernel.write().map_err(|e| e.to_string())?;
            k.apply_verified_bundle(bundle, None)
                .map_err(|e| e.to_string())?
        };
        if let Ok(mut src) = self.active_edl_source.write() {
            *src = merged_edl.to_string();
        }
        if let Some(ref active_path) = self.active_edl_path {
            let _ = edl_storage::write_atomic(active_path, merged_edl.as_bytes());
        }
        if let Ok((merged_ast, _)) = DesignerCompiler::parse_and_link(merged_edl) {
            if let Ok(mut ast_g) = self.ast.write() {
                *ast_g = merged_ast;
            }
        }
        if let Ok(mut reg) = self.capability_registry.write() {
            *reg = ActorCapabilityRegistry::from_bundle_specs(&bundle.capabilities);
        }
        if let Some(mut rec) = record {
            rec.new_state_root = Some(root.clone());
            if let Ok(mut hist) = self.evolution_history.write() {
                hist.push(rec);
            }
        }
        Ok(root)
    }

    pub fn process_captured_anomalies(&self) -> Result<(usize, usize), String> {
        let captured: Vec<_> = self
            .gateway
            .anomaly_resolver
            .list_incidents()
            .into_iter()
            .filter(|i| i.status == ResolutionStatus::Captured)
            .collect();

        let mut healed = 0usize;
        let mut swapped = 0usize;

        for inc in captured {
            if inc.category == edl_gateway::FailureCategory::KernelTransitionRejection
                && inc
                    .error_detail
                    .to_ascii_lowercase()
                    .contains("invalid or expired task claim id")
            {
                let ts = self.kernel.read().map(|k| k.clock_sec as u64).unwrap_or(0);
                self.record_audit(
                    ts,
                    "AUTONOMOUS_SELF_HEAL_SKIPPED_STALE_CLAIM",
                    "sentinel_consciousness",
                    &json!({
                        "fingerprint": inc.fingerprint,
                        "source": inc.source,
                        "reason": inc.error_detail,
                    }),
                );
                let _ = self.gateway.anomaly_resolver.resolve_dynamically(
                    &self.kernel,
                    &inc.fingerprint,
                    "stale_claim_lease_expired",
                    false,
                    None,
                );
                continue;
            }
            if Self::is_external_infra_or_driver_blocker(&inc.source, &inc.error_detail) {
                let ts = self.kernel.read().map(|k| k.clock_sec as u64).unwrap_or(0);
                let esc_channel = if inc.source.contains("design") { "design_escalated" } else { "code_escalated" };
                if inc.source.starts_with("gitea_actions:") || inc.source == "coolify_deploy" {
                    if let Ok(mut k) = self.kernel.write() {
                        if let Some(place) = k.channel_places(esc_channel).into_iter().next() {
                            if !Self::any_place_active(&k, &[place.as_str()]) {
                                let _ = k.inject_tokens(&place, 1);
                            }
                        }
                    }
                }
                self.record_audit(
                    ts,
                    "AUTONOMOUS_SELF_HEAL_ESCALATED",
                    "sentinel_consciousness",
                    &json!({
                        "fingerprint": inc.fingerprint,
                        "source": inc.source,
                        "reason": inc.error_detail,
                    }),
                );
                let _ = self.gateway.anomaly_resolver.resolve_dynamically(
                    &self.kernel,
                    &inc.fingerprint,
                    "escalated_external_infra_or_driver_blocker",
                    false,
                    None,
                );
                continue;
            }

            let current_edl = self
                .active_edl_source
                .read()
                .map_err(|e| e.to_string())?
                .clone();
            let diag = AnomalyDiagnosticInput {
                fingerprint: inc.fingerprint.clone(),
                category: format!("{:?}", inc.category),
                source: inc.source.clone(),
                error_detail: inc.error_detail.clone(),
                entity: Some("UnknownFailureTriage".to_string()),
            };

            let gen = DiagnosticEdlGenerator;
            let compile_opts = CompileOptions {
                strict_full_perfection: true,
                ..CompileOptions::default()
            };
            let synth_res = DesignerCompiler::synthesize_healing_bundle(
                &current_edl,
                &diag,
                &gen,
                &compile_opts,
            );

            match synth_res {
                Ok((proposal, merged_edl, canary, bundle)) => {
                    let has_structural_change = proposal.edl_fragment.lines().any(|l| {
                        let t = l.trim();
                        !t.is_empty() && !t.starts_with("//")
                    });
                    if self.auto_hot_swap_healing && has_structural_change {
                        let ts = self.kernel.read().map(|k| k.clock_sec as u64).unwrap_or(0);
                        let rec = WorkflowProposalRecord {
                            id: format!("evo-heal-{}", &inc.fingerprint[..inc.fingerprint.len().min(10)]),
                            proposer: proposal.proposer.clone(),
                            title: proposal.title.clone(),
                            rationale: proposal.rationale.clone(),
                            tier: WorkflowTier::Tier1LocalCraft,
                            status: "HOT_SWAPPED_AUTO_HEAL".to_string(),
                            edl_fragment: proposal.edl_fragment.clone(),
                            canary_report: Some(canary),
                            timestamp_sec: ts,
                            new_state_root: None,
                        };
                        if self.apply_hot_swap_bundle(&merged_edl, &bundle, Some(rec)).is_ok() {
                            swapped += 1;
                        }
                    }

                    if self
                        .gateway
                        .anomaly_resolver
                        .resolve_dynamically(
                            &self.kernel,
                            &inc.fingerprint,
                            &proposal.title,
                            true,
                            None,
                        )
                        .is_ok()
                    {
                        healed += 1;
                        // Automatically route systemic issues to the appropriate self-evolution department
                        let followup_channel = match inc.category {
                            edl_gateway::FailureCategory::KernelTransitionRejection
                            | edl_gateway::FailureCategory::EgressViolationOrTimeout => Some("code_escalated"),
                            edl_gateway::FailureCategory::UnhandledPayloadSchema => Some("design_escalated"),
                            _ => None,
                        };
                        if let Some(channel) = followup_channel {
                            if let Ok(mut k) = self.kernel.write() {
                                if let Some(place) = k.channel_places(channel).into_iter().next() {
                                    let _ = k.inject_tokens(&place, 1);
                                }
                            }
                        }
                        self.record_audit(
                            self.kernel.read().map(|k| k.clock_sec as u64).unwrap_or(0),
                            "AUTONOMOUS_SELF_HEAL_VERIFIED",
                            "sre_commander",
                            &json!({
                                "fingerprint": inc.fingerprint,
                                "source": inc.source,
                                "playbook": proposal.title,
                            }),
                        );
                    }
                }
                Err(e) => {
                    self.record_audit(
                        self.kernel.read().map(|k| k.clock_sec as u64).unwrap_or(0),
                        "AUTONOMOUS_SELF_HEAL_ESCALATED",
                        "workflow_evolution",
                        &json!({ "fingerprint": inc.fingerprint, "reason": e.to_string() }),
                    );
                    let _ = self.gateway.anomaly_resolver.resolve_dynamically(
                        &self.kernel,
                        &inc.fingerprint,
                        "escalated_unverified_anomaly",
                        false,
                        None,
                    );
                }
            }
        }

        Ok((healed, swapped))
    }

    /// Runtime signals for declared sensing rules (`signal(name)` in `@sense`).
    pub fn runtime_signals(&self) -> std::collections::BTreeSet<String> {
        let mut signals = std::collections::BTreeSet::new();
        let truthy = |keys: &[&str]| {
            ProductionDriverBackend::env_non_empty(keys).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        };
        if truthy(&["EDSC_SENTINEL_CONSCIOUSNESS", "EDSC_AUTONOMOUS_COMPANY"]) {
            signals.insert("autonomous_company".to_string());
        }
        let staging_url = ProductionDriverBackend::env_non_empty(&["EDSC_STAGING_HEALTH_URL"]);
        if Self::probe_health_url(staging_url.as_deref()) == Some(false) {
            signals.insert("staging_unhealthy".to_string());
        }
        let Ok(k) = self.kernel.read() else { return signals };
        let degraded = k.posteriors.values().any(|post| {
            let total = post.beta_alpha + post.beta_beta;
            post.welford_n >= 2 && total > 0.0 && post.beta_alpha / total < 0.85
        });
        if degraded {
            signals.insert("degraded_actors".to_string());
        }
        let congestion = k.net.policy_num("congestion_threshold").unwrap_or(120.0) as u64;
        if k.net.places.iter().any(|p| matches!(p.kind, edl_ir::PlaceKind::EntityQueue { count, .. } if count >= congestion)) {
            signals.insert("congested".to_string());
        }
        if k.calculate_solvency_runway_days() < k.net.policy_num("low_runway_days").unwrap_or(15.0) {
            signals.insert("low_runway".to_string());
        }
        // Healthy when every capital ledger (no role, operating, reserve, escrow) is above its floor.
        let healthy = k
            .net
            .places
            .iter()
            .filter(|p| !edl_runtime::is_capacity_ledger(&p.name) && edl_ast::LedgerRole::is_capital(k.net.ledger_roles.get(&p.name).copied()))
            .filter_map(|p| match p.kind {
                edl_ir::PlaceKind::LinearLedger { balance, floor, .. } => Some(balance > floor),
                _ => None,
            })
            .fold(None, |acc: Option<bool>, ok| Some(acc.unwrap_or(true) && ok));
        if healthy == Some(true) {
            signals.insert("treasury_healthy".to_string());
        }
        // Signatures waiting longer than `@policy { signature_sla_sec }`.
        let waiting = k.list_pending_tasks().iter().any(|t| t.requires_signature);
        let sla = Self::tunable(&k.net, "signature_sla_sec", 86_400.0).max(60.0) as u64;
        drop(k);
        if let Ok(mut since) = self.founder_pending_since.write() {
            if !waiting {
                *since = None;
            } else if since.get_or_insert_with(std::time::Instant::now).elapsed().as_secs() >= sla {
                signals.insert("signatures_overdue".to_string());
            }
        }
        signals
    }

    /// Evaluates the design's declared sensing rules against the marking and runtime signals
    /// (the kernel's sensing primitive). Returns the states seeded.
    pub fn run_sense_pass(&self) -> Vec<String> {
        let signals = self.runtime_signals();
        let seeded = self.kernel.write().map(|mut k| k.evaluate_senses(&signals)).unwrap_or_default();
        if !seeded.is_empty() {
            let now = self.kernel.read().map(|k| k.clock_sec as u64).unwrap_or(0);
            self.record_audit(now, "SENSE_SEEDED", "supervisor", &json!({ "seeded": seeded, "signals": signals }));
        }
        seeded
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
