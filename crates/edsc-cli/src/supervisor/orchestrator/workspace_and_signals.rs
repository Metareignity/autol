#![forbid(unsafe_code)]

use super::AutonomousRuntimeSupervisor;
use crate::supervisor::driver_backend::ProductionDriverBackend;
use edl_designer::{
    AnomalyDiagnosticInput, CompileOptions, DesignerCompiler, DiagnosticEdlGenerator,
    WorkflowProposalRecord, WorkflowTier,
};
use edl_gateway::{ActorCapabilityRegistry, ResolutionStatus};
use serde_json::json;
use std::path::PathBuf;

impl AutonomousRuntimeSupervisor {
    /// Provisions a task workspace, upgrading code/design roles to an isolated Git worktree
    /// backed by the configured Gitea repository (`EDSC_GITEA_CORE_REPO_URL` / `EDSC_GITEA_DESIGN_REPO_URL`).
    pub(super) fn provision_task_workspace_with_git(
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
    pub(super) fn apply_hot_swap_bundle(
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

    pub fn process_captured_anomalies(&self) -> Result<(usize, usize), crate::CliError> {
        self.process_captured_anomalies_inner().map_err(crate::CliError::Supervisor)
    }

    fn process_captured_anomalies_inner(&self) -> Result<(usize, usize), String> {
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

}
