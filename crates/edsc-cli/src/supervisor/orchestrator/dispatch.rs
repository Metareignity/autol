#![forbid(unsafe_code)]

use super::{
    AutonomousRuntimeSupervisor, ClaimedWorkItem, ExecutedWorkItem, ExecutionContext,
    SupervisorTickReport,
};
use crate::supervisor::driver_backend::ProductionDriverBackend;
use edl_designer::{CompileOptions, DesignerCompiler, WorkflowProposalRecord, WorkflowTier};
use edl_assurance::ExecutionProof;
use edl_gateway::EgressDispatchRequest;
use edl_runtime::{PendingTask, TaskSubmission};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

impl AutonomousRuntimeSupervisor {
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
                egress_requests.extend(crate::supervisor::egress::declared_egress(&k.net, &item.task, &item.claim));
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
                crate::supervisor::task_gates::enforce(&item.ws_path, &item.actor_decl.scope, &verify)
            {
                effective_passed = false;
                effective_payload["error"] = json!("TASK_GATE_VIOLATION");
                effective_payload["gate_violation"] = json!(violation.to_string());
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
                            &err.to_string(),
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
    pub fn tick_async_step(&self, max_tasks: usize) -> Result<SupervisorTickReport, crate::CliError> {
        self.tick_async_step_inner(max_tasks).map_err(crate::CliError::Supervisor)
    }

    fn tick_async_step_inner(&self, max_tasks: usize) -> Result<SupervisorTickReport, String> {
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
    pub fn drain_in_flight(&self, max_wait: Duration) -> Result<SupervisorTickReport, crate::CliError> {
        self.drain_in_flight_inner(max_wait).map_err(crate::CliError::Supervisor)
    }

    fn drain_in_flight_inner(&self, max_wait: Duration) -> Result<SupervisorTickReport, String> {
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
    pub fn tick_once(&self, max_tasks: usize) -> Result<SupervisorTickReport, crate::CliError> {
        self.tick_once_inner(max_tasks).map_err(crate::CliError::Supervisor)
    }

    fn tick_once_inner(&self, max_tasks: usize) -> Result<SupervisorTickReport, String> {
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

}
