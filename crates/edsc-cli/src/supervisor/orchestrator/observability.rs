#![forbid(unsafe_code)]

use super::{AutonomousRuntimeSupervisor, BenchmarkFactor, EnterpriseBenchmarkReport};
use crate::supervisor::driver_backend::ProductionDriverBackend;
use edl_designer::WorkflowProposalRecord;
use edl_gateway::EgressDispatchRequest;
use edl_runtime::LiveCloudKernel;
use serde_json::{json, Value};

impl AutonomousRuntimeSupervisor {
    pub(super) fn any_place_active(k: &LiveCloudKernel, places: &[&str]) -> bool {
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

    pub(super) fn probe_get_json(url: &str, auth_header: Option<&str>) -> Option<String> {
        crate::supervisor::design_sync::http_get(url, auth_header)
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
                if let Some((_, slug)) = crate::supervisor::design_sync::DesignSyncConfig::split_repo_url(&core_url)
                {
                    repos.push((slug, "code_escalated"));
                }
            }
            if let Some(design_url) =
                ProductionDriverBackend::env_non_empty(&["EDSC_GITEA_DESIGN_REPO_URL"])
            {
                if let Some((_, slug)) =
                    crate::supervisor::design_sync::DesignSyncConfig::split_repo_url(&design_url)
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


}
