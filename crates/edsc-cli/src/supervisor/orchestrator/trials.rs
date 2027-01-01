#![forbid(unsafe_code)]

use super::{AutonomousRuntimeSupervisor, DEPLOY_PROBE_INTERVAL_SEC};
use crate::supervisor::driver_backend::ProductionDriverBackend;
use edl_designer::{CompileOptions, DesignerCompiler, WorkflowProposalRecord, WorkflowTier};
use serde_json::{json, Value};
use std::sync::{Arc, RwLock};
use std::time::Duration;

impl AutonomousRuntimeSupervisor {
    pub(super) fn gitea_call(method: &str, url: &str, token: &str, body: Option<&str>) -> Option<u16> {
        Self::api_call(method, url, &format!("Authorization: token {}", token), body)
    }

    /// One GitOps reconcile pass: if the design repo's main has a new commit for the design EDL,
    /// compile and hot-swap it (the evolution trial then judges it). Returns the applied SHA.
    pub fn run_design_sync(&self) -> Option<String> {
        use crate::supervisor::design_sync::{decide, parse_latest_sha, DesignSyncDecision};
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
        trials: Arc<RwLock<crate::supervisor::evolution_trials::TrialBook>>,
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
                crate::supervisor::evolution_trials::TrialAction::Revert { trial_id, previous_edl, reason } => {
                    if self.revert_topology(&trial_id, &previous_edl, &reason) {
                        reverted += 1;
                    }
                }
                crate::supervisor::evolution_trials::TrialAction::RevertDeployment {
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

}
