#![forbid(unsafe_code)]

use super::AutonomousRuntimeSupervisor;
use crate::supervisor::driver_backend::ProductionDriverBackend;
use serde_json::{json, Value};
use std::path::PathBuf;

impl AutonomousRuntimeSupervisor {
    /// Enforced duplicate control over the organism's own open PRs (every 10 minutes): for each
    /// repo in `EDSC_GITEA_{CORE,DESIGN}_REPO_URL`, closes duplicates of the same goal and keeps
    /// the newest. Only PRs authored by the token's own account are considered. Returns closures.
    pub fn run_pr_hygiene(&self) -> usize {
        use crate::supervisor::pr_hygiene::{duplicates_to_close, retired_to_close, OpenPr};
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
                .and_then(|u| crate::supervisor::design_sync::DesignSyncConfig::split_repo_url(&u))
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
    /// merges it only when [`crate::supervisor::autonomy::decide`] returns `AutoMerge` (clean Tier 1).
    /// Requires `EDSC_AUTONOMY=1` and a separate merge identity (`EDSC_GITEA_MERGE_TOKEN`), so an
    /// agent's token can never merge its own change. Every automatic merge is journaled.
    pub fn run_autonomous_merges(&self) -> usize {
        use crate::supervisor::autonomy::{classify_change, decide, frozen_by_env, MergeContext, MergeDecision, GOVERNING_EDLS};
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
            .map(|b| b.trials.iter().filter(|t| t.status == crate::supervisor::evolution_trials::TrialStatus::Pending).count() as u32)
            .unwrap_or(u32::MAX);
        let now = self.kernel.read().map(|k| k.clock_sec.max(0.0) as u64).unwrap_or(0);
        let day = now / edl_runtime::vitals::SECONDS_PER_DAY;
        let mut merged = 0;
        for key in ["EDSC_GITEA_CORE_REPO_URL", "EDSC_GITEA_DESIGN_REPO_URL"] {
            let Some((base, repo)) = ProductionDriverBackend::env_non_empty(&[key])
                .and_then(|u| crate::supervisor::design_sync::DesignSyncConfig::split_repo_url(&u))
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
        let cfg = crate::supervisor::mutation::MutationConfig {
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
        crate::supervisor::mutation::publish_genome(genome_dir.as_deref(), &tenant, &book.genome);
        let genome = crate::supervisor::mutation::pooled_genome(genome_dir.as_deref(), &tenant, &book.genome);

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
            let branch = crate::supervisor::mutation::branch_name(&m, today);
            let pr_opened = match (&self.design_sync, &token) {
                (Some(ds), Some(tok)) => Self::open_design_pr(ds, tok, &branch, &m),
                _ => false,
            };
            book.last_proposal_day.insert(niche.clone(), today);
            book.proposals.push(crate::supervisor::mutation::ProposalRecord {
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
    fn open_design_pr(ds: &crate::supervisor::design_sync::DesignSyncConfig, token: &str, branch: &str, m: &edl_designer::Mutation) -> bool {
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
            "content": crate::supervisor::mutation::base64(m.edl.as_bytes()),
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

}
