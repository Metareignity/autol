//! Design sync: the enterprise-design repository is the single source of truth for the live
//! topology, and the organism reconciles to it (GitOps).
//!
//! Every poll compares the newest commit touching the design EDL on the design repo's `main`
//! with the last commit applied. A new commit is compiled and verified, then hot-swapped through
//! the same path as any other change, so the evolution-trial loop judges it. Commits that fail
//! to compile are remembered with the ruleset that refused them and not retried under it; the
//! supervisor escalates them to the design department instead. After a compiler upgrade they are
//! judged again by the new rules.
//!
//! Boot recovery: when the saved active design no longer verifies under the running compiler
//! (an upgrade tightened the rules), the daemon boots the design repo's newest commit instead,
//! but only if it verifies and has exactly the saved design's places and transitions, so the
//! journal replays onto it unchanged. Otherwise the daemon refuses to start and the deployment's
//! health gate rolls back.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Where the design lives and how often to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesignSyncConfig {
    /// Gitea base URL, e.g. `http://gitea:3000`.
    pub api_base: String,
    /// `owner/repo`, e.g. `org/enterprise-design`.
    pub repo: String,
    /// Path of the EDL inside the repo.
    pub edl_path: String,
    pub branch: String,
    pub interval_sec: u64,
}

impl DesignSyncConfig {
    /// Enabled only with `EDSC_DESIGN_SYNC=1`. The repo comes from `EDSC_GITEA_DESIGN_REPO_URL`
    /// (clone URL); `EDSC_DESIGN_EDL_PATH` (default `edl/autosaas_micro_1k.edl`) and
    /// `EDSC_DESIGN_SYNC_INTERVAL_SEC` (default 300) are optional.
    pub fn from_env() -> Option<Self> {
        let on = std::env::var("EDSC_DESIGN_SYNC")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        if !on {
            return None;
        }
        let url = std::env::var("EDSC_GITEA_DESIGN_REPO_URL").ok()?;
        let (api_base, repo) = Self::split_repo_url(&url)?;
        let edl_path = std::env::var("EDSC_DESIGN_EDL_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "edl/autosaas_micro_1k.edl".to_string());
        let interval_sec = std::env::var("EDSC_DESIGN_SYNC_INTERVAL_SEC")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|s: &u64| *s >= 30)
            .unwrap_or(300);
        Some(Self { api_base, repo, edl_path, branch: "main".to_string(), interval_sec })
    }

    /// `http://host:3000/owner/repo(.git)` -> (`http://host:3000`, `owner/repo`).
    pub fn split_repo_url(url: &str) -> Option<(String, String)> {
        let url = url.trim().trim_end_matches('/').trim_end_matches(".git");
        let (scheme, rest) = url.split_once("://")?;
        let (host, path) = rest.split_once('/')?;
        let repo = path.trim_matches('/');
        (repo.split('/').count() == 2).then(|| (format!("{}://{}", scheme, host), repo.to_string()))
    }

    pub fn latest_commit_url(&self) -> String {
        format!(
            "{}/api/v1/repos/{}/commits?sha={}&path={}&limit=1",
            self.api_base, self.repo, self.branch, self.edl_path
        )
    }

    pub fn raw_file_url(&self, sha: &str) -> String {
        format!("{}/api/v1/repos/{}/raw/{}?ref={}", self.api_base, self.repo, self.edl_path, sha)
    }
}

/// Persisted reconcile state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesignSyncState {
    /// Last design commit applied (or found identical to the live topology).
    pub last_applied_sha: Option<String>,
    /// Commits rejected before rejections carried a ruleset (judged again by any ruleset).
    #[serde(default)]
    pub rejected_shas: Vec<String>,
    /// Commits that failed to compile, with the ruleset that refused them.
    #[serde(default)]
    pub rejected: Vec<RejectedDesign>,
}

/// A design commit refused by the compiler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedDesign {
    pub sha: String,
    pub ruleset: u32,
}

impl DesignSyncState {
    /// True when `sha` was refused under `ruleset` (a final rejection for that ruleset).
    pub fn rejected_under(&self, sha: &str, ruleset: u32) -> bool {
        self.rejected.iter().any(|r| r.sha == sha && r.ruleset == ruleset)
    }

    /// Records that `sha` failed to compile under `ruleset`.
    pub fn reject(&mut self, sha: &str, ruleset: u32) {
        self.rejected_shas.retain(|s| s != sha);
        self.rejected.retain(|r| r.sha != sha);
        self.rejected.push(RejectedDesign { sha: sha.to_string(), ruleset });
    }

    pub fn load(path: &Option<PathBuf>) -> Self {
        path.as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Option<PathBuf>) {
        if let (Some(p), Ok(json)) = (path, serde_json::to_string_pretty(self)) {
            let _ = edl_storage::write_atomic(p, json.as_bytes());
        }
    }
}

/// What to do with the newest design commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesignSyncDecision {
    /// Already applied, or rejected under the current ruleset: nothing to do.
    Skip,
    /// Same content as the live topology: record it as applied without a hot-swap.
    RecordOnly,
    /// New design: compile, verify and hot-swap.
    Apply,
}

/// Pure decision step (no I/O), so the reconcile policy is unit-testable. A commit rejected under
/// an older ruleset (or before rejections were stamped) is judged again.
pub fn decide(state: &DesignSyncState, sha: &str, design_edl: &str, live_edl: &str, ruleset: u32) -> DesignSyncDecision {
    if state.last_applied_sha.as_deref() == Some(sha) || state.rejected_under(sha, ruleset) {
        DesignSyncDecision::Skip
    } else if design_edl.trim() == live_edl.trim() {
        DesignSyncDecision::RecordOnly
    } else {
        DesignSyncDecision::Apply
    }
}

/// The newest commit SHA from a Gitea `/commits` listing.
pub fn parse_latest_sha(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.as_array()?
        .first()?
        .get("sha")?
        .as_str()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

/// Boot recovery with I/O: fetches the design repo's newest commit, applies [`boot_recovery`],
/// then installs it as the boot design (the refused one is kept beside it as
/// `<file>.pre-ruleset-<N>.edl`) and records the commit as applied in
/// `<data-dir>/design_sync.json`. Returns the commit booted.
pub fn recover_boot_design(
    cfg: &DesignSyncConfig,
    file: &std::path::Path,
    saved: &str,
    data_dir: &std::path::Path,
) -> Result<String, crate::CliError> {
    recover_boot_design_inner(cfg, file, saved, data_dir).map_err(crate::CliError::DesignSync)
}

fn recover_boot_design_inner(
    cfg: &DesignSyncConfig,
    file: &std::path::Path,
    saved: &str,
    data_dir: &std::path::Path,
) -> Result<String, String> {
    let token = std::env::var("GITEA_ACCESS_TOKEN").ok().filter(|t| !t.trim().is_empty());
    let auth = token.map(|t| format!("Authorization: token {t}"));
    let listing = http_get(&cfg.latest_commit_url(), auth.as_deref()).ok_or("design repo unreachable")?;
    let sha = parse_latest_sha(&listing).ok_or("design repo has no commit for the design file")?;
    let candidate = http_get(&cfg.raw_file_url(&sha), auth.as_deref()).ok_or("design file unreadable at the newest commit")?;
    boot_recovery(saved, &candidate)?;
    let ruleset = edl_checker::RULESET_VERSION;
    let keep = file.with_extension(format!("pre-ruleset-{ruleset}.edl"));
    std::fs::write(&keep, saved).map_err(|e| format!("cannot keep the refused design at {}: {e}", keep.display()))?;
    edl_storage::write_atomic(file, candidate.as_bytes())
        .map_err(|e| format!("cannot install the design: {e}"))?;
    let state_path = Some(data_dir.join("design_sync.json"));
    let mut state = DesignSyncState::load(&state_path);
    state.last_applied_sha = Some(sha.clone());
    state.rejected_shas.retain(|s| s != &sha);
    state.rejected.retain(|r| r.sha != sha);
    state.save(&state_path);
    Ok(sha)
}

/// GET `url` (with an optional `Authorization` header line); `None` on any failure.
pub fn http_get(url: &str, auth_header: Option<&str>) -> Option<String> {
    crate::http_client::get_text(url, auth_header)
}

/// Boot recovery decision (pure). `saved` is the active design the daemon would boot, already
/// refused by the running compiler; `candidate` is the design repo's newest commit. The candidate
/// is accepted only if it verifies and links, and its places and transitions are exactly the
/// saved design's (same names, same order), so the journal and checkpoint replay onto it. It may
/// differ only in declarations (policy, roles, ends, routes, outputs, skills).
pub fn boot_recovery(saved: &str, candidate: &str) -> Result<(), crate::CliError> {
    boot_recovery_inner(saved, candidate).map_err(crate::CliError::DesignSync)
}

fn boot_recovery_inner(saved: &str, candidate: &str) -> Result<(), String> {
    let cand_ast = edl_parser::parse_edl(candidate).map_err(|e| format!("design repo commit does not parse: {e}"))?;
    edl_checker::check_ast(&cand_ast).map_err(|errs| {
        format!(
            "design repo commit does not verify: {}",
            errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")
        )
    })?;
    let cand = edl_linker::CyberneticPetriNet::link(&cand_ast).map_err(|e| format!("design repo commit does not link: {e}"))?;
    let saved_ast = edl_parser::parse_edl(saved).map_err(|e| format!("saved design does not parse: {e}"))?;
    let old = edl_linker::CyberneticPetriNet::link(&saved_ast).map_err(|e| format!("saved design does not link: {e}"))?;
    let places = |n: &edl_linker::CyberneticPetriNet| n.places.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
    let transitions = |n: &edl_linker::CyberneticPetriNet| n.transitions.iter().map(|t| t.name.clone()).collect::<Vec<_>>();
    if places(&old) != places(&cand) {
        return Err("design repo commit changes the places (states or ledgers); the journal would not replay".to_string());
    }
    if transitions(&old) != transitions(&cand) {
        return Err("design repo commit changes the transitions; the journal would not replay".to_string());
    }
    Ok(())
}
