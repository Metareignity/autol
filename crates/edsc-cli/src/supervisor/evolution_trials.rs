//! Keep-or-revert loop for self-made changes.
//!
//! Every change to the active EDL topology (agent amendment, self-healing hot-swap, deploy)
//! opens an evolution trial. After the evaluation window the trial compares vitals before and
//! after the change ([`edl_runtime::judge_trial`]): improvements are kept, regressions and
//! changes with no measurable gain are reverted to the previous topology. Trials are persisted
//! as append-only JSONL so restarts do not lose pending judgements.
//!
//! Code changes are trialled the same way: a new commit observed as the latest finished
//! deployment opens a code trial, and a failed trial asks the supervisor to redeploy the
//! previous commit and escalate a `git revert`.

use edl_runtime::vitals::{VitalsLedger, SECONDS_PER_DAY};
use edl_runtime::{judge_trial, TrialMetrics, TrialOutcome, TrialPolicy, TrialVerdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{BufRead, Write};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrialStatus {
    /// Waiting for the evaluation window to pass.
    Pending,
    /// Kept: measurably improved outcomes.
    KeptProven,
    /// Kept without proof: too little activity to judge within the maximum window.
    KeptUnproven,
    /// Rolled back to the previous topology.
    Reverted,
    /// Replaced by a newer change before it could be judged.
    Superseded,
    /// Code revert decided but needs a human (no deploy API configured, or the call failed).
    RevertEscalated,
}

/// What a trial is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TrialKind {
    /// A change to the live EDL topology.
    #[default]
    Topology,
    /// A newly deployed code commit.
    CodeDeploy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvolutionTrial {
    pub id: String,
    #[serde(default)]
    pub kind: TrialKind,
    pub started_at_sec: u64,
    /// Topology source to restore if the change is reverted.
    pub previous_edl: String,
    pub new_edl_sha256: String,
    pub status: TrialStatus,
    pub detail: String,
    pub concluded_at_sec: Option<u64>,
    #[serde(default)]
    pub before: Option<TrialMetrics>,
    #[serde(default)]
    pub after: Option<TrialMetrics>,
    /// Code trials: the commit deployed before the change.
    #[serde(default)]
    pub previous_commit: Option<String>,
    /// Code trials: the commit under trial.
    #[serde(default)]
    pub new_commit: Option<String>,
}

/// Timing and thresholds for trials.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrialConfig {
    /// Full days compared on each side of the change.
    pub eval_days: u64,
    /// Days after which an inconclusive trial is kept as unproven.
    pub max_days: u64,
    pub policy: TrialPolicy,
}

impl Default for TrialConfig {
    fn default() -> Self {
        Self { eval_days: 3, max_days: 14, policy: TrialPolicy::default() }
    }
}

/// What the supervisor must do after an evaluation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrialAction {
    Revert { trial_id: String, previous_edl: String, reason: String },
    /// Redeploy `previous_commit` in place of `bad_commit` and escalate a `git revert`.
    RevertDeployment { trial_id: String, previous_commit: String, bad_commit: String, reason: String },
}

pub fn edl_sha256(src: &str) -> String {
    format!("{:x}", Sha256::digest(src.as_bytes()))
}

#[derive(Debug, Default)]
pub struct TrialBook {
    pub trials: Vec<EvolutionTrial>,
    pub config: TrialConfig,
    last_seen_edl: Option<String>,
    log_path: Option<PathBuf>,
    /// Last deployed commit observed; persisted because a self-deploy restarts the daemon.
    last_seen_commit: Option<String>,
}

impl TrialBook {
    /// Loads trials from `log_path` (last record per id wins).
    pub fn load(log_path: Option<PathBuf>, config: TrialConfig) -> Self {
        let mut trials: Vec<EvolutionTrial> = Vec::new();
        if let Some(file) = log_path.as_ref().and_then(|p| std::fs::File::open(p).ok()) {
            for line in std::io::BufReader::new(file).lines().map_while(Result::ok) {
                if let Ok(t) = serde_json::from_str::<EvolutionTrial>(&line) {
                    match trials.iter_mut().find(|x| x.id == t.id) {
                        Some(existing) => *existing = t,
                        None => trials.push(t),
                    }
                }
            }
        }
        let last_seen_commit = log_path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p.with_extension("commit")).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self { trials, config, last_seen_edl: None, log_path, last_seen_commit }
    }

    fn remember_commit(&mut self, commit: &str) {
        self.last_seen_commit = Some(commit.to_string());
        if let Some(ref path) = self.log_path {
            let _ = std::fs::write(path.with_extension("commit"), commit);
        }
    }

    fn supersede_pending(&mut self, kind: TrialKind, now_sec: u64) {
        let pending: Vec<usize> = (0..self.trials.len())
            .filter(|i| self.trials[*i].status == TrialStatus::Pending && self.trials[*i].kind == kind)
            .collect();
        for i in pending {
            self.conclude(i, TrialStatus::Superseded, "replaced by a newer change".to_string(), now_sec);
        }
    }

    /// Notices a newly deployed commit and opens a code trial for it. The first observation only
    /// records a baseline. Returns the id of a newly opened trial.
    pub fn observe_deployment(&mut self, commit: &str, now_sec: u64) -> Option<String> {
        let commit = commit.trim();
        if commit.is_empty() {
            return None;
        }
        // A commit we already reverted may stay visible until the redeploy finishes. Ignore it
        // without updating the baseline, so the restored commit is not trialled as a "change".
        let already_reverted = self.trials.iter().any(|t| {
            t.kind == TrialKind::CodeDeploy
                && matches!(t.status, TrialStatus::Reverted)
                && t.new_commit.as_deref() == Some(commit)
        });
        if already_reverted {
            return None;
        }
        let previous = self.last_seen_commit.clone();
        self.remember_commit(commit);
        let previous = previous?;
        if previous == commit {
            return None;
        }
        self.supersede_pending(TrialKind::CodeDeploy, now_sec);
        let trial = EvolutionTrial {
            id: format!("code-trial-{}-{}", now_sec, self.trials.len() + 1),
            kind: TrialKind::CodeDeploy,
            started_at_sec: now_sec,
            previous_edl: String::new(),
            new_edl_sha256: String::new(),
            status: TrialStatus::Pending,
            detail: "awaiting evaluation window".to_string(),
            concluded_at_sec: None,
            before: None,
            after: None,
            previous_commit: Some(previous),
            new_commit: Some(commit.to_string()),
        };
        let id = trial.id.clone();
        self.persist(&trial);
        self.trials.push(trial);
        Some(id)
    }

    /// The last deployed commit observed.
    pub fn last_seen_commit(&self) -> Option<&str> {
        self.last_seen_commit.as_deref()
    }

    /// Records the outcome of a code revert: `Reverted` if the previous commit was redeployed,
    /// `RevertEscalated` if a human has to do it.
    pub fn mark_code_reverted(&mut self, trial_id: &str, redeployed: bool, detail: &str, now_sec: u64) {
        if let Some(i) = self.trials.iter().position(|t| t.id == trial_id) {
            let status = if redeployed { TrialStatus::Reverted } else { TrialStatus::RevertEscalated };
            self.conclude(i, status, detail.to_string(), now_sec);
            if redeployed {
                if let Some(prev) = self.trials[i].previous_commit.clone() {
                    // The redeploy of the previous commit must not open a trial of its own.
                    self.remember_commit(&prev);
                }
            }
        }
    }

    fn persist(&self, trial: &EvolutionTrial) {
        let Some(ref path) = self.log_path else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let (Ok(line), Ok(mut f)) = (
            serde_json::to_string(trial),
            std::fs::OpenOptions::new().create(true).append(true).open(path),
        ) {
            let _ = writeln!(f, "{}", line);
        }
    }

    fn conclude(&mut self, idx: usize, status: TrialStatus, detail: String, now_sec: u64) {
        let t = &mut self.trials[idx];
        t.status = status;
        t.detail = detail;
        t.concluded_at_sec = Some(now_sec);
        let snapshot = t.clone();
        self.persist(&snapshot);
    }

    /// Notices a change of the active topology and opens a trial for it. The first observation
    /// only records a baseline. Returns the id of a newly opened trial.
    pub fn observe(&mut self, current_edl: &str, now_sec: u64) -> Option<String> {
        let previous = self.last_seen_edl.replace(current_edl.to_string())?;
        if previous == current_edl {
            return None;
        }
        // An unjudged older change is superseded: only the newest change can be reverted cleanly.
        self.supersede_pending(TrialKind::Topology, now_sec);
        let trial = EvolutionTrial {
            id: format!("trial-{}-{}", now_sec, self.trials.len() + 1),
            kind: TrialKind::Topology,
            started_at_sec: now_sec,
            previous_edl: previous,
            new_edl_sha256: edl_sha256(current_edl),
            status: TrialStatus::Pending,
            detail: "awaiting evaluation window".to_string(),
            concluded_at_sec: None,
            before: None,
            after: None,
            previous_commit: None,
            new_commit: None,
        };
        let id = trial.id.clone();
        self.persist(&trial);
        self.trials.push(trial);
        Some(id)
    }

    /// Judges pending trials whose evaluation window has passed. Keeps are applied directly;
    /// reverts are returned for the supervisor to execute (then [`Self::mark_reverted`]).
    pub fn evaluate(&mut self, vitals: &VitalsLedger, now_sec: u64, current_edl: &str) -> Vec<TrialAction> {
        let today = now_sec / SECONDS_PER_DAY;
        let current_hash = edl_sha256(current_edl);
        let cfg = self.config;
        let mut actions = Vec::new();
        for i in 0..self.trials.len() {
            if self.trials[i].status != TrialStatus::Pending {
                continue;
            }
            let apply_day = self.trials[i].started_at_sec / SECONDS_PER_DAY;
            // The change day itself is mixed; compare whole days on either side of it.
            if today < apply_day + cfg.eval_days + 1 {
                continue;
            }
            let before = TrialMetrics::over_days(vitals, apply_day.saturating_sub(cfg.eval_days), apply_day.saturating_sub(1));
            let after = TrialMetrics::over_days(vitals, apply_day + 1, apply_day + cfg.eval_days);
            self.trials[i].before = Some(before);
            self.trials[i].after = Some(after);
            match judge_trial(&before, &after, &cfg.policy) {
                TrialVerdict::Improved(why) => {
                    self.conclude(i, TrialStatus::KeptProven, format!("improved: {why}"), now_sec)
                }
                TrialVerdict::Regressed(why) | TrialVerdict::Neutral(why)
                    if self.trials[i].kind == TrialKind::CodeDeploy =>
                {
                    let t = &self.trials[i];
                    match (t.previous_commit.clone(), t.new_commit.clone()) {
                        (Some(previous_commit), Some(bad_commit))
                            if self.last_seen_commit.as_deref() == Some(bad_commit.as_str()) =>
                        {
                            actions.push(TrialAction::RevertDeployment {
                                trial_id: t.id.clone(),
                                previous_commit,
                                bad_commit,
                                reason: why,
                            });
                        }
                        _ => self.conclude(
                            i,
                            TrialStatus::Superseded,
                            format!("a newer commit is live ({why})"),
                            now_sec,
                        ),
                    }
                }
                TrialVerdict::Regressed(why) | TrialVerdict::Neutral(why) => {
                    if self.trials[i].new_edl_sha256 == current_hash {
                        actions.push(TrialAction::Revert {
                            trial_id: self.trials[i].id.clone(),
                            previous_edl: self.trials[i].previous_edl.clone(),
                            reason: why,
                        });
                    } else {
                        self.conclude(i, TrialStatus::Superseded, format!("topology changed before revert ({why})"), now_sec);
                    }
                }
                TrialVerdict::Inconclusive(why) => {
                    if today >= apply_day + cfg.max_days {
                        self.conclude(i, TrialStatus::KeptUnproven, format!("kept unproven after {} days: {why}", cfg.max_days), now_sec);
                    }
                }
            }
        }
        actions
    }

    /// Records a completed revert and re-baselines on the restored topology so the revert
    /// itself does not open a new trial.
    pub fn mark_reverted(&mut self, trial_id: &str, restored_edl: &str, reason: &str, now_sec: u64) {
        if let Some(i) = self.trials.iter().position(|t| t.id == trial_id) {
            self.conclude(i, TrialStatus::Reverted, format!("reverted: {reason}"), now_sec);
        }
        self.last_seen_edl = Some(restored_edl.to_string());
    }

    /// Concluded trials for the benchmark (superseded trials were never judged).
    pub fn outcomes(&self) -> Vec<TrialOutcome> {
        self.trials
            .iter()
            .filter_map(|t| {
                let at = t.concluded_at_sec?;
                match t.status {
                    TrialStatus::KeptProven => Some(TrialOutcome { concluded_at_sec: at, proven: true, reverted: false }),
                    TrialStatus::Reverted | TrialStatus::RevertEscalated => {
                        Some(TrialOutcome { concluded_at_sec: at, proven: false, reverted: true })
                    }
                    TrialStatus::KeptUnproven => Some(TrialOutcome { concluded_at_sec: at, proven: false, reverted: false }),
                    TrialStatus::Pending | TrialStatus::Superseded => None,
                }
            })
            .collect()
    }
}
