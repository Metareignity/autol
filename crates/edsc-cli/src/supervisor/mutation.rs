//! Daily engineered mutation (Evolution Charter, Phase 3): the supervisor records every
//! variant's measured behaviour in the MAP-Elites archive and, per niche at most once per
//! interval, proposes the archive's planned mutation as a design change. A proposal is a
//! verified EDL diff opened as a design-repo pull request; the merge rules and the evolution
//! trial decide whether it lands, and selection then judges the newcomer on evidence.

use edl_designer::mutation::{EliteArchive, Mutation};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `EDSC_MUTATION=1` is the operator's switch for proposals (a kill switch, not policy). The
/// spacing per niche is declared: `@policy { mutation_interval_days }` (default 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationConfig {
    pub interval_days: u64,
}

impl MutationConfig {
    pub fn from_env() -> Option<Self> {
        let on = std::env::var("EDSC_MUTATION")
            .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        on.then_some(Self { interval_days: 7 })
    }
}

/// One proposed mutation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub day: u64,
    pub niche: String,
    pub operator: edl_designer::MutationOperator,
    pub variant: String,
    /// Design-repo branch the proposal was pushed to, when a PR was opened.
    pub branch: Option<String>,
    pub pr_opened: bool,
    /// Kept (true) or reverted (false) once judged; feeds the shared genome.
    #[serde(default)]
    pub outcome: Option<bool>,
    /// The planner strategy that produced it.
    #[serde(default)]
    pub strategy: Option<String>,
}

/// Archive plus proposal history, persisted as `mutation_state.json` next to the active EDL.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MutationBook {
    pub archive: EliteArchive,
    pub last_proposal_day: BTreeMap<String, u64>,
    pub proposals: Vec<ProposalRecord>,
    /// This tenant's mutation patterns (kept/reverted per operator kind and niche shape).
    #[serde(default)]
    pub genome: edl_designer::mutation::SharedGenome,
    /// Shares of the competing planner strategies (out of 1000), moved by their outcomes.
    #[serde(default)]
    pub planner_weights: BTreeMap<String, u32>,
    /// Proposals planned so far (drives the deterministic weighted rotation).
    #[serde(default)]
    pub planned: u64,
}

impl MutationBook {
    /// The planner strategy for the next proposal: weighted rotation over the strategies'
    /// shares (a multiplicative interleave keeps it deterministic and spread).
    pub fn next_strategy(&mut self) -> edl_designer::PlannerStrategy {
        use edl_designer::PlannerStrategy;
        for s in PlannerStrategy::ALL {
            self.planner_weights.entry(s.name().to_string()).or_insert(1);
        }
        let total: u64 = PlannerStrategy::ALL.iter().map(|s| self.planner_weights[s.name()] as u64).sum::<u64>().max(1);
        let mut slot = self.planned.wrapping_mul(2_654_435_761) % total;
        self.planned += 1;
        for s in PlannerStrategy::ALL {
            let w = self.planner_weights[s.name()] as u64;
            if slot < w {
                return s;
            }
            slot -= w;
        }
        PlannerStrategy::Gap
    }

    /// Strategies compete like variants: their kept/reverted record is judged with the selection
    /// primitives (Wilson interval, Bayesian bound, at least `min_evidence` outcomes) and shares
    /// move one continuous step. A dominated strategy shrinks but never vanishes (it keeps a
    /// minimal share, so it stays measured).
    pub fn select_strategies(&mut self, min_evidence: u64) -> bool {
        use edl_runtime::selection::{judge_niche, step_weights, SelectionPolicy, StepInput};
        let mut stats: BTreeMap<String, edl_runtime::VariantStats> = BTreeMap::new();
        for p in &self.proposals {
            if let (Some(s), Some(kept)) = (&p.strategy, p.outcome) {
                let e = stats.entry(s.clone()).or_default();
                e.dispatched += 1;
                if kept {
                    e.passed += 1;
                } else {
                    e.failed += 1;
                }
            }
        }
        let names: Vec<String> = edl_designer::PlannerStrategy::ALL.iter().map(|s| s.name().to_string()).collect();
        let variants: Vec<(String, edl_runtime::VariantStats)> = names.iter().map(|n| (n.clone(), stats.get(n).cloned().unwrap_or_default())).collect();
        let policy = SelectionPolicy { min_settled: min_evidence.max(1), ..SelectionPolicy::default() };
        let objectives = [(edl_ast::ObjectiveDirection::Maximize, edl_ast::ObjectiveMetric::PassRate)];
        let verdict = judge_niche(&objectives, &variants, &policy);
        if verdict.dominated.is_empty() {
            return false;
        }
        let inputs: Vec<StepInput> = names
            .iter()
            .map(|n| StepInput {
                name: n.clone(),
                weight: self.planner_weights.get(n).copied().unwrap_or(1),
                dominated: verdict.dominated.iter().any(|(l, _)| l == n),
                challenger: verdict.insufficient.contains(n),
                margin: 0,
            })
            .collect();
        for (name, w) in step_weights(&inputs, 10, 20, 0, false) {
            self.planner_weights.insert(name, w.max(1));
        }
        true
    }
}

impl MutationBook {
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

    /// True when `niche` may receive a proposal on `day`.
    pub fn due(&self, niche: &str, day: u64, cfg: &MutationConfig) -> bool {
        self.last_proposal_day.get(niche).is_none_or(|&d| day >= d + cfg.interval_days)
    }
}

/// Branch name for a proposal (stable, unique per niche, variant and day).
pub fn branch_name(m: &Mutation, day: u64) -> String {
    let clean = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect::<String>();
    format!("autol/mutation-{}-{}-d{day}", clean(m.operator.niche()), clean(&m.variant))
}

/// Standard base64 (RFC 4648) for the Gitea contents API. Encoding only; not cryptography.
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The pooled genome: every other tenant's patterns in `EDSC_GENOME_DIR` (`<tenant>.json`)
/// merged with `own`. Patterns only; no tenant data is shared.
pub fn pooled_genome(dir: Option<&Path>, tenant: &str, own: &edl_designer::mutation::SharedGenome) -> edl_designer::mutation::SharedGenome {
    let mut pooled = own.clone();
    let Some(dir) = dir else { return pooled };
    let Ok(entries) = std::fs::read_dir(dir) else { return pooled };
    let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
    files.sort();
    for f in files.iter().filter(|f| f.file_stem().is_none_or(|s| s != tenant)) {
        if let Some(g) = std::fs::read_to_string(f).ok().and_then(|s| serde_json::from_str::<edl_designer::mutation::SharedGenome>(&s).ok()) {
            pooled.merge(&g);
        }
    }
    pooled
}

/// Publishes this tenant's own patterns to the pool.
pub fn publish_genome(dir: Option<&Path>, tenant: &str, own: &edl_designer::mutation::SharedGenome) {
    if let (Some(dir), Ok(json)) = (dir, serde_json::to_string_pretty(own)) {
        let path = dir.join(format!("{tenant}.json"));
        let _ = edl_storage::write_atomic(&path, json.as_bytes());
    }
}

/// Path of the persisted book next to the active EDL.
pub fn book_path(active_edl: &Path) -> Option<PathBuf> {
    active_edl.parent().map(|d| d.join("mutation_state.json"))
}
