//! Autonomy policy (System Design Charter §5.1): the tier of a change is computed mechanically
//! from what it touches, never from the proposer's own label, and the strictest rule wins.
//!
//! - **Tier 1** (local craft): may merge automatically on green CI, within limits, and is then
//!   judged by an evolution trial.
//! - **Tier 2** (inter-departmental): needs an independent review (different actor, department
//!   and driver; AI or human).
//! - **Tier 3** (constitutional): needs a steward signature.
//!
//! The autonomy machinery itself is Tier 3, so the organism cannot widen its own autonomy.

/// Governance tier of a change. Ordered: a higher tier is stricter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    LocalCraft = 1,
    InterDepartmental = 2,
    Constitutional = 3,
}

/// A computed tier with every rule that matched, for the audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub tier: Tier,
    pub reasons: Vec<String>,
}

impl Classification {
    fn lowest() -> Self {
        Self { tier: Tier::LocalCraft, reasons: Vec::new() }
    }

    fn raise(&mut self, tier: Tier, reason: String) {
        if tier > self.tier {
            self.tier = tier;
        }
        self.reasons.push(reason);
    }

    fn merge(&mut self, other: Classification) {
        self.tier = self.tier.max(other.tier);
        self.reasons.extend(other.reasons);
    }
}

/// The governing EDL: changes to it are classified by construct, not as an example file.
pub const GOVERNING_EDLS: &[&str] = &["examples/autosaas_micro_1k.edl", "edl/autosaas_micro_1k.edl"];

/// Paths whose change is constitutional (exact files, or prefixes ending in `/`).
const TIER3_PATHS: &[&str] = &[
    "crates/edl-runtime/src/sustainability.rs",
    "crates/edl-runtime/src/vitals.rs",
    "crates/edl-runtime/src/evolution_trial.rs",
    "crates/edl-runtime/src/selection.rs",
    "crates/edsc-cli/src/supervisor/evolution_trials.rs",
    "crates/edsc-cli/src/supervisor/autonomy.rs",
    "crates/edsc-cli/src/supervisor/task_gates.rs",
    "crates/edsc-cli/src/supervisor/pr_hygiene.rs",
    "crates/edsc-cli/src/supervisor/mutation.rs",
    "crates/edl-designer/src/mutation.rs",
    "crates/edl-auth/",
    "crates/edl-kms/",
    "crates/edl-compliance/",
    ".gitea/workflows/",
    ".cargo/audit.toml",
    "scripts/coolify_deploy.sh",
    "PRIORITIES.md",
    "AGENTS.md",
    "docs/SYSTEM_DESIGN_CHARTER.md",
    "docs/EVOLUTION_CHARTER.md",
];

/// Paths that are local craft unless a stricter rule matches.
const TIER1_PREFIXES: &[&str] = &["docs/", "examples/"];
const TIER1_FILES: &[&str] = &["README.md"];

fn matches(path: &str, rule: &str) -> bool {
    if rule.ends_with('/') {
        path.starts_with(rule)
    } else {
        path == rule
    }
}

/// Tier of a single file path (EDL content is classified separately).
pub fn classify_path(path: &str) -> Classification {
    let mut c = Classification::lowest();
    if let Some(rule) = TIER3_PATHS.iter().find(|r| matches(path, r)) {
        c.raise(Tier::Constitutional, format!("{path}: constitutional path ({rule})"));
    } else if path.starts_with("Dockerfile") {
        c.raise(Tier::Constitutional, format!("{path}: deployment image"));
    } else if GOVERNING_EDLS.contains(&path) {
        c.reasons.push(format!("{path}: governing EDL (classified by construct)"));
    } else if TIER1_FILES.contains(&path) || TIER1_PREFIXES.iter().any(|p| path.starts_with(p)) {
        c.reasons.push(format!("{path}: local craft"));
    } else {
        c.raise(Tier::InterDepartmental, format!("{path}: code or configuration"));
    }
    c
}

/// EDL constructs whose change is constitutional (matched on the trimmed line).
const EDL_TIER3: &[&str] = &[
    "$ledger",
    "spend:",
    "spend_cap:",
    "settle:",
    "settle_net:",
    "refill:",
    "refill_cmp:",
    "invariant:",
    "!constitution",
    "audit_sep:",
    "guard:",
    "driver:",
    "verify:",
];
/// Actor declarations: changing an actor's kind is constitutional.
const EDL_ACTOR_DECL: &[&str] = &["*ai ", "*human ", "*machine "];
/// Text-only fields: local craft.
const EDL_TIER1: &[&str] = &["contract:", "skills:", "//"];

fn classify_edl_line(line: &str) -> (Tier, &'static str) {
    let l = line.trim();
    if let Some(k) = EDL_TIER3.iter().find(|k| l.contains(*k)) {
        return (Tier::Constitutional, k);
    }
    if let Some(k) = EDL_ACTOR_DECL.iter().find(|k| l.starts_with(*k)) {
        return (Tier::Constitutional, k);
    }
    if l.starts_with("task:") {
        // A task line without `verify:` (checked above) changes only text and task parameters.
        return (Tier::LocalCraft, "task:");
    }
    if let Some(k) = EDL_TIER1.iter().find(|k| l.starts_with(*k)) {
        return (Tier::LocalCraft, k);
    }
    (Tier::InterDepartmental, "structure")
}

/// Lines present in exactly one of the two texts (multiset difference, order-insensitive).
fn changed_lines<'a>(old: &'a str, new: &'a str) -> Vec<&'a str> {
    use std::collections::HashMap;
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for l in old.lines().map(str::trim).filter(|l| !l.is_empty()) {
        *counts.entry(l).or_default() -= 1;
    }
    for l in new.lines().map(str::trim).filter(|l| !l.is_empty()) {
        *counts.entry(l).or_default() += 1;
    }
    let mut out: Vec<&str> = counts.into_iter().filter(|(_, n)| *n != 0).map(|(l, _)| l).collect();
    out.sort_unstable();
    out
}

/// Tier of an EDL change from the constructs on its changed lines.
pub fn classify_edl_change(old: &str, new: &str) -> Classification {
    let mut c = Classification::lowest();
    for line in changed_lines(old, new) {
        let (tier, rule) = classify_edl_line(line);
        if tier > Tier::LocalCraft {
            c.raise(tier, format!("EDL `{rule}` changed: {}", line.chars().take(80).collect::<String>()));
        }
    }
    c
}

/// Tier of a whole change: every path, plus construct-level classification of governing EDLs.
/// `governing_edl` is `(old, new)` text when a governing EDL is among `paths`.
pub fn classify_change(paths: &[String], governing_edl: Option<(&str, &str)>) -> Classification {
    let mut c = Classification::lowest();
    if paths.is_empty() {
        c.raise(Tier::InterDepartmental, "empty change: nothing to classify".to_string());
    }
    for p in paths {
        c.merge(classify_path(p));
    }
    if paths.iter().any(|p| GOVERNING_EDLS.contains(&p.as_str())) {
        match governing_edl {
            Some((old, new)) => c.merge(classify_edl_change(old, new)),
            None => c.raise(Tier::Constitutional, "governing EDL changed but its diff is unavailable".to_string()),
        }
    }
    c
}

/// Maximum automatic merges per day (charter §5.1).
pub const TIER1_DAILY_LIMIT: u32 = 10;

/// Facts the merge decision depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeContext {
    pub tier: Tier,
    pub ci_green: bool,
    pub is_duplicate: bool,
    pub author: String,
    pub merger: String,
    pub automatic_merges_today: u32,
    pub open_trials_in_department: u32,
    pub frozen: bool,
}

/// What may happen to a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeDecision {
    AutoMerge,
    NeedsIndependentReview,
    NeedsStewardSignature,
    Blocked(String),
}

/// Charter §5.1 merge rules. The freeze is checked first and overrides everything.
pub fn decide(ctx: &MergeContext) -> MergeDecision {
    if ctx.frozen {
        return MergeDecision::Blocked("autonomy frozen (kill switch)".into());
    }
    match ctx.tier {
        Tier::Constitutional => return MergeDecision::NeedsStewardSignature,
        Tier::InterDepartmental => return MergeDecision::NeedsIndependentReview,
        Tier::LocalCraft => {}
    }
    if !ctx.ci_green {
        MergeDecision::Blocked("CI is not green".into())
    } else if ctx.is_duplicate {
        MergeDecision::Blocked("duplicate of an open or merged change".into())
    } else if ctx.author == ctx.merger {
        MergeDecision::Blocked("the merge actor may not merge its own change".into())
    } else if ctx.automatic_merges_today >= TIER1_DAILY_LIMIT {
        MergeDecision::Blocked(format!("daily limit of {TIER1_DAILY_LIMIT} automatic merges reached"))
    } else if ctx.open_trials_in_department >= 1 {
        MergeDecision::Blocked("an evolution trial is already open for this department".into())
    } else {
        MergeDecision::AutoMerge
    }
}

/// Upward-only ratchet from a Decision Model check: a semantic risk finding may raise a
/// `LocalCraft` change to `InterDepartmental` (requiring independent review), never lower any tier.
pub fn ratchet_with_decision(
    mut base: Classification,
    risk_detected: bool,
    reason: &str,
) -> Classification {
    if risk_detected && base.tier == Tier::LocalCraft {
        base.raise(
            Tier::InterDepartmental,
            format!("decision ratchet: {reason}"),
        );
    }
    base
}

/// Kill switch: `EDSC_AUTONOMY_FREEZE=1` stops all automatic merging.
pub fn frozen_by_env() -> bool {
    std::env::var("EDSC_AUTONOMY_FREEZE")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}
