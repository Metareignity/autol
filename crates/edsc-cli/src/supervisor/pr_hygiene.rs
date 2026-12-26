//! PR hygiene: enforced (not advised) duplicate control for the organism's own pull requests.
//!
//! Invariant: at most one open PR authored by the organism's Gitea account per goal, where two
//! PRs share a goal when they change exactly the same files and their titles describe the same
//! change. The newest PR of each group is kept; the others are closed with a comment. PRs from
//! any other author are never touched.

use std::collections::BTreeSet;

/// The fields of an open Gitea PR that hygiene decisions depend on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPr {
    pub number: u64,
    pub author: String,
    pub title: String,
    pub files: BTreeSet<String>,
}

/// Minimum word overlap (Jaccard) for two titles to describe the same change.
const TITLE_SIMILARITY: f64 = 0.6;

/// Lower-cased title words without task ids, PR numbers or other digits, so
/// "skills(x): adopt SKILL.md [task-84]" and "skills(x): adopt SKILL.md (#91)" compare equal.
fn title_words(title: &str) -> BTreeSet<String> {
    title
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
        .filter(|w| !w.is_empty() && !w.chars().all(|c| c.is_ascii_digit()) && !w.starts_with("task"))
        .map(str::to_string)
        .collect()
}

fn same_goal(a: &OpenPr, b: &OpenPr) -> bool {
    if a.files.is_empty() || a.files != b.files {
        return false;
    }
    let (wa, wb) = (title_words(&a.title), title_words(&b.title));
    let union = wa.union(&wb).count();
    union > 0 && wa.intersection(&wb).count() as f64 / union as f64 >= TITLE_SIMILARITY
}

/// Paths that may no longer change: role behaviour lives in the EDL (`scope:`, `verify:`,
/// workflows), not in prompt files.
pub const RETIRED_PREFIXES: &[&str] = &["skills/"];

/// `bot`'s open PRs that touch a retired path.
pub fn retired_to_close(prs: &[OpenPr], bot: &str) -> Vec<u64> {
    prs.iter()
        .filter(|p| p.author == bot && p.files.iter().any(|f| RETIRED_PREFIXES.iter().any(|r| f.starts_with(r))))
        .map(|p| p.number)
        .collect()
}

/// `(duplicate_to_close, kept_pr)` pairs among `bot`'s open PRs, keeping the newest of each goal.
pub fn duplicates_to_close(prs: &[OpenPr], bot: &str) -> Vec<(u64, u64)> {
    let mut own: Vec<&OpenPr> = prs.iter().filter(|p| p.author == bot).collect();
    own.sort_by_key(|p| std::cmp::Reverse(p.number));
    let mut kept: Vec<&OpenPr> = Vec::new();
    let mut close = Vec::new();
    for pr in own {
        match kept.iter().find(|k| same_goal(k, pr)) {
            Some(k) => close.push((pr.number, k.number)),
            None => kept.push(pr),
        }
    }
    close
}
