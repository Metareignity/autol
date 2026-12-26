//! Enforced duplicate control: decided from file sets and titles, only for the bot's own PRs.

use edsc_cli::supervisor::pr_hygiene::{duplicates_to_close, retired_to_close, OpenPr};

fn pr(number: u64, author: &str, title: &str, files: &[&str]) -> OpenPr {
    OpenPr {
        number,
        author: author.to_string(),
        title: title.to_string(),
        files: files.iter().map(|f| f.to_string()).collect(),
    }
}

const SKILL: &[&str] = &["skills/worktree_mutation_verifier/SKILL.md"];
const EDL: &[&str] = &["edl/autosaas_micro_1k.edl"];

#[test]
fn repeated_skill_prs_collapse_to_the_newest() {
    let prs = vec![
        pr(14, "autol", "skills(worktree_mutation_verifier): adopt vetted SKILL.md (#SkillAdoption)", SKILL),
        pr(18, "autol", "skills(worktree_mutation_verifier): adopt vetted SKILL.md (#SkillAdoption) [task-91]", SKILL),
        pr(24, "autol", "skills(worktree_mutation_verifier): adopt vetted SKILL.md (#SkillAdoption)", SKILL),
    ];
    assert_eq!(duplicates_to_close(&prs, "autol"), vec![(18, 24), (14, 24)]);
}

#[test]
fn different_goals_on_the_same_file_are_kept() {
    // Distinct design amendments all edit the single governing EDL.
    let prs = vec![
        pr(16, "autol", "design(edl): break invoice/deploy self-loops and enforce fail-closed payout guard", EDL),
        pr(18, "autol", "design(edl): break CloudIncident/SupportTicket retry loops and add independent director", EDL),
        pr(12, "autol", "design(edl): align builder, maintainer, and proof auditor scope and RBAC [task-3]", EDL),
    ];
    assert!(duplicates_to_close(&prs, "autol").is_empty());
}

#[test]
fn prompt_skill_files_are_retired() {
    let prs = vec![
        pr(40, "autol", "skills(x): adopt SKILL.md", SKILL),
        pr(41, "autol", "feat: endpoint", &["crates/edsc-cli/src/server/routes_core.rs"]),
        pr(42, "founder", "skills: notes", SKILL),
    ];
    assert_eq!(retired_to_close(&prs, "autol"), vec![40]);
}

#[test]
fn other_authors_and_different_file_sets_are_never_closed() {
    let prs = vec![
        pr(30, "autol", "docs: add public README", &["README.md"]),
        pr(31, "founder", "docs: add public README", &["README.md"]),
        pr(32, "autol", "docs: add public README", &["README.md", "docs/quickstart.md"]),
    ];
    assert!(duplicates_to_close(&prs, "autol").is_empty());
}
