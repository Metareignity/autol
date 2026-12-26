//! Charter §5.1: tiers come from what a change touches; the strictest rule wins.

use edsc_cli::supervisor::autonomy::{
    classify_change, classify_edl_change, classify_path, decide, MergeContext, MergeDecision, Tier,
};

fn paths(p: &[&str]) -> Vec<String> {
    p.iter().map(|s| s.to_string()).collect()
}

const EDL: &str = r#"
    $ledger Treasury<USD> { init: 500, floor: 150, role: operating }
    *ai builder_engineer {
        contract: "Builds features."
        driver: "claude"
    }
    #ProductFeature<BACKLOG> -> *builder_engineer
        task: "implement" { verify: ["has_changes", "lf_only"], difficulty: D3_Component, sla_seconds: 3600 }
        ok: -> #ProductFeature<CODED>
"#;

#[test]
fn docs_and_examples_are_local_craft() {
    assert_eq!(classify_change(&paths(&["docs/guide.md", "README.md", "examples/demo.edl"]), None).tier, Tier::LocalCraft);
}

#[test]
fn ordinary_code_is_inter_departmental() {
    assert_eq!(classify_path("crates/edl-gateway/src/router.rs").tier, Tier::InterDepartmental);
}

#[test]
fn scoring_security_ci_deploy_and_charters_are_constitutional() {
    for p in [
        "crates/edl-runtime/src/vitals.rs",
        "crates/edl-auth/src/jwt.rs",
        ".gitea/workflows/autol_enterprise_ci.yaml",
        "Dockerfile.enterprise",
        "scripts/coolify_deploy.sh",
        "docs/EVOLUTION_CHARTER.md",
    ] {
        assert_eq!(classify_path(p).tier, Tier::Constitutional, "{p}");
    }
}

#[test]
fn the_autonomy_machinery_cannot_promote_itself() {
    for p in [
        "crates/edsc-cli/src/supervisor/autonomy.rs",
        "crates/edsc-cli/src/supervisor/task_gates.rs",
        "crates/edsc-cli/src/supervisor/pr_hygiene.rs",
    ] {
        assert_eq!(classify_path(p).tier, Tier::Constitutional, "{p}");
    }
}

#[test]
fn strictest_rule_wins_across_a_mixed_change() {
    let c = classify_change(&paths(&["docs/a.md", "crates/edl-auth/src/lib.rs"]), None);
    assert_eq!(c.tier, Tier::Constitutional);
    assert!(c.reasons.iter().any(|r| r.contains("edl-auth")));
}

#[test]
fn edl_text_edits_are_local_craft() {
    let new = EDL.replace("Builds features.", "Builds autol-core features.");
    assert_eq!(classify_edl_change(EDL, &new).tier, Tier::LocalCraft);
}

#[test]
fn edl_money_drivers_and_gates_are_constitutional() {
    for (from, to) in [
        ("floor: 150", "floor: 50"),
        ("driver: \"claude\"", "driver: \"codex\""),
        ("verify: [\"has_changes\", \"lf_only\"]", "verify: [\"has_changes\"]"),
        ("*ai builder_engineer {", "*human builder_engineer {"),
    ] {
        let new = EDL.replace(from, to);
        assert_ne!(new, EDL, "fixture {from}");
        assert_eq!(classify_edl_change(EDL, &new).tier, Tier::Constitutional, "{from} -> {to}");
    }
}

#[test]
fn edl_structure_is_inter_departmental() {
    let new = EDL.replace("ok: -> #ProductFeature<CODED>", "ok: -> #ProductFeature<VERIFIED>");
    assert_eq!(classify_edl_change(EDL, &new).tier, Tier::InterDepartmental);
}

#[test]
fn governing_edl_without_a_diff_fails_closed() {
    let c = classify_change(&paths(&["examples/autosaas_micro_1k.edl"]), None);
    assert_eq!(c.tier, Tier::Constitutional);
}

fn ctx(tier: Tier) -> MergeContext {
    MergeContext {
        tier,
        ci_green: true,
        is_duplicate: false,
        author: "autol-agent".into(),
        merger: "autol-merge".into(),
        automatic_merges_today: 0,
        open_trials_in_department: 0,
        frozen: false,
    }
}

#[test]
fn only_clean_tier1_changes_merge_automatically() {
    assert_eq!(decide(&ctx(Tier::LocalCraft)), MergeDecision::AutoMerge);
    assert_eq!(decide(&ctx(Tier::InterDepartmental)), MergeDecision::NeedsIndependentReview);
    assert_eq!(decide(&ctx(Tier::Constitutional)), MergeDecision::NeedsStewardSignature);
}

#[test]
fn every_tier1_guard_blocks() {
    let blocked = |c: MergeContext| matches!(decide(&c), MergeDecision::Blocked(_));
    assert!(blocked(MergeContext { ci_green: false, ..ctx(Tier::LocalCraft) }));
    assert!(blocked(MergeContext { is_duplicate: true, ..ctx(Tier::LocalCraft) }));
    assert!(blocked(MergeContext { merger: "autol-agent".into(), ..ctx(Tier::LocalCraft) }));
    assert!(blocked(MergeContext { automatic_merges_today: 10, ..ctx(Tier::LocalCraft) }));
    assert!(blocked(MergeContext { open_trials_in_department: 1, ..ctx(Tier::LocalCraft) }));
}

#[test]
fn the_kill_switch_overrides_everything() {
    for tier in [Tier::LocalCraft, Tier::InterDepartmental, Tier::Constitutional] {
        let d = decide(&MergeContext { frozen: true, ..ctx(tier) });
        assert!(matches!(d, MergeDecision::Blocked(ref r) if r.contains("frozen")), "{tier:?}: {d:?}");
    }
}
