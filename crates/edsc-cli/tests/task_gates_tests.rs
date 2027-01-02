//! Task gates: EDL-declared scope and verify postconditions, enforced on a real Git worktree.

use edsc_cli::supervisor::task_gates::{enforce, scope_allows};
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false"])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("git")
        .success();
    assert!(ok, "git {args:?}");
}

/// A repo whose base commit is recorded in `.autol_worktree.json`, as the workspace manager does.
fn worktree(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("task_gates_{}_{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/a")).unwrap();
    git(&dir, &["init", "-q"]);
    std::fs::write(dir.join("crates/a/lib.rs"), "pub fn a() {}\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "base"]);
    let base = String::from_utf8(Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&dir).output().unwrap().stdout)
        .unwrap();
    std::fs::write(dir.join(".autol_worktree.json"), format!(r#"{{"base_ref":"{}"}}"#, base.trim())).unwrap();
    dir
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn scope_globs_are_prefix_exact_or_all() {
    let scope = s(&["crates/*", "README.md"]);
    assert!(scope_allows(&scope, "crates/edl-ast/src/lib.rs"));
    assert!(scope_allows(&scope, "README.md"));
    assert!(!scope_allows(&scope, "Dockerfile.enterprise"));
    assert!(!scope_allows(&scope, "cratesX/lib.rs"));
    assert!(scope_allows(&s(&["*"]), "anything/at/all"));
}

#[test]
fn clean_in_scope_change_passes_every_gate() {
    let ws = worktree("clean");
    std::fs::write(ws.join("crates/a/lib.rs"), "pub fn a() -> u8 { 1 }\n").unwrap();
    git(&ws, &["commit", "-qam", "change"]);
    assert_eq!(enforce(&ws, &s(&["crates/*"]), &s(&["has_changes", "lf_only", "no_secrets"])), Ok(()));
}

#[test]
fn out_of_scope_crlf_and_secrets_are_all_reported() {
    let ws = worktree("dirty");
    std::fs::write(ws.join("Dockerfile.enterprise"), "FROM x\r\nENV TOKEN=ghp_abcdefghijklmnop\r\n").unwrap();
    let err = enforce(&ws, &s(&["crates/*"]), &s(&["lf_only", "no_secrets"])).unwrap_err().to_string();
    assert!(err.contains("outside actor scope"), "{err}");
    assert!(err.contains("CRLF"), "{err}");
    assert!(err.contains("credentials"), "{err}");
}

#[test]
fn doing_nothing_fails_has_changes_and_unknown_gates_fail_closed() {
    let ws = worktree("idle");
    let err = enforce(&ws, &[], &s(&["has_changes", "rm_rf_everything"])).unwrap_err().to_string();
    assert!(err.contains("no files changed"), "{err}");
    assert!(err.contains("unknown verify gate"), "{err}");
}

#[test]
fn bookkeeping_file_is_not_an_agent_change() {
    let ws = worktree("meta");
    assert!(enforce(&ws, &s(&["crates/*"]), &s(&["has_changes"])).unwrap_err().to_string().contains("no files changed"));
}

#[test]
fn repo_gates_do_not_apply_outside_a_worktree_but_unknown_gates_still_fail() {
    let plain = std::env::temp_dir().join(format!("task_gates_plain_{}", std::process::id()));
    std::fs::create_dir_all(&plain).unwrap();
    assert_eq!(enforce(&plain, &s(&["crates/*"]), &s(&["has_changes", "lf_only", "no_secrets"])), Ok(()));
    assert!(enforce(&plain, &[], &s(&["curl_anything"])).unwrap_err().to_string().contains("unknown verify gate"));
}
