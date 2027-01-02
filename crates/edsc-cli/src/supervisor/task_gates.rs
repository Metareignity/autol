//! Task gates: deterministic postconditions on an agent's work, declared in the EDL and enforced
//! by the supervisor (never by prompts).
//!
//! After an agent finishes a task in a Git worktree, the supervisor computes the files it changed
//! against the worktree's recorded `base_ref` and checks:
//! - **scope** (actor `scope:`): every changed file must match one of the actor's path globs;
//! - **verify** (task `verify:`): every named gate must pass. Gates are implemented here, so a
//!   design change cannot run arbitrary commands; an unknown gate name fails closed.
//!
//! Heavy checks (cargo test, clippy, audit) stay in CI, which branch protection makes mandatory.

use std::path::Path;
use std::process::Command;

/// Gate names a task may list in `verify:` (single source of truth in the checker, E0803).
pub use edl_checker::VERIFY_GATES as KNOWN_GATES;

/// Bookkeeping file written by the workspace manager; never part of an agent's change.
const WORKTREE_META: &str = ".autol_worktree.json";

/// Substrings that indicate a committed credential.
const SECRET_MARKERS: &[&str] = &[
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "ghp_",
    "github_pat_",
    "sk_live_",
    "rk_live_",
    "whsec_",
    "xoxb-",
    "AKIA",
];

/// `crates/*` matches anything under `crates/`; `*` matches everything; other patterns match
/// exactly. Deterministic and dependency-free on purpose.
pub fn scope_allows(scope: &[String], path: &str) -> bool {
    scope.iter().any(|pat| {
        let pat = pat.trim();
        if pat == "*" {
            true
        } else if let Some(prefix) = pat.strip_suffix("/*") {
            path.starts_with(&format!("{prefix}/"))
        } else {
            path == pat
        }
    })
}

/// Files changed in `ws` relative to its recorded base (committed, staged, unstaged, untracked).
pub fn changed_files(ws: &Path) -> Result<Vec<String>, crate::CliError> {
    changed_files_inner(ws).map_err(crate::CliError::TaskGate)
}

fn changed_files_inner(ws: &Path) -> Result<Vec<String>, String> {
    let meta = std::fs::read_to_string(ws.join(WORKTREE_META))
        .map_err(|e| format!("worktree metadata unreadable: {e}"))?;
    let base = serde_json::from_str::<serde_json::Value>(&meta)
        .ok()
        .and_then(|v| v["base_ref"].as_str().map(str::to_string))
        .ok_or("worktree metadata has no base_ref")?;
    let git = |args: &[&str]| -> Result<String, String> {
        let out = Command::new("git").args(args).current_dir(ws).output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!("git {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
        }
    };
    let mut files: Vec<String> = git(&["diff", "--name-only", &base])?
        .lines()
        .chain(git(&["ls-files", "--others", "--exclude-standard"])?.lines())
        .map(str::trim)
        .filter(|f| !f.is_empty() && *f != WORKTREE_META)
        .map(str::to_string)
        .collect();
    files.sort();
    files.dedup();
    Ok(files)
}

fn read_changed(ws: &Path, file: &str) -> Option<Vec<u8>> {
    std::fs::read(ws.join(file)).ok()
}

/// Gates that judge repository changes; outside a worktree there is no diff to judge.
const REPO_GATES: &[&str] = &["has_changes", "lf_only", "no_secrets", "edsc_check"];

fn run_gate(gate: &str, ws: &Path, changed: &[String], in_worktree: bool) -> Result<(), String> {
    if !in_worktree && REPO_GATES.contains(&gate) {
        return Ok(());
    }
    match gate {
        "has_changes" => {
            if changed.is_empty() {
                Err("no files changed".into())
            } else {
                Ok(())
            }
        }
        // Evaluated by the kernel on submission, not against the worktree.
        "code_elegance" => Ok(()),
        "lf_only" => {
            let bad: Vec<&String> = changed
                .iter()
                .filter(|f| read_changed(ws, f).is_some_and(|b| !b.contains(&0) && b.contains(&b'\r')))
                .collect();
            if bad.is_empty() {
                Ok(())
            } else {
                Err(format!("CRLF line endings in {bad:?}"))
            }
        }
        "no_secrets" => {
            let bad: Vec<&String> = changed
                .iter()
                .filter(|f| {
                    read_changed(ws, f).is_some_and(|b| {
                        let text = String::from_utf8_lossy(&b);
                        SECRET_MARKERS.iter().any(|m| text.contains(m))
                    })
                })
                .collect();
            if bad.is_empty() {
                Ok(())
            } else {
                Err(format!("possible credentials in {bad:?}"))
            }
        }
        "edsc_check" => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            for edl in changed.iter().filter(|f| f.ends_with(".edl")) {
                let out = Command::new(&exe).arg("check").arg(edl).current_dir(ws).output().map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err(format!("edsc check {edl} failed: {}", String::from_utf8_lossy(&out.stdout).trim()));
                }
            }
            Ok(())
        }
        "staging_healthy" => {
            let url = std::env::var("EDSC_STAGING_HEALTH_URL").map_err(|_| "EDSC_STAGING_HEALTH_URL unset")?;
            if crate::http_client::get_text(&url, None).is_some() {
                Ok(())
            } else {
                Err(format!("staging not healthy at {url}"))
            }
        }
        "semantic_diff_ok" => {
            if !in_worktree {
                return Ok(());
            }
            let diff = Command::new("git")
                .args(["diff", "--stat", "--patch"])
                .current_dir(ws)
                .output()
                .map_err(|e| e.to_string())?;
            let text = String::from_utf8_lossy(&diff.stdout);
            if text.trim().is_empty() {
                return Ok(());
            }
            let driver = std::env::var("EDSC_DECISION_DIFF_DRIVER")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "gemini-decision-2".to_string());
            let backend = super::driver_backend::ProductionDriverBackend::new("task_gate", false);
            let Some(cfg) = backend.resolve_decision_config(&driver) else {
                return Err(format!(
                    "semantic_diff_ok requires decision API credentials for '{driver}' (e.g. EDSC_GEMINI_DECISION_API_KEY or EDSC_MAMMOTH_API_URL + EDSC_MAMMOTH_API_KEY)"
                ));
            };
            let req = edl_drivers::DecisionRequest {
                context: text.chars().take(120_000).collect(),
                questions: vec![
                    edl_drivers::DecisionQuestion::bool(
                        "matches_scope_without_stubs",
                        "Does this diff implement real logic without stubs, TODOs, or security bypasses?",
                    ),
                ],
                escalate_band: (0.40, 0.80),
            };
            let resp = edl_drivers::DecisionTransport::evaluate(&crate::http_client::PooledDecisionTransport, &cfg, &req)
                .map_err(|e| format!("semantic_diff_ok decision error: {e}"))?;
            match resp.evaluate_outcome(req.escalate_band) {
                edl_drivers::DecisionOutcome::Pass => Ok(()),
                edl_drivers::DecisionOutcome::Reject => Err("semantic_diff_ok rejected by decision model".into()),
                edl_drivers::DecisionOutcome::Escalate => Err("semantic_diff_ok uncertain (escalate to independent review)".into()),
            }
        }
        other => Err(format!("unknown verify gate '{other}' (known: {KNOWN_GATES:?})")),
    }
}

/// Enforces scope and verify gates for one finished task. `Err` names every violation.
pub fn enforce(ws: &Path, scope: &[String], verify: &[String]) -> Result<(), crate::CliError> {
    enforce_inner(ws, scope, verify).map_err(crate::CliError::TaskGate)
}

fn enforce_inner(ws: &Path, scope: &[String], verify: &[String]) -> Result<(), String> {
    // Scope applies to repository work; actors without a worktree change no tracked files.
    let in_worktree = ws.join(WORKTREE_META).exists();
    let changed = if in_worktree { changed_files_inner(ws)? } else { Vec::new() };
    let mut errors = Vec::new();
    if in_worktree && !scope.is_empty() {
        let out: Vec<&String> = changed.iter().filter(|f| !scope_allows(scope, f)).collect();
        if !out.is_empty() {
            errors.push(format!("outside actor scope {scope:?}: {out:?}"));
        }
    }
    for gate in verify {
        if let Err(e) = run_gate(gate.trim(), ws, &changed, in_worktree) {
            errors.push(format!("{gate}: {e}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}
