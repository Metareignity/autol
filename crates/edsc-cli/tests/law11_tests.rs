//! Evolution Charter law 11 (actor agnosticism), enforced by code: no decision path branches on
//! an actor's kind or on a named identity, and the compile rules that used to are kind-blind.

use edl_checker::check_ast;
use edl_parser::parse_edl;

/// Directories where behaviour is decided. Parsing, printing and reports may name kinds.
const DECISION_CODE: &[&str] = &[
    "crates/edl-runtime/src",
    "crates/edl-checker/src",
    "crates/edl-gateway/src",
    "crates/edl-linker/src",
    "crates/edsc-cli/src/supervisor",
    "crates/edsc-cli/src/server",
];

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("readable").flatten() {
        let p = entry.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn no_decision_code_branches_on_actor_kind_or_a_named_identity() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut offenders = Vec::new();
    for dir in DECISION_CODE {
        let mut files = Vec::new();
        rust_files(&root.join(dir), &mut files);
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            let is_checker_lib = *dir == "crates/edl-checker/src"
                && f.file_name().is_some_and(|n| n == "lib.rs");
            // Pass 20 (`check_pass20_compliance`) implements regulatory mandates (EU AI Act,
            // SOC 2, SOX 404) that explicitly distinguish *ai actors from *human oversight seats.
            let mut in_pass20 = false;
            for (n, line) in text.lines().enumerate() {
                if is_checker_lib && line.trim_start().starts_with("fn check_pass20_compliance(") {
                    in_pass20 = true;
                } else if in_pass20 && line.starts_with('}') {
                    in_pass20 = false;
                }
                if in_pass20 {
                    continue;
                }
                let code = line.split("//").next().unwrap_or("");
                // A branch on kind: a comparison, a `matches!` or a match arm on `ActorKind::…`.
                let kind_branch = code.contains("ActorKind::")
                    && ["==", "!=", "matches!", "=>"].iter().any(|op| code.contains(op));
                if kind_branch || code.contains("\"founder\"") {
                    offenders.push(format!("{}:{}: {}", f.display(), n + 1, line.trim()));
                }
            }
        }
    }
    assert!(offenders.is_empty(), "law 11: decisions must not depend on actor kind or a named identity:\n{}", offenders.join("\n"));
}

const EDL: &str = r#"@enterprise Agnostic {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Change { id: string }
    ~fsm #Change: [OPEN -> DONE -> FAILED] end: [DONE, FAILED]
    *human person {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "human"
        ~dist { latency: LogNormal(2.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    *ai agent {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["changes/*"]
        skills: ["critical_change"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #Change<OPEN> -> *agent
        task: "apply_change" { difficulty: D3_Component, accuracy: Strict, risk: critical, sla_seconds: 600 }
        ok: -> #Change<DONE>
        err: ?escalate -> #Change<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *person
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

#[test]
fn critical_work_needs_a_declared_qualification_not_a_kind() {
    assert_eq!(codes(EDL), Vec::<&str>::new(), "an AI seat with the declared capability may do critical work");
    let human_unqualified = EDL.replace("-> *agent", "-> *person");
    assert_eq!(codes(&human_unqualified), vec!["E0405"], "being human does not qualify");
    let agent_unqualified = EDL.replace("        skills: [\"critical_change\"]\n", "");
    assert_eq!(codes(&agent_unqualified), vec!["E0405"]);
}

#[test]
fn every_task_declares_an_sla_whoever_holds_the_seat() {
    let no_sla = EDL.replace(", sla_seconds: 600", "");
    assert_eq!(codes(&no_sla), vec!["E0802"], "an AI task without an SLA is refused too");
}
