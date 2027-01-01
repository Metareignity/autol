//! Stage 9 of docs/PRIMITIVES_PLAN.md: the runtime names no parts. Hard-code physics, never
//! parts: no design state, ledger or actor name may appear in runtime code, so renaming anything
//! in a design changes nothing but the design. Outbound actions, ledger roles and seniority are
//! declared.

use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, PendingTask, TaskClaim};
use edsc_cli::supervisor::egress::declared_egress;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// Runtime source: everything that executes a design (not the compiler, the designer's proposal
/// generators or the heuristic judges).
fn runtime_sources() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let dirs = [
        "edsc-cli/src/supervisor",
        "edsc-cli/src/server",
        "edl-runtime/src",
        "edl-gateway/src",
        "edl-kernel/src",
        "edl-controllers/src",
    ];
    let mut files = Vec::new();
    for d in dirs {
        collect_rs_files(&root.join(d), &mut files);
    }
    files.push(root.join("edsc-cli/src/bootstrap.rs"));
    files
}

/// Code lines outside `#[cfg(test)]` modules, with comments removed.
fn code_lines(path: &Path) -> Vec<(usize, String)> {
    let text = std::fs::read_to_string(path).unwrap();
    let body = text.split("#[cfg(test)]").next().unwrap_or("");
    body.lines().enumerate().map(|(n, l)| (n + 1, l.split("//").next().unwrap_or("").to_string())).collect()
}

fn offenders(found: impl Fn(&str) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    for f in runtime_sources() {
        for (n, line) in code_lines(&f) {
            if found(&line) {
                out.push(format!("{}:{n}: {}", f.display(), line.trim()));
            }
        }
    }
    out
}

/// `"#Entity<STATE>"` literal.
fn names_a_state(code: &str) -> bool {
    code.match_indices("\"#").any(|(i, _)| {
        let rest = &code[i + 2..];
        rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            && rest.find(">\"").is_some_and(|end| rest[..end].contains('<') && !rest[..end].contains(' '))
    })
}

/// `"$Ledger"` literal (the capacity-ledger naming protocol is wiring for drivers, allowed).
fn names_a_ledger(code: &str) -> bool {
    code.match_indices("\"$").any(|(i, _)| {
        let rest = &code[i + 2..];
        rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && !rest.starts_with("AiCapacity_")
    })
}

#[test]
fn runtime_code_names_no_design_state() {
    let found = offenders(names_a_state);
    assert!(found.is_empty(), "states belong to the design (channels, routes, egress):\n{}", found.join("\n"));
}

#[test]
fn runtime_code_names_no_ledger() {
    let found = offenders(names_a_ledger);
    assert!(found.is_empty(), "ledgers are found by declared role:\n{}", found.join("\n"));
}

#[test]
fn runtime_code_compares_no_actor_name_or_title() {
    let found = offenders(|l| {
        l.contains("actor_name == \"") || l.contains("actor == \"") || l.contains(".contains(\"Founder\")") || l.contains(".contains(\"Chief\")")
    });
    assert!(found.is_empty(), "seats are found by declaration, never by name or title:\n{}", found.join("\n"));
}

#[test]
fn the_scanners_catch_what_they_should() {
    assert!(names_a_state(r##"k.inject_tokens("#Subscription<ACTIVE>", 1)"##));
    assert!(!names_a_state(r#"format!("{indent}@ingress {} \"{}\"")"#));
    assert!(names_a_ledger(r#"deposit("$Treasury", 5)"#));
    assert!(!names_a_ledger(r#"AI_CAPACITY_PREFIX: &str = "$AiCapacity_""#));
}

const EDL: &str = r#"@enterprise Parts {
    $ledger Cash<USD> { init: 1000, floor: 0, burn_rate_daily: 100, role: operating }
    $ledger Owed<USD> { init: 500, floor: 0, role: receivable }
    #entity Payout { id: string }
    ~fsm #Payout: [PROPOSED -> SENT] end: [SENT]
    #entity Termination { id: string }
    ~fsm #Termination: [OPEN -> REVOKED] end: [REVOKED]
    *human oversight { headcount: 1, shifts: 1, wage_daily: 0, driver: "human", ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 0.2) } }
    #Termination<OPEN> -> *oversight
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Termination<REVOKED>
        err: ?escalate -> #Termination<OPEN>
    !revoke_on #Termination<REVOKED> performer
    *ai clerk {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["payouts/*"]
        driver: "claude"
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #Payout<PROPOSED> -> *clerk
        spend: $Cash => 25
        ok: -> #Payout<SENT>
        err: ?escalate -> #Payout<PROPOSED>
    @egress #Payout<SENT> -> treasury "payout" { amount_usd: spend, purpose: "vendor", task: task_id, who: actor }
}"#;

fn kernel(src: &str) -> LiveCloudKernel {
    let ast = parse_edl(src).expect("parses");
    edl_checker::check_ast(&ast).unwrap_or_else(|e| panic!("{e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn task(ok: &str) -> (PendingTask, TaskClaim) {
    let task = PendingTask {
        task_id: 7,
        transition_id: 0,
        transition_name: "pay".into(),
        actor_name: Some("clerk".into()),
        source_place: "#Payout<PROPOSED>".into(),
        ok_place: Some(ok.into()),
        err_place: None,
        spends: vec![("$Cash".into(), 25)],
        requires_signature: false,
        revokes: false,
    };
    let claim = TaskClaim { task_id: 7, transition_id: 0, actor_name: "clerk".into(), max_spend_usd: 25, leased_at_sec: 0.0, ttl_sec: 300.0 };
    (task, claim)
}

#[test]
fn outbound_actions_are_declared_not_keyed_on_names() {
    let k = kernel(EDL);
    let (t, c) = task("#Payout<SENT>");
    let out = declared_egress(&k.net, &t, &c);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].target_tool.as_str(), out[0].action.as_str()), ("treasury", "payout"));
    assert_eq!(out[0].payload["amount_usd"], 25);
    assert_eq!(out[0].payload["task"], 7);
    assert_eq!(out[0].payload["who"], "clerk");
    assert_eq!(out[0].payload["purpose"], "vendor");
    // Renamed seat and states: the same declaration still fires.
    let renamed = EDL.replace("clerk", "anyone").replace("Payout", "Wire");
    let k2 = kernel(&renamed);
    let (mut t2, mut c2) = task("#Wire<SENT>");
    t2.actor_name = Some("anyone".into());
    c2.actor_name = "anyone".into();
    assert_eq!(declared_egress(&k2.net, &t2, &c2).len(), 1);
    // No declaration, no output.
    assert!(declared_egress(&k.net, &task("#Payout<PROPOSED>").0, &c).is_empty());
}

#[test]
fn runway_and_capital_read_roles() {
    let k = kernel(EDL);
    assert!((k.calculate_solvency_runway_days() - 10.0).abs() < 1e-6, "Cash: 1000 at 100/day");
    // Without the role the checker refuses the design (E1804: it burns with no inflow); the kernel
    // primitive itself reports runway as unknown.
    let undeclared = parse_edl(&EDL.replace(", role: operating", "")).unwrap();
    assert!(edl_checker::check_ast(&undeclared).unwrap_err().iter().any(|e| e.code == "E1804"));
    let none = LiveCloudKernel::new_live(CyberneticPetriNet::link(&undeclared).unwrap(), None);
    assert_eq!(none.calculate_solvency_runway_days(), 100.0, "no operating ledger declared: unknown");
}

#[test]
fn egress_declarations_are_checked() {
    let codes = |src: &str| -> Vec<&'static str> {
        edl_checker::check_ast(&parse_edl(src).unwrap()).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
    };
    assert!(codes(&EDL.replace("treasury \"payout\"", "BadTool \"payout\"")).contains(&"E1701"));
    assert!(!codes(&EDL.replace("treasury \"payout\"", "shopify \"payout\"")).contains(&"E1701"));
    assert!(codes(&EDL.replace("who: actor", "who: password")).contains(&"E1702"));
    assert!(codes(&EDL.replace("@egress #Payout<SENT>", "@egress #Payout<GONE>")).contains(&"E1601"));
    // The performer must be permitted to cause the action (the gateway's own rule, at compile time).
    let restricted = EDL.replace("driver: \"claude\"", "driver: \"claude\"
        allow_tools: [\"treasury:audit\"]");
    assert!(codes(&restricted).contains(&"E1703"), "payout not in allow_tools");
    let permitted = EDL.replace("driver: \"claude\"", "driver: \"claude\"
        allow_tools: [\"treasury:payout\"]");
    assert!(!codes(&permitted).contains(&"E1703"));
    let denied = EDL.replace("driver: \"claude\"", "driver: \"claude\"
        deny_tools: [\"treasury:*\"]");
    assert!(codes(&denied).contains(&"E1703"), "deny wins");
}

#[test]
fn critical_work_needs_the_declared_skill_not_a_title() {
    let src = EDL.replace("ok: -> #Payout<SENT>", "task: \"pay\" { difficulty: D3_Component, accuracy: Strict, risk: critical, domain: SiteReliability, category: AutomatedRollback, sla_seconds: 60 }\n        ok: -> #Payout<SENT>");
    let titled = src.replace("wage_daily: 0", "wage_daily: 0\n        level: \"Chief Founder Principal L7\"");
    let errs = edl_checker::check_ast(&parse_edl(&titled).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E0405"), "a title is not a qualification");
    let skilled = src.replace("wage_daily: 0", "wage_daily: 0\n        skills: [\"critical_change\"]");
    assert!(edl_checker::check_ast(&parse_edl(&skilled).unwrap()).is_ok());
}
