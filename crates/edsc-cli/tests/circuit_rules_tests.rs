//! Stage 10 of docs/PRIMITIVES_PLAN.md: the enterprise's circuit rules. Like an electrical rule
//! check, each law refuses a structurally wrong design whatever its numbers. Every law has a
//! "bad circuit" that must fail to compile, and the shipped designs compile clean.

use edl_checker::{check_ast, lint_ast};
use edl_parser::parse_edl;

/// A small, correct circuit: work enters at NEW, a seat does it, it rests at DONE or FAILED.
const GOOD: &str = r#"@enterprise Circuit {
    $ledger Cash<USD> { init: 5000, floor: 0, burn_rate_daily: 10, role: operating }
    $ledger Tools<USD> { init: 100, floor: 0 }
    #entity Job { id: string }
    ~fsm #Job: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    #entity TerminationWorkflow { id: string }
    ~fsm #TerminationWorkflow: [INITIATED -> CREDS_REVOKED] end: [CREDS_REVOKED]
    *human offboarding_steward {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "human"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 0.2) }
    }
    #TerminationWorkflow<INITIATED> -> *offboarding_steward
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #TerminationWorkflow<CREDS_REVOKED>
        err: ?escalate -> #TerminationWorkflow<INITIATED>
    !revoke_on #TerminationWorkflow<CREDS_REVOKED> performer
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["workspace/*"]
        deny_tools: ["treasury:*"]
        driver: "claude"
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #Job<NEW> -> *worker
        spend: $Tools => 5
        ok: -> #Job<DONE>
        err: ?escalate -> #Job<FAILED>
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).unwrap_or_else(|e| panic!("parses: {e}\n{src}"))).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

#[test]
fn the_good_circuit_passes() {
    assert_eq!(codes(GOOD), Vec::<&str>::new());
}

#[test]
fn e1801_a_floating_output_is_refused() {
    // DONE is no longer declared an end and nothing leaves it.
    let bad = GOOD.replace("end: [DONE, FAILED]", "end: [FAILED]");
    assert!(codes(&bad).contains(&"E1801"));
}

#[test]
fn e1802_an_end_with_an_exit_or_unknown_state_is_refused() {
    let leaks = GOOD.replace("end: [DONE, FAILED]", "end: [NEW, DONE, FAILED]");
    assert!(codes(&leaks).contains(&"E1802"), "NEW has an exit");
    let unknown = GOOD.replace("end: [DONE, FAILED]", "end: [DONE, FAILED, LIMBO]");
    assert!(codes(&unknown).contains(&"E1802"));
}

#[test]
fn e1803_a_loop_with_no_work_is_refused() {
    let bad = GOOD
        .replace("[NEW -> DONE -> FAILED] end: [DONE, FAILED]", "[NEW -> DONE -> FAILED -> A -> B] end: [DONE, FAILED]")
        .replace("    #Job<NEW> -> *worker", "    #Job<A> -> #Job<B>\n    #Job<B> -> #Job<A>\n    #Job<NEW> -> *worker");
    assert!(codes(&bad).contains(&"E1803"), "{:?}", codes(&bad));
}

#[test]
fn e1804_a_battery_without_a_charger_is_refused() {
    let bad = GOOD.replace("$ledger Tools<USD> { init: 100, floor: 0 }", "$ledger Tools<USD> { init: 100, floor: 0, burn_rate_daily: 3 }");
    assert!(codes(&bad).contains(&"E1804"));
    let charged = bad.replace("        spend: $Tools => 5", "        spend: $Tools => 5\n        settle: $Cash => $Tools(5)");
    assert!(!codes(&charged).contains(&"E1804"), "an inflow charges it: {:?}", codes(&charged));
}

#[test]
fn e1805_an_unchecked_payment_is_refused() {
    let bad = GOOD
        .replace("[NEW -> DONE -> FAILED] end: [DONE, FAILED]", "[NEW -> DONE -> FAILED -> PAID] end: [DONE, FAILED, PAID]")
        .replace("        err: ?escalate -> #Job<FAILED>\n}", "        err: ?escalate -> #Job<FAILED>\n    #Job<DONE> -> #Job<PAID>\n        spend: $Cash => 2000\n}")
        .replace("end: [DONE, FAILED, PAID]", "end: [FAILED, PAID]");
    assert!(codes(&bad).contains(&"E1805"), "{:?}", codes(&bad));
    let within = bad.replace("spend: $Cash => 2000", "spend: $Cash => 20");
    assert!(!codes(&within).contains(&"E1805"));
    let declared = bad.replace("@enterprise Circuit {", "@enterprise Circuit {\n    @policy { dual_control_above: 5000 }");
    assert!(!codes(&declared).contains(&"E1805"), "the threshold is declared policy");
}

#[test]
fn units_and_money_origin_are_already_laws() {
    // Units: a settlement between ledgers of different units (E0106).
    let calls = GOOD.replace("$ledger Tools<USD>", "$ledger Tools<CALLS>").replace("        spend: $Tools => 5", "        settle: $Cash => $Tools(5)");
    assert!(codes(&calls).contains(&"E0106"));
    // Money origin: the language has no arc that creates money; minting does not parse.
    assert!(parse_edl(&GOOD.replace("        spend: $Tools => 5", "        mint: $Cash => 5")).is_err());
}

#[test]
fn unconnected_parts_are_reported_never_fatal() {
    let src = GOOD.replace(
        "    #entity Job { id: string }",
        "    $ledger Idle<USD> { init: 0, floor: 0 }\n    #entity Job { id: string }\n    #entity Orphan { id: string }\n    *ai spare {\n        headcount: 1\n        shifts: 1\n        wage_daily: 0\n        scope: [\"workspace/*\"]\n        deny_tools: [\"treasury:*\"]\n        driver: \"claude\"\n        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }\n    }",
    );
    let ast = parse_edl(&src).unwrap();
    assert!(check_ast(&ast).is_ok(), "warnings never fail: {:?}", check_ast(&ast));
    let warns: Vec<&str> = lint_ast(&ast).into_iter().map(|w| w.code).collect();
    for w in ["W1901", "W1902", "W1903"] {
        assert!(warns.contains(&w), "{w} in {warns:?}");
    }
    assert!(lint_ast(&parse_edl(GOOD).unwrap()).is_empty());
}

#[test]
fn shipped_designs_pass_every_law() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for dir in ["examples", "templates"] {
        for e in std::fs::read_dir(root.join(dir)).unwrap().flatten() {
            if e.path().extension().is_some_and(|x| x == "edl") {
                let src = std::fs::read_to_string(e.path()).unwrap();
                let errs = codes(&src);
                assert!(errs.is_empty(), "{}: {errs:?}", e.path().display());
            }
        }
    }
}

#[test]
fn ends_round_trip() {
    let ast = parse_edl(GOOD).unwrap();
    for printed in [edl_ast::format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap();
        assert_eq!(again.fsms[0].ends, vec!["DONE".to_string(), "FAILED".to_string()], "{printed}");
    }
}
