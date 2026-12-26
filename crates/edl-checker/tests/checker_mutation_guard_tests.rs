use edl_checker::check_ast;
use edl_parser::parse_edl;

fn assert_has_error_code(edl: &str, expected_code: &str) {
    let ast = parse_edl(edl).expect("test EDL should parse");
    let errs = check_ast(&ast).expect_err("expected check_ast to fail");
    assert!(
        errs.iter().any(|e| e.code == expected_code),
        "expected error code {}, got: {:?}",
        expected_code,
        errs
    );
}

#[test]
fn test_pass1_conservation_rejects_below_floor_and_unknown_spend_ledger() {
    // E0102: init < floor (and boundary init == floor passes)
    assert_has_error_code(
        r#"@enterprise E {
            $ledger Cash<USD> { init: 9, floor: 10 }
        }"#,
        "E0102",
    );
    let boundary = parse_edl(
        r#"@enterprise E {
            $ledger Cash<USD> { init: 10, floor: 10 }
        }"#,
    )
    .expect("boundary EDL should parse");
    assert!(check_ast(&boundary).is_ok(), "init == floor must be allowed");

    // E0103: Spend on undeclared ledger
    assert_has_error_code(
        r#"@enterprise E {
            #entity Task { id: String }
            ~fsm #Task: [OPEN -> DONE] end: [DONE]
            *ai Bot { driver: "bot" ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) } }
            #Task<OPEN> -> *Bot
                spend: $Missing => 10
                ok: -> #Task<DONE>
                err: ?escalate -> #Task<OPEN>
        }"#,
        "E0103",
    );
}

#[test]
fn test_pass2_typestate_rejects_undeclared_state_and_entity() {
    assert_has_error_code(
        r#"@enterprise E {
            #entity Task { id: String }
            ~fsm #Task: [OPEN -> DONE] end: [DONE]
            #Task<OPEN> -> #Task<NONEXISTENT>
        }"#,
        "E0201",
    );
}

#[test]
fn test_phase1_cybernetics_rejects_bad_register_bounds() {
    // E0601: min > max
    assert_has_error_code(
        r#"@enterprise E {
            ^register Load<Pct> { init: 7, bounds: [10..5] }
        }"#,
        "E0601",
    );

    // E0602: init outside [min..max]
    assert_has_error_code(
        r#"@enterprise E {
            ^register Load<Pct> { init: 11, bounds: [0..10] }
        }"#,
        "E0602",
    );

    // Boundary init == max passes
    let ok = parse_edl(
        r#"@enterprise E {
            ^register Load<Pct> { init: 10, bounds: [0..10] }
        }"#,
    )
    .expect("valid register EDL should parse");
    assert!(check_ast(&ok).is_ok());
}

#[test]
fn test_task_declarations_rejects_critical_task_on_non_steward_ai() {
    assert_has_error_code(
        r#"@enterprise E {
            #entity Deploy { id: String }
            ~fsm #Deploy: [QUEUED -> LIVE | FAILED] end: [LIVE, FAILED]
            *ai JuniorBot {
                driver: "junior-bot"
                level: "L2"
                ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
            }
            #Deploy<QUEUED> -> *JuniorBot
                task: "prod_deploy" { risk: Critical }
                ok: -> #Deploy<LIVE>
                err: ?escalate -> #Deploy<FAILED>
        }"#,
        "E0405",
    );
}

#[test]
fn test_pass5_axiomatic_decoupling_rejects_sibling_bypass_and_cycles() {
    // E0701: Sibling direct ledger bypass without port wire
    assert_has_error_code(
        r#"@enterprise E {
            @holon Alpha(in: [#Alpha_Item<A>], out: [#Alpha_Item<B>]) {
                $ledger Alpha_Vault<USD> { init: 100, floor: 0 }
                #entity Alpha_Item { id: String }
                ~fsm #Alpha_Item: [A -> B] end: [B]
                #Alpha_Item<A> -> #Alpha_Item<B>
            }
            @holon Beta(in: [#Beta_Item<A>], out: [#Beta_Item<B>]) {
                $ledger Beta_Vault<USD> { init: 100, floor: 0 }
                #entity Beta_Item { id: String }
                ~fsm #Beta_Item: [A -> B] end: [B]
                *ai Beta_Bot { driver: "b" ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) } }
                #Beta_Item<A> -> *Beta_Bot
                    spend: $Alpha_Vault => 10
                    ok: -> #Beta_Item<B>
                    err: ?escalate -> #Beta_Item<A>
            }
        }"#,
        "E0701",
    );

    // E0702: Cyclical holon coupling
    assert_has_error_code(
        r#"@enterprise E {
            @holon HolonAlpha(in: [], out: []) {
                #entity AlphaEntity { id: string }
                ~fsm #AlphaEntity: [READY -> DISPATCHED] end: [DISPATCHED]
                #AlphaEntity<READY> -> #BetaEntity<PROCESSING>
            }
            @holon HolonBeta(in: [], out: []) {
                #entity BetaEntity { id: string }
                ~fsm #BetaEntity: [PROCESSING -> RETURNED] end: [RETURNED]
                #BetaEntity<PROCESSING> -> #AlphaEntity<DISPATCHED>
            }
        }"#,
        "E0702",
    );
}
