//! Charter governance rules enforced by the compiler (pass 8).

use edl_checker::check_ast;
use edl_parser::parse_edl;

const MICRO_1K: &str = include_str!("../../../examples/autosaas_micro_1k.edl");

fn codes(src: &str) -> Vec<&'static str> {
    let ast = parse_edl(src).expect("parses");
    match check_ast(&ast) {
        Ok(()) => vec![],
        Err(errs) => errs.into_iter().map(|e| e.code).collect(),
    }
}

#[test]
fn deployment_edl_satisfies_governance_rules() {
    assert_eq!(codes(MICRO_1K), Vec::<&str>::new());
}

#[test]
fn card_data_fields_do_not_compile() {
    let src = MICRO_1K.replace(
        "#entity ProductFeature { id: string, priority: int }",
        "#entity ProductFeature { id: string, priority: int, card_number: string }",
    );
    assert_ne!(src, MICRO_1K, "fixture line not found");
    assert!(codes(&src).contains(&"E0801"));
}

#[test]
fn human_tasks_must_declare_an_sla() {
    let src = MICRO_1K.replace(
        "difficulty: D3_Component, accuracy: Strict, risk: medium, domain: GovernanceAndLegal, category: DualControlRatification, sla_seconds: 3600 }",
        "difficulty: D3_Component, accuracy: Strict, risk: medium, domain: GovernanceAndLegal, category: DualControlRatification }",
    );
    assert_ne!(src, MICRO_1K, "fixture line not found");
    assert!(codes(&src).contains(&"E0802"));
}

#[test]
fn verify_gates_must_be_known() {
    let with = |gates: &str| {
        let src = MICRO_1K.replace(
            "task: \"triage_customer_ticket\" { difficulty:",
            &format!("task: \"triage_customer_ticket\" {{ verify: [{gates}], difficulty:"),
        );
        assert_ne!(src, MICRO_1K, "fixture line not found");
        codes(&src)
    };
    assert_eq!(with("\"lf_only\", \"no_secrets\", \"has_changes\""), Vec::<&str>::new());
    assert!(with("\"lf_only\", \"rm -rf /\"").contains(&"E0803"));
}
