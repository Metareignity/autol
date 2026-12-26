use edl_ast::{format_enterprise, EnterpriseAst};
use edl_parser::parse_edl;

#[test]
fn test_fmt_deterministic_idempotency() {
    let source = include_str!("../../../templates/saas_company.edl");
    let ast1: EnterpriseAst = parse_edl(source).expect("Parse saas_company");

    let formatted1 = format_enterprise(&ast1);
    let ast2: EnterpriseAst = parse_edl(&formatted1).expect("Parse formatted 1");

    let formatted2 = format_enterprise(&ast2);
    // Formatting formatted code must yield identical output (strict idempotency)
    assert_eq!(formatted1, formatted2, "Formatting must be 100% idempotent");
}
