use edl_ast::{format_enterprise, EnterpriseAst};
use edl_parser::parse_edl;

#[test]
fn test_formatter_roundtrip_saas_company() {
    let source = include_str!("../../../templates/saas_company.edl");
    let ast1: EnterpriseAst = parse_edl(source).expect("Failed to parse original saas_company.edl");

    let formatted = format_enterprise(&ast1);
    assert!(!formatted.is_empty(), "Formatted output should not be empty");

    let ast2: EnterpriseAst = parse_edl(&formatted).expect("Failed to parse formatted EDL output");

    assert_eq!(ast1.name, ast2.name);
    assert_eq!(ast1.ledgers.len(), ast2.ledgers.len());
    assert_eq!(ast1.entities.len(), ast2.entities.len());
    assert_eq!(ast1.fsms.len(), ast2.fsms.len());
    assert_eq!(ast1.constitutions.len(), ast2.constitutions.len());
    assert_eq!(ast1.registers.len(), ast2.registers.len());
    assert_eq!(ast1.probes.len(), ast2.probes.len());
    assert_eq!(ast1.controllers.len(), ast2.controllers.len());
    assert_eq!(ast1.actors.len(), ast2.actors.len());
    assert_eq!(ast1.transitions.len(), ast2.transitions.len());
    assert_eq!(ast1.holons.len(), ast2.holons.len());
}
