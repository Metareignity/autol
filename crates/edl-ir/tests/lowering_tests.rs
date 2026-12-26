use edl_ir::{EnterprisePetriNet, IrError, PlaceKind};

fn micro_corp() -> edl_ast::EnterpriseAst {
    let src = include_str!("../../../examples/micro_software_corp.edl");
    edl_parser::parse_edl(src).expect("example parses")
}

#[test]
fn arena_ids_match_their_indices_and_every_arc_is_in_bounds() {
    let net = EnterprisePetriNet::lower_ast(&micro_corp()).expect("lowers");
    assert!(!net.places.is_empty() && !net.transitions.is_empty());

    for (i, p) in net.places.iter().enumerate() {
        assert_eq!(p.id.0 as usize, i, "place {} id/index mismatch", p.name);
    }
    let n = net.places.len() as u32;
    for (i, t) in net.transitions.iter().enumerate() {
        assert_eq!(t.id.0 as usize, i, "transition {} id/index mismatch", t.name);
        assert!(t.source_place.0 < n);
        assert!(t.spends.iter().all(|s| s.place.0 < n));
        assert!(t.settles.iter().all(|s| s.from_place.0 < n && s.to_place.0 < n));
        assert!(t.ok_place.is_none_or(|p| p.0 < n));
        assert!(t.err_place.is_none_or(|p| p.0 < n));
        assert!(t.inhibitors.iter().all(|p| p.0 < n));
        assert!(t.when_branches.iter().all(|w| w.condition_ledger.0 < n && w.target_place.0 < n));
    }
}

#[test]
fn ledger_places_carry_declared_balances_and_floors() {
    let ast = micro_corp();
    let net = EnterprisePetriNet::lower_ast(&ast).expect("lowers");
    for decl in &ast.ledgers {
        let pid = net
            .find_place_by_name(&format!("${}", decl.name))
            .unwrap_or_else(|| panic!("ledger {} has a place", decl.name));
        match &net.place(pid).kind {
            PlaceKind::LinearLedger { balance, floor, .. } => {
                assert_eq!(*balance, decl.init);
                assert_eq!(*floor, decl.floor);
            }
            other => panic!("ledger {} lowered to {:?}", decl.name, other),
        }
    }
}

#[test]
fn every_fsm_state_becomes_exactly_one_place() {
    let ast = micro_corp();
    let net = EnterprisePetriNet::lower_ast(&ast).expect("lowers");
    for fsm in &ast.fsms {
        for state in &fsm.states {
            let name = format!("#{}<{}>", fsm.entity, state);
            assert_eq!(net.places.iter().filter(|p| p.name == name).count(), 1, "{}", name);
        }
    }
}

#[test]
fn lowering_is_deterministic() {
    let ast = micro_corp();
    let a = EnterprisePetriNet::lower_ast(&ast).expect("lowers");
    let b = EnterprisePetriNet::lower_ast(&ast).expect("lowers");
    assert_eq!(a, b);
}

#[test]
fn unknown_source_state_is_a_typed_error() {
    let mut ast = micro_corp();
    ast.transitions[0].source.state = "NO_SUCH_STATE".to_string();
    let err = EnterprisePetriNet::lower_ast(&ast).expect_err("dangling reference must fail");
    assert!(matches!(err, IrError::UnknownReference { kind: "source place", .. }), "{err:?}");
}
