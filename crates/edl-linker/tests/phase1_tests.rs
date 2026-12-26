use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;

#[test]
fn test_cybernetic_corp_place_fusion() {
    let content = include_str!("../../../examples/cybernetic_corp.edl");
    let ast = parse_edl(content).expect("Failed to parse cybernetic_corp.edl");

    let check_res = check_ast(&ast);
    assert!(check_res.is_ok(), "Verification failed: {:?}", check_res);

    let net = CyberneticPetriNet::link(&ast).expect("Failed to link cybernetic net");

    // Verify fused port exists
    assert_eq!(net.fused_ports.len(), 1);
    let fused_name = &net.fused_ports[0];
    assert_eq!(fused_name, "PORT::RndPod->CommercialPod::#Feature<AUDITED>");

    let fused_place = net.places.iter().find(|p| p.name == *fused_name);
    assert!(
        fused_place.is_some(),
        "Fused place must exist in places arena"
    );
    let fp = fused_place.unwrap();
    assert_eq!(fp.holon_group, "FUSED_PORT");

    // Verify RndPod audit transition ok_place points to the fused place
    let audit_trans = net
        .transitions
        .iter()
        .find(|t| t.name.contains("RndPod") && t.name.contains("BUILT"));
    assert!(audit_trans.is_some());
    assert_eq!(audit_trans.unwrap().ok_place, Some(fp.id));

    // Verify CommercialPod ship transition source_place is the fused place
    let ship_trans = net
        .transitions
        .iter()
        .find(|t| t.name.contains("CommercialPod") && t.name.contains("AUDITED"));
    assert!(ship_trans.is_some());
    assert_eq!(ship_trans.unwrap().source_place, fp.id);
}

#[test]
fn test_e0501_port_type_mismatch() {
    let edl = r#"
    @enterprise MismatchCorp {
        $ledger Treasury<USD> { init: 50000, floor: 10000, role: operating }
        #entity Feature { id: String }
        ~fsm #Feature: [SPECIFIED -> BUILT -> AUDITED] end: [BUILT]

        @holon PodA(in: [#Feature<SPECIFIED>], out: [#Feature<BUILT>]) {
            *ai Builder {
                driver: "b"
                ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
            }
            #Feature<SPECIFIED> -> *Builder ok: -> #Feature<BUILT> err: ?escalate -> #Feature<SPECIFIED>
        }

        @holon PodB(in: [#Feature<AUDITED>], out: []) {
            #Feature<AUDITED> -> #Feature<SPECIFIED>
        }

        // Port mismatch: PodA.out has #Feature<BUILT>, but PodB.in expects #Feature<AUDITED>
        @PodA.out -> @PodB.in
    }
    "#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let link_res = CyberneticPetriNet::link(&ast);
    assert!(link_res.is_err());
    let err = link_res.unwrap_err();
    assert!(
        err.to_string().contains("E0501"),
        "Expected E0501 PortTypeMismatch, got: {}",
        err
    );

}

#[test]
fn test_e0606_interval_underflow() {
    let edl = r#"
    @enterprise UnderflowCorp {
        $ledger Treasury<USD> { init: 50000, floor: 10000, role: operating }
        $ledger Customer<USD> { init: 50000, floor: 0 }
        #entity Feature { id: String }
        ~fsm #Feature: [A -> B] end: [B]

        // max is 500
        ^register reg_refill<USD> { init: 100, bounds: [10..500] }

        // base is 400, but reg_refill.max is 500! 400 < 500 -> IntervalUnderflow!
        #Feature<A> -> #Feature<B>
            settle: $Customer => $Treasury(400 - ^register.reg_refill)
    }
    "#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let check_res = check_ast(&ast);
    assert!(check_res.is_err(), "Expected E0606 IntervalUnderflowError");
    let errors = check_res.unwrap_err();
    assert!(
        errors.iter().any(|e| e.code == "E0606"),
        "Expected E0606 in {:?}",
        errors
    );
}
