use edl_checker::check_ast;
use edl_parser::parse_edl;

#[test]
fn test_alphabet_inc_totality_verification() {
    let edl = include_str!("../../../examples/alphabet_inc.edl");
    let ast = parse_edl(edl).expect("Failed to parse examples/alphabet_inc.edl");

    let res = check_ast(&ast);
    assert!(
        res.is_ok(),
        "Static verification of Alphabet Inc failed: {:?}",
        res.err()
    );

    // Verify holding structure
    assert_eq!(ast.name, "AlphabetInc");

    // Verify top-level & nested ledgers exist in canonicalized AST
    let ledger_names: Vec<&str> = ast.ledgers.iter().map(|l| l.name.as_str()).collect();
    assert!(ledger_names.contains(&"AlphabetTreasury"));
    assert!(ledger_names.contains(&"GoogleServices_ServicesOperatingCash"));
    assert!(ledger_names.contains(&"GoogleCloud_CloudOperatingPool"));
    assert!(ledger_names.contains(&"GoogleDeepMind_DeepMindComputeBudget"));
    assert!(ledger_names.contains(&"GoogleDeepMind_IsomorphicLabs_IsomorphicDiscoveryBudget"));
    assert!(ledger_names.contains(&"OtherBets_OtherBetsEscrowPool"));
    assert!(ledger_names.contains(&"OtherBets_Waymo_WaymoFleetReserve"));
    assert!(ledger_names.contains(&"OtherBets_Intrinsic_IntrinsicRoboticsFund"));
    assert!(ledger_names.contains(&"OtherBets_GFiber_GFiberNetworkFund"));
    assert!(ledger_names.contains(&"AlphabetVentures_VenturesFund"));
    assert!(ledger_names.contains(&"PhysicalFacilitiesAndRealEstate_FacilitiesOperatingCash"));
    assert!(ledger_names.contains(&"GlobalReliabilityPod_GlobalInfrastructureBudget"));

    // Verify localized subsidiary constitutions exist
    let constitution_names: Vec<&str> = ast.constitutions.iter().map(|c| c.name.as_str()).collect();
    assert!(constitution_names.contains(&"AlphabetHoldingBylaws"));
    assert!(constitution_names.contains(&"GoogleServices_GoogleServicesCharter"));
    assert!(constitution_names.contains(&"GoogleCloud_CloudSlaGuarantee"));
    assert!(constitution_names.contains(&"GoogleDeepMind_FrontierSafetyFramework"));
    assert!(constitution_names.contains(&"OtherBets_OtherBetsFiduciaryFloor"));
    assert!(constitution_names.contains(&"OtherBets_Waymo_WaymoSafetyStandard"));
    assert!(
        constitution_names.contains(&"PhysicalFacilitiesAndRealEstate_FacilitiesLifeSafetyCharter")
    );

    // Verify key actors across human, AI, and machines
    let actor_names: Vec<&str> = ast.actors.iter().map(|a| a.name.as_str()).collect();
    assert!(actor_names.contains(&"SundarPichaiCEO"));
    assert!(actor_names.contains(&"LarryPageFounder"));
    assert!(actor_names.contains(&"ChiefFinancialOfficer"));
    assert!(actor_names.contains(&"ChiefLegalOfficer"));
    assert!(actor_names.contains(&"ChiefAccountingOfficer"));
    assert!(actor_names.contains(&"FoundersExecutiveTrust"));
    assert!(actor_names.contains(&"GoogleCloud_CloudEnterpriseSalesVP"));
    assert!(actor_names.contains(&"GoogleServices_DevicesAndHardware_TsmcSiliconFoundry"));
    assert!(actor_names.contains(&"GoogleServices_SearchAndAds_AdPolicyEngine"));
    assert!(actor_names.contains(&"GoogleServices_GoogleWorkspace_WorkspaceGeneralManager"));
    assert!(actor_names.contains(&"GoogleServices_GoogleMapsAndGeo_GoogleMapsVP"));
    assert!(actor_names.contains(&"GoogleDeepMind_FrontierAlignmentRedTeam"));
    assert!(actor_names.contains(&"GoogleDeepMind_IsomorphicLabs_IsomorphicChiefScientist"));
    assert!(actor_names.contains(&"OtherBets_Waymo_WaymoDriverGen6"));
    assert!(actor_names.contains(&"OtherBets_Intrinsic_IntrinsicCEO"));
    assert!(actor_names.contains(&"OtherBets_GFiber_GFiberGeneralManager"));
    assert!(actor_names.contains(&"OtherBets_XMoonshotFactory_AstroTellerCaptain"));
    assert!(actor_names.contains(&"PhysicalFacilitiesAndRealEstate_TvcCleanroomJanitor"));
    assert!(actor_names.contains(&"PhysicalFacilitiesAndRealEstate_TvcCampusSecurityGuard"));
    assert!(actor_names.contains(&"PhysicalFacilitiesAndRealEstate_TvcHvacMechanicalTechnician"));
    assert!(actor_names.contains(&"PhysicalFacilitiesAndRealEstate_TvcCulinaryFoodService"));
    assert!(actor_names.contains(&"PhysicalFacilitiesAndRealEstate_ExecutiveFacilitiesDirector"));
    assert!(actor_names.contains(&"GlobalReliabilityPod_CritiqueCodeReviewer"));

    // Verify exact headcount sums match SEC 10-K and workforce disclosures
    assert_eq!(
        ast.total_fte_headcount(),
        190_820,
        "Total FTEs must match SEC 10-K consolidated filing"
    );
    assert_eq!(
        ast.total_tvc_headcount(),
        130_000,
        "Total TVCs must match workforce disclosures"
    );
    assert_eq!(
        ast.total_human_headcount(),
        320_820,
        "Total human headcount must be exactly 320,820"
    );
}

#[test]
fn test_alphabet_inc_actor_transition_coverage() {
    let edl = include_str!("../../../examples/alphabet_inc.edl");
    let ast = parse_edl(edl).expect("Failed to parse examples/alphabet_inc.edl");

    let mut total_actors = std::collections::HashSet::new();
    for a in &ast.actors {
        total_actors.insert(a.name.clone());
    }

    let mut bound_actors = std::collections::HashSet::new();
    let collect_t = |transitions: &[edl_ast::TransitionDecl],
                     bound: &mut std::collections::HashSet<String>| {
        for t in transitions {
            if let edl_ast::TransitionTarget::Actor(ref aname) = t.target {
                bound.insert(aname.clone());
            }
        }
    };

    let mut all_transitions = Vec::new();
    for t in &ast.transitions {
        all_transitions.push(t.clone());
    }
    for h in ast.all_holons_flattened() {
        for t in &h.transitions {
            all_transitions.push(t.clone());
        }
    }

    collect_t(&all_transitions, &mut bound_actors);

    println!("\n=== ACTOR TRANSITION COVERAGE ===");
    println!("Total defined actors: {}", total_actors.len());
    println!("Bound in transitions: {}", bound_actors.len());
    let mut unbound: Vec<_> = total_actors.difference(&bound_actors).collect();
    unbound.sort();
    println!(
        "Unbound actors (not directly targeting transitions): {}",
        unbound.len()
    );
    for u in &unbound {
        println!("  - {}", u);
    }
}

#[test]
fn test_fractal_conglomerate_4_tier_nesting() {
    let edl = include_str!("../../../examples/fractal_conglomerate.edl");
    let ast = parse_edl(edl).expect("Failed to parse examples/fractal_conglomerate.edl");

    let res = check_ast(&ast);
    assert!(
        res.is_ok(),
        "Static verification of Fractal Conglomerate failed: {:?}",
        res.err()
    );

    // Verify 4-tier deep canonical names
    let ledger_names: Vec<&str> = ast.ledgers.iter().map(|l| l.name.as_str()).collect();
    assert!(ledger_names.contains(&"ConglomerateTreasury")); // Tier 0
    assert!(ledger_names.contains(&"EnergyDivision_EnergyCash")); // Tier 1
    assert!(ledger_names.contains(&"EnergyDivision_SolarFleetCorp_SolarTreasury")); // Tier 2
    assert!(ledger_names.contains(&"EnergyDivision_SolarFleetCorp_MicroGridPod_BatteryReserve")); // Tier 3 (4th level)

    let constitution_names: Vec<&str> = ast.constitutions.iter().map(|c| c.name.as_str()).collect();
    assert!(constitution_names
        .contains(&"EnergyDivision_SolarFleetCorp_MicroGridPod_BatterySolvencyLock"));
}
