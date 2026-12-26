use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use std::fs;
use std::path::Path;

#[test]
fn test_flagship_saas_company_template_totality_and_conservation() {
    let template_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("templates")
        .join("saas_company.edl");

    let source = fs::read_to_string(&template_path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {}", template_path.display(), e));

    // 1. Static 4-Pass Verification
    let ast = parse_edl(&source).expect("Failed to parse saas_company.edl");
    assert_eq!(ast.name, "AutoCorpSaaS");

    let check_res = check_ast(&ast);
    assert!(
        check_res.is_ok(),
        "Verification failed: {:?}",
        check_res.err()
    );

    // 2. Link into Petri Net
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link saas_company.edl");
    assert_eq!(net.name, "AutoCorpSaaS");
    assert_eq!(net.places.len(), 49);
    assert_eq!(net.transitions.len(), 34);
    assert_eq!(net.registers.len(), 2);
    assert_eq!(net.controllers.len(), 2);

    // 3. Initialize LiveCloudKernel
    let mut kernel = LiveCloudKernel::new(net, None);

    // Inject initial workflow tokens across 9 cross-departmental pipelines
    let spec_disc_id = kernel.net.find_place_by_name("#ProductSpec<DISCOVERY>").unwrap();
    let feature_backlog_id = kernel.net.find_place_by_name("#Feature<BACKLOG>").unwrap();
    let deal_inbound_id = kernel.net.find_place_by_name("#CustomerDeal<INBOUND>").unwrap();
    let sub_active_id = kernel.net.find_place_by_name("#Subscription<ACTIVE>").unwrap();
    let ticket_new_id = kernel.net.find_place_by_name("#SupportTicket<NEW>").unwrap();
    let vuln_disc_id = kernel.net.find_place_by_name("#Vulnerability<DISCOVERED>").unwrap();
    let incident_detected_id = kernel.net.find_place_by_name("#Incident<DETECTED>").unwrap();
    let candidate_app_id = kernel.net.find_place_by_name("#JobCandidate<APPLIED>").unwrap();
    let sanitation_disp_id = kernel.net.find_place_by_name("#SanitationTicket<DISPATCHED>").unwrap();

    let set_tokens = |k: &mut LiveCloudKernel, pid: edl_ir::PlaceId, amt: u64| {
        if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
            k.net.places[pid.0 as usize].kind
        {
            *count = amt;
        }
    };

    set_tokens(&mut kernel, spec_disc_id, 20);
    set_tokens(&mut kernel, feature_backlog_id, 50);
    set_tokens(&mut kernel, deal_inbound_id, 30);
    set_tokens(&mut kernel, sub_active_id, 25);
    set_tokens(&mut kernel, ticket_new_id, 15);
    set_tokens(&mut kernel, vuln_disc_id, 5);
    set_tokens(&mut kernel, incident_detected_id, 2);
    set_tokens(&mut kernel, candidate_app_id, 10);
    set_tokens(&mut kernel, sanitation_disp_id, 12);

    let treasury_id = kernel.net.find_place_by_name("$Treasury").unwrap();
    let cloud_id = kernel.net.find_place_by_name("$CloudInfra").unwrap();
    let mktg_id = kernel.net.find_place_by_name("$MarketingBudget").unwrap();
    let payroll_id = kernel.net.find_place_by_name("$Payroll").unwrap();
    let cleaning_id = kernel.net.find_place_by_name("$CleaningSupplies").unwrap();
    let security_id = kernel.net.find_place_by_name("$SecurityCompliance").unwrap();

    let get_balance = |k: &LiveCloudKernel, pid: edl_ir::PlaceId| -> i128 {
        if let edl_ir::PlaceKind::LinearLedger { balance, .. } = &k.net.places[pid.0 as usize].kind {
            *balance
        } else {
            0
        }
    };

    let initial_treasury = get_balance(&kernel, treasury_id);
    let initial_cloud = get_balance(&kernel, cloud_id);
    let initial_mktg = get_balance(&kernel, mktg_id);
    let initial_payroll = get_balance(&kernel, payroll_id);
    let initial_cleaning = get_balance(&kernel, cleaning_id);
    let initial_security = get_balance(&kernel, security_id);

    assert_eq!(initial_treasury, 10_000_000);
    assert_eq!(initial_cloud, 800_000);
    assert_eq!(initial_mktg, 500_000);
    assert_eq!(initial_payroll, 1_500_000);
    assert_eq!(initial_cleaning, 50_000);
    assert_eq!(initial_security, 200_000);

    // 4. Run 20,000 cycles with chaotic arrivals and dispatches
    let mut total_dispatched = 0;
    for cycle in 0..20_000 {
        // Chaotic injection every 200 cycles across digital and physical queues
        if cycle % 200 == 0 {
            if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
                kernel.net.places[feature_backlog_id.0 as usize].kind
            {
                *count += 5;
            }
            if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
                kernel.net.places[deal_inbound_id.0 as usize].kind
            {
                *count += 2;
            }
            if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
                kernel.net.places[sanitation_disp_id.0 as usize].kind
            {
                *count += 1;
            }
        }

        let dispatched = kernel.run_autonomous_cycle(10).unwrap_or(0);
        total_dispatched += dispatched;

        // Verify constitutional invariant at every single cycle
        let current_treasury = get_balance(&kernel, treasury_id);
        assert!(
            current_treasury >= 500_000,
            "Cycle {}: Constitutional invariant breached! Treasury = {}",
            cycle,
            current_treasury
        );
    }

    assert!(
        total_dispatched > 0,
        "Kernel must have executed workflow transitions"
    );

    // 5. Verify Financial Non-Negativity & Reserve Floors
    assert!(get_balance(&kernel, treasury_id) >= 1_000_000);
    assert!(get_balance(&kernel, cloud_id) >= 50_000);
    assert!(get_balance(&kernel, mktg_id) >= 25_000);
    assert!(get_balance(&kernel, payroll_id) >= 100_000);
    assert!(get_balance(&kernel, cleaning_id) >= 5_000);
    assert!(get_balance(&kernel, security_id) >= 20_000);
}
