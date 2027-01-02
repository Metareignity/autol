use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;

#[test]
fn test_runtime_elastic_role_autoscaling_and_scale_to_zero() {
    let edl = r##"
@enterprise ElasticCorp {
    $ledger Operating<USD> { init: 100000, floor: 10000, burn_rate_daily: 1000, role: operating }
    #entity Feature { id: string }
    ~fsm #Feature: [BACKLOG -> DONE] end: [DONE]

    *ai ElasticDev {
        driver: "claude-code"
        headcount: 1
        wage_daily: 50
        scope: ["features/*"]
        scale: {
            min: 0,
            max: 5,
            driver: QueueDepth("#Feature<BACKLOG>"),
            target_queue_per_worker: 2,
            scale_up_step: 2,
            cooldown_sec: 120
        }
        ~dist {
            latency: LogNormal(1.0, 0.1),
            pass: Beta(99.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Feature<BACKLOG> -> *ElasticDev ok: -> #Feature<DONE> err: ?escalate -> #Feature<BACKLOG>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *ElasticDev
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"##;

    let ast = parse_edl(edl).expect("Valid EDL");
    check_ast(&ast).expect("Check passes");
    let net = CyberneticPetriNet::link(&ast).expect("Link passes");
    let mut kernel = LiveCloudKernel::new(net, None);

    let p_idx = kernel
        .net
        .find_place_by_name("#Feature<BACKLOG>")
        .expect("Find place");
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[p_idx.0 as usize].kind
    {
        *count = 5;
    }

    // Initial state: 5 backlog tokens, min_workers is 0
    assert!(kernel.role_autoscalers.contains_key("ElasticDev"));
    assert_eq!(kernel.role_autoscalers["ElasticDev"].current_active, 0);

    // First dispatch: source queue has 5 tokens -> autoscaler dynamically expands capacity!
    let receipt1 = kernel
        .try_lock_and_dispatch(edl_ir::TransitionId(0))
        .expect("Should dynamically scale up and dispatch task 1");
    assert_eq!(receipt1.actor_name.as_deref(), Some("ElasticDev"));

    // Active capacity scaled up to 2 (step is 2)
    assert_eq!(kernel.role_autoscalers["ElasticDev"].current_active, 2);
    assert_eq!(kernel.role_autoscalers["ElasticDev"].in_flight_tasks, 1);

    // Second dispatch: can accept another task
    let receipt2 = kernel
        .try_lock_and_dispatch(edl_ir::TransitionId(0))
        .expect("Should dispatch task 2 within capacity");
    assert_eq!(kernel.role_autoscalers["ElasticDev"].in_flight_tasks, 2);

    // Third dispatch: capacity saturated (2/2 active)
    let res3 = kernel.try_lock_and_dispatch(edl_ir::TransitionId(0));
    assert!(
        res3.is_err(),
        "Should be saturated when in-flight reaches active capacity"
    );
    assert!(res3.unwrap_err().to_string().contains("capacity saturated"));

    // Complete task 1
    kernel
        .commit_transition_completion(&receipt1, true, 1.0)
        .expect("Commit task 1");
    assert_eq!(kernel.role_autoscalers["ElasticDev"].in_flight_tasks, 1);

    // Complete task 2
    kernel
        .commit_transition_completion(&receipt2, true, 1.0)
        .expect("Commit task 2");
    assert_eq!(kernel.role_autoscalers["ElasticDev"].in_flight_tasks, 0);

    // Drain the remaining backlog tokens so queue is 0
    let p_idx = kernel
        .net
        .find_place_by_name("#Feature<BACKLOG>")
        .expect("Find place");
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[p_idx.0 as usize].kind
    {
        *count = 0;
    }

    // Advance clock past cooldown (120s) and burn operational expenses
    kernel
        .apply_operational_burn(150.0)
        .expect("Apply burn and advance clock");

    // After cooldown with 0 in-flight and empty queue, reaped to min_workers (0)!
    assert_eq!(
        kernel.role_autoscalers["ElasticDev"].current_active, 0,
        "Should scale back to zero after cooldown"
    );
}
