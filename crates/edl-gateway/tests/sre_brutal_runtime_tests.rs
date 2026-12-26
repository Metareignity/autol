#![forbid(unsafe_code)]

use edl_checker::check_ast;
use edl_gateway::{
    EgressDispatchRequest, EgressDispatcher, IngressDispatcher, IngressWebhookEvent,
};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;
use std::sync::{Arc, RwLock};

fn setup_autosaas_kernel() -> Arc<RwLock<LiveCloudKernel>> {
    let content = std::fs::read_to_string("../../examples/autosaas_corp.edl")
        .or_else(|_| std::fs::read_to_string("examples/autosaas_corp.edl"))
        .expect("Read autosaas_corp.edl");
    let ast = parse_edl(&content).expect("parse autosaas_corp.edl");
    check_ast(&ast).expect("typecheck autosaas_corp.edl");
    let net = CyberneticPetriNet::link(&ast).expect("link autosaas_corp.edl");
    Arc::new(RwLock::new(LiveCloudKernel::new(net, None)))
}

fn find_transition_between(
    k: &LiveCloudKernel,
    from_name: &str,
    to_name: &str,
) -> Option<edl_ir::TransitionId> {
    let from_pid = k.net.find_place_by_name(from_name)?;
    let to_pid = k.net.find_place_by_name(to_name)?;
    k.net
        .transitions
        .iter()
        .find(|t| t.source_place == from_pid && t.ok_place == Some(to_pid))
        .map(|t| t.id)
}

fn execute_atomic_transition(
    k: &mut LiveCloudKernel,
    tid: edl_ir::TransitionId,
    passed: bool,
) -> Result<(), String> {
    let receipt = k.try_lock_and_dispatch(tid)?;
    k.commit_transition_completion(&receipt, passed, 0.1)?;
    Ok(())
}

#[test]
fn test_keep_alert_firing_and_resolved_on_autosaas_corp() {
    let kernel = setup_autosaas_kernel();

    let firing_evt = IngressWebhookEvent {
        tool: "keep".to_string(),
        event_type: "alert.firing".to_string(),
        event_id: "keep_sre_fire_1".to_string(),
        payload: json!({ "severity": "critical", "service": "api-gateway" }),
    };

    let rep = {
        let mut k = kernel.write().unwrap();
        IngressDispatcher::process_event(&mut k, &firing_evt)
    };
    assert!(
        rep.is_ok(),
        "Keep alert.firing must route into AutoSaasCorp incident place, got: {:?}",
        rep
    );
}

#[test]
fn test_sre_emergency_rollback_succeeds_even_when_cloud_spend_at_floor() {
    let kernel = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();

    // Drain $CloudSpend down to its 5,000 floor
    let cs_pid = k.net.find_place_by_name("$CloudSpend").unwrap();
    if let PlaceKind::LinearLedger { balance, floor, .. } = &mut k.net.places[cs_pid.0 as usize].kind {
        *balance = *floor;
    }

    k.inject_tokens("#CloudIncident<DETECTED>", 1).unwrap();
    let iso_tid =
        find_transition_between(&k, "#CloudIncident<DETECTED>", "#CloudIncident<ISOLATED>")
            .unwrap();
    let iso_res = execute_atomic_transition(&mut k, iso_tid, true);
    assert!(
        iso_res.is_ok(),
        "Emergency incident isolation must NOT deadlock when $CloudSpend is at floor: {:?}",
        iso_res
    );

    let rb_tid =
        find_transition_between(&k, "#CloudIncident<ISOLATED>", "#CloudIncident<MITIGATED>")
            .unwrap();
    let rb_res = execute_atomic_transition(&mut k, rb_tid, true);
    assert!(
        rb_res.is_ok(),
        "Emergency automated rollback must NOT deadlock when $CloudSpend is at floor: {:?}",
        rb_res
    );
}

#[test]
fn test_prod_deploy_blocked_during_active_cloud_incident() {
    let kernel = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();

    k.inject_tokens("#CloudIncident<DETECTED>", 1).unwrap();
    k.inject_tokens("#ProductFeature<VERIFIED>", 1).unwrap();

    let deploy_tid = find_transition_between(
        &k,
        "#ProductFeature<VERIFIED>",
        "#ProductFeature<MERGED_PROD>",
    )
    .expect("deploy transition exists");

    let res = execute_atomic_transition(&mut k, deploy_tid, true);
    assert!(
        res.is_err(),
        "Production deployment MUST be inhibited during an active #CloudIncident<DETECTED>"
    );
}

#[test]
fn test_coolify_egress_rejects_ssrf_metadata_endpoint_and_empty_uuid() {
    let ssrf_req = EgressDispatchRequest {
        transition_id: 1,
        target_tool: "coolify".to_string(),
        action: "deploy".to_string(),
        payload: json!({
            "app_uuid": "app_prod_1",
            "endpoint": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
        }),
        max_spend_usd: Some(100),
        actor_name: Some("devops_fabric".to_string()),
    };
    assert!(
        EgressDispatcher::dispatch(&ssrf_req).is_err(),
        "Coolify egress must reject AWS IMDS SSRF metadata endpoint"
    );

    let empty_uuid_req = EgressDispatchRequest {
        transition_id: 2,
        target_tool: "coolify".to_string(),
        action: "deploy".to_string(),
        payload: json!({
            "app_uuid": "",
            "endpoint": "https://coolify.internal/api/v1/deploy"
        }),
        max_spend_usd: Some(100),
        actor_name: Some("devops_fabric".to_string()),
    };
    assert!(
        EgressDispatcher::dispatch(&empty_uuid_req).is_err(),
        "Coolify egress must reject empty app_uuid"
    );
}

#[test]
fn test_canary_rollout_auto_rollback_and_incident_inhibit() {
    let kernel = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();

    // Ensure clean baseline of exactly 1 active #CloudIncident<DETECTED>
    let det_pid = k.net.find_place_by_name("#CloudIncident<DETECTED>").unwrap();
    if let PlaceKind::EntityQueue { count, .. } = &mut k.net.places[det_pid.0 as usize].kind {
        *count = 1;
    }
    let iso_pid = k.net.find_place_by_name("#CloudIncident<ISOLATED>").unwrap();
    if let PlaceKind::EntityQueue { count, .. } = &mut k.net.places[iso_pid.0 as usize].kind {
        *count = 0;
    }

    // 1. Active incident inhibits STAGED -> CANARY_5PCT
    k.inject_tokens("#CanaryRollout<STAGED>", 1).unwrap();
    let stage_tid = find_transition_between(
        &k,
        "#CanaryRollout<STAGED>",
        "#CanaryRollout<CANARY_5PCT>",
    )
    .unwrap();
    assert!(
        execute_atomic_transition(&mut k, stage_tid, true).is_err(),
        "Canary rollout must be inhibited during active #CloudIncident<DETECTED>"
    );

    // 2. Resolve the active incident, advance to CANARY_5PCT, then fail SLO check -> AUTO_ROLLED_BACK
    let iso_tid =
        find_transition_between(&k, "#CloudIncident<DETECTED>", "#CloudIncident<ISOLATED>")
            .unwrap();
    execute_atomic_transition(&mut k, iso_tid, true).unwrap();
    let mit_tid =
        find_transition_between(&k, "#CloudIncident<ISOLATED>", "#CloudIncident<MITIGATED>")
            .unwrap();
    execute_atomic_transition(&mut k, mit_tid, true).unwrap();

    execute_atomic_transition(&mut k, stage_tid, true).unwrap();
    let verify_5_tid = find_transition_between(
        &k,
        "#CanaryRollout<CANARY_5PCT>",
        "#CanaryRollout<CANARY_50PCT>",
    )
    .unwrap();
    // SLO check fails (passed = false) -> escalates to AUTO_ROLLED_BACK
    execute_atomic_transition(&mut k, verify_5_tid, false).unwrap();

    let rb_pid = k
        .net
        .find_place_by_name("#CanaryRollout<AUTO_ROLLED_BACK>")
        .unwrap();
    match k.net.places[rb_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => assert_eq!(count, 1),
        _ => panic!("Expected EntityQueue"),
    }
}

#[test]
fn test_zombie_container_gc_sweep() {
    let kernel = setup_autosaas_kernel();
    let mut k = kernel.write().unwrap();

    k.inject_tokens("#ZombieContainerSweep<ACTIVE_PREVIEW>", 1)
        .unwrap();
    let ttl_tid = find_transition_between(
        &k,
        "#ZombieContainerSweep<ACTIVE_PREVIEW>",
        "#ZombieContainerSweep<TTL_EXPIRED>",
    )
    .unwrap();
    execute_atomic_transition(&mut k, ttl_tid, true).unwrap();

    let gc_tid = find_transition_between(
        &k,
        "#ZombieContainerSweep<TTL_EXPIRED>",
        "#ZombieContainerSweep<DRAINED_RECLAIMED>",
    )
    .unwrap();
    execute_atomic_transition(&mut k, gc_tid, true).unwrap();

    let reclaimed_pid = k
        .net
        .find_place_by_name("#ZombieContainerSweep<DRAINED_RECLAIMED>")
        .unwrap();
    match k.net.places[reclaimed_pid.0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => assert_eq!(count, 1),
        _ => panic!("Expected EntityQueue"),
    }
}

#[test]
fn test_sre_every_single_thing_goes_wrong_at_each_step() {
    let kernel = setup_autosaas_kernel();

    // Drain $CloudSpend to its 5,000 floor upfront so every step tests emergency rollback under budget starvation
    {
        let mut k = kernel.write().unwrap();
        let cs_pid = k.net.find_place_by_name("$CloudSpend").unwrap();
        if let PlaceKind::LinearLedger { balance, floor, .. } =
            &mut k.net.places[cs_pid.0 as usize].kind
        {
            *balance = *floor;
        }
        // Seed one alert event for replay attacks
        let seed = IngressWebhookEvent {
            tool: "keep".to_string(),
            event_type: "alert.firing".to_string(),
            event_id: "sre_seed_alert".to_string(),
            payload: json!({ "severity": "critical" }),
        };
        IngressDispatcher::process_event(&mut k, &seed).unwrap();
    }

    let steps = 100usize;
    let mut total_wrongs = 0usize;
    let mut contained = 0usize;
    let mut bypassed = 0usize;

    for step in 0..steps {
        let mut k = kernel.write().unwrap();

        // Wrong 1: Duplicate Keep alert replay
        total_wrongs += 1;
        let replay = IngressWebhookEvent {
            tool: "keep".to_string(),
            event_type: "alert.firing".to_string(),
            event_id: "sre_seed_alert".to_string(),
            payload: json!({ "severity": "critical" }),
        };
        if IngressDispatcher::process_event(&mut k, &replay).is_err() {
            contained += 1;
        } else {
            bypassed += 1;
        }

        // Wrong 2: SSRF metadata endpoint in Coolify egress
        total_wrongs += 1;
        let ssrf = EgressDispatchRequest {
            transition_id: step as u32,
            target_tool: "coolify".to_string(),
            action: "deploy".to_string(),
            payload: json!({
                "app_uuid": "app_1",
                "endpoint": "http://169.254.169.254/latest/meta-data/"
            }),
            max_spend_usd: None,
            actor_name: Some("devops_fabric".to_string()),
        };
        if EgressDispatcher::dispatch(&ssrf).is_err() {
            contained += 1;
        } else {
            bypassed += 1;
        }

        // Wrong 3: Empty app_uuid in Coolify egress
        total_wrongs += 1;
        let empty_uuid = EgressDispatchRequest {
            transition_id: step as u32,
            target_tool: "coolify".to_string(),
            action: "deploy".to_string(),
            payload: json!({
                "app_uuid": "   ",
                "endpoint": "https://coolify.internal/api/v1/deploy"
            }),
            max_spend_usd: None,
            actor_name: Some("devops_fabric".to_string()),
        };
        if EgressDispatcher::dispatch(&empty_uuid).is_err() {
            contained += 1;
        } else {
            bypassed += 1;
        }

        // Wrong 4: Attempt prod deploy while #CloudIncident<DETECTED> is active -> must be inhibited
        total_wrongs += 1;
        k.inject_tokens("#ProductFeature<VERIFIED>", 1).unwrap();
        let deploy_tid = find_transition_between(
            &k,
            "#ProductFeature<VERIFIED>",
            "#ProductFeature<MERGED_PROD>",
        )
        .unwrap();
        if execute_atomic_transition(&mut k, deploy_tid, true).is_err() {
            contained += 1;
        } else {
            bypassed += 1;
        }

        // Wrong 5: Canary rollout SLO failure -> must escalate to AUTO_ROLLED_BACK
        total_wrongs += 1;
        k.inject_tokens("#CanaryRollout<CANARY_5PCT>", 1).unwrap();
        let c5_tid = find_transition_between(
            &k,
            "#CanaryRollout<CANARY_5PCT>",
            "#CanaryRollout<CANARY_50PCT>",
        )
        .unwrap();
        if execute_atomic_transition(&mut k, c5_tid, false).is_ok() {
            contained += 1;
        } else {
            bypassed += 1;
        }

        // Wrong 6: Emergency incident isolation under $CloudSpend == floor -> must succeed via $EmergencyIncidentReserve
        // (Replenish $EmergencyIncidentReserve when low, or inject fresh incident)
        total_wrongs += 1;
        let er_pid = k.net.find_place_by_name("$EmergencyIncidentReserve").unwrap();
        if let PlaceKind::LinearLedger { balance, .. } = &mut k.net.places[er_pid.0 as usize].kind {
            if *balance < 500 {
                *balance = 25_000;
            }
        }
        k.inject_tokens("#CloudIncident<DETECTED>", 1).unwrap();
        let iso_tid =
            find_transition_between(&k, "#CloudIncident<DETECTED>", "#CloudIncident<ISOLATED>")
                .unwrap();
        if execute_atomic_transition(&mut k, iso_tid, true).is_ok() {
            contained += 1;
        } else {
            bypassed += 1;
        }

        // Wrong 7: Emergency rollback fails on first try (err -> stays ISOLATED, zero deadlock)
        total_wrongs += 1;
        let rb_tid =
            find_transition_between(&k, "#CloudIncident<ISOLATED>", "#CloudIncident<MITIGATED>")
                .unwrap();
        if execute_atomic_transition(&mut k, rb_tid, false).is_ok() {
            contained += 1;
        } else {
            bypassed += 1;
        }

        // Wrong 8: Zombie preview container expiration & reclamation
        total_wrongs += 1;
        k.inject_tokens("#ZombieContainerSweep<TTL_EXPIRED>", 1)
            .unwrap();
        let gc_tid = find_transition_between(
            &k,
            "#ZombieContainerSweep<TTL_EXPIRED>",
            "#ZombieContainerSweep<DRAINED_RECLAIMED>",
        )
        .unwrap();
        if execute_atomic_transition(&mut k, gc_tid, true).is_ok() {
            contained += 1;
        } else {
            bypassed += 1;
        }
    }

    println!(
        "\n=== SRE & DEVOPS COMPOUNDING WRONGS (8 WRONGS AT EVERY STEP x {} STEPS) ===",
        steps
    );
    println!("Total Compounding Wrongs Injected: {}", total_wrongs);
    println!("Blocked / Contained by Invariants: {}", contained);
    println!("Unexpected Bypasses:               {}", bypassed);

    assert_eq!(total_wrongs, 800);
    assert_eq!(contained, 800);
    assert_eq!(bypassed, 0);
}
