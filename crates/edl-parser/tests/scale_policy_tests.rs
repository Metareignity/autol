use edl_ast::ScalingSignalDecl;
use edl_parser::parse_edl;

#[test]
fn test_parse_actor_elastic_scale_policy() {
    let edl_source = r##"
@enterprise TestCorp {
    *ai SeniorDev {
        team: "R&D / Core Platform"
        driver: "claude-code"
        level: "L5_SeniorSoftwareEngineer"
        headcount: 1
        wage_daily: 45
        scale: {
            min: 0,
            max: 8,
            driver: QueueDepth("#Feature<BACKLOG>"),
            target_queue_per_worker: 3,
            scale_up_step: 2,
            cooldown_sec: 180,
            max_cost_rate_usd_hr: 50.0
        }
        ~dist {
            latency: LogNormal(2.0, 0.5),
            pass: Beta(98.0, 2.0),
            cost: Gamma(10.0, 1.0)
        }
    }
}
"##;

    let ast = parse_edl(edl_source).expect("Should parse actor with scale policy");
    let actor = &ast.actors[0];
    assert_eq!(actor.name, "SeniorDev");

    let policy = actor.scale_policy.as_ref().expect("Scale policy should be parsed");
    assert_eq!(policy.min_workers, 0);
    assert_eq!(policy.max_workers, 8);
    assert_eq!(policy.target_batch_size, 3.0);
    assert_eq!(policy.scale_up_step, 2);
    assert_eq!(policy.cooldown_sec, 180.0);
    assert_eq!(policy.max_spend_rate_hourly_usd, Some(50.0));

    match &policy.signal {
        Some(ScalingSignalDecl::QueueDepth(target)) => {
            assert_eq!(target, "#Feature<BACKLOG>");
        }
        other => panic!("Expected QueueDepth signal, got {:?}", other),
    }

    // Roundtrip verification via to_edl()
    let generated = actor.to_edl();
    assert!(generated.contains("scale: {"));
    assert!(generated.contains("min: 0"));
    assert!(generated.contains("max: 8"));
}

#[test]
fn test_legacy_actor_without_scale_policy_defaults_to_fixed() {
    let edl_source = r#"
@enterprise LegacyCorp {
    *ai LegacyDev {
        driver: "generic"
        headcount: 5
        wage_daily: 10
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(90.0, 10.0),
            cost: Gamma(5.0, 1.0)
        }
    }
}
"#;

    let ast = parse_edl(edl_source).expect("Should parse legacy actor");
    let actor = &ast.actors[0];
    assert!(actor.scale_policy.is_none());

    let effective = actor.effective_scale_policy();
    assert_eq!(effective.min_workers, 5);
    assert_eq!(effective.max_workers, 5);
}
