use edl_parser::parse_edl;

#[test]
fn test_roundtrip_ast_unparsing() {
    let source = r#"
@enterprise AcmeCorp {
    $ledger Operating<USD> { init: 5000000, floor: 100000 }
    $ledger Payroll<USD> { init: 200000, floor: 50000, burn_rate_daily: 5000 }

    #entity Task { id: string, priority: int }
    ~fsm #Task: [OPEN -> IN_PROGRESS -> REVIEW -> DONE] end: [DONE]

    !constitution SolvencyGuard {
        invariant: $Operating >= 50000
        audit_sep: *cfo.driver != *treasury.driver
    }

    ^register BurnMultiplier<PCT> { init: 100, bounds: [50..200] }
    ^probe RunRate { source: $Payroll, target: 4000, window_sec: 86400 }
    ^controller BurnAdjuster [PID] {
        tick_sec: 60.0
        reads: ^probe.RunRate
        writes: ^register.BurnMultiplier
        gains: { kp: 0.10, ki: 0.01, kd: 0.05 }
    }

    *ai developer {
        headcount: 5
        shifts: 3
        wage_daily: 400
        driver: "gemini-1.5-pro"
        ~dist {
            latency: LogNormal(2.5, 0.5),
            pass: Beta(9.0, 1.0),
            cost: Gamma(10.0, 2.0)
        }
    }

    *human cfo {
        headcount: 1
        shifts: 1
        wage_daily: 1200
        driver: "human"
        ~dist {
            latency: LogNormal(4.0, 0.8),
            pass: Beta(9.5, 0.5),
            cost: Gamma(20.0, 5.0)
        }
    }

    *machine treasury {
        headcount: 1
        shifts: 1
        wage_daily: 50
        driver: "treasury-service"
        ~dist {
            latency: LogNormal(0.5, 0.1),
            pass: Beta(9.9, 0.1),
            cost: Gamma(1.0, 0.2)
        }
    }

    #Task<OPEN> -> *developer
        spend: $Operating => 200
        ok: -> #Task<IN_PROGRESS>
        err: ?escalate -> #Task<OPEN>

    #Task<IN_PROGRESS> -> *cfo
        spend: $Operating => 500
        guard: !SolvencyGuard.Operating
        ok: -> #Task<REVIEW>
        err: ?escalate -> #Task<OPEN>

    #Task<REVIEW> -> #Task<DONE>
        settle: $Operating => $Payroll (500)
}
"#;

    let ast1 = parse_edl(source).expect("ast1 parsing should succeed");
    let unparsed_edl = ast1.to_edl();
    let ast2 = parse_edl(&unparsed_edl).expect("ast2 parsing unparsed EDL should succeed");

    assert_eq!(ast1.name, ast2.name);
    assert_eq!(ast1.ledgers.len(), ast2.ledgers.len());
    for (l1, l2) in ast1.ledgers.iter().zip(ast2.ledgers.iter()) {
        assert_eq!(l1.name, l2.name);
        assert_eq!(l1.unit, l2.unit);
        assert_eq!(l1.init, l2.init);
        assert_eq!(l1.floor, l2.floor);
    }

    assert_eq!(ast1.entities.len(), ast2.entities.len());
    for (e1, e2) in ast1.entities.iter().zip(ast2.entities.iter()) {
        assert_eq!(e1.name, e2.name);
        assert_eq!(e1.fields, e2.fields);
    }

    assert_eq!(ast1.fsms.len(), ast2.fsms.len());
    for (f1, f2) in ast1.fsms.iter().zip(ast2.fsms.iter()) {
        assert_eq!(f1.entity, f2.entity);
        assert_eq!(f1.states, f2.states);
    }

    assert_eq!(ast1.constitutions.len(), ast2.constitutions.len());
    assert_eq!(ast1.registers.len(), ast2.registers.len());
    assert_eq!(ast1.probes.len(), ast2.probes.len());
    assert_eq!(ast1.controllers.len(), ast2.controllers.len());
    assert_eq!(ast1.actors.len(), ast2.actors.len());
    assert_eq!(ast1.transitions.len(), ast2.transitions.len());

    for (t1, t2) in ast1.transitions.iter().zip(ast2.transitions.iter()) {
        assert_eq!(t1.source, t2.source);
        assert_eq!(t1.target, t2.target);
        assert_eq!(t1.spends.len(), t2.spends.len());
        assert_eq!(t1.ok_target, t2.ok_target);
        assert_eq!(t1.err_target, t2.err_target);
        assert_eq!(t1.settles.len(), t2.settles.len());
    }
}

#[test]
fn test_roundtrip_complex_controllers_and_holons() {
    let source = r#"
@enterprise ComplexEnterprise {
    $ledger Treasury<USD> { init: 10000000, floor: 500000, role: operating }
    $ledger CloudSpend<USD> { init: 500000, floor: 10000, burn_rate_daily: 2000 }

    #entity WorkItem { id: string, size: int }
    ~fsm #WorkItem: [BACKLOG -> SPRINT -> DEPLOY -> VERIFIED] end: [VERIFIED]

    ^register ScaleFactor<PCT> { init: 100, bounds: [20..300] }
    ^register RiskMultiplier<PCT> { init: 50, bounds: [10..100] }

    ^probe QueueLength { source: #WorkItem<BACKLOG>, target: 10, window_sec: 300 }
    ^probe SpendVelocity { source: $CloudSpend, target: 500, window_sec: 3600 }

    ^controller AimdScaler [AIMD] {
        tick_sec: 30.0
        reads: ^probe.QueueLength
        writes: ^register.ScaleFactor
        aimd: { step: 5, backoff: 0.80, threshold: 25.00 }
    }

    ^controller KellyAllocator [Kelly] {
        tick_sec: 60.0
        reads: ^probe.SpendVelocity
        writes: ^register.RiskMultiplier
        fraction: 0.25
    }

    *ai engineer {
        headcount: 10
        shifts: 3
        wage_daily: 350
        driver: "claude-3-5-sonnet"
        ~dist {
            latency: LogNormal(2.0, 0.4),
            pass: Beta(9.2, 0.8),
            cost: Gamma(15.0, 2.5)
        }
    }

    #WorkItem<BACKLOG> -> *engineer
        spend: $Treasury => 300
        ok: -> #WorkItem<SPRINT>
        err: ?escalate -> #WorkItem<BACKLOG>

    #WorkItem<SPRINT> -> #WorkItem<DEPLOY>
        settle_net: $Treasury => $CloudSpend (150)

    #WorkItem<DEPLOY> -> #WorkItem<VERIFIED>
        inhibited_by: #WorkItem<BACKLOG>
}
"#;

    let ast1 = parse_edl(source).expect("ast1 parsing should succeed");
    let unparsed = ast1.to_edl();
    let ast2 = parse_edl(&unparsed).expect("ast2 parsing should succeed");

    assert_eq!(ast1.name, ast2.name);
    assert_eq!(ast1.controllers.len(), ast2.controllers.len());
    assert_eq!(ast1.transitions.len(), ast2.transitions.len());
    assert_eq!(ast1.transitions[2].inhibitors.len(), 1);
}

#[test]
fn test_actor_persistent_workspace_and_mcp_capabilities() {
    let source = r#"
@enterprise AutonomousCorp {
    $ledger Treasury<USD> { init: 1000000, floor: 50000, role: operating }
    #entity Task { id: string }
    ~fsm #Task: [INIT -> DONE] end: [DONE]

    *ai backend_dev {
        headcount: 2
        shifts: 3
        wage_daily: 500
        level: "L5"
        workspace: "target/workspaces/backend"
        persistence: durable
        allow_tools: ["github:*", "cargo:*", "filesystem:read*"]
        deny_tools: ["stripe:*", "shell:rm*"]
        spend_cap: $Treasury => 5000
        accounts: ["agy_acc_1", "agy_acc_2"]
        driver: "antigravity-worker-1"
        ~dist {
            latency: LogNormal(1.5, 0.3),
            pass: Beta(9.5, 0.5),
            cost: Gamma(5.0, 1.0)
        }
    }

    #Task<INIT> -> *backend_dev
        ok: -> #Task<DONE>
}
"#;

    let ast1 = parse_edl(source).expect("ast1 parsing should succeed");
    let actor = &ast1.actors[0];
    assert_eq!(actor.name, "backend_dev");
    assert_eq!(actor.workspace.as_deref(), Some("target/workspaces/backend"));
    assert!(actor.persistence);
    assert_eq!(actor.allow_tools, vec!["github:*", "cargo:*", "filesystem:read*"]);
    assert_eq!(actor.deny_tools, vec!["stripe:*", "shell:rm*"]);
    assert_eq!(actor.spend_cap, Some(("Treasury".to_string(), 5000)));
    assert_eq!(actor.accounts, vec!["agy_acc_1", "agy_acc_2"]);

    let unparsed = ast1.to_edl();
    let ast2 = parse_edl(&unparsed).expect("ast2 parsing should succeed");
    let actor2 = &ast2.actors[0];
    assert_eq!(actor.name, actor2.name);
    assert_eq!(actor.workspace, actor2.workspace);
    assert_eq!(actor.persistence, actor2.persistence);
    assert_eq!(actor.allow_tools, actor2.allow_tools);
    assert_eq!(actor.deny_tools, actor2.deny_tools);
    assert_eq!(actor.spend_cap, actor2.spend_cap);
    assert_eq!(actor.accounts, actor2.accounts);
}


