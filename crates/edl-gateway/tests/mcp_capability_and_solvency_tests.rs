use edl_checker::check_ast;
use edl_gateway::{
    ActorCapabilityRegistry, AlwaysExpose, McpMultiplexer, McpServer,
    McpUpstreamConfig, MockTransport, SolvencyGuard, ToolDefinition,
};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;
use std::sync::{Arc, RwLock};

fn setup_enterprise_and_mcp_server() -> (McpServer, Arc<McpMultiplexer>, Arc<RwLock<LiveCloudKernel>>) {
    let source = r#"
@enterprise FinTechCorp {
    $ledger Treasury<USD> { init: 1000, floor: 200, role: operating }
    #entity Task { id: string }
    ~fsm #Task: [OPEN -> CLOSED] end: [CLOSED]
    #entity Termination { id: string }
    ~fsm #Termination: [OPEN -> REVOKED] end: [REVOKED]
    *human oversight {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "human"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 1.0) }
    }
    #Termination<OPEN> -> *oversight
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Termination<REVOKED>
        err: ?escalate -> #Termination<OPEN>
    !revoke_on #Termination<REVOKED> performer

    *ai junior_dev {
        headcount: 1
        shifts: 1
        wage_daily: 200
        driver: "claude-haiku"
        allow_tools: ["github:*", "fs:*"]
        deny_tools: ["stripe:*"]
        spend_cap: $Treasury => 100
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(5.0, 1.0)
        }
    }

    *ai senior_treasurer {
        headcount: 1
        shifts: 1
        wage_daily: 800
        driver: "claude-sonnet"
        allow_tools: ["stripe:*", "github:*", "fs:*", "treasury:payout"]
        deny_tools: ["treasury:direct_withdraw"]
        spend_cap: $Treasury => 800
        ~dist {
            latency: LogNormal(2.0, 0.5),
            pass: Beta(9.5, 0.5),
            cost: Gamma(10.0, 2.0)
        }
    }

    #Task<OPEN> -> *junior_dev
        ok: -> #Task<CLOSED>
        err: ?escalate -> #Task<OPEN>
}
"#;

    let ast = parse_edl(source).expect("parse edl");
    check_ast(&ast).expect("typecheck");
    let net = CyberneticPetriNet::link(&ast).expect("link");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    let multiplexer = Arc::new(McpMultiplexer::new("__"));

    // Register GitHub tools
    let gh_tools = vec![
        ToolDefinition {
            name: "create_pr".to_string(),
            description: "Creates PR".to_string(),
            input_schema: json!({ "type": "object" }),
        },
    ];
    multiplexer
        .register_upstream(
            McpUpstreamConfig {
                name: "github".to_string(),
                command: None,
                args: None,
                env: None,
                url: None,
                headers: None,
                always_expose: AlwaysExpose::Bool(true),
                cost_ledger: None,
                cost_per_call: None,
            },
            Arc::new(MockTransport::new(gh_tools)),
        )
        .expect("reg gh");

    // Register Stripe tools (with financial cost)
    let stripe_tools = vec![
        ToolDefinition {
            name: "charge".to_string(),
            description: "Charges money".to_string(),
            input_schema: json!({ "type": "object" }),
        },
    ];
    multiplexer
        .register_upstream(
            McpUpstreamConfig {
                name: "stripe".to_string(),
                command: None,
                args: None,
                env: None,
                url: None,
                headers: None,
                always_expose: AlwaysExpose::Bool(true),
                cost_ledger: Some("Treasury".to_string()),
                cost_per_call: Some(75), // $75 per call
            },
            Arc::new(MockTransport::new(stripe_tools)),
        )
        .expect("reg stripe");

    let capability_registry = Arc::new(ActorCapabilityRegistry::from_enterprise_ast(&ast));
    let solvency_guard = Arc::new(SolvencyGuard::new("FinTechCorp"));

    let server = McpServer::new(kernel.clone(), "FinTechCorp")
        .with_multiplexer(multiplexer.clone())
        .with_capabilities(capability_registry)
        .with_solvency(solvency_guard);

    (server, multiplexer, kernel)
}

#[test]
fn test_mcp_rbac_capability_enforcement() {
    let (server, _, _) = setup_enterprise_and_mcp_server();

    // 1. junior_dev should be allowed to call github__create_pr
    let req_allowed = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "github__create_pr",
            "arguments": {
                "actor_name": "junior_dev",
                "title": "Fix bug"
            }
        }
    });

    let resp = server
        .handle_request(&serde_json::to_vec(&req_allowed).unwrap())
        .expect("request handling");
    assert!(resp.error.is_none(), "junior_dev should be allowed github tool: {:?}", resp.error);
    assert!(resp.result.is_some());

    // 2. junior_dev should be FORBIDDEN from calling stripe__charge
    let req_denied = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "stripe__charge",
            "arguments": {
                "actor_name": "junior_dev",
                "amount": 50
            }
        }
    });

    let resp = server
        .handle_request(&serde_json::to_vec(&req_denied).unwrap())
        .expect("request handling");
    assert!(resp.error.is_some(), "junior_dev must be blocked from calling stripe tool");
    let err = resp.error.unwrap();
    assert_eq!(err.code, -32600);
    assert!(err.message.contains("ACCESS_DENIED"));
    assert!(err.message.contains("unauthorized for actor role 'junior_dev'"));
}

#[test]
fn test_mcp_solvency_budget_and_floor_enforcement() {
    let (server, _, kernel) = setup_enterprise_and_mcp_server();

    // senior_treasurer is allowed to call stripe__charge ($75 cost per call)
    // Budget cap for senior_treasurer is $800. Initial Treasury is $1000, floor is $200.

    // Call 1: $75 spend -> Treasury becomes $925. (Allowed)
    let req1 = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "stripe__charge",
            "arguments": {
                "actor_name": "senior_treasurer",
                "amount": 75
            }
        }
    });
    let resp1 = server.handle_request(&serde_json::to_vec(&req1).unwrap()).expect("req 1");
    assert!(resp1.error.is_none(), "Call 1 should succeed: {:?}", resp1.error);

    // Verify Treasury in kernel was deducted by 75
    {
        let k = kernel.read().unwrap();
        let treasury_place = k.net.places.iter().find(|p| p.name == "$Treasury" || p.name == "Treasury").unwrap();
        if let edl_ir::PlaceKind::LinearLedger { balance, .. } = treasury_place.kind {
            assert_eq!(balance, 925);
        } else {
            panic!("Expected LinearLedger");
        }
    }

    // Call until Treasury approaches floor ($200)
    // Currently at $925.
    // 9 calls * 75 = $675 spend -> Treasury = 925 - 675 = 250.
    for i in 2..=10 {
        let req = json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": {
                "name": "stripe__charge",
                "arguments": {
                    "actor_name": "senior_treasurer"
                }
            }
        });
        let resp = server.handle_request(&serde_json::to_vec(&req).unwrap()).expect("repeat req");
        assert!(resp.error.is_none(), "Call {} should succeed: {:?}", i, resp.error);
    }

    // At this point, 10 calls total * 75 = 750 spend.
    // Treasury balance is 1000 - 750 = 250.
    // Call 11: Attempting 75 spend would drop Treasury to 250 - 75 = 175, violating floor 200!
    // Also, 750 + 75 = 825, violating senior_treasurer spend_cap of 800!
    let req_violation = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "stripe__charge",
            "arguments": {
                "actor_name": "senior_treasurer"
            }
        }
    });

    let resp_viol = server.handle_request(&serde_json::to_vec(&req_violation).unwrap()).expect("req violation");
    assert!(resp_viol.error.is_some(), "Call 11 must be blocked by Solvency Guard");
    let err = resp_viol.error.unwrap();
    assert_eq!(err.code, -32002);
    assert!(err.message.contains("SOLVENCY_VIOLATION"));
}
