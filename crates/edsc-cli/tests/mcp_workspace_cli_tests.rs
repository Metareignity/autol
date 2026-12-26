use std::fs;
use std::io::Cursor;
use std::sync::{Arc, RwLock};

use edl_checker::check_ast;
use edl_gateway::{
    ActorCapabilityRegistry, AlwaysExpose, McpMultiplexer, McpServer, McpUpstreamConfig,
    MockTransport, SolvencyGuard, ToolDefinition,
};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WorkspaceSandboxManager};
use edsc_cli::run_mcp_stdio;
use serde_json::json;

#[test]
fn test_cli_workspace_manager_lifecycle() {
    let source = r#"
@enterprise CloudCorp {
    $ledger Treasury<USD> { init: 500000, floor: 10000, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [TODO -> DONE] end: [DONE]

    *ai autonomous_dev {
        headcount: 1
        shifts: 1
        wage_daily: 400
        workspace: "target/test_cli_ws/dev"
        persistence: durable
        allow_tools: ["github:*", "cargo:*"]
        deny_tools: ["aws:terminate*"]
        spend_cap: $Treasury => 2000
        driver: "antigravity-worker-1"
        ~dist {
            latency: LogNormal(1.5, 0.3),
            pass: Beta(9.0, 1.0),
            cost: Gamma(5.0, 1.0)
        }
    }

    *ai ephemeral_tester {
        headcount: 1
        shifts: 1
        wage_daily: 200
        persistence: ephemeral
        scope: ["tests/*"]
        driver: "antigravity-worker-2"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(2.0, 0.5)
        }
    }

    #Ticket<TODO> -> *autonomous_dev
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<TODO>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *autonomous_dev
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;

    let ast = parse_edl(source).expect("parse edl");
    assert_eq!(ast.actors.len(), 2);

    let dev_actor = &ast.actors[0];
    let test_actor = &ast.actors[1];

    let manager = WorkspaceSandboxManager::default();

    // 1. Provision durable workspace
    let dev_ws = manager
        .provision_workspace(&ast.name, dev_actor, 1)
        .expect("provision dev ws");
    assert!(dev_ws.exists());
    assert!(dev_ws.join(".autol_workspace.json").exists());

    // 2. Snapshot Merkle hash
    let hash_1 = manager.snapshot_workspace(&dev_ws).expect("hash 1");
    assert_eq!(hash_1.len(), 64);

    // 3. Durable cleanup must retain files
    let deleted_dev = manager.cleanup_workspace(&dev_ws, dev_actor).expect("cleanup dev");
    assert!(!deleted_dev);
    assert!(dev_ws.exists());

    // 4. Provision and cleanup ephemeral workspace
    let test_ws = manager
        .provision_workspace(&ast.name, test_actor, 2)
        .expect("provision test ws");
    assert!(test_ws.exists());

    let deleted_test = manager.cleanup_workspace(&test_ws, test_actor).expect("cleanup test");
    assert!(deleted_test);
    assert!(!test_ws.exists());

    // Clean up test directory
    let _ = fs::remove_dir_all("target/test_cli_ws");
}

#[test]
fn test_cli_mcp_multiplexer_stdio_streaming() {
    let source = r#"
@enterprise MultiplexEnterprise {
    $ledger Treasury<USD> { init: 500000, floor: 10000, role: operating }
    #entity Item { id: string }
    ~fsm #Item: [PENDING -> COMPLETED] end: [COMPLETED]

    *ai lead_architect {
        headcount: 1
        shifts: 1
        wage_daily: 600
        driver: "antigravity-worker"
        allow_tools: ["*"]
        deny_tools: ["treasury:*"]
        spend_cap: $Treasury => 10000
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.5, 0.5),
            cost: Gamma(10.0, 2.0)
        }
    }

    #Item<PENDING> -> *lead_architect
        ok: -> #Item<COMPLETED>
        err: ?escalate -> #Item<PENDING>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *lead_architect
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;

    let ast = parse_edl(source).expect("parse");
    check_ast(&ast).expect("check");
    let net = CyberneticPetriNet::link(&ast).expect("link");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    // Create Multiplexer with upstream Canva and Slack tools
    let multiplexer = Arc::new(McpMultiplexer::new("__"));

    let canva_tools = vec![ToolDefinition {
        name: "generate_slide".to_string(),
        description: "Creates presentation slide".to_string(),
        input_schema: json!({ "type": "object" }),
    }];
    multiplexer
        .register_upstream(
            McpUpstreamConfig {
                name: "canva".to_string(),
                command: None,
                args: None,
                env: None,
                url: None,
                headers: None,
                always_expose: AlwaysExpose::Bool(true),
                cost_ledger: None,
                cost_per_call: None,
            },
            Arc::new(MockTransport::new(canva_tools)),
        )
        .expect("register canva");

    let capability_reg = Arc::new(ActorCapabilityRegistry::from_enterprise_ast(&ast));
    let solvency = Arc::new(SolvencyGuard::new(&ast.name));

    let server = McpServer::new(kernel, &ast.name)
        .with_multiplexer(multiplexer)
        .with_capabilities(capability_reg)
        .with_solvency(solvency);

    // Feed JSON-RPC stdio lines
    let req_list = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let req_call = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "canva__generate_slide",
            "arguments": {
                "actor_name": "lead_architect",
                "title": "Quarterly Strategy"
            }
        }
    });

    let input_bytes = format!("{}\n{}\n", req_list, req_call);
    let mut reader = Cursor::new(input_bytes.into_bytes());
    let mut output_buf = Vec::new();

    let processed = run_mcp_stdio(&server, &mut reader, &mut output_buf).expect("stdio run");
    assert_eq!(processed, 2);

    let output_str = String::from_utf8(output_buf).expect("utf8");
    let lines: Vec<&str> = output_str.trim().split('\n').collect();
    assert_eq!(lines.len(), 2);

    // Verify tools/list output contains canva__generate_slide
    let resp1: serde_json::Value = serde_json::from_str(lines[0]).expect("parse resp 1");
    let tools = resp1["result"]["tools"].as_array().expect("tools array");
    let has_canva = tools.iter().any(|t| t["name"] == "canva__generate_slide");
    assert!(has_canva, "tools/list must include canva__generate_slide");

    // Verify tools/call output
    let resp2: serde_json::Value = serde_json::from_str(lines[1]).expect("parse resp 2");
    assert!(resp2["error"].is_null(), "tools/call should not have error: {:?}", resp2["error"]);
    assert!(resp2["result"].is_object(), "tools/call should return result");
}
