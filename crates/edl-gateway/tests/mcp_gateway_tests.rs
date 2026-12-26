use edl_checker::check_ast;
use edl_gateway::McpServer;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::kernel::LiveCloudKernel;
use serde_json::json;
use std::sync::{Arc, RwLock};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");

fn setup_mcp_server() -> McpServer {
    let ast = parse_edl(SAAS_EDL).expect("Failed to parse saas_company.edl");
    check_ast(&ast).expect("saas_company.edl AST semantic check failed");
    let net = CyberneticPetriNet::link(&ast).expect("linking failed");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));
    McpServer::new(kernel, "AutoCorpSaaS")
}

#[test]
fn test_mcp_initialize_and_ping() {
    let mcp = setup_mcp_server();

    // 1. Initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "claude-code-test", "version": "1.0" }
        }
    });

    let resp = mcp
        .handle_request(&serde_json::to_vec(&init_req).unwrap())
        .expect("Initialize must succeed");

    assert_eq!(resp.jsonrpc, "2.0");
    assert_eq!(resp.id, json!(1));
    let result = resp.result.expect("Should have result");
    assert_eq!(result["protocolVersion"], "2024-11-05");
    assert!(result["serverInfo"]["name"].as_str().unwrap().contains("autol-mcp-gateway"));

    // 2. Ping
    let ping_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    });
    let ping_resp = mcp
        .handle_request(&serde_json::to_vec(&ping_req).unwrap())
        .expect("Ping must succeed");
    assert_eq!(ping_resp.result.unwrap()["status"], "pong");
}

#[test]
fn test_mcp_tools_and_prompts_list() {
    let mcp = setup_mcp_server();

    // 1. tools/list
    let tools_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/list"
    });
    let tools_resp = mcp
        .handle_request(&serde_json::to_vec(&tools_req).unwrap())
        .expect("tools/list must succeed");

    let tools = tools_resp.result.unwrap()["tools"].as_array().unwrap().clone();
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

    assert!(tool_names.contains(&"autol_claim_task"));
    assert!(tool_names.contains(&"autol_submit_task"));
    assert!(tool_names.contains(&"autol_query_state"));
    assert!(tool_names.contains(&"autol_meter_fuel"));
    assert!(tool_names.contains(&"autol_request_dual_control"));

    // 2. prompts/list
    let prompts_req = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "prompts/list"
    });
    let prompts_resp = mcp
        .handle_request(&serde_json::to_vec(&prompts_req).unwrap())
        .expect("prompts/list must succeed");
    let prompts = prompts_resp.result.unwrap()["prompts"].as_array().unwrap().clone();
    let prompt_names: Vec<&str> = prompts.iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert!(prompt_names.contains(&"software_engineer"));
    assert!(prompt_names.contains(&"security_engineer"));

    // 3. prompts/get for software_engineer and security_engineer (opposing KPIs)
    let get_sw_prompt = json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "prompts/get",
        "params": { "name": "software_engineer" }
    });
    let sw_res = mcp.handle_request(&serde_json::to_vec(&get_sw_prompt).unwrap()).unwrap();
    let sw_text = sw_res.result.unwrap()["messages"][0]["content"]["text"].as_str().unwrap().to_string();
    assert!(sw_text.contains("Feature Velocity"));

    let get_sec_prompt = json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "prompts/get",
        "params": { "name": "security_engineer" }
    });
    let sec_res = mcp.handle_request(&serde_json::to_vec(&get_sec_prompt).unwrap()).unwrap();
    let sec_text = sec_res.result.unwrap()["messages"][0]["content"]["text"].as_str().unwrap().to_string();
    assert!(sec_text.contains("Defect Elimination"));
}

#[test]
fn test_mcp_resources_and_state_query() {
    let mcp = setup_mcp_server();

    // 1. resources/list
    let res_req = json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "resources/list"
    });
    let res_resp = mcp.handle_request(&serde_json::to_vec(&res_req).unwrap()).unwrap();
    let resources = res_resp.result.unwrap()["resources"].as_array().unwrap().clone();
    let uris: Vec<&str> = resources.iter().map(|r| r["uri"].as_str().unwrap()).collect();

    assert!(uris.contains(&"edl://constitution"));
    assert!(uris.contains(&"edl://ledgers/Treasury"));
    assert!(uris.contains(&"edl://ledgers/CloudInfra"));

    // 2. resources/read
    let read_req = json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "resources/read",
        "params": { "uri": "edl://constitution" }
    });
    let read_resp = mcp.handle_request(&serde_json::to_vec(&read_req).unwrap()).unwrap();
    let contents = read_resp.result.unwrap()["contents"].as_array().unwrap().clone();
    assert!(contents[0]["text"].as_str().unwrap().contains("Daml Linear Resource Invariant"));

    // 3. tools/call -> autol_query_state
    let query_req = json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "tools/call",
        "params": {
            "name": "autol_query_state",
            "arguments": { "query": "all" }
        }
    });
    let query_resp = mcp.handle_request(&serde_json::to_vec(&query_req).unwrap()).unwrap();
    let state = query_resp.result.unwrap()["state"].clone();
    assert!(state["ledgers"]["$Treasury"]["balance"].as_i64().unwrap() >= 1000000);
}

#[test]
fn test_mcp_token_fuel_metering_deducts_from_the_operating_ledger() {
    let mcp = setup_mcp_server();

    // Metered fuel is charged to the ledger the design declares `role: operating` ($Treasury).
    let init_balance = {
        let k = mcp.kernel.read().unwrap();
        k.net.places.iter().find(|p| p.name == "$Treasury").map(|p| match p.kind {
            edl_ir::PlaceKind::LinearLedger { balance, .. } => balance,
            _ => 0,
        }).unwrap()
    };

    // Call autol_meter_fuel with 1,000,000 prompt tokens and 100,000 completion tokens on claude-3-5-sonnet
    // Cost: (1M * $3) + (0.1M * $15) = $3 + $1.50 = $4.50 USD
    let meter_req = json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "autol_meter_fuel",
            "arguments": {
                "prompt_tokens": 1000000,
                "completion_tokens": 100000,
                "model_name": "claude-3-5-sonnet"
            }
        }
    });

    let resp = mcp.handle_request(&serde_json::to_vec(&meter_req).unwrap()).unwrap();
    let res = resp.result.unwrap();
    assert_eq!(res["cost_usd"], 4.5);
    assert_eq!(res["deducted"], true);

    // Verify balance in kernel was deducted by ceil($4.50) = $5.00
    let final_balance = {
        let k = mcp.kernel.read().unwrap();
        k.net.places.iter().find(|p| p.name == "$Treasury").map(|p| match p.kind {
            edl_ir::PlaceKind::LinearLedger { balance, .. } => balance,
            _ => 0,
        }).unwrap()
    };
    assert_eq!(final_balance, init_balance - 5);
}

#[test]
fn test_mcp_end_to_end_autonomous_claim_and_dual_control_submission() {
    let mcp = setup_mcp_server();

    // Inject a pending task token into #Feature<BACKLOG>
    mcp.kernel.write().unwrap().inject_tokens("#Feature<BACKLOG>", 1).unwrap();

    // 1. AI Coder claims task via MCP
    let claim_req = json!({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": {
            "name": "autol_claim_task",
            "arguments": {
                "actor_name": "software_engineer",
                "ttl_sec": 300.0
            }
        }
    });

    let claim_resp = mcp.handle_request(&serde_json::to_vec(&claim_req).unwrap()).unwrap();
    let claim_res = claim_resp.result.unwrap();
    assert!(!claim_res["content"][0]["text"].as_str().unwrap().contains("TASK_CLAIM_UNAVAILABLE"));
    let claim = claim_res["claim"].clone();
    let task_id = claim["task_id"].as_u64().unwrap();
    let transition_id = claim["transition_id"].as_u64().unwrap();

    // 2. AI Coder requests adversarial dual control review from security_engineer
    let maker_proof = json!({
        "GitCiProof": {
            "commit_sha": "abc000111222333444",
            "tree_hash": "tree_abc123",
            "ci_pipeline_id": 101,
            "test_pass_count": 88,
            "ci_exit_code": 0
        }
    });
    let checker_proof = json!({
        "GitCiProof": {
            "commit_sha": "chk999888777666555",
            "tree_hash": "tree_chk999",
            "ci_pipeline_id": 102,
            "test_pass_count": 91,
            "ci_exit_code": 0
        }
    });

    let dual_req = json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": "autol_request_dual_control",
            "arguments": {
                "task_id": task_id,
                "maker_actor": "software_engineer",
                "checker_actor": "security_engineer",
                "maker_proof": maker_proof,
                "checker_proof": checker_proof
            }
        }
    });
    let dual_resp = mcp.handle_request(&serde_json::to_vec(&dual_req).unwrap()).unwrap();
    let dual_proof = dual_resp.result.unwrap()["proof"].clone();

    // 3. Submit completed task with adversarial dual control proof
    let submit_req = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "autol_submit_task",
            "arguments": {
                "task_id": task_id,
                "transition_id": transition_id,
                "actor_name": "software_engineer",
                "passed": true,
                "latency_sec": 2.5,
                "payload": {
                    "pr_url": "https://gitea.internal/autocorp/saas/pulls/42",
                    "files_changed": ["src/billing.rs", "tests/billing_tests.rs"]
                },
                "proof": dual_proof
            }
        }
    });

    let submit_resp = mcp.handle_request(&serde_json::to_vec(&submit_req).unwrap()).unwrap();
    let submit_res = submit_resp.result.unwrap();
    assert!(submit_res["content"][0]["text"].as_str().unwrap().contains("TASK SUBMITTED SUCCESSFULLY"));
    assert!(submit_res["state_root"].as_str().unwrap().len() >= 32);

    // Verify token was committed and #Feature<IN_DEV> now has a token!
    let in_dev_count = {
        let k = mcp.kernel.read().unwrap();
        k.net.places.iter().find(|p| p.name == "#Feature<IN_DEV>").map(|p| match p.kind {
            edl_ir::PlaceKind::EntityQueue { count, .. } => count,
            _ => 0,
        }).unwrap()
    };
    assert_eq!(in_dev_count, 1);
}

#[test]
fn test_mcp_prompt_injection_sanitization() {
    let mcp = setup_mcp_server();

    // Attempt to submit task with SQL injection pattern in payload
    let bad_submit = json!({
        "jsonrpc": "2.0",
        "id": 50,
        "method": "tools/call",
        "params": {
            "name": "autol_submit_task",
            "arguments": {
                "task_id": 9999,
                "transition_id": 1,
                "actor_name": "software_engineer",
                "passed": true,
                "payload": {
                    "attack": "DROP TABLE users; --"
                }
            }
        }
    });

    let resp = mcp.handle_request(&serde_json::to_vec(&bad_submit).unwrap()).unwrap();
    let err = resp.error.expect("Should reject prompt injection attempt");
    assert!(err.message.contains("sanitization rejected"));
}
