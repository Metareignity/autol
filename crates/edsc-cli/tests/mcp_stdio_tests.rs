use edl_gateway::McpServer;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edsc_cli::run_mcp_stdio;
use serde_json::{json, Value};
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

fn setup_test_server() -> McpServer {
    let edl_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples")
        .join("micro_software_corp.edl");

    let content = fs::read_to_string(&edl_path).expect("read edl");
    let ast = parse_edl(&content).expect("parse edl");
    let net = CyberneticPetriNet::link(&ast).expect("link edl");
    let kernel = LiveCloudKernel::new(net, None);
    let shared = Arc::new(RwLock::new(kernel));
    McpServer::new(shared, &ast.name)
}

#[test]
fn test_mcp_stdio_initialize_and_tools_list() {
    let server = setup_test_server();

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    });

    let tools_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });

    let input = format!("{}\n{}\n", init_req, tools_req);
    let reader = Cursor::new(input.into_bytes());
    let mut writer = Vec::new();

    let count = run_mcp_stdio(&server, reader, &mut writer).expect("stdio runner");
    assert_eq!(count, 2);

    let output_str = String::from_utf8(writer).expect("utf8");
    let lines: Vec<&str> = output_str.trim().lines().collect();
    assert_eq!(lines.len(), 2);

    let resp1: Value = serde_json::from_str(lines[0]).expect("parse resp1");
    assert_eq!(resp1["jsonrpc"], "2.0");
    assert_eq!(resp1["id"], 1);
    assert_eq!(resp1["result"]["protocolVersion"], "2024-11-05");

    let resp2: Value = serde_json::from_str(lines[1]).expect("parse resp2");
    assert_eq!(resp2["jsonrpc"], "2.0");
    assert_eq!(resp2["id"], 2);
    let tools = resp2["result"]["tools"].as_array().expect("tools array");
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(tool_names.contains(&"autol_claim_task"));
    assert!(tool_names.contains(&"autol_submit_task"));
    assert!(tool_names.contains(&"autol_query_state"));
}

#[test]
fn test_mcp_stdio_query_state() {
    let server = setup_test_server();

    let query_req = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "autol_query_state",
            "arguments": {
                "query": "all"
            }
        }
    });

    let input = format!("{}\n", query_req);
    let reader = Cursor::new(input.into_bytes());
    let mut writer = Vec::new();

    let count = run_mcp_stdio(&server, reader, &mut writer).expect("stdio runner");
    assert_eq!(count, 1);

    let output_str = String::from_utf8(writer).expect("utf8");
    let resp: Value = serde_json::from_str(output_str.trim()).expect("parse query resp");
    assert_eq!(resp["id"], 42);
    assert_eq!(resp["result"]["content"][0]["type"], "text");
    let state = &resp["result"]["state"];
    assert!(state["places"].is_object());
    assert!(state["ledgers"].is_object());
    assert!(state["total_capital"].as_f64().unwrap_or(0.0) > 0.0);
}

#[test]
fn test_mcp_stdio_malformed_json_handling() {
    let server = setup_test_server();

    let bad_input = "NOT_A_VALID_JSON_RPC_PAYLOAD\n";
    let reader = Cursor::new(bad_input.as_bytes());
    let mut writer = Vec::new();

    let count = run_mcp_stdio(&server, reader, &mut writer).expect("stdio runner");
    assert_eq!(count, 1);

    let output_str = String::from_utf8(writer).expect("utf8");
    let resp: Value = serde_json::from_str(output_str.trim()).expect("parse err resp");
    assert_eq!(resp["error"]["code"], -32700);
}
