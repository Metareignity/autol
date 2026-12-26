use edl_gateway::{
    AlwaysExpose, McpMultiplexer, McpUpstreamConfig, MockTransport, ToolDefinition,
};
use serde_json::json;
use std::sync::Arc;

#[test]
fn test_mcp_multiplexer_namespacing_and_lazy_discovery() {
    let multiplexer = McpMultiplexer::new("__");

    // 1. Upstream Server 1: Filesystem (always exposed)
    let fs_tools = vec![
        ToolDefinition {
            name: "read_file".to_string(),
            description: "Reads file content".to_string(),
            input_schema: json!({ "type": "object", "properties": { "path": { "type": "string" } } }),
        },
        ToolDefinition {
            name: "write_file".to_string(),
            description: "Writes file content".to_string(),
            input_schema: json!({ "type": "object", "properties": { "path": { "type": "string" }, "content": { "type": "string" } } }),
        },
    ];
    let fs_transport = Arc::new(MockTransport::new(fs_tools));
    let fs_config = McpUpstreamConfig {
        name: "fs".to_string(),
        command: None,
        args: None,
        env: None,
        url: None,
        headers: None,
        always_expose: AlwaysExpose::Bool(true),
        cost_ledger: None,
        cost_per_call: None,
    };
    multiplexer.register_upstream(fs_config, fs_transport).expect("fs registration");

    // 2. Upstream Server 2: GitHub (lazy loaded by default)
    let gh_tools = vec![
        ToolDefinition {
            name: "create_pull_request".to_string(),
            description: "Opens a new PR on repository".to_string(),
            input_schema: json!({ "type": "object", "properties": { "title": { "type": "string" } } }),
        },
        ToolDefinition {
            name: "list_issues".to_string(),
            description: "Lists issues on repository".to_string(),
            input_schema: json!({ "type": "object" }),
        },
    ];
    let gh_transport = Arc::new(MockTransport::new(gh_tools));
    let gh_config = McpUpstreamConfig {
        name: "github".to_string(),
        command: None,
        args: None,
        env: None,
        url: None,
        headers: None,
        always_expose: AlwaysExpose::Bool(false),
        cost_ledger: None,
        cost_per_call: None,
    };
    multiplexer.register_upstream(gh_config, gh_transport).expect("gh registration");

    // 3. Upstream Server 3: Stripe (selective exposure)
    let stripe_tools = vec![
        ToolDefinition {
            name: "get_balance".to_string(),
            description: "Queries current account balance".to_string(),
            input_schema: json!({ "type": "object" }),
        },
        ToolDefinition {
            name: "charge_customer".to_string(),
            description: "Charges customer card".to_string(),
            input_schema: json!({ "type": "object" }),
        },
    ];
    let stripe_transport = Arc::new(
        MockTransport::new(stripe_tools).with_handler("charge_customer", |args| {
            let amt = args.get("amount").and_then(|v| v.as_i64()).unwrap_or(0);
            Ok(json!({ "status": "succeeded", "charge_id": "ch_mock_123", "amount": amt }))
        }),
    );
    let stripe_config = McpUpstreamConfig {
        name: "stripe".to_string(),
        command: None,
        args: None,
        env: None,
        url: None,
        headers: None,
        always_expose: AlwaysExpose::List(vec!["get_balance".to_string()]),
        cost_ledger: Some("Treasury".to_string()),
        cost_per_call: Some(50),
    };
    multiplexer.register_upstream(stripe_config, stripe_transport).expect("stripe registration");

    // Verify Total Catalog vs Exposed Tools
    assert_eq!(multiplexer.total_tools_count(), 6);

    // Initial exposed tools must include:
    // - mcp_tool_search (meta-tool)
    // - fs__read_file
    // - fs__write_file
    // - stripe__get_balance
    let initial_exposed = multiplexer.list_exposed_tools();
    let exposed_names: Vec<String> = initial_exposed.iter().map(|t| t.name.clone()).collect();

    assert!(exposed_names.contains(&"mcp_tool_search".to_string()));
    assert!(exposed_names.contains(&"fs__read_file".to_string()));
    assert!(exposed_names.contains(&"fs__write_file".to_string()));
    assert!(exposed_names.contains(&"stripe__get_balance".to_string()));
    // Lazy tools must NOT be in exposed names yet!
    assert!(!exposed_names.contains(&"github__create_pull_request".to_string()));
    assert!(!exposed_names.contains(&"stripe__charge_customer".to_string()));

    // 4. Test Lazy Discovery: Agent calls mcp_tool_search for "pull request"
    let discovered = multiplexer.search_and_promote("pull request", Some(5));
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name, "github__create_pull_request");

    // Subsequent tools/list now includes the promoted tool!
    let after_search_exposed = multiplexer.list_exposed_tools();
    let after_names: Vec<String> = after_search_exposed.iter().map(|t| t.name.clone()).collect();
    assert!(after_names.contains(&"github__create_pull_request".to_string()));

    // 5. Test Tool Call Routing
    let call_res = multiplexer
        .call_tool(
            "stripe__charge_customer",
            &json!({ "amount": 1000, "customer": "cus_999" }),
        )
        .expect("stripe tool execution should succeed");

    assert_eq!(call_res["status"], "succeeded");
    assert_eq!(call_res["charge_id"], "ch_mock_123");
    assert_eq!(call_res["amount"], 1000);
}
