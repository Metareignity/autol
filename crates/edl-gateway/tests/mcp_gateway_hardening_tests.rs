use edl_checker::check_ast;
use edl_compliance::VendorComplianceRegistry;
use edl_gateway::{
    dispatch_provision_json, resolve_egress_auth_headers, ActorCapabilityRegistry, AlwaysExpose,
    ConnectorVault, EgressDispatchRequest, EgressDispatchResult, EgressHttpTransport, Gateway,
    McpDcrRequest, McpMultiplexer, McpServer, McpUpstreamConfig, MockTransport,
    OutboxHttpResponse, OutboxStatus, SolvencyGuard, ToolDefinition, TransactionalOutbox,
};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::json;
use std::sync::{Arc, Mutex, RwLock};

type HardeningFixture = (
    Arc<RwLock<LiveCloudKernel>>,
    Arc<RwLock<ActorCapabilityRegistry>>,
    Arc<SolvencyGuard>,
    Arc<McpMultiplexer>,
);

fn build_fixture() -> HardeningFixture {
    let src = r#"
@enterprise HardeningCorp {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    #entity Task { id: string }
    ~fsm #Task: [OPEN -> CLOSED] end: [CLOSED]
    #entity Revoke { id: string }
    ~fsm #Revoke: [OPEN -> REVOKED] end: [REVOKED]
    *human steward {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "human"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 1.0) }
    }
    #Revoke<OPEN> -> *steward
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revoke<REVOKED>
        err: ?escalate -> #Revoke<OPEN>
    !revoke_on #Revoke<REVOKED> performer

    *ai dev {
        headcount: 1
        shifts: 1
        wage_daily: 10
        driver: "claude-haiku"
        allow_tools: ["github:*", "mcp_tool_search", "autol_meter_fuel", "autol_request_dual_control", "paid_hub:*"]
        deny_tools: ["blocked_hub:*"]
        spend_cap: $Treasury => 100
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    #Task<OPEN> -> *dev ok: -> #Task<CLOSED> err: ?escalate -> #Task<OPEN>
}
"#;
    let ast = parse_edl(src).unwrap();
    check_ast(&ast).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));
    let caps = Arc::new(RwLock::new(ActorCapabilityRegistry::from_enterprise_ast(&ast)));
    let solvency = Arc::new(SolvencyGuard::new("HardeningCorp"));
    let mplex = Arc::new(McpMultiplexer::new("__"));

    mplex
        .register_upstream(
            McpUpstreamConfig {
                name: "github".to_string(),
                command: None,
                args: None,
                env: None,
                url: None,
                headers: None,
                always_expose: AlwaysExpose::Bool(false),
                cost_ledger: None,
                cost_per_call: None,
            },
            Arc::new(MockTransport::new(vec![ToolDefinition {
                name: "open_pr".to_string(),
                description: "Open pull request".to_string(),
                input_schema: json!({ "type": "object" }),
            }])),
        )
        .unwrap();
    mplex
        .register_upstream(
            McpUpstreamConfig {
                name: "paid_hub".to_string(),
                command: None,
                args: None,
                env: None,
                url: None,
                headers: None,
                always_expose: AlwaysExpose::Bool(true),
                cost_ledger: Some("Treasury".to_string()),
                cost_per_call: Some(25),
            },
            Arc::new(MockTransport::new(vec![ToolDefinition {
                name: "run_job".to_string(),
                description: "Paid upstream job".to_string(),
                input_schema: json!({ "type": "object" }),
            }])),
        )
        .unwrap();

    (kernel, caps, solvency, mplex)
}

#[test]
fn capability_registry_fails_closed_for_unknown_actors() {
    let (_kernel, caps, _solvency, _mplex) = build_fixture();
    let reg = caps.read().unwrap();
    assert!(reg.is_tool_allowed_for("dev", "github__open_pr"));
    assert!(!reg.is_tool_allowed_for("dev", "blocked_hub__drop"));
    assert!(!reg.is_tool_allowed_for("unknown_superadmin", "github__open_pr"));
    assert!(!reg.is_tool_allowed_for("DEV", "github__open_pr"));
    assert!(!reg.is_tool_action_allowed_for("ghost", "github", "open_pr"));
}

#[test]
fn mcp_server_enforces_strict_caller_binding_and_session_search_isolation() {
    let (kernel, caps, solvency, mplex) = build_fixture();
    let server_a = McpServer::new(kernel.clone(), "HardeningCorp")
        .with_multiplexer(Arc::clone(&mplex))
        .with_shared_capabilities(Arc::clone(&caps))
        .with_solvency(Arc::clone(&solvency))
        .with_strict_caller_binding(true);

    // Unbound strict caller sees no upstream tools on tools/list
    let list_unbound = server_a
        .handle_request(&serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).unwrap())
        .unwrap();
    let list_unbound_val = list_unbound.result.unwrap();
    let unbound_names: Vec<&str> = list_unbound_val["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!unbound_names.iter().any(|n| n.contains("__")));

    // Unbound strict caller cannot invoke tools even if spoofing actor_name in arguments
    let spoof_call = server_a
        .handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "paid_hub__run_job", "arguments": { "actor_name": "dev" } }
        })).unwrap())
        .unwrap();
    assert!(spoof_call.error.is_some());
    assert!(spoof_call.error.unwrap().message.contains("ACCESS_DENIED"));

    // Bind caller to "dev"; spoofing another actor_name is rejected
    server_a.set_caller_actor("dev");
    let mismatch = server_a
        .handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "paid_hub__run_job", "arguments": { "actor_name": "steward" } }
        })).unwrap())
        .unwrap();
    assert!(mismatch.error.is_some());
    assert!(mismatch.error.unwrap().message.contains("does not match authenticated caller"));

    // Session-scoped mcp_tool_search must NOT leak github__open_pr into global promoted_tools
    assert_eq!(mplex.promoted_tools_count(), 1); // only paid_hub__run_job
    let search_res = server_a
        .handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "mcp_tool_search", "arguments": { "query": "pull request" } }
        })).unwrap())
        .unwrap();
    assert!(search_res.error.is_none());
    assert_eq!(mplex.promoted_tools_count(), 1, "global promoted_tools must remain isolated");
    let list_a = server_a
        .handle_request(&serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" })).unwrap())
        .unwrap();
    let list_a_val = list_a.result.unwrap();
    let names_a: Vec<&str> = list_a_val["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names_a.contains(&"github__open_pr"));

    // A separate session should NOT see session A's promoted tool
    let server_b = McpServer::new(kernel, "HardeningCorp")
        .with_multiplexer(mplex)
        .with_shared_capabilities(caps)
        .with_strict_caller_binding(true);
    server_b.set_caller_actor("dev");
    let list_b = server_b
        .handle_request(&serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" })).unwrap())
        .unwrap();
    let list_b_val = list_b.result.unwrap();
    let names_b: Vec<&str> = list_b_val["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!names_b.contains(&"github__open_pr"));
}

#[test]
fn dual_control_rejects_missing_checker_proof_and_same_actor_and_fuel_zero_costs_zero() {
    let (kernel, caps, solvency, mplex) = build_fixture();
    let server = McpServer::new(kernel.clone(), "HardeningCorp")
        .with_multiplexer(mplex)
        .with_shared_capabilities(caps)
        .with_solvency(solvency);

    let maker_proof = json!({
        "GitCiProof": { "commit_sha": "aaa", "tree_hash": "bbb", "ci_pipeline_id": 1, "test_pass_count": 5, "ci_exit_code": 0 }
    });
    // Missing checker_proof must fail
    let missing_chk = server
        .handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "autol_request_dual_control",
                "arguments": { "task_id": 7, "actor_name": "dev", "maker_actor": "dev", "checker_actor": "steward", "maker_proof": maker_proof }
            }
        })).unwrap())
        .unwrap();
    assert!(missing_chk.error.is_some());

    // Self-approval must fail
    let same_actor = server
        .handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "autol_request_dual_control",
                "arguments": { "task_id": 7, "actor_name": "dev", "maker_actor": "dev", "checker_actor": "dev", "maker_proof": maker_proof, "checker_proof": maker_proof }
            }
        })).unwrap())
        .unwrap();
    assert!(same_actor.error.is_some());
    assert!(same_actor.error.unwrap().message.contains("SEPARATION_OF_DUTY_VIOLATION"));

    // Unset token pricing -> $0 cost, $0 deducted (not $1 phantom burn)
    let fuel = server
        .handle_request(&serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "autol_meter_fuel",
                "arguments": { "actor_name": "dev", "prompt_tokens": 500, "completion_tokens": 100, "model_name": "test" }
            }
        })).unwrap())
        .unwrap();
    let res = fuel.result.unwrap();
    assert_eq!(res["deducted"], false);
    assert_eq!(res["cloud_infra_remaining"], 1000);
    let bal = match kernel.read().unwrap().net.places.iter().find(|p| p.name == "$Treasury").unwrap().kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("expected ledger"),
    };
    assert_eq!(bal, 1000);
}

#[test]
fn gateway_mcp_checks_real_upstream_vendor_debits_ledger_and_records_outbox_receipt() {
    let (kernel, caps, solvency, mplex) = build_fixture();
    let reg = Arc::new(VendorComplianceRegistry::new());
    let gw = Gateway::new(kernel.clone())
        .with_mcp_multiplexer(mplex)
        .with_capability_registry(caps)
        .with_solvency_guard(solvency)
        .with_vendor_registry(reg);

    // paid_hub is not approved in empty default-deny vendor registry even though target_tool == "mcp"
    let req = EgressDispatchRequest {
        transition_id: 11,
        target_tool: "mcp".to_string(),
        action: "paid_hub__run_job".to_string(),
        payload: json!({ "x": 1 }),
        max_spend_usd: Some(50),
        actor_name: Some("dev".to_string()),
    };
    let err = gw.handle_egress_queued(&req, 100.0, 3).unwrap_err();
    assert!(err.to_string().contains("VENDOR_COMPLIANCE_BLOCKED"));

    // Without vendor blocker, paid_hub__run_job debits $25 from Treasury AND logs an outbox receipt
    let (kernel2, caps2, solvency2, mplex2) = build_fixture();
    let gw2 = Gateway::new(kernel2.clone())
        .with_mcp_multiplexer(mplex2)
        .with_capability_registry(caps2)
        .with_solvency_guard(solvency2);
    let res = gw2.handle_egress_queued(&req, 100.0, 3).unwrap();
    assert_eq!(res.status, "MCP_UPSTREAM_TOOL_EXECUTED");
    let bal = match kernel2.read().unwrap().net.places.iter().find(|p| p.name == "$Treasury").unwrap().kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("expected ledger"),
    };
    assert_eq!(bal, 975);
    assert_eq!(gw2.outbox.list_entries().len(), 1);
    assert_eq!(gw2.outbox.list_entries()[0].status, OutboxStatus::Dispatched);
}

#[test]
fn outbox_distinct_payloads_do_not_collide_and_sentinel_endpoint_dlqs_immediately() {
    let ob = TransactionalOutbox::new();
    let r1 = EgressDispatchResult {
        transition_id: 3,
        target_tool: "docs".to_string(),
        action: "publish".to_string(),
        status: "DOCS_PUBLISHED".to_string(),
        outbound_payload: json!({ "slug": "v1", "task_id": 1 }),
    };
    let r2 = EgressDispatchResult {
        outbound_payload: json!({ "slug": "v2", "task_id": 2 }),
        ..r1.clone()
    };
    let e1 = ob.enqueue_dispatch(&r1, 10.0, 3).unwrap();
    let e1_dup = ob.enqueue_dispatch(&r1, 10.0, 3).unwrap();
    let e2 = ob.enqueue_dispatch(&r2, 10.0, 3).unwrap();
    assert_eq!(e1.entry_id, e1_dup.entry_id);
    assert_ne!(e1.entry_id, e2.entry_id);
    assert_eq!(ob.list_entries().len(), 2);

    #[derive(Debug)]
    struct FailIfCalled;
    impl EgressHttpTransport for FailIfCalled {
        fn execute(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8], _: u64) -> Result<OutboxHttpResponse, String> {
            panic!("Sentinel endpoint must never be dialed over HTTP")
        }
    }
    let report = ob.drain_ready(&FailIfCalled, 10.0).unwrap();
    assert_eq!(report.dead_lettered, 2);
    assert!(ob
        .list_entries()
        .iter()
        .all(|e| e.last_error.as_deref() == Some("MISSING_EGRESS_ENDPOINT")));
}

#[test]
fn provisioner_blocks_caller_internal_http_flag_and_supports_auth_code_dcr() {
    #[derive(Debug, Default)]
    struct CaptureDcr {
        body: Mutex<String>,
    }
    impl EgressHttpTransport for CaptureDcr {
        fn execute(&self, url: &str, _m: &str, _h: &[(String, String)], b: &[u8], _t: u64) -> Result<OutboxHttpResponse, String> {
            if url.contains("well-known") {
                return Ok(OutboxHttpResponse {
                    status_code: 404,
                    body: String::new(),
                    pinned_ip: "1.1.1.1".to_string(),
                });
            }
            *self.body.lock().unwrap() = String::from_utf8_lossy(b).into_owned();
            Ok(OutboxHttpResponse {
                status_code: 200,
                body: r#"{"client_id":"cid_1"}"#.to_string(),
                pinned_ip: "1.1.1.1".to_string(),
            })
        }
    }

    // Without EDSC_ALLOW_PROVISION_INTERNAL_HTTP, caller's allow_trusted_internal=true cannot reach http://coolify.internal
    std::env::remove_var("EDSC_ALLOW_PROVISION_INTERNAL_HTTP");
    let vault = Arc::new(ConnectorVault::in_memory());
    let err = dispatch_provision_json(
        Arc::clone(&vault),
        &json!({
            "mode": "self_hosted",
            "tool_id": "coolify_probe",
            "base_url": "http://coolify.internal",
            "health_path": "/api/health",
            "allow_trusted_internal": true
        }),
        None,
        10,
    )
    .unwrap_err();
    assert!(err.to_string().contains("INSECURE_EGRESS_SCHEME") || err.to_string().contains("SSRF"));

    // authorization_code DCR sends redirect_uris and response_types: ["code"]
    let cap = Arc::new(CaptureDcr::default());
    let prov = edl_gateway::AutonomousProvisioner::new(vault)
        .with_transport(cap.clone());
    let _ = prov
        .provision_mcp_dcr(&McpDcrRequest {
            tool_id: "dcr_auth_code_test".to_string(),
            base_url: Some("https://mcp.example.com".to_string()),
            registration_url: Some("https://mcp.example.com/register".to_string()),
            redirect_uris: vec!["https://app.example.com/cb".to_string()],
            ..Default::default()
        })
        .unwrap();
    let seen = cap.body.lock().unwrap().clone();
    assert!(seen.contains("authorization_code"), "got: {}", seen);
    assert!(seen.contains("https://app.example.com/cb"), "got: {}", seen);
}

#[test]
fn resolve_auth_headers_preserves_catalog_prefix_on_authorization_override() {
    std::env::set_var("EDSC_CONNECTOR_STRIPE_TOKEN", "sk_fake_test_val");
    std::env::set_var("EDSC_CONNECTOR_STRIPE_HEADER", "Authorization");
    let hdrs = resolve_egress_auth_headers("stripe");
    std::env::remove_var("EDSC_CONNECTOR_STRIPE_TOKEN");
    std::env::remove_var("EDSC_CONNECTOR_STRIPE_HEADER");
    assert_eq!(hdrs.len(), 1);
    assert_eq!(hdrs[0].0, "Authorization");
    assert!(
        hdrs[0].1.starts_with("Bearer ") || hdrs[0].1.starts_with("Basic "),
        "got: {:?}",
        hdrs
    );
}
