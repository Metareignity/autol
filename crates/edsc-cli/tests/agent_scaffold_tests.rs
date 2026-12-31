#![forbid(unsafe_code)]

use edl_auth::{JwtToken, OidcClaims};
use edl_checker::check_ast;
use edl_gateway::{
    ActorCapabilityRegistry, AlwaysExpose, McpMultiplexer, McpUpstreamConfig, MockTransport,
    SolvencyGuard, ToolDefinition,
};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edl_telemetry::TelemetryEngine;
use edsc_cli::server::{handle_request_with_state, ServerRuntimeState};
use edsc_cli::{
    connect_external_tools, connector_to_edl, list_blueprints, list_mcp_presets,
    run_sandbox_replay, scaffold_enterprise, verify_all_connectors_compile_in_memory,
    write_autol_workspace, write_scaffold_dir, AgentMcpServer, EgressConnectorSpec,
    EnterpriseScaffoldSpec, IngressConnectorSpec, SandboxReplayRequest, UpstreamServerSpec,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

#[test]
fn scaffold_presets_and_custom_connectors_compile_cleanly() {
    for preset in ["saas", "ecommerce", "agency"] {
        let mut spec = EnterpriseScaffoldSpec::new(format!("Test{}Corp", preset.to_uppercase()));
        spec.preset = preset.to_string();
        let bundle = scaffold_enterprise(&spec).expect("preset scaffolds valid EDL");
        let ast = parse_edl(&bundle.edl_source).expect("parses cleanly");
        check_ast(&ast).unwrap_or_else(|e| panic!("preset {} check failed: {:?}", preset, e));
        assert!(bundle.places_count >= 2);
        assert!(bundle.transitions_count >= 2);
    }

    let mut custom = EnterpriseScaffoldSpec::new("ShopifyFlowCorp");
    custom.preset = "custom".to_string();
    custom.currency = "CRD".to_string();
    custom.ingress = vec![IngressConnectorSpec {
        tool: "shopify".to_string(),
        event: "order.paid".to_string(),
        entity: "Order".to_string(),
        state: "RECEIVED".to_string(),
    }];
    custom.egress = vec![EgressConnectorSpec {
        entity: "Order".to_string(),
        state: "COMPLETED".to_string(),
        tool: "slack".to_string(),
        action: "post_message".to_string(),
    }];
    custom.upstreams = vec![UpstreamServerSpec {
        name: "automation_hub".to_string(),
        command: None,
        args: None,
        url: Some("https://mcp.hub.example.com/sse".to_string()),
        cost_ledger: None,
        cost_per_call: None,
        env_keys: vec!["AUTOMATION_HUB_MCP_TOKEN".to_string()],
    }];

    let bundle = scaffold_enterprise(&custom).expect("custom enterprise compiles cleanly");
    assert_eq!(bundle.ingress_count, 1);
    assert_eq!(bundle.egress_count, 1);
    assert_eq!(bundle.upstreams_count, 1);
    assert!(bundle.mcp_upstreams_json.contains("\"always_expose\": false"));
    assert!(bundle
        .required_env_vars
        .contains(&"EDSC_WEBHOOK_SECRET_SHOPIFY".to_string()));
    assert!(bundle
        .required_env_vars
        .contains(&"EDSC_CONNECTOR_SLACK_URL".to_string()));
    assert!(bundle
        .required_env_vars
        .contains(&"AUTOMATION_HUB_MCP_TOKEN".to_string()));
}

#[test]
fn connect_external_tools_updates_edl_permissions_and_lazy_upstreams() {
    let spec = EnterpriseScaffoldSpec::new("ExpandableCorp");
    let bundle = scaffold_enterprise(&spec).expect("starter compiles");

    let (updated_edl, updated_upstreams, env_vars) = connect_external_tools(
        &bundle.edl_source,
        Some(&bundle.mcp_upstreams_json),
        &[IngressConnectorSpec {
            tool: "twilio".to_string(),
            event: "sms.received".to_string(),
            entity: "CustomerRequest".to_string(),
            state: "RECEIVED".to_string(),
        }],
        &[EgressConnectorSpec {
            entity: "CustomerRequest".to_string(),
            state: "COMPLETED".to_string(),
            tool: "jira".to_string(),
            action: "create_issue".to_string(),
        }],
        &[UpstreamServerSpec {
            name: "toolkit_hub".to_string(),
            command: Some("npx".to_string()),
            args: Some(vec!["-y".to_string(), "@autol/mcp-toolkit".to_string()]),
            url: None,
            cost_ledger: None,
            cost_per_call: None,
            env_keys: vec!["TOOLKIT_HUB_API_KEY".to_string()],
        }],
    )
    .expect("connecting custom connectors + MCP succeeds and passes E1703");

    let ast = parse_edl(&updated_edl).expect("updated EDL parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("updated EDL failed check: {:?}", e));
    assert!(updated_edl.contains("@ingress twilio \"sms.received\""));
    assert!(updated_edl.contains("jira \"create_issue\""));
    assert!(updated_upstreams.contains("\"toolkit_hub\""));
    assert!(updated_upstreams.contains("\"always_expose\": false"));
    assert!(env_vars.contains(&"EDSC_CONNECTOR_JIRA_URL".to_string()));
    assert!(env_vars.contains(&"EDSC_WEBHOOK_SECRET_TWILIO".to_string()));
}

#[test]
fn agent_mcp_server_exposes_grammar_scaffold_connect_and_designer_tools() {
    let srv = AgentMcpServer::new("test-ws", PathBuf::from("edsc"));

    let call = |payload: Value| -> Value {
        let bytes = serde_json::to_vec(&payload).unwrap();
        let resp = srv.handle_request(&bytes).expect("valid MCP call");
        serde_json::to_value(resp).unwrap()
    };

    let list_resp = call(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }));
    let names: Vec<String> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    for expected in [
        "designer_check_edl",
        "designer_simulate_edl",
        "agent_grammar_guide",
        "agent_list_blueprints",
        "agent_mcp_presets",
        "agent_sandbox_replay",
        "agent_scaffold_enterprise",
        "agent_connect_tools",
        "agent_sim_world",
        "agent_bootstrap_preflight",
    ] {
        assert!(names.contains(&expected.to_string()), "missing tool {}", expected);
    }
    let has_catalog = !edl_gateway::ConnectorCatalog::global().is_empty();
    for cat_tool in [
        "agent_search_connectors",
        "agent_export_connector_edl",
        "agent_onboarding_plan",
        "agent_provision_connector",
    ] {
        assert_eq!(
            names.contains(&cat_tool.to_string()),
            has_catalog,
            "catalog tool {} visibility mismatch (has_catalog={})",
            cat_tool,
            has_catalog
        );
    }

    let out_dir = std::env::temp_dir().join(format!("autol-agent-mcp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out_dir);
    let scaf_resp = call(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "agent_scaffold_enterprise",
            "arguments": {
                "name": "AgentBuiltCorp",
                "preset": "ecommerce",
                "output_dir": out_dir.display().to_string()
            }
        }
    }));
    let sc = &scaf_resp["result"]["structuredContent"];
    assert_eq!(sc["enterprise_name"], "AgentBuiltCorp");

    let search_resp = call(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "agent_search_connectors",
            "arguments": { "query": "slack", "limit": 5 }
        }
    }));
    if !edl_gateway::ConnectorCatalog::global().is_empty() {
        let ssc = &search_resp["result"]["structuredContent"];
        assert!(ssc["total_connectors"].as_u64().unwrap_or(0) >= 5900);
        assert!(!ssc["hits"].as_array().unwrap().is_empty());

        let edl_resp = call(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "agent_export_connector_edl",
                "arguments": { "tool": "attio" }
            }
        }));
        let esc = &edl_resp["result"]["structuredContent"];
        assert_eq!(esc["connector_id"], "attio");
        let attio_edl = esc["edl_source"].as_str().unwrap();
        check_ast(&parse_edl(attio_edl).unwrap()).expect("attio EDL passes checker");
    } else {
        assert!(
            search_resp["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("EDSC_CONNECTORS_CATALOG"),
            "empty catalog returns actionable guidance: {}",
            search_resp
        );
        eprintln!("[SKIP] agent_search_connectors/agent_export_connector_edl catalog checks skipped: external catalog not mounted");
    }
    assert!(out_dir.join("agentbuiltcorp.edl").exists());
    assert!(out_dir.join("mcp_upstreams.json").exists());
    assert!(out_dir.join(".env.connectors.example").exists());

    // Direct write_scaffold_dir round-trip sanity check
    let bundle = scaffold_enterprise(&EnterpriseScaffoldSpec::new("DirectRoundTrip")).unwrap();
    let (_, mcp_p, _) = write_scaffold_dir(&out_dir, &bundle).unwrap();
    assert!(mcp_p.exists());

    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn multi_role_blueprints_compile_and_replay_deterministically() {
    let blueprints = list_blueprints();
    for id in ["support_pod", "lead_agency", "micro_saas", "content_desk"] {
        let bp = blueprints
            .iter()
            .find(|b| b.id == id)
            .unwrap_or_else(|| panic!("missing blueprint {}", id));
        assert!(bp.multi_role && bp.audit_sep && bp.revenue_loop);

        let mut spec = EnterpriseScaffoldSpec::new("BlueprintCheckCorp");
        spec.preset = id.replace('_', "-");
        let bundle = scaffold_enterprise(&spec)
            .unwrap_or_else(|e| panic!("blueprint {} failed: {}", id, e));
        let ast = parse_edl(&bundle.edl_source).expect("parses");
        check_ast(&ast).unwrap_or_else(|e| panic!("blueprint {} check failed: {:?}", id, e));
        assert!(bundle.edl_source.contains("audit_sep:"));
        assert!(bundle.edl_source.contains("settle:"));

        let req = SandboxReplayRequest {
            edl_source: Some(bundle.edl_source),
            edl_path: None,
            runs: 20,
            horizon_sec: 15.0,
            seed: 99,
            mock_events: 2,
        };
        let r1 = run_sandbox_replay(&req).expect("sandbox replay 1 succeeds");
        let r2 = run_sandbox_replay(&req).expect("sandbox replay 2 succeeds");
        assert!(r1.check_passed);
        assert!(r1.all_floors_intact);
        assert_eq!(r1.audit_sep_count, 1);
        assert!(r1.transitions_executed >= 2);
        assert_eq!(r1.state_root_hash, r2.state_root_hash);
        assert_eq!(r1.proof_receipt_sha256, r2.proof_receipt_sha256);
    }

    let presets = list_mcp_presets();
    assert!(presets.len() >= 6);
    assert!(presets.iter().all(|p| !p.always_expose));
}

#[test]
fn autol_workspace_layout_isolates_files_and_preserves_root_dotfiles() {
    let root = std::env::temp_dir().join(format!("autol-ws-layout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let agents_md = root.join("AGENTS.md");
    let mcp_json = root.join(".mcp.json");
    std::fs::write(&agents_md, "USER_AGENTS_CONTENT").unwrap();
    std::fs::write(&mcp_json, "{\"user\":true}").unwrap();

    let mut spec = EnterpriseScaffoldSpec::new("IsolatedCorp");
    spec.preset = "micro_saas".to_string();
    let bundle = scaffold_enterprise(&spec).unwrap();
    let paths = write_autol_workspace(&root, &bundle).unwrap();

    assert!(paths.edl_path.exists());
    assert!(paths.mcp_upstreams_path.exists());
    assert!(paths.env_example_path.exists());
    assert!(paths.state_dir.is_dir());
    assert!(paths.proof_dir.is_dir());
    assert!(paths.gitignore_path.exists());
    assert!(paths.edl_path.starts_with(root.join(".autol")));
    assert_eq!(std::fs::read_to_string(&agents_md).unwrap(), "USER_AGENTS_CONTENT");
    assert_eq!(std::fs::read_to_string(&mcp_json).unwrap(), "{\"user\":true}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pure_designer_mcp_blocks_privileged_tools_and_runs_sandbox_replay() {
    let srv = AgentMcpServer::pure_designer("designer-ws", PathBuf::from("edsc"));
    let call = |payload: Value| -> Value {
        let bytes = serde_json::to_vec(&payload).unwrap();
        let resp = srv.handle_request(&bytes).expect("valid MCP call");
        serde_json::to_value(resp).unwrap()
    };

    let list_resp = call(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }));
    let names: Vec<String> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();
    for expected in [
        "agent_list_blueprints",
        "agent_mcp_presets",
        "agent_sandbox_replay",
        "agent_scaffold_enterprise",
        "agent_connect_tools",
    ] {
        assert!(names.contains(&expected.to_string()), "missing {}", expected);
    }
    for forbidden in [
        "agent_sim_world",
        "agent_bootstrap_preflight",
        "agent_provision_connector",
    ] {
        assert!(!names.contains(&forbidden.to_string()), "forbidden tool exposed: {}", forbidden);
        let refused = call(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": forbidden, "arguments": {} }
        }));
        assert!(refused["error"].is_object(), "{} must be refused", forbidden);
    }

    let root = std::env::temp_dir().join(format!("autol-pure-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let scaf = call(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "agent_scaffold_enterprise",
            "arguments": {
                "name": "SandboxDemoCorp",
                "preset": "support_pod",
                "workspace_root": root.display().to_string()
            }
        }
    }));
    let edl_source = scaf["result"]["structuredContent"]["edl_source"]
        .as_str()
        .expect("edl_source returned")
        .to_string();
    assert!(root.join(".autol").join("enterprise.edl").exists());

    let replay = call(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "agent_sandbox_replay",
            "arguments": { "edl_source": edl_source, "runs": 10, "horizon_sec": 10.0, "seed": 7, "mock_events": 1 }
        }
    }));
    let rc = &replay["result"]["structuredContent"];
    assert_eq!(rc["enterprise_name"], "SandboxDemoCorp");
    assert_eq!(rc["check_passed"], true);
    assert_eq!(rc["all_floors_intact"], true);
    assert!(rc["proof_receipt_sha256"].as_str().unwrap_or("").len() == 64);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daemon_post_mcp_serves_lazy_multiplexer_and_uses_enterprise_name() {
    let spec = EnterpriseScaffoldSpec::new("HubRouterCorp");
    let bundle = scaffold_enterprise(&spec).unwrap();
    let ast = parse_edl(&bundle.edl_source).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
    let telemetry = Arc::new(RwLock::new(TelemetryEngine::new()));

    let mplex = McpMultiplexer::new("__");
    mplex
        .register_upstream(
            McpUpstreamConfig {
                name: "shopify_hub".to_string(),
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
                name: "refund_order".to_string(),
                description: "Refund a Shopify order".to_string(),
                input_schema: json!({ "type": "object" }),
            }])),
        )
        .unwrap();

    let test_jwks = {
        let mut set = edl_auth::JwksKeySet::new();
        set.insert_key(edl_auth::JwksKey::new_hmac(
            "edsc-dev-key",
            b"test_only_ephemeral_hmac_signing_key",
            1000,
        ));
        set
    };
    let state = ServerRuntimeState::new(kernel, telemetry)
        .with_isolated_jwks(test_jwks)
        .with_mcp_context(
        Some(Arc::new(mplex)),
        Some(Arc::new(std::sync::RwLock::new(ActorCapabilityRegistry::from_enterprise_ast(&ast)))),
        Some(Arc::new(SolvencyGuard::new(&ast.name))),
    );

    let claims = OidcClaims {
        sub: "ops".to_string(),
        iss: "https://auth.enterprise.internal".to_string(),
        aud: "edsc-control-plane".to_string(),
        exp: 9_999_999_999,
        nbf: None,
        iat: Some(1000),
        email: Some("ops@enterprise.internal".to_string()),
        roles: vec!["Operator".to_string()],
        tenant_id: "default".to_string(),
        jti: None,
    };
    let jwt = JwtToken::create_hmac_sha256(
        b"test_only_ephemeral_hmac_signing_key",
        &claims,
        Some("edsc-dev-key"),
    )
    .unwrap();
    let mut headers = HashMap::new();
    headers.insert("authorization".to_string(), format!("Bearer {}", jwt));

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }))
    .unwrap();
    let (st, _, raw) = handle_request_with_state("POST", "/mcp", &headers, &init_body, &state);
    assert_eq!(st, 200);
    let init_json: Value = serde_json::from_slice(&raw).unwrap();
    let server_name = init_json["result"]["serverInfo"]["name"].as_str().unwrap_or("");
    assert!(
        server_name.contains("HubRouterCorp"),
        "expected enterprise name in /mcp initialize response, got {}",
        server_name
    );

    // Search and lazily promote the hidden Shopify tool over HTTP POST /mcp
    let search_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "mcp_tool_search",
            "arguments": { "query": "shopify refund" }
        }
    }))
    .unwrap();
    let (st2, _, raw2) =
        handle_request_with_state("POST", "/mcp", &headers, &search_body, &state);
    assert_eq!(st2, 200);
    let search_txt = String::from_utf8_lossy(&raw2);
    assert!(
        search_txt.contains("shopify_hub__refund_order"),
        "expected mcp_tool_search over HTTP /mcp to promote shopify_hub__refund_order: {}",
        search_txt
    );

    // 3. Test fail-closed RBAC on /api/v1/connectors/connect + vault status + Agent MCP provisioning
    let connect_body = serde_json::to_vec(&json!({
        "mode": "credentials",
        "tool_id": "custom_webhook_app",
        "base_url": "https://hooks.example.com",
        "bearer_token": "tok_http_test_99"
    }))
    .unwrap();
    let (unauth_st, _, _) =
        handle_request_with_state("POST", "/api/v1/connectors/connect", &HashMap::new(), &connect_body, &state);
    assert_eq!(unauth_st, 401, "unauthenticated /api/v1/connectors/connect must fail closed");

    let mut wrong_role_claims = claims.clone();
    wrong_role_claims.roles = vec!["Founder".to_string()];
    let wrong_jwt = JwtToken::create_hmac_sha256(
        b"test_only_ephemeral_hmac_signing_key",
        &wrong_role_claims,
        Some("edsc-dev-key"),
    )
    .unwrap();
    let mut wrong_headers = HashMap::new();
    wrong_headers.insert("authorization".to_string(), format!("Bearer {}", wrong_jwt));
    let (forbid_st, _, _) =
        handle_request_with_state("POST", "/api/v1/connectors/connect", &wrong_headers, &connect_body, &state);
    assert_eq!(forbid_st, 403, "unauthorized role must be rejected on /api/v1/connectors/connect");

    let mut admin_claims = claims.clone();
    admin_claims.roles = vec!["EnterpriseArchitect".to_string()];
    let admin_jwt = JwtToken::create_hmac_sha256(
        b"test_only_ephemeral_hmac_signing_key",
        &admin_claims,
        Some("edsc-dev-key"),
    )
    .unwrap();
    let mut admin_headers = HashMap::new();
    admin_headers.insert("authorization".to_string(), format!("Bearer {}", admin_jwt));

    let (ok_st, _, ok_raw) =
        handle_request_with_state("POST", "/api/v1/connectors/connect", &admin_headers, &connect_body, &state);
    assert_eq!(ok_st, 200, "authorized connect failed: {}", String::from_utf8_lossy(&ok_raw));
    let ok_val: Value = serde_json::from_slice(&ok_raw).unwrap();
    assert_eq!(ok_val["status"]["has_token"], true);
    let ok_text = String::from_utf8_lossy(&ok_raw);
    assert!(!ok_text.contains("tok_http_test_99"), "HTTP response must never echo plaintext secrets");

    let (vst, _, vraw) =
        handle_request_with_state("GET", "/api/v1/connectors/vault", &admin_headers, b"", &state);
    assert_eq!(vst, 200);
    let vjson: Value = serde_json::from_slice(&vraw).unwrap();
    assert!(vjson["bindings"].as_array().unwrap().iter().any(|b| b["tool_id"] == "custom_webhook_app"));

    // Agent MCP server can also provision autonomously into a persisted KMS vault directory
    let vdir = std::env::temp_dir().join(format!("autol-agent-prov-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&vdir);
    let mcp = AgentMcpServer::new("HubRouterCorp", PathBuf::from("edsc"));
    let prov_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "agent_provision_connector",
            "arguments": {
                "mode": "credentials",
                "tool_id": "agent_wired_api",
                "base_url": "https://api.agentwired.example",
                "bearer_token": "tok_agent_secret_55",
                "vault_dir": vdir.to_string_lossy()
            }
        }
    }))
    .unwrap();
    let prov_raw = mcp.handle_request(&prov_req).unwrap();
    let prov_resp: Value = serde_json::to_value(&prov_raw).unwrap();
    assert_eq!(prov_resp["result"]["structuredContent"]["status"]["has_token"], true);
    assert!(vdir.join("connector_vault.edlk").is_file());

    // HTTP /api/v1/connectors/onboarding-plan + Agent MCP agent_onboarding_plan work cleanly
    let (plan_st, _, plan_raw) = handle_request_with_state(
        "GET",
        "/api/v1/connectors/onboarding-plan?tool=discord",
        &admin_headers,
        b"",
        &state,
    );
    assert_eq!(plan_st, 200, "onboarding-plan failed: {}", String::from_utf8_lossy(&plan_raw));
    let plan_val: Value = serde_json::from_slice(&plan_raw).unwrap();
    assert_eq!(plan_val["tool_id"], "discord");

    let mcp_plan_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "agent_onboarding_plan",
            "arguments": {
                "tool_id": "agent_wired_api",
                "vault_dir": vdir.to_string_lossy()
            }
        }
    }))
    .unwrap();
    let mcp_plan_raw = mcp.handle_request(&mcp_plan_req).unwrap();
    let mcp_plan_resp: Value = serde_json::to_value(&mcp_plan_raw).unwrap();
    assert_eq!(
        mcp_plan_resp["result"]["structuredContent"]["tier"],
        "already_connected"
    );

    let _ = std::fs::remove_dir_all(&vdir);
    edl_gateway::set_global_connector_vault(None);
}

#[test]
fn every_single_catalog_connector_converts_to_valid_compilable_edl() {
    let cat = edl_gateway::ConnectorCatalog::global();
    if cat.is_empty() {
        eprintln!("[SKIP] every_single_catalog_connector_converts_to_valid_compilable_edl: external catalog not mounted");
        return;
    }
    assert!(cat.len() >= 20_000, "expected 20,000+ standardized catalog entries, got {}", cat.len());
    for expected in [
        "discord",
        "attio",
        "adyen",
        "abstract",
        "a123formbuilder",
        "actionnetwork",
        "changedetection",
        "adjust",
        "airflow",
        "aws_ses",
        "abuseipdb",
        "stripe",
        "slack",
        "github",
        "linear",
        "jira",
        "shopify",
        "aws_s3",
        "gcp_drive",
        "azure_compute",
        "twilio_api_v2010",
        "kubernetes_config_maps",
        "braze_mcp",
        "k8s_aadpodidentity_k8s_io_azureassignedidentity",
    ] {
        assert!(cat.get(expected).is_some(), "expected connector '{}' in curated catalog", expected);
    }

    let compiled_total =
        verify_all_connectors_compile_in_memory().expect("every catalog connector compiles to valid EDL");
    assert_eq!(compiled_total, cat.len());

    let export_dir =
        std::env::temp_dir().join(format!("autol-all-connectors-edl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&export_dir);
    std::fs::create_dir_all(&export_dir).expect("create spot-check export dir");

    // Spot-check file write + parse + check + link across every supported protocol
    for id in [
        "discord",
        "attio",
        "adyen",
        "abstract",
        "a123formbuilder",
        "actionnetwork",
        "changedetection",
        "adjust",
        "airflow",
        "aws_ses",
        "abuseipdb",
        "stripe",
        "slack",
        "github",
        "linear",
        "jira",
        "shopify",
        "aws_s3",
        "gcp_drive",
        "azure_compute",
        "twilio_api_v2010",
        "kubernetes_config_maps",
        "braze_mcp",
        "k8s_aadpodidentity_k8s_io_azureassignedidentity",
    ] {
        let edl = connector_to_edl(cat.get(id).unwrap().as_ref())
            .unwrap_or_else(|e| panic!("convert {}: {}", id, e));
        let path = export_dir.join(format!("{}.edl", id));
        std::fs::write(&path, &edl).unwrap_or_else(|e| panic!("write {}.edl: {}", id, e));
        let content = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing {}.edl: {}", id, e));
        let ast = parse_edl(&content).unwrap_or_else(|e| panic!("parse {}: {}", id, e));
        check_ast(&ast).unwrap_or_else(|e| panic!("check {}: {:?}", id, e));
        CyberneticPetriNet::link(&ast).unwrap_or_else(|e| panic!("link {}: {}", id, e));
    }

    // Direct conversion check on one sample from a raw ConnectorDef too
    let discord_edl = connector_to_edl(cat.get("discord").unwrap().as_ref()).expect("discord converts");
    assert!(discord_edl.contains("@egress"));
    assert!(discord_edl.contains("@ingress discord"));

    let _ = std::fs::remove_dir_all(&export_dir);
}
