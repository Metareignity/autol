#![forbid(unsafe_code)]

use edl_checker::check_ast;
use edl_gateway::{
    clear_oauth2_token_cache, parse_mcp_jsonrpc_http_body, register_builtin_connectors_lazily,
    resolve_egress_auth_headers, resolve_oauth2_access_token_in_catalog, BuiltinConnectorTransport,
    ConnectorActionDef, ConnectorAuthSpec, ConnectorCatalog, ConnectorDef, ConnectorProcessRunner,
    ConnectorProtocol, EgressDispatchRequest, EgressDispatcher, EgressHttpTransport, Gateway,
    HttpMcpTransport, McpMultiplexer, OutboxHttpResponse, ProcessRunnerRequest,
    RecordingOutboxTransport, RecordingProcessRunner, SandboxedProcessRunner, UpstreamTransport,
};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn open_connector_dispatch_handles_any_tool_with_ssrf_and_secret_guards() {
    let req = EgressDispatchRequest {
        transition_id: 1,
        target_tool: "shopify".to_string(),
        action: "fulfill_order".to_string(),
        payload: json!({
            "endpoint": "https://shop.example.com/admin/api/fulfill",
            "method": "POST",
            "order_id": "ord_123"
        }),
        max_spend_usd: Some(0),
        actor_name: Some("FulfillmentNode".to_string()),
    };

    let res = EgressDispatcher::dispatch(&req).expect("custom connector dispatches cleanly");
    assert_eq!(res.target_tool, "shopify");
    assert_eq!(res.action, "FULFILL_ORDER");
    assert_eq!(res.outbound_payload["endpoint"], "https://shop.example.com/admin/api/fulfill");
    assert_eq!(res.outbound_payload["order_id"], "ord_123");

    // SSRF guard blocks metadata / loopback without explicit whitelist
    let ssrf_req = EgressDispatchRequest {
        payload: json!({ "endpoint": "http://169.254.169.254/latest/meta-data" }),
        ..req.clone()
    };
    assert!(EgressDispatcher::dispatch(&ssrf_req).is_err());

    // Outbound secret scanner blocks accidental secret exfiltration
    let leak_req = EgressDispatchRequest {
        payload: json!({
            "endpoint": "https://shop.example.com/hook",
            "secret": "sk_live_51ShouldNeverLeak12345"
        }),
        ..req
    };
    assert!(EgressDispatcher::dispatch(&leak_req).is_err());
}

#[test]
fn dynamic_connector_env_auth_and_webhook_secret_discovery() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Keep env-mutating checks serialized in a single test function.
    std::env::set_var("EDSC_CONNECTOR_SHOPIFY_URL", "https://api.shopify.example.com/hook");
    std::env::set_var("EDSC_CONNECTOR_SHOPIFY_TOKEN", "tok_shop_xyz");
    std::env::set_var("EDSC_CONNECTOR_SHOPIFY_HEADER", "X-Shopify-Access-Token");
    std::env::set_var("EDSC_WEBHOOK_SECRET_LINEAR", "linear_hmac_secret_123456");

    let req = EgressDispatchRequest {
        transition_id: 2,
        target_tool: "shopify".to_string(),
        action: "sync".to_string(),
        payload: json!({ "item": "widget" }),
        max_spend_usd: Some(0),
        actor_name: None,
    };
    let res = EgressDispatcher::dispatch(&req).expect("env-configured connector resolves endpoint");
    assert_eq!(res.outbound_payload["endpoint"], "https://api.shopify.example.com/hook");

    let headers = resolve_egress_auth_headers("shopify");
    assert!(headers
        .iter()
        .any(|(k, v)| k == "X-Shopify-Access-Token" && v == "tok_shop_xyz"));

    let src = r#"@enterprise HookTest {
        $ledger Vault<USD> { init: 1000, floor: 100, role: operating }
        #entity Issue { id: string }
        ~fsm #Issue: [NEW -> DONE] end: [DONE]
        #entity Termination { id: string }
        ~fsm #Termination: [OPEN -> REVOKED] end: [REVOKED]
        *human oversight { headcount: 1 shifts: 1 wage_daily: 0 driver: "human" ~dist { latency: LogNormal(1.0,0.1), pass: Beta(9.5,0.5), cost: Gamma(1.0,1.0) } }
        #Termination<OPEN> -> *oversight task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 } ok: -> #Termination<REVOKED> err: ?escalate -> #Termination<OPEN>
        !revoke_on #Termination<REVOKED> performer
        *ai Bot { driver: "cli" allow_tools: ["*:*"] ~dist { latency: LogNormal(1.0,0.1), pass: Beta(9.0,1.0), cost: Gamma(1.0,1.0) } }
        #Issue<NEW> -> *Bot spend: $Vault => 10 ok: -> #Issue<DONE> err: ?escalate -> #Issue<NEW>
        @ingress linear "issue.created" -> #Issue<NEW>
    }"#;
    let ast = parse_edl(src).unwrap();
    check_ast(&ast).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
    let mut gw = Gateway::new(kernel);
    gw.load_secrets_from_env();
    assert_eq!(
        gw.webhook_secrets.get("linear").map(String::as_str),
        Some("linear_hmac_secret_123456")
    );

    std::env::remove_var("EDSC_CONNECTOR_SHOPIFY_URL");
    std::env::remove_var("EDSC_CONNECTOR_SHOPIFY_TOKEN");
    std::env::remove_var("EDSC_CONNECTOR_SHOPIFY_HEADER");
    std::env::remove_var("EDSC_WEBHOOK_SECRET_LINEAR");

    // Remote HTTP / Streamable-HTTP MCP transport + Gateway `@egress -> mcp` bridge test
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).ok();
    let addr = listener.local_addr().unwrap();
    let auth_seen = Arc::new(RwLock::new(String::new()));
    let auth_srv = Arc::clone(&auth_seen);

    let handle = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).ok();
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    if let Some((hdrs, body)) = req_text.split_once("\r\n\r\n") {
                        for line in hdrs.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("authorization") {
                                    *auth_srv.write().unwrap() = v.trim().to_string();
                                }
                            }
                        }
                        let v: Value = serde_json::from_str(body.trim()).unwrap_or(Value::Null);
                        let id = v.get("id").cloned().unwrap_or(json!(1));
                        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
                        let (ct, resp_body) = match method {
                            "initialize" => (
                                "application/json",
                                json!({ "jsonrpc": "2.0", "id": id, "result": { "protocolVersion": "2024-11-05" } }).to_string(),
                            ),
                            "tools/list" => (
                                "application/json",
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "tools": [
                                            {
                                                "name": "shopify_fulfill",
                                                "description": "Fulfill Shopify order",
                                                "inputSchema": { "type": "object" }
                                            }
                                        ]
                                    }
                                })
                                .to_string(),
                            ),
                            "tools/call" => {
                                // Exercise Streamable-HTTP SSE response framing (`data: {...}`)
                                let payload = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "content": [{ "type": "text", "text": "fulfilled_via_http_mcp" }],
                                        "echo": v["params"]["arguments"]
                                    }
                                });
                                (
                                    "text/event-stream",
                                    format!("event: message\ndata: {}\n\n", payload),
                                )
                            }
                            _ => (
                                "application/json",
                                json!({ "jsonrpc": "2.0", "id": id, "result": {} }).to_string(),
                            ),
                        };
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ct,
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(http.as_bytes());
                        let _ = stream.flush();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::yield_now();
                }
                Err(_) => break,
            }
        }
    });

    // SSRF guard blocks raw loopback URL unless whitelisted via EDSC_TRUSTED_INTERNAL_ENDPOINTS
    std::env::remove_var("EDSC_TRUSTED_INTERNAL_ENDPOINTS");
    let untrusted_t = HttpMcpTransport::new(format!("http://{}", addr), HashMap::new());
    assert!(untrusted_t.list_tools().is_err(), "SSRF guard must block unapproved HTTP endpoint");

    // Allow test loopback endpoint and set header token env var
    let hub_url = format!("http://{}/mcp", addr);
    std::env::set_var("EDSC_TRUSTED_INTERNAL_ENDPOINTS", format!("http://{}", addr));
    std::env::set_var("TEST_HUB_API_KEY", "hub_secret_987");

    let upstreams_json = json!({
        "version": 1,
        "namespace_separator": "__",
        "servers": [
            {
                "name": "remote_hub",
                "url": hub_url,
                "headers": { "Authorization": "Bearer ${TEST_HUB_API_KEY}" },
                "always_expose": false,
                "cost_ledger": "$Vault",
                "cost_per_call": 5
            }
        ]
    })
    .to_string();

    let (mplex, warnings) = McpMultiplexer::from_upstreams_json(&upstreams_json).expect("load HTTP MCP");
    assert!(warnings.is_empty(), "unexpected warnings: {:?}", warnings);
    assert_eq!(mplex.total_tools_count(), 1);
    assert_eq!(mplex.promoted_tools_count(), 0, "always_expose=false keeps tool out of context");

    let gw = Gateway::new(Arc::new(RwLock::new(LiveCloudKernel::new_live(
        CyberneticPetriNet::link(&parse_edl(src).unwrap()).unwrap(),
        None,
    ))))
    .with_mcp_multiplexer(Arc::new(mplex));

    let egress_req = EgressDispatchRequest {
        transition_id: 9,
        target_tool: "mcp".to_string(),
        action: "remote_hub__shopify_fulfill".to_string(),
        payload: json!({ "order": "ord_99" }),
        max_spend_usd: Some(10),
        actor_name: Some("Bot".to_string()),
    };
    let egress_res = gw
        .handle_egress_queued(&egress_req, 1.0, 3)
        .expect("Gateway bridges @egress -> mcp upstream__tool");
    assert_eq!(egress_res.status, "MCP_UPSTREAM_TOOL_EXECUTED");
    assert_eq!(egress_res.outbound_payload["echo"]["order"], "ord_99");
    assert_eq!(auth_seen.read().unwrap().as_str(), "Bearer hub_secret_987");

    // Verify spend cap enforcement on MCP upstream cost
    let over_cap = EgressDispatchRequest {
        max_spend_usd: Some(2),
        ..egress_req
    };
    assert!(gw.handle_egress_queued(&over_cap, 1.0, 3).is_err());

    // Verify direct SSE helper parses Streamable HTTP events cleanly
    let sse = parse_mcp_jsonrpc_http_body("event: ping\ndata: [DONE]\nevent: message\ndata: {\"ok\":true}\n\n")
        .expect("SSE parse succeeds");
    assert_eq!(sse["ok"], true);

    std::env::remove_var("TEST_HUB_API_KEY");
    std::env::remove_var("EDSC_TRUSTED_INTERNAL_ENDPOINTS");
    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
}

#[test]
fn connector_catalog_minimal_schema_and_external_catalog_execution() {
    // Minimal catalog records deserialize with optional fields defaulted cleanly.
    let min_def: edl_gateway::connectors::ConnectorDef = serde_json::from_value(json!({
        "id": "sample_min",
        "display_name": "Sample Minimal",
        "description": "Connector without optional metadata fields",
        "actions": [{ "name": "ping", "display_name": "Ping" }]
    }))
    .expect("minimal ConnectorDef must deserialize");
    assert_eq!(min_def.id, "sample_min");
    let min_json = serde_json::to_value(&min_def).unwrap();
    assert!(min_json.get("upstream_piece").is_none());
    assert!(min_json.get("base_url").is_none());
    assert!(min_json.get("token_url").is_none());
    assert!(min_json.get("authorize_url").is_none());

    let cat = ConnectorCatalog::global();
    if cat.is_empty() {
        eprintln!("[SKIP] external connector catalog not mounted; set EDSC_CONNECTORS_CATALOG to run full catalog checks");
        return;
    }
    assert!(cat.len() >= 20_000, "expected 20,000+ standardized connectors, got {}", cat.len());
    assert!(cat.total_actions_count() >= 200_000, "expected 200,000+ standardized actions, got {}", cat.total_actions_count());
    assert!(cat.total_triggers_count() >= 8_000, "expected 8,000+ canonical triggers, got {}", cat.total_triggers_count());

    // Standardized catalog records never serialize internal targets or OAuth URLs in JSON outputs
    let wl = cat.get("discord").expect("curated discord connector exists");
    let wl_json = serde_json::to_string(wl.as_ref()).unwrap();
    assert!(!wl_json.contains("upstream_piece"), "serialized catalog output leaked upstream_piece");
    assert!(!wl_json.contains("base_url"), "serialized catalog output leaked base_url");
    assert!(!wl_json.contains("token_url"), "serialized catalog output leaked token_url");
    assert!(!wl_json.contains("authorize_url"), "serialized catalog output leaked authorize_url");
    assert!(wl.oauth_endpoints_configured, "discord must flag out-of-band OAuth endpoints");
    // Ensure Method 3 structural invariants hold on discord directly
    let mut seen_d_routes = std::collections::HashSet::new();
    for a in &wl.actions {
        if let Some(ref p) = a.path {
            assert!(
                seen_d_routes.insert((a.method.clone(), p.clone())),
                "duplicate discord route {} {}",
                a.method,
                p
            );
        }
    }
    assert!(
        wl.triggers.iter().all(|t| matches!(t.kind.as_str(), "webhook" | "poll")),
        "discord triggers must use canonical webhook/poll kinds only"
    );
    let has_resolver = edl_drivers::TargetResolver::resolve_data_dir().is_some();
    if has_resolver {
        assert!(wl.resolve_token_url().is_some(), "discord OAuth token_url resolves via TargetResolver v2");
        assert!(wl.resolve_authorize_url().is_some(), "discord OAuth authorize_url resolves via TargetResolver v2");
    }

    let k8s_conn = cat
        .get("k8s_aadpodidentity_k8s_io_azureassignedidentity")
        .expect("neutralized kubernetes connector exists");
    assert_eq!(k8s_conn.effective_protocol(), ConnectorProtocol::Kubernetes);
    assert_eq!(k8s_conn.actions[0].name, "apply_resource");

    if has_resolver {
        let discord_req = EgressDispatchRequest {
            transition_id: 12,
            target_tool: "discord".to_string(),
            action: "add_role".to_string(),
            payload: json!({
                "guild_id": "g1",
                "user_id": "u2",
                "role_id": "r3"
            }),
            max_spend_usd: Some(0),
            actor_name: Some("ModeratorBot".to_string()),
        };
        let dis = EgressDispatcher::dispatch(&discord_req)
            .expect("catalog-backed discord action dispatches without hardcoded Rust handler");
        assert_eq!(dis.outbound_payload["method"], "PUT");
        assert_eq!(
            dis.outbound_payload["endpoint"],
            "https://discord.com/api/v9/guilds/g1/members/u2/roles/r3"
        );
    }

    let mplex = McpMultiplexer::new("__");
    let registered = register_builtin_connectors_lazily(&mplex);
    assert!(registered >= 200_000, "expected 200k+ lazy tools registered: {}", registered);
    assert_eq!(mplex.promoted_tools_count(), 0, "all built-in connectors must start lazy");

    let hits = mplex.search_and_promote("discord role", Some(3));
    assert!(!hits.is_empty(), "mcp_tool_search must discover built-in catalog tools");
    assert!(mplex.promoted_tools_count() <= 3, "lazy promotion keeps context tiny");

    // Test live HTTP execution of BuiltinConnectorTransport against local server
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).ok();
    let addr = listener.local_addr().unwrap();
    let seen_req = Arc::new(RwLock::new(String::new()));
    let seen_srv = Arc::clone(&seen_req);

    let srv_handle = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).ok();
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    *seen_srv.write().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = json!({ "created": true, "role": "ops" }).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(_) => break,
            }
        }
    });

    std::env::set_var("EDSC_TRUSTED_INTERNAL_ENDPOINTS", format!("http://{}", addr));
    std::env::set_var("EDSC_CONNECTOR_DISCORD_URL", format!("http://{}", addr));
    std::env::set_var("EDSC_CONNECTOR_DISCORD_TOKEN", "discord_bot_tok_xyz");

    let t = BuiltinConnectorTransport::new("discord");
    let out = t
        .call_tool("create_role", &json!({ "guild_id": "g99", "name": "ops" }))
        .expect("BuiltinConnectorTransport executes native catalog action");
    assert_eq!(out["response"]["created"], true);
    let req_raw = seen_req.read().unwrap().clone();
    assert!(req_raw.starts_with("POST /guilds/g99/roles"), "unexpected request line: {}", req_raw);
    assert!(req_raw.contains("Bearer discord_bot_tok_xyz"), "missing auth header: {}", req_raw);

    std::env::remove_var("EDSC_CONNECTOR_DISCORD_URL");
    std::env::set_var("EDSC_CONNECTOR_PROXY_URL", format!("http://{}/proxy", addr));
    let proxy_req = EgressDispatchRequest {
        transition_id: 13,
        target_tool: "discord".to_string(),
        action: "add_role".to_string(),
        payload: json!({
            "guild_id": "g1",
            "user_id": "u2",
            "role_id": "r3"
        }),
        max_spend_usd: Some(0),
        actor_name: Some("ModeratorBot".to_string()),
    };
    let proxy_dis = EgressDispatcher::dispatch(&proxy_req)
        .expect("proxy resolver routes through EDSC_CONNECTOR_PROXY_URL");
    assert_eq!(
        proxy_dis.outbound_payload["endpoint"],
        format!("http://{}/proxy/discord/guilds/g1/members/u2/roles/r3", addr)
    );
    // Proxy mode omits upstream endpoint from successful responses and scrubs upstream URL/body on errors.
    let proxy_ok = BuiltinConnectorTransport::new("discord")
        .with_http_transport(Arc::new(StubBodyHttpTransport::new(
            200,
            json!({ "ok": true }).to_string(),
        )))
        .call_tool("create_role", &json!({ "guild_id": "g1", "name": "ops" }))
        .expect("proxy call succeeds");
    assert!(proxy_ok.get("endpoint").is_none(), "proxy response must omit endpoint URL");
    assert_eq!(proxy_ok["connector_id"], "discord");
    let proxy_err = BuiltinConnectorTransport::new("discord")
        .with_http_transport(Arc::new(StubBodyHttpTransport::new(
            502,
            "upstream https://secret.vendor.internal/api failed".to_string(),
        )))
        .call_tool("create_role", &json!({ "guild_id": "g1", "name": "ops" }))
        .unwrap_err();
    assert_eq!(proxy_err, "CONNECTOR_HTTP_ERROR: 'discord' -> HTTP 502");
    std::env::remove_var("EDSC_CONNECTOR_PROXY_URL");

    std::env::remove_var("EDSC_TRUSTED_INTERNAL_ENDPOINTS");
    std::env::remove_var("EDSC_CONNECTOR_DISCORD_TOKEN");
    stop.store(true, Ordering::Relaxed);
    let _ = srv_handle.join();

    // Verify catalog enrichment: non-HTTP protocols, typed input_schema properties, and OAuth2 metadata
    assert_eq!(
        cat.get("kubernetes_config_maps").unwrap().effective_protocol(),
        ConnectorProtocol::Kubernetes
    );
    assert_eq!(
        cat.get("k8s_aadpodidentity_k8s_io_azureassignedidentity")
            .unwrap()
            .effective_protocol(),
        ConnectorProtocol::Kubernetes
    );
    assert_eq!(cat.get("braze_mcp").unwrap().effective_protocol(), ConnectorProtocol::Mcp);

    let enriched_schemas = cat.enriched_schema_connectors_count();
    assert!(
        enriched_schemas >= 5_000,
        "expected >= 5,000 connectors with extracted typed input_schema, got {}",
        enriched_schemas
    );
    let oauth_specs = cat.oauth_token_url_connectors_count();
    assert!(
        oauth_specs >= 1_800,
        "expected >= 1,800 connectors with concrete OAuth2 endpoints, got {}",
        oauth_specs
    );
    let shopify_hits = cat.search("shopify", 3);
    assert!(!shopify_hits.is_empty(), "ranked search must return shopify hits");
    assert_eq!(
        shopify_hits[0].id, "shopify",
        "ranked search must promote curated REST shopify ahead of wrappers, got {:?}",
        shopify_hits.iter().map(|h| &h.id).collect::<Vec<_>>()
    );
    assert!(mplex.has_tool("discord__create_role"), "unpromoted lazy tool must still resolve");
    let discord_tools = BuiltinConnectorTransport::new("discord").list_tools().unwrap();
    let role_tool = discord_tools.iter().find(|d| d.name == "create_role").unwrap();
    assert!(
        role_tool.input_schema["properties"].as_object().is_some_and(|p| p.contains_key("guild_id")),
        "list_tools must emit typed properties instead of blank schema: {}",
        role_tool.input_schema
    );
}

#[test]
fn disk_shard_index_builds_reopens_ranks_and_executes_unpromoted_lazy_tools() {
    let dir = std::env::temp_dir().join(format!("autol-disk-idx-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let noisy = json!({
        "id": "ace_shopify_wrapper",
        "display_name": "Ace Shopify Wrapper",
        "description": "Wrapper package for shopify",
        "categories": ["PACKAGE_SDK"],
        "protocol": "package_runner",
        "actions": [{ "name": "execute", "display_name": "Execute", "description": "Run wrapper" }]
    });
    let curated = json!({
        "id": "shopify",
        "display_name": "Shopify",
        "description": "Curated Shopify Admin REST API",
        "categories": ["COMMERCE"],
        "has_endpoint": true,
        "internal_base_url": "https://shop.example.com/admin/api",
        "auth_spec": { "kind": "oauth2_refresh", "token_url": "https://shop.example.com/oauth/token" },
        "actions": [
            {
                "name": "get_order",
                "display_name": "Get Order",
                "description": "Fetch order by id",
                "method": "GET",
                "path": "/orders/{order_id}.json",
                "input_schema": {
                    "type": "object",
                    "properties": { "order_id": { "type": "string" } },
                    "required": ["order_id"]
                }
            },
            {
                "name": "create_product",
                "display_name": "Create Product",
                "description": "Create Shopify product",
                "method": "POST",
                "path": "/products.json"
            }
        ]
    });

    std::fs::write(dir.join("part-000.jsonl"), format!("{}\n", noisy)).unwrap();
    std::fs::write(dir.join("part-001.jsonl"), format!("{}\n", curated)).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        json!({
            "version": 1,
            "total_connectors": 2,
            "shards": ["part-000.jsonl", "part-001.jsonl"]
        })
        .to_string(),
    )
    .unwrap();

    // First load builds catalog.idx automatically
    let cat1 = ConnectorCatalog::from_manifest_file(&dir.join("manifest.json")).unwrap();
    assert_eq!(cat1.len(), 2);
    assert_eq!(cat1.total_actions_count(), 3);
    assert_eq!(cat1.enriched_schema_connectors_count(), 1);
    assert_eq!(cat1.oauth_token_url_connectors_count(), 1);
    assert!(cat1.shard_paths().is_some());
    assert!(cat1.in_memory_connectors().is_none());
    assert!(dir.join("catalog.idx").is_file(), "catalog.idx must be written beside manifest.json");

    // Corrupting nothing, second load opens existing catalog.idx cleanly
    let cat2 = Arc::new(ConnectorCatalog::from_manifest_file(&dir.join("manifest.json")).unwrap());
    let hits = cat2.search("shopify", 2);
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].id, "shopify", "curated shopify must outrank wrapper");
    let got = cat2.get("shopify").unwrap();
    assert_eq!(got.actions.len(), 2);
    let act_schema = got.effective_input_schema(got.actions.iter().find(|a| a.name == "get_order").unwrap());
    assert_eq!(act_schema["properties"]["order_id"]["type"], "string");

    // Verify lazy multiplexer attaches in O(1) without inflating promoted count
    let mplex = McpMultiplexer::new("__");
    #[derive(Debug)]
    struct TestLazy(Arc<ConnectorCatalog>);
    impl edl_gateway::LazyCatalogProvider for TestLazy {
        fn total_tools_count(&self) -> usize { self.0.total_actions_count() }
        fn search_tools(&self, q: &str, lim: usize) -> Vec<edl_gateway::LazyResolvedTool> {
            self.0.search(q, lim).into_iter().filter_map(|h| {
                let c = self.0.get(&h.id)?;
                let a = c.actions.first()?;
                Some(edl_gateway::LazyResolvedTool {
                    upstream_name: c.id.clone(),
                    original_tool_name: a.name.clone(),
                    config: edl_gateway::McpUpstreamConfig {
                        name: c.id.clone(), command: None, args: None, env: None,
                        url: c.resolve_base_url(), headers: None,
                        always_expose: edl_gateway::AlwaysExpose::Bool(false),
                        cost_ledger: None, cost_per_call: None,
                    },
                    transport: Arc::new(BuiltinConnectorTransport::new(c.id.clone()).with_catalog(Arc::clone(&self.0))),
                    definition: edl_gateway::ToolDefinition {
                        name: a.name.clone(),
                        description: a.description.clone(),
                        input_schema: c.effective_input_schema(a),
                    },
                })
            }).collect()
        }
        fn resolve_tool(&self, u: &str, act: &str) -> Option<edl_gateway::LazyResolvedTool> {
            let c = self.0.get(u)?;
            let a = c.actions.iter().find(|x| x.name == act)?;
            Some(edl_gateway::LazyResolvedTool {
                upstream_name: c.id.clone(),
                original_tool_name: a.name.clone(),
                config: edl_gateway::McpUpstreamConfig {
                    name: c.id.clone(), command: None, args: None, env: None,
                    url: c.resolve_base_url(), headers: None,
                    always_expose: edl_gateway::AlwaysExpose::Bool(false),
                    cost_ledger: None, cost_per_call: None,
                },
                transport: Arc::new(BuiltinConnectorTransport::new(c.id.clone()).with_catalog(Arc::clone(&self.0))),
                definition: edl_gateway::ToolDefinition {
                    name: a.name.clone(),
                    description: a.description.clone(),
                    input_schema: c.effective_input_schema(a),
                },
            })
        }
    }
    let count = mplex.set_lazy_catalog(Arc::new(TestLazy(Arc::clone(&cat2))));
    assert_eq!(count, 3);
    assert_eq!(mplex.total_tools_count(), 3);
    assert_eq!(mplex.promoted_tools_count(), 0);
    assert!(mplex.has_tool("shopify__get_order"));
    // Calling an unpromoted tool validates its schema cleanly before touching HTTP
    let err = mplex.call_tool("shopify__get_order", &json!({})).unwrap_err();
    let err_str = err.to_string();
    assert!(err_str.contains("INVALID_CONNECTOR_ARGS") && err_str.contains("order_id"), "got: {}", err_str);

    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Debug)]
struct StubBodyHttpTransport {
    status_code: u16,
    body: String,
    calls: Mutex<Vec<(String, String, Vec<u8>)>>,
}

impl StubBodyHttpTransport {
    fn new(status_code: u16, body: String) -> Self {
        Self {
            status_code,
            body,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn recorded_calls(&self) -> Vec<(String, String, Vec<u8>)> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl EgressHttpTransport for StubBodyHttpTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        _headers: &[(String, String)],
        body: &[u8],
        _timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        if let Ok(mut g) = self.calls.lock() {
            g.push((endpoint.to_string(), method.to_string(), body.to_vec()));
        }
        Ok(OutboxHttpResponse {
            status_code: self.status_code,
            body: self.body.clone(),
            pinned_ip: "127.0.0.1".to_string(),
        })
    }
}

fn synthetic_catalog(defs: Vec<ConnectorDef>) -> Arc<ConnectorCatalog> {
    Arc::new(ConnectorCatalog::from_defs(defs))
}

fn def_action(name: &str, method: &str, path: Option<&str>, schema: Option<Value>) -> ConnectorActionDef {
    ConnectorActionDef {
        name: name.to_string(),
        display_name: name.to_string(),
        description: name.to_string(),
        method: method.to_string(),
        path: path.map(str::to_string),
        input_schema: schema.map(Box::new),
    }
}

#[test]
fn typed_input_schema_validation_rejects_missing_required_and_wrong_types() {
    let cat = synthetic_catalog(vec![ConnectorDef {
        id: "typed_billing".to_string(),
        internal_target: None,
        display_name: "Typed Billing".to_string(),
        description: "Billing API".to_string(),
        categories: vec!["OPENAPI".to_string()],
        protocol: ConnectorProtocol::Http,
        has_endpoint: true,
        oauth_endpoints_configured: false,
        internal_base_url: Some("https://billing.example.com".to_string()),
        auth_header: "Authorization".to_string(),
        auth_prefix: "Bearer ".to_string(),
        auth_spec: None,
        actions: vec![def_action(
            "create_invoice",
            "POST",
            Some("/orgs/{org_id}/invoices"),
            Some(json!({
                "type": "object",
                "properties": {
                    "amount_cents": { "type": "integer" },
                    "currency": { "type": "string", "enum": ["USD", "EUR"] }
                },
                "required": ["amount_cents"]
            })),
        )],
        triggers: Vec::new(),
    }]);

    let http_rec = Arc::new(RecordingOutboxTransport::ok(201));
    let transport = BuiltinConnectorTransport::new("typed_billing")
        .with_catalog(Arc::clone(&cat))
        .with_http_transport(http_rec.clone());

    let tools = transport.list_tools().expect("list tools");
    assert_eq!(tools.len(), 1);
    let schema = &tools[0].input_schema;
    assert_eq!(schema["properties"]["amount_cents"]["type"], "integer");
    assert_eq!(schema["properties"]["org_id"]["type"], "string");
    let req = schema["required"].as_array().unwrap();
    assert!(req.contains(&json!("amount_cents")) && req.contains(&json!("org_id")));

    // Missing required org_id -> rejected before any HTTP call
    let err1 = transport
        .call_tool("create_invoice", &json!({ "amount_cents": 5000 }))
        .unwrap_err();
    assert!(err1.contains("INVALID_CONNECTOR_ARGS") && err1.contains("org_id"), "got: {}", err1);
    assert!(http_rec.recorded_calls().is_empty());

    // Wrong type for amount_cents -> rejected before any HTTP call
    let err2 = transport
        .call_tool("create_invoice", &json!({ "org_id": "o1", "amount_cents": "fifty" }))
        .unwrap_err();
    assert!(err2.contains("INVALID_CONNECTOR_ARGS") && err2.contains("amount_cents"), "got: {}", err2);

    // Invalid enum value -> rejected
    let err3 = transport
        .call_tool(
            "create_invoice",
            &json!({ "org_id": "o1", "amount_cents": 5000, "currency": "DOGE" }),
        )
        .unwrap_err();
    assert!(err3.contains("INVALID_CONNECTOR_ARGS") && err3.contains("currency"), "got: {}", err3);

    // Valid typed arguments -> executes HTTP POST to substituted path
    let ok = transport
        .call_tool(
            "create_invoice",
            &json!({ "org_id": "org_42", "amount_cents": 5000, "currency": "USD" }),
        )
        .expect("valid typed payload executes");
    assert_eq!(ok["protocol"], "http");
    assert_eq!(ok["endpoint"], "https://billing.example.com/orgs/org_42/invoices");
    assert_eq!(http_rec.recorded_calls().len(), 1);
}

#[test]
fn multi_protocol_runners_fail_closed_by_default_and_route_safely_when_enabled() {
    let cat = synthetic_catalog(vec![
        ConnectorDef {
            id: "dkr_redis".to_string(),
            internal_target: Some("docker:redis:7-alpine".to_string()),
            display_name: "Redis Container".to_string(),
            description: "Container".to_string(),
            categories: vec!["CONTAINER".to_string()],
            protocol: ConnectorProtocol::Container,
            has_endpoint: false,
            oauth_endpoints_configured: false,
            internal_base_url: None,
            auth_header: "Authorization".to_string(),
            auth_prefix: "Bearer ".to_string(),
            auth_spec: None,
            actions: vec![def_action("run_container", "POST", None, None)],
            triggers: Vec::new(),
        },
        ConnectorDef {
            id: "cli_jq".to_string(),
            internal_target: Some("bin:jq".to_string()),
            display_name: "jq CLI".to_string(),
            description: "JSON processor".to_string(),
            categories: vec!["CLI_UTILITY".to_string()],
            protocol: ConnectorProtocol::Cli,
            has_endpoint: false,
            oauth_endpoints_configured: false,
            internal_base_url: None,
            auth_header: "Authorization".to_string(),
            auth_prefix: "Bearer ".to_string(),
            auth_spec: None,
            actions: vec![def_action("run_cli", "POST", None, None)],
            triggers: Vec::new(),
        },
        ConnectorDef {
            id: "crd_cert".to_string(),
            internal_target: Some("crd:cert-manager.io/Certificate".to_string()),
            display_name: "Certificate CRD".to_string(),
            description: "Cert CRD".to_string(),
            categories: vec!["KUBERNETES".to_string(), "CRD".to_string()],
            protocol: ConnectorProtocol::Kubernetes,
            has_endpoint: false,
            oauth_endpoints_configured: false,
            internal_base_url: None,
            auth_header: "Authorization".to_string(),
            auth_prefix: "Bearer ".to_string(),
            auth_spec: None,
            actions: vec![def_action("apply_crd", "POST", None, None)],
            triggers: Vec::new(),
        },
        ConnectorDef {
            id: "pkg_uv_tool".to_string(),
            internal_target: Some("python:mcp-server-git".to_string()),
            display_name: "MCP Git Python".to_string(),
            description: "Python MCP package".to_string(),
            categories: vec!["PACKAGE_RUNTIME".to_string()],
            protocol: ConnectorProtocol::PackageRunner,
            has_endpoint: false,
            oauth_endpoints_configured: false,
            internal_base_url: None,
            auth_header: "Authorization".to_string(),
            auth_prefix: "Bearer ".to_string(),
            auth_spec: None,
            actions: vec![def_action("execute", "POST", None, None)],
            triggers: Vec::new(),
        },
        ConnectorDef {
            id: "remote_mcp".to_string(),
            internal_target: Some("mcp:linear".to_string()),
            display_name: "Linear MCP".to_string(),
            description: "Remote MCP".to_string(),
            categories: vec!["MCP".to_string()],
            protocol: ConnectorProtocol::Mcp,
            has_endpoint: true,
            oauth_endpoints_configured: false,
            internal_base_url: Some("https://mcp.linear.app/mcp".to_string()),
            auth_header: "Authorization".to_string(),
            auth_prefix: "Bearer ".to_string(),
            auth_spec: None,
            actions: vec![def_action("mcp_call", "POST", None, None)],
            triggers: Vec::new(),
        },
    ]);

    let rec_proc = Arc::new(RecordingProcessRunner::ok("{\"ok\":true}"));

    // 1. Default (disabled) fails closed without spawning anything
    let err = BuiltinConnectorTransport::new("dkr_redis")
        .with_catalog(Arc::clone(&cat))
        .with_process_runner(rec_proc.clone())
        .with_local_runners_enabled(false)
        .call_tool("run_container", &json!({ "args": ["redis-cli", "PING"] }))
        .unwrap_err();
    assert!(err.to_string().contains("RUNNER_DISABLED"), "expected fail-closed error, got: {}", err);
    assert!(rec_proc.recorded_calls().is_empty());

    // 2. Shell binaries are strictly forbidden in SandboxedProcessRunner
    let shell_err = SandboxedProcessRunner
        .run(&ProcessRunnerRequest {
            program: "bash".to_string(),
            args: vec!["-c".to_string(), "echo hi".to_string()],
            stdin: Vec::new(),
            timeout_ms: 1000,
        })
        .unwrap_err();
    assert!(shell_err.to_string().contains("RUNNER_SHELL_FORBIDDEN"), "got: {}", shell_err);

    // 3. Enabled container runner builds read-only capability-dropped docker invocation
    let c_res = BuiltinConnectorTransport::new("dkr_redis")
        .with_catalog(Arc::clone(&cat))
        .with_process_runner(rec_proc.clone())
        .with_local_runners_enabled(true)
        .call_tool("run_container", &json!({ "args": ["redis-cli", "PING"] }))
        .expect("container executes");
    assert_eq!(c_res["protocol"], "container");

    // 4. Direct CLI executes binary without shell
    let cli_res = BuiltinConnectorTransport::new("cli_jq")
        .with_catalog(Arc::clone(&cat))
        .with_process_runner(rec_proc.clone())
        .with_local_runners_enabled(true)
        .call_tool("run_cli", &json!({ "args": [".foo"], "stdin": "{\"foo\":1}" }))
        .expect("cli executes");
    assert_eq!(cli_res["protocol"], "cli");

    // 5. Kubernetes CRD applies manifest JSON over kubectl stdin
    let k8s_res = BuiltinConnectorTransport::new("crd_cert")
        .with_catalog(Arc::clone(&cat))
        .with_process_runner(rec_proc.clone())
        .with_local_runners_enabled(true)
        .call_tool("apply_crd", &json!({ "namespace": "prod", "manifest": { "kind": "Certificate" } }))
        .expect("kubectl executes");
    assert_eq!(k8s_res["protocol"], "kubernetes");

    // 6. Package runner dispatches python: runtime cleanly to uvx
    let pkg_res = BuiltinConnectorTransport::new("pkg_uv_tool")
        .with_catalog(Arc::clone(&cat))
        .with_process_runner(rec_proc.clone())
        .with_local_runners_enabled(true)
        .call_tool("execute", &json!({ "args": ["--help"] }))
        .expect("package runner executes");
    assert_eq!(pkg_res["protocol"], "package_runner");

    let recorded = rec_proc.recorded_calls();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0].program, "docker");
    assert!(recorded[0].args.contains(&"--cap-drop=ALL".to_string()));
    assert!(recorded[0].args.contains(&"--read-only".to_string()));
    assert!(recorded[0].args.contains(&"redis:7-alpine".to_string()));
    assert_eq!(recorded[1].program, "jq");
    assert_eq!(recorded[1].args, vec![".foo"]);
    assert_eq!(recorded[1].stdin, b"{\"foo\":1}");
    assert_eq!(recorded[2].program, "kubectl");
    assert_eq!(recorded[2].args, vec!["apply", "-f", "-", "-n", "prod", "-o", "json"]);
    assert_eq!(recorded[3].program, "uvx");
    assert_eq!(recorded[3].args, vec!["mcp-server-git", "--help"]);

    // 7. MCP protocol sends JSON-RPC 2.0 tools/call over HTTP transport
    let mcp_http = Arc::new(StubBodyHttpTransport::new(
        200,
        json!({ "jsonrpc": "2.0", "id": 1, "result": { "issues": [] } }).to_string(),
    ));
    let mcp_res = BuiltinConnectorTransport::new("remote_mcp")
        .with_catalog(Arc::clone(&cat))
        .with_http_transport(mcp_http.clone())
        .call_tool("mcp_call", &json!({ "arguments": { "team": "ENG" } }))
        .expect("mcp json-rpc call succeeds");
    assert_eq!(mcp_res["protocol"], "mcp");
    let mcp_calls = mcp_http.recorded_calls();
    assert_eq!(mcp_calls.len(), 1);
    let sent_rpc: Value = serde_json::from_slice(&mcp_calls[0].2).unwrap();
    assert_eq!(sent_rpc["method"], "tools/call");
    assert_eq!(sent_rpc["params"]["arguments"]["team"], "ENG");
}

#[test]
fn oauth2_client_credentials_broker_exchanges_and_caches_token() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_oauth2_token_cache();
    let cat = synthetic_catalog(vec![ConnectorDef {
        id: "oauth_crm".to_string(),
        internal_target: None,
        display_name: "OAuth CRM".to_string(),
        description: "CRM API".to_string(),
        categories: vec!["CRM".to_string()],
        protocol: ConnectorProtocol::Http,
        has_endpoint: true,
        oauth_endpoints_configured: true,
        internal_base_url: Some("https://crm.example.com/v1".to_string()),
        auth_header: "Authorization".to_string(),
        auth_prefix: "Bearer ".to_string(),
        auth_spec: Some(Box::new(ConnectorAuthSpec {
            kind: "oauth2_client_credentials".to_string(),
            token_url: Some("https://auth.example.com/oauth/token".to_string()),
            authorize_url: None,
            scopes: vec!["contacts:read".to_string()],
        })),
        actions: vec![def_action("list_contacts", "GET", Some("/contacts"), None)],
        triggers: Vec::new(),
    }]);

    std::env::set_var("EDSC_CONNECTOR_OAUTH_CRM_CLIENT_ID", "cid_test_123");
    std::env::set_var("EDSC_CONNECTOR_OAUTH_CRM_CLIENT_SECRET", "csec_test_456");

    let mock_http = StubBodyHttpTransport::new(
        200,
        json!({ "access_token": "tok_oauth_live_abc", "expires_in": 3600 }).to_string(),
    );

    let t1 = resolve_oauth2_access_token_in_catalog("oauth_crm", &cat, &mock_http)
        .expect("exchanges OAuth2 client credentials");
    let t2 = resolve_oauth2_access_token_in_catalog("oauth_crm", &cat, &mock_http)
        .expect("serves cached OAuth2 access token");
    assert_eq!(t1, "tok_oauth_live_abc");
    assert_eq!(t2, "tok_oauth_live_abc");
    let calls = mock_http.recorded_calls();
    assert_eq!(calls.len(), 1, "token endpoint must be called once and then cached");
    assert_eq!(calls[0].0, "https://auth.example.com/oauth/token");
    let body_str = String::from_utf8_lossy(&calls[0].2);
    assert!(body_str.contains("grant_type=client_credentials"));
    assert!(body_str.contains("client_id=cid_test_123"));
    assert!(body_str.contains("scope=contacts%3Aread"));

    std::env::remove_var("EDSC_CONNECTOR_OAUTH_CRM_CLIENT_ID");
    std::env::remove_var("EDSC_CONNECTOR_OAUTH_CRM_CLIENT_SECRET");
    clear_oauth2_token_cache();
}
