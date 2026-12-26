use edl_auth::{JwksKey, JwksKeySet, JwtToken, OidcClaims};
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
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

fn build_strict_state() -> (
    ServerRuntimeState,
    Arc<RwLock<ActorCapabilityRegistry>>,
    String,
) {
    let src = r#"
@enterprise StrictMcpCorp {
    $ledger Treasury<USD> { init: 5000, floor: 100, role: operating }
    #entity Task { id: string }
    ~fsm #Task: [OPEN -> CLOSED] end: [CLOSED]
    #entity Offboard { id: string }
    ~fsm #Offboard: [OPEN -> REVOKED] end: [REVOKED]
    *human steward {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "human"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 1.0) }
    }
    #Offboard<OPEN> -> *steward
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Offboard<REVOKED>
        err: ?escalate -> #Offboard<OPEN>
    !revoke_on #Offboard<REVOKED> performer
    *ai engineer {
        headcount: 1
        shifts: 1
        wage_daily: 10
        driver: "claude-haiku"
        allow_tools: ["github:*"]
        deny_tools: []
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    #Task<OPEN> -> *engineer ok: -> #Task<CLOSED> err: ?escalate -> #Task<OPEN>
}
"#;
    let ast = parse_edl(src).unwrap();
    check_ast(&ast).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));
    let telemetry = Arc::new(RwLock::new(TelemetryEngine::new()));
    let gateway = Arc::new(edl_gateway::Gateway::new(kernel.clone()));
    let caps = Arc::new(RwLock::new(ActorCapabilityRegistry::from_enterprise_ast(&ast)));
    let solvency = Arc::new(SolvencyGuard::new(&ast.name));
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
                always_expose: AlwaysExpose::Bool(true),
                cost_ledger: None,
                cost_per_call: None,
            },
            Arc::new(MockTransport::new(vec![ToolDefinition {
                name: "create_issue".to_string(),
                description: "Create issue".to_string(),
                input_schema: json!({ "type": "object" }),
            }])),
        )
        .unwrap();

    let secret = b"strict_test_hmac_secret_32_bytes!!";
    let mut jwks = JwksKeySet::new();
    jwks.insert_key(JwksKey::new_hmac("k-strict", secret, 1000));
    let claims = OidcClaims {
        sub: "engineer".to_string(),
        iss: "https://auth.example.com".to_string(),
        aud: "edsc".to_string(),
        exp: 9_999_999_999,
        nbf: None,
        iat: Some(1000),
        email: None,
        roles: vec!["Operator".to_string()],
        tenant_id: "default".to_string(),
        jti: None,
    };
    let jwt = JwtToken::create_hmac_sha256(secret, &claims, Some("k-strict")).unwrap();

    let state = ServerRuntimeState::production(kernel, telemetry, gateway, None)
        .with_isolated_jwks(jwks)
        .with_mcp_context(Some(mplex), Some(Arc::clone(&caps)), Some(solvency));
    (state, caps, jwt)
}

#[test]
fn strict_auth_protects_all_mcp_and_gateway_inspection_endpoints() {
    let (state, _caps, jwt) = build_strict_state();
    let empty = HashMap::new();
    for (method, path) in [
        ("POST", "/designer/mcp"),
        ("GET", "/api/v1/anomalies"),
        ("GET", "/api/v1/outbox"),
        ("GET", "/api/v1/connectors/vault"),
        ("GET", "/api/v1/connectors/onboarding-plan?tool=stripe"),
    ] {
        let (code, _, _) = handle_request_with_state(method, path, &empty, b"{}", &state);
        assert_eq!(code, 401, "{} {} must require auth in strict mode", method, path);
    }

    let mut auth = HashMap::new();
    auth.insert("authorization".to_string(), format!("Bearer {}", jwt));
    let (code, _, _) =
        handle_request_with_state("GET", "/api/v1/connectors/vault", &auth, b"", &state);
    assert_eq!(code, 200);
}

#[test]
fn strict_http_mcp_binds_jwt_actor_and_reflects_live_capability_updates() {
    let (state, caps, jwt) = build_strict_state();
    let mut auth = HashMap::new();
    auth.insert("authorization".to_string(), format!("Bearer {}", jwt));

    // Spoofing another actor_name in JSON body must be denied
    let spoof = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "github__create_issue", "arguments": { "actor_name": "steward" } }
    }))
    .unwrap();
    let (code, _, body) = handle_request_with_state("POST", "/mcp", &auth, &spoof, &state);
    assert_eq!(code, 200);
    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(val["error"]["message"].as_str().unwrap().contains("does not match"));

    // Legitimate call succeeds before capability revocation
    let ok_call = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "github__create_issue", "arguments": { "title": "bug" } }
    }))
    .unwrap();
    let (_c1, _, b1) = handle_request_with_state("POST", "/mcp", &auth, &ok_call, &state);
    let v1: serde_json::Value = serde_json::from_slice(&b1).unwrap();
    assert!(v1["error"].is_null(), "expected success: {}", v1);

    // Simulate live topology hot-swap revoking github:* on shared Arc<RwLock<ActorCapabilityRegistry>>
    *caps.write().unwrap() = ActorCapabilityRegistry::new();
    let (_c2, _, b2) = handle_request_with_state("POST", "/mcp", &auth, &ok_call, &state);
    let v2: serde_json::Value = serde_json::from_slice(&b2).unwrap();
    assert!(v2["error"]["message"].as_str().unwrap().contains("ACCESS_DENIED"));
}

#[test]
fn oauth_callback_surfaces_provider_errors_cleanly() {
    let (state, _caps, _jwt) = build_strict_state();
    let (code, _, body) = handle_request_with_state(
        "GET",
        "/api/v1/connectors/oauth/callback?error=access_denied&error_description=User%20cancelled",
        &HashMap::new(),
        b"",
        &state,
    );
    assert_eq!(code, 400);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"], "access_denied");
    assert_eq!(v["error_description"], "User cancelled");
}
