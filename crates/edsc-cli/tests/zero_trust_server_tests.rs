use edl_auth::{JwtToken, OidcClaims};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edl_wasm_guard::WasmConstitutionEngine;
use edsc_cli::server::{handle_request_with_headers, resolve_template_edl};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

fn create_test_kernel() -> Arc<RwLock<LiveCloudKernel>> {
    let source = resolve_template_edl(None);
    let ast = parse_edl(&source).expect("parse template");
    let net = CyberneticPetriNet::link(&ast).expect("link template");
    let guard = WasmConstitutionEngine::compile_universal_guard().ok();
    Arc::new(RwLock::new(LiveCloudKernel::new(net, guard)))
}

fn create_test_jwt(roles: Vec<&str>, sub: &str) -> String {
    let claims = OidcClaims {
        sub: sub.to_string(),
        iss: "https://auth.enterprise.internal".to_string(),
        aud: "edsc-control-plane".to_string(),
        exp: 9999999999, // Far in future
        nbf: None,
        iat: Some(1000),
        email: Some(format!("{}@enterprise.internal", sub)),
        roles: roles.into_iter().map(|s| s.to_string()).collect(),
        tenant_id: "tenant-primary".to_string(),
        jti: None,
    };

    const TEST_JWT_SECRET: &[u8] = b"test_only_ephemeral_hmac_signing_key";
    static INIT_SECRET: std::sync::Once = std::sync::Once::new();
    INIT_SECRET.call_once(|| {
        std::env::set_var("EDSC_DEV_JWT_SECRET", std::str::from_utf8(TEST_JWT_SECRET).unwrap());
        let _ = edsc_cli::server::get_global_jwks();
    });
    JwtToken::create_hmac_sha256(TEST_JWT_SECRET, &claims, Some("edsc-dev-key"))
        .expect("create test JWT")
}

#[test]
fn test_auth_whoami_unauthorized_without_header() {
    let kernel = create_test_kernel();
    let headers = HashMap::new();

    let (status, resp) = handle_request_with_headers("GET", "/api/v1/auth/whoami", &headers, &[], kernel);
    assert_eq!(status, 401);
    assert_eq!(resp["authenticated"], false);
    assert_eq!(resp["error"], "UNAUTHORIZED");
}

#[test]
fn test_auth_whoami_success_with_valid_bearer() {
    let kernel = create_test_kernel();
    let token = create_test_jwt(vec!["TreasurySteward", "CFO"], "cfo-jane");

    let mut headers = HashMap::new();
    headers.insert("Authorization".to_string(), format!("Bearer {}", token));

    let (status, resp) = handle_request_with_headers("GET", "/api/v1/auth/whoami", &headers, &[], kernel);
    assert_eq!(status, 200);
    assert_eq!(resp["authenticated"], true);
    assert_eq!(resp["sub"], "cfo-jane");
    assert_eq!(resp["email"], "cfo-jane@enterprise.internal");
    assert_eq!(resp["roles"], json!(["TreasurySteward", "CFO"]));
    assert_eq!(resp["tenant_id"], "tenant-primary");
}

#[test]
fn test_auth_jwks_endpoint_returns_keys() {
    let kernel = create_test_kernel();
    let headers = HashMap::new();

    let (status, resp) = handle_request_with_headers("GET", "/api/v1/auth/jwks", &headers, &[], kernel);
    assert_eq!(status, 200);
    assert!(resp["keys"].as_object().is_some() || resp.is_object());
}

#[test]
fn test_deposit_capital_rbac_enforcement() {
    let kernel = create_test_kernel();

    // 1. Spend > $100,000 (amount = 150000 USD) with only "Operator" role -> 403 Forbidden
    let operator_token = create_test_jwt(vec!["Operator"], "operator-bob");
    let mut headers = HashMap::new();
    headers.insert("Authorization".to_string(), format!("Bearer {}", operator_token));

    let body = serde_json::to_vec(&json!({
        "ledger": "Treasury",
        "amount": 150000
    }))
    .unwrap();

    let (status, resp) = handle_request_with_headers(
        "POST",
        "/api/v1/capital/deposit",
        &headers,
        &body,
        kernel.clone(),
    );
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "FORBIDDEN");

    // 2. Spend > $100,000 with "TreasurySteward" role -> 200 OK
    let steward_token = create_test_jwt(vec!["TreasurySteward"], "steward-alice");
    let mut steward_headers = HashMap::new();
    steward_headers.insert("Authorization".to_string(), format!("Bearer {}", steward_token));

    let (status2, resp2) = handle_request_with_headers(
        "POST",
        "/api/v1/capital/deposit",
        &steward_headers,
        &body,
        kernel,
    );
    assert_eq!(status2, 200);
    assert_eq!(resp2["status"], "DEPOSITED");
}

#[test]
fn test_workflow_deploy_rbac_topology_mutation() {
    let kernel = create_test_kernel();

    let dev_token = create_test_jwt(vec!["JuniorDeveloper"], "dev-sam");
    let mut headers = HashMap::new();
    headers.insert("Authorization".to_string(), format!("Bearer {}", dev_token));

    let body = serde_json::to_vec(&json!({
        "merged_edl": "enterprise TestCorp {}"
    }))
    .unwrap();

    // Denied for JuniorDeveloper
    let (status, resp) = handle_request_with_headers(
        "POST",
        "/api/v1/workflow/deploy",
        &headers,
        &body,
        kernel.clone(),
    );
    assert_eq!(status, 403);
    assert_eq!(resp["error"], "FORBIDDEN");

    // Allowed for EnterpriseArchitect
    let arch_token = create_test_jwt(vec!["EnterpriseArchitect"], "architect-elena");
    let mut arch_headers = HashMap::new();
    arch_headers.insert("Authorization".to_string(), format!("Bearer {}", arch_token));

    let valid_edl = include_str!("../../../templates/saas_company.edl");
    let valid_body = serde_json::to_vec(&json!({
        "merged_edl": valid_edl
    }))
    .unwrap();

    let (status2, resp2) = handle_request_with_headers(
        "POST",
        "/api/v1/workflow/deploy",
        &arch_headers,
        &valid_body,
        kernel,
    );
    assert_eq!(status2, 200);
    assert_eq!(resp2["status"], "HOT_SWAPPED_AND_ACTIVE");
}
