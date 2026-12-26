//! `/api/v1/organism/benchmark`: five-closure self-sustainability report over HTTP, and
//! attribution of manual mutations (human JWT = intervention, internal mesh key = automation).

use edl_auth::{JwksKey, JwksKeySet, JwtToken, OidcClaims};
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edl_telemetry::TelemetryEngine;
use edsc_cli::server::{handle_request_with_state, ServerRuntimeState};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");
const SECRET: &[u8] = b"benchmark-route-test-secret-2026!";
const MESH_KEY: &str = "benchmark-mesh-key";

fn production_state() -> (ServerRuntimeState, Arc<RwLock<LiveCloudKernel>>) {
    let ast = parse_edl(SAAS_EDL).expect("template parses");
    check_ast(&ast).expect("template verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(
        CyberneticPetriNet::link(&ast).expect("links"),
        None,
    )));
    let gateway = Arc::new(edl_gateway::Gateway::new(kernel.clone()));
    let mut jwks = JwksKeySet::new();
    jwks.insert_key(JwksKey::new_hmac("bench-key", SECRET, 1000));
    let state = ServerRuntimeState::production(
        kernel.clone(),
        Arc::new(RwLock::new(TelemetryEngine::new())),
        gateway,
        Some(MESH_KEY.to_string()),
    )
    .with_isolated_jwks(jwks);
    (state, kernel)
}

fn architect_headers() -> HashMap<String, String> {
    let claims = OidcClaims {
        sub: "human-architect".to_string(),
        iss: "https://auth.test".to_string(),
        aud: "edsc-control-plane".to_string(),
        exp: 9_999_999_999,
        nbf: None,
        iat: Some(1000),
        email: None,
        roles: vec!["EnterpriseArchitect".to_string()],
        tenant_id: "default".to_string(),
        jti: None,
    };
    let jwt = JwtToken::create_hmac_sha256(SECRET, &claims, Some("bench-key")).expect("jwt");
    HashMap::from([("Authorization".to_string(), format!("Bearer {jwt}"))])
}

fn get_benchmark(state: &ServerRuntimeState, path: &str) -> Value {
    let (code, _, body) = handle_request_with_state("GET", path, &HashMap::new(), &[], state);
    assert_eq!(code, 200);
    serde_json::from_slice(&body).expect("json")
}

#[test]
fn benchmark_reports_five_closures_and_blockers() {
    let (state, _) = production_state();
    let report = get_benchmark(&state, "/api/v1/organism/benchmark");
    assert_eq!(report["max_score"], 100);
    assert_eq!(report["factors"].as_array().map(Vec::len), Some(10));
    assert_eq!(report["closures"].as_array().map(Vec::len), Some(5));
    assert_eq!(report["self_sustaining"], false);
    assert_eq!(report["window_days"], 28);
    assert!(report["blockers"].as_array().is_some_and(|b| !b.is_empty()));
    // Every factor keeps the shape the founder UI renders (score out of 10).
    for f in report["factors"].as_array().expect("factors") {
        assert!(f["score"].as_u64().is_some_and(|s| s <= 10));
        assert!(f["closure"].is_string());
    }

    let weekly = get_benchmark(&state, "/api/v1/organism/benchmark?window_days=7");
    assert_eq!(weekly["window_days"], 7);
}

#[test]
fn human_manual_edits_count_as_interventions_but_automation_does_not() {
    let (state, kernel) = production_state();
    let body = serde_json::to_vec(&json!({ "place": "#Feature<BACKLOG>", "count": 1 })).expect("body");

    let mesh = HashMap::from([("x-internal-gateway-key".to_string(), MESH_KEY.to_string())]);
    let (code, _, _) = handle_request_with_state("POST", "/api/v1/tokens/inject", &mesh, &body, &state);
    assert_eq!(code, 200);
    assert_eq!(kernel.read().expect("lock").vitals.window(0, 1).totals.interventions, 0);

    let (code, _, _) =
        handle_request_with_state("POST", "/api/v1/tokens/inject", &architect_headers(), &body, &state);
    assert_eq!(code, 200);
    assert_eq!(kernel.read().expect("lock").vitals.window(0, 1).totals.interventions, 1);

    let report = get_benchmark(&state, "/api/v1/organism/benchmark");
    let blockers = report["blockers"].to_string();
    assert!(blockers.contains("unplanned human intervention"), "{blockers}");
}

#[test]
fn manual_capital_deposits_are_owner_injection_not_revenue() {
    let (state, kernel) = production_state();
    let mesh = HashMap::from([("x-internal-gateway-key".to_string(), MESH_KEY.to_string())]);
    let body = serde_json::to_vec(&json!({ "ledger": "$Treasury", "amount": 25_000 })).expect("body");
    let (code, _, _) = handle_request_with_state("POST", "/api/v1/capital/deposit", &mesh, &body, &state);
    assert_eq!(code, 200);
    let day = kernel.read().expect("lock").vitals.window(0, 1).totals;
    assert_eq!(day.owner_injection, 25_000);
    assert_eq!(day.revenue, 0);
}
