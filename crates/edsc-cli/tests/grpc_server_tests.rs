use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_proto::*;
use edl_runtime::LiveCloudKernel;
use edl_wasm_guard::WasmConstitutionEngine;
use edsc_cli::server::{handle_request, resolve_template_edl};
use std::sync::{Arc, RwLock};

fn create_test_kernel() -> Arc<RwLock<LiveCloudKernel>> {
    let source = resolve_template_edl(None);
    let ast = parse_edl(&source).expect("parse template");
    let net = CyberneticPetriNet::link(&ast).expect("link template");
    let guard = WasmConstitutionEngine::compile_universal_guard().ok();
    Arc::new(RwLock::new(LiveCloudKernel::new(net, guard)))
}

#[test]
fn test_grpc_verify_enterprise_endpoint() {
    let kernel = create_test_kernel();
    let edl_source = include_str!("../../../templates/saas_company.edl");
    let req = VerifyEnterpriseRequest {
        edl_source: edl_source.to_string(),
    };
    let body = serde_json::to_vec(&req).unwrap();

    let (status, resp_val) = handle_request("POST", METHOD_VERIFY, &body, kernel);
    assert_eq!(status, 200);
    assert_eq!(resp_val["success"], true);
    assert_eq!(resp_val["enterprise_name"], "AutoCorpSaaS");
    assert!(resp_val["place_count"].as_u64().unwrap() > 0);
    assert!(resp_val["transition_count"].as_u64().unwrap() > 0);
}

#[test]
fn test_grpc_get_state_root_endpoint() {
    let kernel = create_test_kernel();
    let req = GetStateRootRequest {
        tenant_id: "tenant-primary".to_string(),
    };
    let body = serde_json::to_vec(&req).unwrap();

    let (status, resp_val) = handle_request("POST", METHOD_GET_STATE_ROOT, &body, kernel);
    assert_eq!(status, 200);
    assert!(!resp_val["state_root_hash"].as_str().unwrap().is_empty());
    assert!(resp_val["total_capital_usd"].as_i64().unwrap() > 0);
}

#[test]
fn test_grpc_query_marking_endpoint() {
    let kernel = create_test_kernel();
    let req = QueryMarkingRequest {
        tenant_id: "tenant-primary".to_string(),
        filter_places: vec!["$Treasury".to_string()],
    };
    let body = serde_json::to_vec(&req).unwrap();

    let (status, resp_val) = handle_request("POST", METHOD_QUERY_MARKING, &body, kernel);
    assert_eq!(status, 200);
    let places = resp_val["places"].as_array().unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0]["name"], "$Treasury");
    assert_eq!(places[0]["kind"], "LinearLedger");
    assert_eq!(places[0]["balance"], 10000000);
}

#[test]
fn test_grpc_binary_framing_roundtrip_on_server() {
    let kernel = create_test_kernel();
    let req = GetStateRootRequest {
        tenant_id: "tenant-framed".to_string(),
    };
    let json_bytes = serde_json::to_vec(&req).unwrap();
    let framed_request = encode_grpc_frame(&json_bytes);

    let (status, resp_val) = handle_request("POST", METHOD_GET_STATE_ROOT, &framed_request, kernel);
    assert_eq!(status, 200);
    assert!(!resp_val["state_root_hash"].as_str().unwrap().is_empty());
}
