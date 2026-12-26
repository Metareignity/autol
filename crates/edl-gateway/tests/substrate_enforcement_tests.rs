use edl_checker::check_ast;
use edl_gateway::{
    hmac_sha256, hex_encode, Gateway, PreflightEngine, SubstrateManifest, SubstrateValidator,
    SubstrateValidationError,
};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::kernel::LiveCloudKernel;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");
const SAAS_SUBSTRATE: &str = include_str!("../../../templates/saas_company.substrate.json");

#[test]
fn test_substrate_static_closure_validation_success() {
    let ast = parse_edl(SAAS_EDL).expect("Failed to parse saas_company.edl");
    check_ast(&ast).expect("saas_company.edl AST semantic check failed");

    let manifest = SubstrateManifest::from_json_str(SAAS_SUBSTRATE)
        .expect("Failed to parse saas_company.substrate.json");

    let result = SubstrateValidator::validate_closure(&ast, &manifest, false);
    assert!(result.is_ok(), "Validation should succeed on complete manifest: {:?}", result.err());
}

#[test]
fn test_substrate_validation_catches_dangling_ingress_port() {
    let ast = parse_edl(SAAS_EDL).expect("Failed to parse saas_company.edl");
    let mut manifest = SubstrateManifest::from_json_str(SAAS_SUBSTRATE).unwrap();

    // Remove the sales_leads sensor, leaving #CustomerDeal<INBOUND> completely dangling
    manifest.sensors.retain(|s| s.name != "sales_leads");

    let result = SubstrateValidator::validate_closure(&ast, &manifest, false);
    assert!(result.is_err(), "Expected failure when #CustomerDeal<INBOUND> has no sensor");

    let errors = result.unwrap_err();
    let has_dangling_deal = errors.iter().any(|e| match e {
        SubstrateValidationError::DanglingIngressPort { entity_state, .. } => {
            entity_state == "#CustomerDeal<INBOUND>"
        }
        _ => false,
    });

    assert!(has_dangling_deal, "Errors should flag #CustomerDeal<INBOUND> as dangling: {:?}", errors);
}

#[test]
fn test_substrate_validation_catches_unknown_ledger_reference() {
    let ast = parse_edl(SAAS_EDL).expect("Failed to parse saas_company.edl");
    let mut manifest = SubstrateManifest::from_json_str(SAAS_SUBSTRATE).unwrap();

    // Tamper with a sensor to reference a nonexistent ledger
    if let Some(sensor) = manifest.sensors.iter_mut().find(|s| s.name == "lago_billing") {
        sensor.settle_ledger = Some("$NonexistentCryptoVault".to_string());
    }

    let result = SubstrateValidator::validate_closure(&ast, &manifest, false);
    assert!(result.is_err());

    let errors = result.unwrap_err();
    let has_bad_ledger = errors.iter().any(|e| match e {
        SubstrateValidationError::UnknownLedgerReference { ledger, .. } => {
            ledger == "$NonexistentCryptoVault"
        }
        _ => false,
    });

    assert!(has_bad_ledger, "Errors should flag unknown ledger: {:?}", errors);
}

#[test]
fn test_substrate_validation_catches_unregistered_actor_driver() {
    let ast = parse_edl(SAAS_EDL).expect("Failed to parse saas_company.edl");
    let mut manifest = SubstrateManifest::from_json_str(SAAS_SUBSTRATE).unwrap();

    // Remove the software engineer agent definition
    manifest.agents.retain(|a| a.actor != "*ai software_engineer");

    let result = SubstrateValidator::validate_closure(&ast, &manifest, false);
    assert!(result.is_err());

    let errors = result.unwrap_err();
    let has_missing_actor = errors.iter().any(|e| match e {
        SubstrateValidationError::UnregisteredActorDriver { actor_name, .. } => {
            actor_name == "software_engineer"
        }
        _ => false,
    });

    assert!(has_missing_actor, "Errors should flag missing actor: {:?}", errors);
}

#[test]
fn test_preflight_bist_success_and_failure() {
    let manifest = SubstrateManifest::from_json_str(SAAS_SUBSTRATE).unwrap();

    // In mock mode without env vars set, should issue warnings but pass
    let report = PreflightEngine::run_bist(&manifest, true).expect("BIST mock should pass");
    assert!(report.all_passed);
    assert_eq!(report.sensors_checked, 11);
    assert_eq!(report.actuators_checked, 3);

    // Set a valid secret with high entropy for Gitea
    std::env::set_var("GITEA_WEBHOOK_SECRET", "super_secure_random_production_secret_32bytes_long!");
    let report_with_secret = PreflightEngine::run_bist(&manifest, true).unwrap();
    assert!(report_with_secret.passed_checks.iter().any(|c| c.contains("GITEA_WEBHOOK_SECRET")));

    // Test low entropy failure (< 16 bytes)
    std::env::set_var("KEEP_WEBHOOK_SECRET", "short");
    let fail_result = PreflightEngine::run_bist(&manifest, true);
    assert!(fail_result.is_err(), "Low entropy secret should trigger pre-flight failure");

    // Clean up env
    std::env::remove_var("GITEA_WEBHOOK_SECRET");
    std::env::remove_var("KEEP_WEBHOOK_SECRET");
}

#[test]
fn test_dynamic_manifest_ingress_and_coolify_actuator_dispatch() {
    let ast = parse_edl(SAAS_EDL).expect("Failed to parse saas_company.edl");
    let manifest = SubstrateManifest::from_json_str(SAAS_SUBSTRATE).unwrap();
    let net = CyberneticPetriNet::link(&ast).expect("linking failed");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    let secret = "test_gitea_webhook_hmac_secret_256bits_length!";
    let mut gateway = Gateway::new(kernel.clone())
        .with_manifest(manifest.clone())
        .with_strict_signatures(true);

    gateway.set_secret("gitea_pull_requests", secret);

    let payload = serde_json::json!({
        "event_id": "evt_pr_42_merged",
        "action": "pull_request.closed",
        "pull_request": {
            "id": 42,
            "title": "Autonomous billing integration",
            "merged": true
        }
    });

    let body = serde_json::to_vec(&payload).unwrap();
    let sig_raw = hmac_sha256(secret.as_bytes(), &body);
    let sig_hex = hex_encode(&sig_raw);

    let mut headers = HashMap::new();
    headers.insert("x-signature-256".to_string(), sig_hex);

    // In a real lifecycle, a feature is in development before its PR is merged
    kernel.write().unwrap().inject_tokens("#Feature<IN_DEV>", 1).unwrap();

    // Ingress through dynamic manifest route
    let report = gateway
        .handle_manifest_ingress("/gateway/v1/ingress/gitea", &headers, &body)
        .expect("Manifest ingress must succeed");

    assert_eq!(report.tool, "gitea");
    assert!(report.action_taken.contains("ROUTED pull_request.merged"));

    // Verify Coolify Actuator Dispatch on production deploy transition
    let context_payload = serde_json::json!({
        "feature_id": 42,
        "commit_sha": "abc123456789"
    });

    let egress_res = gateway
        .handle_transition_actuators(
            "#Feature<STAGING> -> #Feature<PROD>",
            105,
            context_payload,
        )
        .expect("Egress actuator dispatch must succeed")
        .expect("Should have matching actuator in manifest");

    assert_eq!(egress_res.target_tool, "coolify");
    assert_eq!(egress_res.action, "DISPATCH_COOLIFY_DEPLOYER");
    assert_eq!(egress_res.outbound_payload["endpoint"], "https://coolify.internal/api/v1/deploy");
    assert_eq!(egress_res.outbound_payload["body_template"]["application_uuid"], "app_autocorp_saas_prod");
}
