use ed25519_dalek::SigningKey;
use edl_designer::{CompileOptions, DesignerCompiler, DesignerMcpServer};
use edl_linker::{BundleError, VerifiedEnterpriseBundle};
use serde_json::json;

const SAMPLE_EDL: &str = r#"
@enterprise DesignerBoundaryCorp {
    $ledger Treasury<USD> { init: 250000, floor: 25000, role: operating }

    #entity Task { id: string }
    ~fsm #Task: [OPEN -> RESOLVED] end: [RESOLVED]

    *machine Worker {
        driver: "ai-worker"
        allow_tools: ["autol_*", "git:status"]
        deny_tools: ["stripe:refund"]
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.5, 0.5),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Task<OPEN> -> *Worker
        spend: $Treasury => 250
        ok: -> #Task<RESOLVED>
        err: ?escalate -> #Task<OPEN>
}
"#;

// An evolution proposal carries its own EDL (intent text never decides structure).
const PRECHECK_ENTITY: &str = "Task";
const PRECHECK_FRAGMENT: &str = "#Task<OPEN> -> #Task<PRECHECKED>";

#[test]
fn test_designer_compile_seal_sign_and_tamper_rejection() {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let wrong_key = SigningKey::from_bytes(&[99u8; 32]).verifying_key();

    let opts = CompileOptions {
        created_at_sec: 1_700_000_000,
        require_byzantine_liveness: true,
        monte_carlo_runs: 20,
        ..CompileOptions::default()
    };

    let bundle = DesignerCompiler::compile_signed_bundle(
        SAMPLE_EDL,
        &opts,
        "designer-ci-key-1",
        &signing_key,
    )
    .expect("compile_signed_bundle must succeed on valid design");

    assert_eq!(bundle.enterprise_name, "DesignerBoundaryCorp");
    assert_eq!(bundle.solvency_floor, 25000);
    assert!(bundle.proof.conservation_proven);
    assert!(bundle.proof.phase1_byzantine_deadlock_free);
    assert_eq!(bundle.capabilities.len(), 1);
    assert_eq!(bundle.capabilities[0].actor_name, "Worker");
    assert_eq!(bundle.capabilities[0].deny_tools, vec!["stripe:refund"]);

    // Verify canonical serde JSON roundtrip preserves hash & Ed25519 signature
    let serialized = serde_json::to_string_pretty(&bundle).expect("serialize bundle");
    let roundtrip: VerifiedEnterpriseBundle =
        serde_json::from_str(&serialized).expect("deserialize bundle");
    roundtrip
        .verify_integrity(Some(&verifying_key))
        .expect("roundtripped signed bundle must verify");

    // Wrong verifying key must fail
    let wrong_key_err = roundtrip
        .verify_integrity(Some(&wrong_key))
        .expect_err("wrong Ed25519 key must be rejected");
    assert!(matches!(wrong_key_err, BundleError::SignatureVerificationFailed(_)));

    // Missing signature when key expected must fail
    let mut unsigned = roundtrip.clone();
    unsigned.signature_hex = None;
    unsigned.signer_key_id = None;
    let missing_sig_err = unsigned
        .verify_integrity(Some(&verifying_key))
        .expect_err("unsigned bundle must fail when signer required");
    assert_eq!(missing_sig_err, BundleError::MissingSignature);

    // Tampered payload without re-hashing must fail content hash check
    let mut tampered = roundtrip;
    tampered.solvency_floor = 0;
    let tamper_err = tampered
        .verify_integrity(None)
        .expect_err("tampered bundle payload must fail hash verification");
    assert!(matches!(tamper_err, BundleError::HashMismatch { .. }));
}

#[test]
fn test_designer_mcp_server_isolated_tools() {
    let signing_key = SigningKey::from_bytes(&[19u8; 32]);
    let vk = signing_key.verifying_key();

    let server = DesignerMcpServer::new("StudioTest")
        .with_default_edl(SAMPLE_EDL)
        .with_signing_key("studio-key", signing_key);

    // 1. tools/list only contains Designer tools, zero runtime execution tools
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    });
    let list_resp = server
        .handle_request(&serde_json::to_vec(&list_req).unwrap())
        .expect("tools/list");
    let tools = list_resp.result.unwrap()["tools"].as_array().unwrap().clone();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"designer_check_edl"));
    assert!(names.contains(&"designer_simulate_edl"));
    assert!(names.contains(&"designer_prove_enterprise"));
    assert!(names.contains(&"designer_compile_bundle"));
    assert!(names.contains(&"designer_propose_evolution"));
    assert!(!names.contains(&"autol_claim_task"));
    assert!(!names.contains(&"autol_submit_task"));

    // 2. Worker tool on Designer MCP is rejected cleanly
    let worker_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "autol_claim_task",
            "arguments": { "actor_name": "Worker" }
        }
    });
    let worker_resp = server
        .handle_request(&serde_json::to_vec(&worker_req).unwrap())
        .expect("worker rejection");
    assert_eq!(worker_resp.error.unwrap().code, -32601);

    // 3. Compile signed bundle via designer_compile_bundle
    let compile_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "designer_compile_bundle",
            "arguments": {
                "edl_source": SAMPLE_EDL,
                "monte_carlo_runs": 10
            }
        }
    });
    let compile_resp = server
        .handle_request(&serde_json::to_vec(&compile_req).unwrap())
        .expect("designer_compile_bundle");
    let bundle_val = compile_resp.result.unwrap()["structuredContent"].clone();
    let bundle: VerifiedEnterpriseBundle =
        serde_json::from_value(bundle_val).expect("valid bundle JSON");
    bundle
        .verify_integrity(Some(&vk))
        .expect("MCP-compiled bundle must carry valid Ed25519 signature");

    // 4. Propose evolution via designer_propose_evolution
    let evo_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "designer_propose_evolution",
            "arguments": {
                "current_edl": SAMPLE_EDL,
                "actor_id": "Worker",
                "intent": "Add compliance precheck wash state before task close",
                "edl_fragment": PRECHECK_FRAGMENT,
                "entity": PRECHECK_ENTITY,
                "new_states": ["PRECHECKED"],
                "new_ends": ["PRECHECKED"],
                "base_topology_hash": bundle.topology_hash().unwrap(),
                "monte_carlo_runs": 10
            }
        }
    });
    let evo_resp = server
        .handle_request(&serde_json::to_vec(&evo_req).unwrap())
        .expect("designer_propose_evolution");
    let evo_content = evo_resp.result.unwrap()["structuredContent"].clone();
    let evolved_bundle: VerifiedEnterpriseBundle =
        serde_json::from_value(evo_content["bundle"].clone()).expect("evolved bundle");
    evolved_bundle
        .verify_integrity(Some(&vk))
        .expect("evolved bundle must be valid and signed");
    assert_eq!(
        evolved_bundle.base_topology_hash.as_deref(),
        Some(bundle.topology_hash().unwrap().as_str())
    );
}
