use ed25519_dalek::SigningKey;
use edl_designer::{CompileOptions, DesignerCompiler, OrganismCapabilityRequest, WorkflowTier};
use edl_gateway::ActorCapabilityRegistry;
use edl_proto::{
    encode_grpc_frame, DeployVerifiedEnterpriseRequest, DeployVerifiedEnterpriseResponse,
    ProposeDesignEvolutionRequest, ProposeDesignEvolutionResponse, METHOD_DEPLOY_BUNDLE,
    METHOD_PROPOSE_EVOLUTION,
};
use edl_runtime::{LiveCloudKernel, RuntimeError};
use edsc_cli::server::{handle_request, resolve_template_edl};
use serde_json::json;
use std::sync::{Arc, RwLock};

const BASE_CORP_EDL: &str = r#"
@enterprise BoundaryCorp {
    $ledger Treasury<USD> { init: 200000, floor: 20000, role: operating }

    #entity Task { id: string }
    ~fsm #Task: [OPEN -> RESOLVED] end: [RESOLVED]

    *machine Worker {
        driver: "ai-worker"
        allow_tools: ["autol_*", "git:status"]
        deny_tools: ["billing:payout"]
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.5, 0.5),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Task<OPEN> -> *Worker
        spend: $Treasury => 100
        ok: -> #Task<RESOLVED>
        err: ?escalate -> #Task<OPEN>
}
"#;

const EVOLVED_CORP_EDL: &str = r#"
@enterprise BoundaryCorp {
    $ledger Treasury<USD> { init: 200000, floor: 20000, role: operating }

    #entity Task { id: string }
    ~fsm #Task: [OPEN -> REVIEWED -> RESOLVED] end: [RESOLVED]

    *machine Worker {
        driver: "ai-worker"
        allow_tools: ["autol_*", "git:status"]
        deny_tools: ["billing:payout"]
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.5, 0.5),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Task<OPEN> -> *Worker
        spend: $Treasury => 100
        ok: -> #Task<REVIEWED>
        err: ?escalate -> #Task<OPEN>

    #Task<REVIEWED> -> *Worker
        spend: $Treasury => 100
        ok: -> #Task<RESOLVED>
        err: ?escalate -> #Task<OPEN>
}
"#;

#[test]
fn test_runtime_bootstraps_from_verified_bundle_and_enforces_cas() {
    let sk = SigningKey::from_bytes(&[11u8; 32]);
    let vk = sk.verifying_key();

    let b1 = DesignerCompiler::compile_signed_bundle(
        BASE_CORP_EDL,
        &CompileOptions {
            monte_carlo_runs: 10,
            ..CompileOptions::default()
        },
        "designer-root",
        &sk,
    )
    .expect("compile initial bundle");

    let mut kernel = LiveCloudKernel::from_verified_bundle(&b1, Some(&vk))
        .expect("runtime kernel must bootstrap purely from verified bundle");
    let guard = kernel.wasm_guard.as_ref().expect("WASM guard loaded from bundle");
    assert_eq!(guard.solvency_floor, 20000);

    // Capability registry can be built purely from bundle capability specs without AST
    let caps = ActorCapabilityRegistry::from_bundle_specs(&b1.capabilities);
    assert!(caps.is_tool_action_allowed_for("Worker", "git", "status"));
    assert!(!caps.is_tool_action_allowed_for("Worker", "billing", "payout"));

    let active_hash = kernel.topology_hash().expect("topology hash");

    // 1. Stale CAS base hash must be rejected cleanly
    let stale_bundle = DesignerCompiler::compile_signed_bundle(
        EVOLVED_CORP_EDL,
        &CompileOptions {
            base_topology_hash: Some("0000stale_hash".to_string()),
            monte_carlo_runs: 10,
            ..CompileOptions::default()
        },
        "designer-root",
        &sk,
    )
    .expect("compile stale CAS bundle");

    let cas_err = kernel
        .apply_verified_bundle(&stale_bundle, Some(&vk))
        .expect_err("stale CAS hash must be rejected");
    assert!(matches!(cas_err, RuntimeError::TopologyCasMismatch { .. }));
    assert_eq!(kernel.net.places.len(), 3);

    // 2. Valid CAS base hash succeeds and updates places
    let cas_ok_bundle = DesignerCompiler::compile_signed_bundle(
        EVOLVED_CORP_EDL,
        &CompileOptions {
            base_topology_hash: Some(active_hash),
            monte_carlo_runs: 10,
            ..CompileOptions::default()
        },
        "designer-root",
        &sk,
    )
    .expect("compile matching CAS bundle");

    let new_root = kernel
        .apply_verified_bundle(&cas_ok_bundle, Some(&vk))
        .expect("matching CAS bundle must apply");
    assert!(!new_root.is_empty());
    assert_eq!(kernel.net.places.len(), 4);
}

#[test]
fn test_grpc_deploy_verified_bundle_and_propose_evolution() {
    let base_edl = resolve_template_edl(None);
    let init_bundle = DesignerCompiler::compile_bundle(
        &base_edl,
        &CompileOptions {
            monte_carlo_runs: 0,
            ..CompileOptions::default()
        },
    )
    .expect("compile saas template");

    let kernel = Arc::new(RwLock::new(
        LiveCloudKernel::from_verified_bundle(&init_bundle, None).expect("boot from bundle"),
    ));
    let initial_places = kernel.read().unwrap().net.places.len();

    // 1. Call Designer gRPC method to synthesize an evolved bundle
    let dir = OrganismCapabilityRequest::AddWorkflowRoute {
        proposer: "software_engineer".to_string(),
        title: "Pre-Release Static SAST Check".to_string(),
        tier: WorkflowTier::Tier1LocalCraft,
        entity: "SupportTicket".to_string(),
        new_states: vec!["SAST_VERIFIED".to_string()],
        from_state: "TRIAGED".to_string(),
        to_state: "SAST_VERIFIED".to_string(),
        err_state: "ESCALATED".to_string(),
        actor_name: "software_engineer".to_string(),
        task_name: "run_sast_scan".to_string(),
        spend_ledger: "Treasury".to_string(),
        spend_amount: 50,
        inhibit_places: Vec::new(),
        constitution_guard: None,
        rationale: "Require deterministic SAST gate before support engineering resolution".to_string(),
    };
    let propose_req = ProposeDesignEvolutionRequest {
        current_edl: base_edl,
        directive_json: serde_json::to_string(&dir).unwrap(),
        strict_perfection: false,
    };
    let (status, propose_val) = handle_request(
        "POST",
        METHOD_PROPOSE_EVOLUTION,
        &serde_json::to_vec(&propose_req).unwrap(),
        kernel.clone(),
    );
    assert_eq!(status, 200);
    let propose_resp: ProposeDesignEvolutionResponse = serde_json::from_value(propose_val).unwrap();
    assert!(
        propose_resp.accepted,
        "ProposeDesignEvolution failed: {}",
        propose_resp.error_message
    );
    let evolved_bundle = propose_resp.bundle.expect("bundle present");

    // 2. Reject tampered bundle over gRPC METHOD_DEPLOY_BUNDLE
    let mut tampered = evolved_bundle.clone();
    tampered.solvency_floor += 123;
    let bad_deploy = DeployVerifiedEnterpriseRequest {
        bundle: tampered,
        signer_public_key_hex: None,
    };
    let (status, bad_val) = handle_request(
        "POST",
        METHOD_DEPLOY_BUNDLE,
        &serde_json::to_vec(&bad_deploy).unwrap(),
        kernel.clone(),
    );
    assert_eq!(status, 200);
    let bad_resp: DeployVerifiedEnterpriseResponse = serde_json::from_value(bad_val).unwrap();
    assert!(!bad_resp.accepted);
    assert!(bad_resp.error_message.contains("hash mismatch"));
    assert_eq!(kernel.read().unwrap().net.places.len(), initial_places);

    // 3. Accept intact bundle over binary-framed gRPC METHOD_DEPLOY_BUNDLE
    let ok_deploy = DeployVerifiedEnterpriseRequest {
        bundle: evolved_bundle,
        signer_public_key_hex: None,
    };
    let framed = encode_grpc_frame(&serde_json::to_vec(&ok_deploy).unwrap());
    let (status, ok_val) =
        handle_request("POST", METHOD_DEPLOY_BUNDLE, &framed, kernel.clone());
    assert_eq!(status, 200);
    let ok_resp: DeployVerifiedEnterpriseResponse = serde_json::from_value(ok_val).unwrap();
    assert!(
        ok_resp.accepted,
        "DeployVerifiedEnterprise rejected valid bundle: {}",
        ok_resp.error_message
    );
    assert!(ok_resp.places_count as usize > initial_places);
}

#[test]
fn test_mcp_and_designer_mcp_and_model_save_boundaries() {
    let init_bundle = DesignerCompiler::compile_bundle(
        BASE_CORP_EDL,
        &CompileOptions {
            monte_carlo_runs: 10,
            ..CompileOptions::default()
        },
    )
    .expect("compile corp");
    let kernel = Arc::new(RwLock::new(
        LiveCloudKernel::from_verified_bundle(&init_bundle, None).expect("boot corp"),
    ));

    // 1. Runtime /mcp vs Designer /designer/mcp tool boundary isolation
    let list_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {}
    }))
    .unwrap();

    let (code_rt, rt_mcp) = handle_request("POST", "/mcp", &list_req, kernel.clone());
    assert_eq!(code_rt, 200);
    let rt_names: Vec<&str> = rt_mcp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(rt_names.contains(&"autol_claim_task"));
    assert!(!rt_names.iter().any(|n| n.starts_with("designer_")));

    let (code_ds, ds_mcp) = handle_request("POST", "/designer/mcp", &list_req, kernel.clone());
    assert_eq!(code_ds, 200);
    let ds_names: Vec<&str> = ds_mcp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(ds_names.contains(&"designer_compile_bundle"));
    assert!(!ds_names.iter().any(|n| n.starts_with("autol_")));

    // 2. /api/v1/model/save refuses un-conserved minted ledger capital without corrupting kernel.net
    let mismatched_edl = BASE_CORP_EDL.replace(
        "$ledger Treasury<USD> { init: 200000, floor: 20000, role: operating }",
        "$ledger Treasury<USD> { init: 200000, floor: 20000, role: operating }\n    $ledger ShadowReserve<USD> { init: 50000, floor: 0 }",
    );
    let bad_save = serde_json::to_vec(&json!({
        "path": "should_not_exist_tampered.edl",
        "edl": mismatched_edl
    }))
    .unwrap();
    std::env::set_var("EDSC_INTERNAL_MESH_KEY", "test_internal_mesh_key");
    let mut mesh = std::collections::HashMap::new();
    mesh.insert("x-internal-gateway-key".to_string(), "test_internal_mesh_key".to_string());
    let (code_save, save_err) = edsc_cli::server::handle_request_with_headers(
        "POST",
        "/api/v1/model/save",
        &mesh,
        &bad_save,
        kernel.clone(),
    );
    assert_eq!(code_save, 409);
    assert!(save_err["error"]
        .as_str()
        .unwrap()
        .contains("Capital conservation failure"));
    assert!(
        !std::path::Path::new("should_not_exist_tampered.edl").exists(),
        "Rejected save must not write EDL file to disk"
    );
}

#[test]
fn test_workspace_layer_dag_purity_and_license_isolation() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    let layers: BTreeMap<&str, u8> = BTreeMap::from([
        // Layer 0: pure syntax & crypto primitives
        ("edl-ast", 0),
        ("edl-parser", 0),
        ("edl-crypto", 0),
        // Layer 1: pure compiler, kernel, assurance & formal verification
        ("edl-ir", 1),
        ("edl-checker", 1),
        ("edl-linker", 1),
        ("edl-controllers", 1),
        ("edl-kernel", 1),
        ("edl-assurance", 1),
        ("edl-proof", 1),
        ("edl-judges", 1),
        ("edl-designer", 1),
        // Layer 2: pure execution plane (no L3 deps)
        ("edl-runtime", 2),
        ("edl-storage", 2),
        ("edl-raft", 2),
        ("edl-chaos", 2),
        ("edl-wasm-guard", 2),
        // Layer 3: enterprise gateway, security adapters, wire & compliance
        ("edl-gateway", 3),
        ("edl-auth", 3),
        ("edl-kms", 3),
        ("edl-drivers", 3),
        ("edl-compliance", 3),
        ("edl-proto", 3),
        ("edl-telemetry", 3),
        // Layer 4: composition root & cloud operator
        ("edsc-cli", 4),
        ("edsc-operator", 4),
    ]);

    let apache_crates: BTreeSet<&str> =
        BTreeSet::from(["edl-ast", "edl-parser", "edl-checker", "edl-ir"]);
    let pure_crates: BTreeSet<&str> = BTreeSet::from([
        "edl-ast",
        "edl-parser",
        "edl-crypto",
        "edl-checker",
        "edl-ir",
        "edl-linker",
        "edl-kernel",
        "edl-assurance",
    ]);
    let forbidden_io = ["tokio", "axum", "reqwest"];

    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut seen_crates = BTreeSet::new();

    for entry in std::fs::read_dir(&crates_dir).expect("read crates dir") {
        let entry = entry.expect("dir entry");
        let manifest_path = entry.path().join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let crate_name = entry
            .file_name()
            .into_string()
            .expect("utf8 crate dir name");
        let crate_layer = *layers
            .get(crate_name.as_str())
            .unwrap_or_else(|| panic!("Unregistered crate in layer table: {crate_name}"));
        seen_crates.insert(crate_name.clone());

        let text = std::fs::read_to_string(&manifest_path).expect("read Cargo.toml");
        assert!(
            text.contains("version.workspace = true"),
            "{crate_name} must inherit version.workspace = true"
        );
        assert!(
            text.contains("edition.workspace = true"),
            "{crate_name} must inherit edition.workspace = true"
        );
        assert!(
            text.contains("[lints]") && text.contains("workspace = true"),
            "{crate_name} must inherit [lints] workspace = true"
        );

        let expected_license = if apache_crates.contains(crate_name.as_str()) {
            "license = \"Apache-2.0\""
        } else {
            "license = \"FSL-1.1-Apache-2.0\""
        };
        assert!(
            text.contains(expected_license),
            "{crate_name} must declare {expected_license}"
        );

        // Parse normal [dependencies] keys only (ignore [dev-dependencies]).
        let mut in_deps = false;
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                in_deps = line == "[dependencies]";
                continue;
            }
            if !in_deps {
                continue;
            }
            let Some((dep_name, _)) = line.split_once('=') else {
                continue;
            };
            let dep_name = dep_name.trim();

            if pure_crates.contains(crate_name.as_str()) {
                assert!(
                    !forbidden_io.contains(&dep_name),
                    "Pure crate {crate_name} must not depend on {dep_name}"
                );
            }
            if let Some(&dep_layer) = layers.get(dep_name) {
                assert!(
                    dep_layer <= crate_layer,
                    "Outward dependency forbidden: {crate_name} (L{crate_layer}) -> {dep_name} (L{dep_layer})"
                );
                if apache_crates.contains(crate_name.as_str()) {
                    assert!(
                        apache_crates.contains(dep_name),
                        "Apache-2.0 crate {crate_name} must not depend on non-Apache crate {dep_name}"
                    );
                }
            }
        }
    }

    assert_eq!(
        seen_crates.len(),
        layers.len(),
        "Layer table does not match crates/ directory entries"
    );
}
