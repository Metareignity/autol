use edl_assurance::{ExecutionProof, SingleActorProof};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edsc_cli::server::handle_request;
use serde_json::json;
use std::sync::{Arc, RwLock};

#[test]
fn test_embedded_enterprise_http_server_endpoints() {
    std::env::set_var("EDSC_INTERNAL_MESH_KEY", "test_internal_mesh_key");
    let edl = r#"
@enterprise ServerTestCorp {
    $ledger Treasury<USD> { init: 100000, floor: 10000, role: operating }

    #entity Task { id: string }
    ~fsm #Task: [OPEN -> CLOSED] end: [CLOSED]

    *machine Worker {
        driver: "ai-worker"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Task<OPEN> -> *Worker
        spend: $Treasury => 500
        ok: -> #Task<CLOSED>
        err: ?escalate -> #Task<OPEN>

    @ingress gitea "pull_request.merged" -> try advance #Task<OPEN> -> #Task<CLOSED> or nothing
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    // Put 2 tokens into #Task<OPEN>
    {
        let mut k = kernel.write().unwrap();
        let pid = k.net.find_place_by_name("#Task<OPEN>").unwrap();
        if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
            k.net.places[pid.0 as usize].kind
        {
            *count = 2;
        }
    }

    // 1. GET /health
    let (code, health) = handle_request("GET", "/health", &[], kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(health["status"], "ONLINE");
    assert_eq!(health["total_capital_usd"], 100000);

    // 2. GET /api/v1/state
    let (code, state) = handle_request("GET", "/api/v1/state", &[], kernel.clone());
    assert_eq!(code, 200);
    assert!(state["places"].is_array());
    assert_eq!(state["places"].as_array().unwrap().len(), 3); // $Treasury, #Task<OPEN>, #Task<CLOSED>

    // 3. GET /api/v1/actors
    let (code, actors_resp) = handle_request("GET", "/api/v1/actors", &[], kernel.clone());
    assert_eq!(code, 200);
    let actors = actors_resp["actors"].as_array().unwrap();
    assert_eq!(actors.len(), 1);
    assert_eq!(actors[0]["name"], "Worker");
    assert_eq!(actors[0]["driver"], "ai-worker");

    // 4. GET /api/v1/tasks/pending
    let (code, pending_resp) = handle_request("GET", "/api/v1/tasks/pending", &[], kernel.clone());
    assert_eq!(code, 200);
    let pending = pending_resp["pending_tasks"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["transition_id"], 0);
    assert_eq!(pending[0]["actor_name"], "Worker");

    // 5. POST /api/v1/tasks/claim (AI agent claims a task)
    let claim_body = serde_json::to_vec(&json!({ "actor_name": "Worker" })).unwrap();
    let (code, claim_resp) =
        handle_request("POST", "/api/v1/tasks/claim", &claim_body, kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(claim_resp["status"], "CLAIMED");
    let task_id = claim_resp["claim"]["task_id"].as_u64().unwrap();
    assert_eq!(claim_resp["claim"]["actor_name"], "Worker");
    assert_eq!(claim_resp["claim"]["max_spend_usd"], 500);

    // Verify treasury decremented by 500 spend
    {
        let k = kernel.read().unwrap();
        let treasury_pid = k.net.find_place_by_name("$Treasury").unwrap();
        if let edl_ir::PlaceKind::LinearLedger { balance, .. } =
            k.net.places[treasury_pid.0 as usize].kind
        {
            assert_eq!(balance, 99500);
        }
    }

    // 6. POST /api/v1/tasks/submit (AI agent submits completed task via Untrusted membrane)
    let proof = ExecutionProof::Single(SingleActorProof::CliExecutionProof {
        actor_name: "Worker".to_string(),
        driver_name: "ai-worker".to_string(),
        execution_digest: "sha256:task01_success".to_string(),
        workspace_merkle_root: "merkle:root_task01".to_string(),
        duration_ms: 450,
        exit_code: 0,
    });
    let submit_body = serde_json::to_vec(&json!({
        "task_id": task_id,
        "transition_id": 0,
        "actor_name": "Worker",
        "passed": true,
        "latency_sec": 0.45,
        "payload": {
            "task_id": "task-01",
            "audit_passed": true,
            "result": "SUCCESS"
        },
        "signature_hex": null,
        "proof": proof
    }))
    .unwrap();
    let (code, submit_resp) =
        handle_request("POST", "/api/v1/tasks/submit", &submit_body, kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(submit_resp["status"], "COMMITTED");

    // Verify token moved to #Task<CLOSED>
    {
        let k = kernel.read().unwrap();
        let closed_pid = k.net.find_place_by_name("#Task<CLOSED>").unwrap();
        if let edl_ir::PlaceKind::EntityQueue { count, .. } =
            k.net.places[closed_pid.0 as usize].kind
        {
            assert_eq!(
                count, 1,
                "#Task<CLOSED> must contain the completed output token"
            );
        }
    }

    // 7. POST /api/v1/cycle/tick (Dispatches remaining autonomous cycles)
    let tick_body = serde_json::to_vec(&json!({ "max_dispatches": 5 })).unwrap();
    let (code, tick_resp) =
        handle_request("POST", "/api/v1/cycle/tick", &tick_body, kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(tick_resp["status"], "TICK_COMPLETED");
    assert_eq!(tick_resp["dispatched_count"], 1); // 1 remaining token in #Task<OPEN>

    // 8. GET /api/v1/metrics (Ring 1 derived telemetry KPIs)
    let (code, metrics_resp) = handle_request("GET", "/api/v1/metrics", &[], kernel.clone());
    assert_eq!(code, 200);
    let metrics = &metrics_resp["metrics"];
    assert!(metrics["balance_Treasury"].as_f64().is_some());
    assert_eq!(metrics["balance_Treasury"].as_f64().unwrap(), 99000.0);
    assert!(metrics["runway_months_Treasury"].as_f64().is_some());
    assert!(metrics["queue_depth__Task_CLOSED_"].as_f64().is_some());

    // 9. GET /metrics (Prometheus OpenMetrics scraper format)
    let (code, prom_resp) = handle_request("GET", "/metrics", &[], kernel.clone());
    assert_eq!(code, 200);
    let prom_text = prom_resp["content"].as_str().unwrap();
    assert!(prom_text.contains("# Autonomous Enterprise Telemetry OpenMetrics Exporter"));
    assert!(prom_text.contains("enterprise_balance_Treasury 99000.0000"));

    // 10. POST /api/v1/metrics/register (Dynamic supervisory metric formula registration)
    let custom_metric_req = serde_json::to_vec(&json!({
        "name": "custom_capital_ratio",
        "formula": {
            "Ratio": [
                { "LedgerBalance": "Treasury" },
                { "QueueDepth": "#Task<CLOSED>" }
            ]
        }
    }))
    .unwrap();
    let (code, reg_resp) = handle_request(
        "POST",
        "/api/v1/metrics/register",
        &custom_metric_req,
        kernel.clone(),
    );
    assert_eq!(code, 200);
    assert_eq!(reg_resp["status"], "REGISTERED");
    assert_eq!(reg_resp["metric_name"], "custom_capital_ratio");

    // 11. POST /api/v1/tokens/inject (Internal microkernel injection with mesh key)
    let inject_body = serde_json::to_vec(&json!({
        "place": "#Task<OPEN>",
        "count": 3
    }))
    .unwrap();
    let mut mesh_headers = std::collections::HashMap::new();
    mesh_headers.insert("x-internal-gateway-key".to_string(), "test_internal_mesh_key".to_string());
    let (code, inject_resp) = edsc_cli::server::handle_request_with_headers(
        "POST",
        "/api/v1/tokens/inject",
        &mesh_headers,
        &inject_body,
        kernel.clone(),
    );
    assert_eq!(code, 200);
    assert_eq!(inject_resp["status"], "INJECTED");
    assert_eq!(inject_resp["current_count"], 3);

    // 12. POST /api/v1/capital/deposit (Internal capital deposit with mesh key)
    let deposit_body = serde_json::to_vec(&json!({
        "ledger": "Treasury",
        "amount": 25000
    }))
    .unwrap();
    let (code, deposit_resp) = edsc_cli::server::handle_request_with_headers(
        "POST",
        "/api/v1/capital/deposit",
        &mesh_headers,
        &deposit_body,
        kernel.clone(),
    );
    assert_eq!(code, 200);
    assert_eq!(deposit_resp["status"], "DEPOSITED");
    assert_eq!(deposit_resp["new_balance"], 124000);

    // 13. GET / (Headless Enterprise Control Plane JSON API Root)
    let (code, root_resp) = handle_request("GET", "/", &[], kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(root_resp["service"], "edsc-daemon");
    assert_eq!(root_resp["mode"], "headless-control-plane");
    assert_eq!(root_resp["status"], "ONLINE");
    assert!(root_resp["endpoints"]["gateway_ingress"].as_str().is_some());
    assert!(root_resp["endpoints"]["mcp"].as_str().is_some());

    // 15. OPTIONS /api/v1/tokens/inject (CORS Preflight)
    let (code, _) = handle_request("OPTIONS", "/api/v1/tokens/inject", &[], kernel.clone());
    assert_eq!(code, 204);

    // 16. GET /api/v1/topology
    let (code, topo) = handle_request("GET", "/api/v1/topology", &[], kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(topo["model_name"], "ServerTestCorp");
    assert_eq!(topo["places"].as_array().unwrap().len(), 3);
    assert_eq!(topo["transitions"].as_array().unwrap().len(), 1);
    assert!(topo["arcs"].as_array().unwrap().len() >= 2);

    // 17. POST /api/v1/compile (Live In-Studio EDL Verification)
    let valid_edl_body = serde_json::to_vec(&json!({
        "edl": edl
    }))
    .unwrap();
    let (code, comp_res) = handle_request("POST", "/api/v1/compile", &valid_edl_body, kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(comp_res["valid"], true, "Expected valid compile, got: {:?}", comp_res["diagnostics"]);
    assert_eq!(comp_res["model_name"], "ServerTestCorp");

    let invalid_edl_body = serde_json::to_vec(&json!({
        "edl": "broken syntax without model keyword"
    }))
    .unwrap();
    let (code, comp_err) = handle_request("POST", "/api/v1/compile", &invalid_edl_body, kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(comp_err["valid"], false);
    assert!(!comp_err["diagnostics"].as_array().unwrap().is_empty());

    // 18. POST /api/v1/model/unparse
    let (code, unparse_res) = handle_request("POST", "/api/v1/model/unparse", &valid_edl_body, kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(unparse_res["model_name"], "ServerTestCorp");
    assert!(unparse_res["edl"].as_str().unwrap().contains("@enterprise ServerTestCorp"));

    // 19. POST /api/v1/model/save (requires auth; only relative .edl paths)
    let mut save_headers = std::collections::HashMap::new();
    save_headers.insert("x-internal-gateway-key".to_string(), "test_internal_mesh_key".to_string());
    let temp_save_path = "server_tests_saved_corp.edl".to_string();
    let save_body = serde_json::to_vec(&json!({
        "path": temp_save_path,
        "edl": edl
    }))
    .unwrap();
    let (code, _) = handle_request("POST", "/api/v1/model/save", &save_body, kernel.clone());
    assert_eq!(code, 401, "unauthenticated model save must fail closed");
    let abs_body = serde_json::to_vec(&json!({
        "path": std::env::temp_dir().join("abs_saved_corp.edl").to_string_lossy(),
        "edl": edl
    }))
    .unwrap();
    let (code, _) = edsc_cli::server::handle_request_with_headers(
        "POST", "/api/v1/model/save", &save_headers, &abs_body, kernel.clone(),
    );
    assert_eq!(code, 403, "absolute save paths must be rejected");
    let (code, save_res) = edsc_cli::server::handle_request_with_headers(
        "POST", "/api/v1/model/save", &save_headers, &save_body, kernel.clone(),
    );
    assert_eq!(code, 200, "{}", save_res);
    assert_eq!(save_res["saved"], true);
    assert_eq!(save_res["model_name"], "ServerTestCorp");
    assert!(std::path::Path::new(&temp_save_path).exists());

    // 20. GET /api/v1/model/source (relative .edl only; no arbitrary file reads)
    let (code, source_res) = handle_request(
        "GET",
        &format!("/api/v1/model/source?path={}", temp_save_path),
        &[],
        kernel.clone(),
    );
    assert_eq!(code, 200);
    assert!(source_res["edl"].as_str().unwrap().contains("@enterprise ServerTestCorp"));
    for forbidden in ["../Cargo.toml", "/etc/passwd", "C:/Windows/win.ini", "Cargo.toml"] {
        let (code, _) = handle_request(
            "GET",
            &format!("/api/v1/model/source?path={}", forbidden),
            &[],
            kernel.clone(),
        );
        assert_eq!(code, 403, "reading {} must be forbidden", forbidden);
    }

    // Cleanup temp file
    let _ = std::fs::remove_file(temp_save_path);

    // 21. GET /api/v1/auth/roles: exactly the seats the design declares, nothing invented.
    let (code, roles_res) = handle_request("GET", "/api/v1/auth/roles", &[], kernel.clone());
    assert_eq!(code, 200);
    let roles = roles_res["roles"].as_array().expect("roles array");
    assert_eq!(roles.len(), 1, "{roles:?}");
    assert_eq!(roles[0]["id"], "Worker");
    assert_eq!(roles[0]["bound_queue"], "#Task<OPEN>");
    assert_eq!(roles[0]["ok_target"], "#Task<CLOSED>");
    assert!(roles[0].get("lens").is_none() && roles[0].get("archetype").is_none());

    // 22. POST /gateway/v1/ingress/gitea (declared route: PR merged)
    let gitea_payload = json!({
        "event_id": "gt_pr_401",
        "event_type": "pull_request.closed",
        "pull_request": { "merged": true }
    });
    let (code, gitea_res) = handle_request("POST", "/gateway/v1/ingress/gitea", &serde_json::to_vec(&gitea_payload).unwrap(), kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(gitea_res["tool"], "gitea");
    assert_eq!(gitea_res["action_taken"], "ROUTED pull_request.merged");

    // 23. POST /gateway/v1/ingress/lago (Unified Gateway Ingress: ARR Payment Settled)
    let lago_payload = json!({
        "event_id": "lago_inv_882",
        "event_type": "invoice.payment_successful",
        "amount_usd": 2500
    });
    let (code, lago_res) = handle_request("POST", "/gateway/v1/ingress/lago", &serde_json::to_vec(&lago_payload).unwrap(), kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(lago_res["action_taken"], "ARR_PAYMENT_SETTLED");
    assert_eq!(lago_res["capital_settled_usd"], 2500);

    // 24. POST /gateway/v1/egress/dispatch (Unified Gateway Egress: MCP Tool Call)
    let egress_payload = json!({
        "transition_id": 4,
        "target_tool": "mcp",
        "action": "run_test_suite",
        "payload": { "crate": "autocorp_billing" },
        "max_spend_usd": 150,
        "actor_name": "software_engineer"
    });
    let (code, egress_res) = handle_request("POST", "/gateway/v1/egress/dispatch", &serde_json::to_vec(&egress_payload).unwrap(), kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(egress_res["status"], "MCP_TOOL_CALL_DISPATCHED");
    assert_eq!(egress_res["outbound_payload"]["params"]["_meta"]["max_spend_usd"], 150);

    // 25. Security Boundary: Unauthenticated public /tokens/inject is REJECTED (403 Forbidden)
    let inject_payload = json!({ "place": "#Task<OPEN>", "count": 5 });
    let (code, reject_res) = handle_request("POST", "/api/v1/tokens/inject", &serde_json::to_vec(&inject_payload).unwrap(), kernel.clone());
    assert_eq!(code, 403, "Public unauthenticated injection must be rejected: {:?}", reject_res);

    // 26. Authenticated internal injection with mesh key is ACCEPTED
    let mut internal_headers = std::collections::HashMap::new();
    internal_headers.insert("x-internal-gateway-key".to_string(), "test_internal_mesh_key".to_string());
    let (code, auth_res) = edsc_cli::server::handle_request_with_headers("POST", "/api/v1/tokens/inject", &internal_headers, &serde_json::to_vec(&inject_payload).unwrap(), kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(auth_res["status"], "INJECTED");

    // 27. Verify Headless Control Plane API Index
    let (code, api_idx) = handle_request("GET", "/api/v1", &[], kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(api_idx["service"], "edsc-daemon");
    assert_eq!(api_idx["mode"], "headless-control-plane");

    // 29. POST /api/v1/workflow/synthesize (Actor-Driven Workflow Evolution)
    let synth_payload = json!({
        "actor_id": "sanitor_specialist",
        "intent": "Chemical neutralizer wash step needed for hazardous organic solvent in biocontainment room",
        "entity": "SanitationTicket",
        "new_states": ["NEUTRALIZED"],
        "new_ends": ["NEUTRALIZED"],
        "edl_fragment": "#SanitationTicket<INSPECTED> -> #SanitationTicket<NEUTRALIZED>"
    });
    let synth_bytes = serde_json::to_vec(&synth_payload).unwrap();
    let (code, synth_res) = handle_request("POST", "/api/v1/workflow/synthesize", &synth_bytes, kernel.clone());
    assert_eq!(code, 200);
    assert_eq!(synth_res["status"], "SYNTHESIZED");
    let prop = &synth_res["proposal"];
    assert_eq!(prop["proposer"], "sanitor_specialist");
    assert_eq!(prop["tier"], "Tier 1: Local Craft");
    assert!(prop["edl_fragment"].as_str().unwrap().contains("NEUTRALIZED"));

    // 30. POST /api/v1/workflow/canary (4-Pass Formal Verification + Digital Twin Canary)
    let canary_payload = json!({
        "proposal": prop
    });
    let canary_bytes = serde_json::to_vec(&canary_payload).unwrap();
    let (code, canary_res) = handle_request("POST", "/api/v1/workflow/canary", &canary_bytes, kernel.clone());
    assert_eq!(code, 200, "{canary_res}");
    assert_eq!(canary_res["valid"], true);
    assert!(canary_res["canary_report"]["passed"].as_bool().unwrap());
    assert!(canary_res["canary_report"]["survival_rate_pct"].as_f64().unwrap() >= 99.9);

    // 31. POST /api/v1/workflow/deploy (Negative check: Capital conservation mismatch rejected)
    let deploy_mismatch_payload = json!({
        "merged_edl": canary_res["merged_edl"]
    });
    let deploy_mismatch_bytes = serde_json::to_vec(&deploy_mismatch_payload).unwrap();
    // Unauthenticated topology hot-swaps must be refused.
    let (code, unauth_res) = handle_request("POST", "/api/v1/workflow/deploy", &deploy_mismatch_bytes, kernel.clone());
    assert_eq!(code, 401, "unauthenticated deploy must fail closed: {}", unauth_res);
    let (code, mismatch_res) = edsc_cli::server::handle_request_with_headers(
        "POST",
        "/api/v1/workflow/deploy",
        &mesh_headers,
        &deploy_mismatch_bytes,
        kernel.clone(),
    );
    assert_eq!(code, 409); // Correctly caught capital conservation failure (100k != 13.05M)
    assert!(mismatch_res["error"].as_str().unwrap().contains("Capital conservation failure"));

    // 32. POST /api/v1/workflow/deploy (Positive check: Evolved ServerTestCorp hot-swap succeeds)
    let evolved_server_edl = r#"
@enterprise ServerTestCorp {
    $ledger Treasury<USD> { init: 100000, floor: 10000, role: operating }

    #entity Task { id: string }
    ~fsm #Task: [OPEN -> IN_REVIEW -> CLOSED] end: [CLOSED]

    *machine Worker {
        driver: "ai-worker"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Task<OPEN> -> *Worker
        spend: $Treasury => 200
        ok: -> #Task<IN_REVIEW>
        err: ?escalate -> #Task<OPEN>

    #Task<IN_REVIEW> -> *Worker
        spend: $Treasury => 300
        ok: -> #Task<CLOSED>
        err: ?escalate -> #Task<OPEN>
}
"#;
    let valid_deploy_payload = json!({
        "merged_edl": evolved_server_edl
    });
    let valid_deploy_bytes = serde_json::to_vec(&valid_deploy_payload).unwrap();
    let (code, deploy_res) = edsc_cli::server::handle_request_with_headers(
        "POST",
        "/api/v1/workflow/deploy",
        &mesh_headers,
        &valid_deploy_bytes,
        kernel.clone(),
    );
    assert_eq!(code, 200);
    assert_eq!(deploy_res["status"], "HOT_SWAPPED_AND_ACTIVE");
    assert!(deploy_res["state_root_hash"].is_string());
    assert_eq!(deploy_res["places_count"], 4); // Treasury, OPEN, IN_REVIEW, CLOSED

    // 33. GET /api/v1/workflow/history (Evolution Audit Trail)
    let (code, history_res) = handle_request("GET", "/api/v1/workflow/history", &[], kernel.clone());
    assert_eq!(code, 200);
    let proposals = history_res["proposals"].as_array().unwrap();
    assert!(proposals.len() >= 3);
}
