use edl_checker::check_ast;
use edl_assurance::{ExecutionProof, SingleActorProof};
use edl_gateway::{EgressHttpTransport, Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, PendingTask, TaskClaim, WorkspaceSandboxManager};
use edsc_cli::http_client::{block_on, pooled_client, DnsPinnedReqwestTransport};
use edsc_cli::server::{
    seed_standard_telemetry, start_production_server, ServerRuntimeState,
};
use edsc_cli::supervisor::{
    AutonomousRuntimeSupervisor, TaskWorkerBackend, WorkerExecutionOutcome,
};
use edl_telemetry::TelemetryEngine;
use ed25519_dalek::SigningKey;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::Duration;

#[test]
fn async_axum_server_serves_cloud_probes_metrics_and_draining_readiness() {
    let edl = r#"
@enterprise CloudReadyCorp {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    #entity Job { id: string }
    ~fsm #Job: [OPEN -> DONE | FAILED] start: 1 end: [DONE, FAILED]
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "agy"
        scope: ["jobs/*"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    #Job<OPEN> -> *worker
        ok: -> #Job<DONE>
        err: ?escalate -> #Job<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *worker
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;
    let ast = parse_edl(edl).expect("parses");
    check_ast(&ast).expect("verifies");
    let net = CyberneticPetriNet::link(&ast).expect("links");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));
    let mut tel = TelemetryEngine::new();
    {
        let k = kernel.read().unwrap();
        seed_standard_telemetry(&k, &mut tel);
    }
    let telemetry = Arc::new(RwLock::new(tel));
    let state = Arc::new(ServerRuntimeState::new(kernel, telemetry));
    let mut handle = start_production_server("127.0.0.1:0", state.clone(), 32, 256)
        .expect("binds ephemeral port");
    let base = format!("http://{}", handle.local_addr());

    block_on(async {
        let client = pooled_client();

        let hz = client.get(format!("{base}/healthz")).send().await.expect("healthz");
        assert_eq!(hz.status(), 200);
        assert_eq!(
            hz.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let hz_json: serde_json::Value = hz.json().await.expect("json");
        assert_eq!(hz_json["status"], "ALIVE");
        assert_eq!(hz_json["draining"], false);

        let api_res = client
            .get(format!("{base}/api/v1/compliance/status"))
            .send()
            .await
            .expect("compliance status");
        assert_eq!(api_res.status(), 200);
        assert_eq!(
            api_res
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let rz = client.get(format!("{base}/readyz")).send().await.expect("readyz");
        assert_eq!(rz.status(), 200);
        let rz_json: serde_json::Value = rz.json().await.expect("json");
        assert_eq!(rz_json["status"], "READY");

        let metrics = client.get(format!("{base}/metrics")).send().await.expect("metrics");
        assert_eq!(metrics.status(), 200);
        let metrics_text = metrics.text().await.expect("text");
        assert!(metrics_text.contains("edsc_supervisor_in_flight_tasks"));
        assert!(metrics_text.contains("edsc_server_ready 1"));

        state.mark_draining();
        let rz_drain = client.get(format!("{base}/readyz")).send().await.expect("readyz draining");
        assert_eq!(rz_drain.status(), 503);
        let drain_json: serde_json::Value = rz_drain.json().await.expect("json");
        assert_eq!(drain_json["status"], "DRAINING");
    });

    handle.shutdown();
}

#[test]
fn non_blocking_async_step_dispatches_and_drains_without_stalling() {
    #[derive(Debug)]
    struct GatedWorkerBackend {
        started_tx: mpsc::SyncSender<()>,
        release_rx: Mutex<mpsc::Receiver<()>>,
    }

    impl TaskWorkerBackend for GatedWorkerBackend {
        fn execute_task(
            &self,
            _task: &PendingTask,
            claim: &TaskClaim,
            _workspace: &Path,
            _actor_driver: &str,
        ) -> WorkerExecutionOutcome {
            let _ = self.started_tx.send(());
            let _ = self.release_rx.lock().unwrap().recv();
            WorkerExecutionOutcome {
                passed: true,
                latency_sec: 0.1,
                output_payload: serde_json::json!({
                    "task_id": claim.task_id,
                    "audit_passed": true,
                }),
                proof: Some(ExecutionProof::Single(SingleActorProof::GitCiProof {
                    commit_sha: "async123".to_string(),
                    tree_hash: "tree123".to_string(),
                    ci_pipeline_id: 1,
                    test_pass_count: 1,
                    ci_exit_code: 0,
                })),
                egress_request: None,
                mitigation_notes: "gated pass".to_string(),
            }
        }
    }

    let edl = r#"
@enterprise AsyncDispatchCorp {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    #entity Work { id: string }
    ~fsm #Work: [OPEN -> DONE | FAILED] start: 1 end: [DONE, FAILED]
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "agy"
        scope: ["jobs/*"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    #Work<OPEN> -> *worker
        ok: -> #Work<DONE>
        err: ?escalate -> #Work<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *worker
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;
    let ast = parse_edl(edl).expect("parses");
    check_ast(&ast).expect("verifies");
    let net = CyberneticPetriNet::link(&ast).expect("links");
    let k = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
    let ws_dir = std::env::temp_dir().join(format!("async_dispatch_ws_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws_dir);
    let journal = Arc::new(RwLock::new(edl_compliance::WormAuditJournal::new()));

    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let backend = Arc::new(GatedWorkerBackend {
        started_tx,
        release_rx: Mutex::new(release_rx),
    });

    let sup = AutonomousRuntimeSupervisor::new(
        k.clone(),
        Arc::new(Gateway::new(k.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        backend,
        WorkspaceSandboxManager::new(ws_dir.clone()),
        journal,
        ast,
        edl.to_string(),
        SigningKey::from_bytes(&[9u8; 32]),
    );

    let rep1 = sup.tick_async_step(4).expect("async step returns immediately");
    assert_eq!(rep1.executed_tasks, 0);
    started_rx.recv_timeout(Duration::from_secs(5)).expect("worker started asynchronously");
    assert_eq!(sup.in_flight_count(), 1);

    release_tx.send(()).expect("release worker");
    let drain_rep = sup.drain_in_flight(Duration::from_secs(5)).expect("drain succeeds");
    assert_eq!(drain_rep.executed_tasks, 1);
    assert_eq!(sup.in_flight_count(), 0);
    let _ = std::fs::remove_dir_all(ws_dir);
}

#[test]
fn reqwest_egress_transport_blocks_ssrf_targets() {
    let transport = DnsPinnedReqwestTransport::default();
    let err_meta = transport
        .execute("http://169.254.169.254/latest/meta-data", "GET", &[], &[], 1000)
        .expect_err("metadata URL must be blocked");
    assert!(err_meta.contains("INSECURE_EGRESS_SCHEME") || err_meta.contains("SSRF"));

    let err_loop = transport
        .execute("https://127.0.0.1:8443/hook", "POST", &[], b"{}", 1000)
        .expect_err("loopback IP must be blocked");
    assert!(err_loop.contains("SSRF_RESOLVED_IP_BLOCKED"));
}

#[test]
fn strict_auth_blocks_unauthenticated_sensitive_compliance_reads() {
    let edl = r#"
@enterprise StrictReadCorp {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    #entity Job { id: string }
    ~fsm #Job: [OPEN -> DONE] end: [DONE]
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "agy"
        scope: ["jobs/*"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    #Job<OPEN> -> *worker
        ok: -> #Job<DONE>
        err: ?escalate -> #Job<OPEN>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *worker
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;
    let ast = parse_edl(edl).expect("parses");
    check_ast(&ast).expect("verifies");
    let net = CyberneticPetriNet::link(&ast).expect("links");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));
    let telemetry = Arc::new(RwLock::new(TelemetryEngine::new()));
    let gateway = Arc::new(Gateway::new(kernel.clone()));
    let state = ServerRuntimeState::production(kernel, telemetry, gateway, None);

    for path in [
        "/api/v1/compliance/status",
        "/api/v1/compliance/verify",
        "/api/v1/compliance/oscal",
        "/api/v1/compliance/access-inventory",
        "/api/v1/compliance/dora-incident-report",
        "/api/v1/compliance/ai-metrics",
    ] {
        let (code, _, _) = edsc_cli::server::handle_request_with_state(
            "GET",
            path,
            &std::collections::HashMap::new(),
            &[],
            &state,
        );
        assert_eq!(code, 401, "expected 401 for unauthenticated GET {path} in strict_auth mode");
    }
}
