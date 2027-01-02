//! Capacity-aware CLI provider selection: an exhausted `$AiCapacity_<provider>` ledger makes
//! that provider unavailable; providers without a ledger are untracked.

use edl_checker::check_ast;
use edl_drivers::cli::CliProviderKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edsc_cli::supervisor::ProductionDriverBackend;
use std::sync::{Arc, RwLock};

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");
const TREASURY: &str = "$ledger Treasury<USD> { init: 10000000, floor: 1000000, role: operating }";

fn kernel() -> Arc<RwLock<LiveCloudKernel>> {
    let src = SAAS_EDL.replace(
        TREASURY,
        &format!("{TREASURY}\n    $ledger AiCapacity_codex<CALLS> {{ init: 1, floor: 0 }}"),
    );
    let ast = parse_edl(&src).expect("parses");
    check_ast(&ast).expect("verifies");
    Arc::new(RwLock::new(LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)))
}

#[test]
fn exhausted_provider_is_unavailable_until_refilled() {
    let k = kernel();
    let backend = ProductionDriverBackend::new("Test", false).with_resource_kernel(k.clone());
    assert!(backend.provider_has_capacity(&CliProviderKind::Codex));
    assert!(backend.provider_has_capacity(&CliProviderKind::Claude), "no ledger = untracked");

    k.write().expect("lock").consume_resource("$AiCapacity_codex", 1).expect("draw");
    assert!(!backend.provider_has_capacity(&CliProviderKind::Codex));

    let mut guard = k.write().expect("lock");
    guard.advance_clock(86_400.0 * 2.0).expect("clock");
    guard.refill_ai_capacity();
    drop(guard);
    assert!(backend.provider_has_capacity(&CliProviderKind::Codex));
}

#[test]
fn backend_without_kernel_treats_every_provider_as_available() {
    let backend = ProductionDriverBackend::new("Test", false);
    assert!(backend.provider_has_capacity(&CliProviderKind::Agy));
}

#[test]
fn supervisor_consumes_call_and_token_capacity_and_audits_usage() {
    use ed25519_dalek::SigningKey;
    use edl_compliance::WormAuditJournal;
    use edl_assurance::{ExecutionProof, SingleActorProof};
    use edl_gateway::{Gateway, RecordingOutboxTransport};
    use edl_runtime::{ai_capacity_ledger, ai_tokens_ledger, PendingTask, TaskClaim, WorkspaceSandboxManager};
    use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, TaskWorkerBackend, WorkerExecutionOutcome};
    use std::path::Path;

    #[derive(Debug)]
    struct MockUsageBackend;
    impl TaskWorkerBackend for MockUsageBackend {
        fn execute_task(
            &self,
            _task: &PendingTask,
            claim: &TaskClaim,
            _workspace: &Path,
            _actor_driver: &str,
        ) -> WorkerExecutionOutcome {
            WorkerExecutionOutcome {
                passed: true,
                latency_sec: 0.5,
                output_payload: serde_json::json!({
                    "task_id": claim.task_id,
                    "audit_passed": true,
                    "cli_provider": "agy",
                    "duration_ms": 500,
                    "prompt_tokens": 300,
                    "completion_tokens": 120,
                    "total_tokens": 420,
                    "reported_cost_micros": 1250,
                }),
                proof: Some(ExecutionProof::Single(SingleActorProof::GitCiProof {
                    commit_sha: "abc1234".to_string(),
                    tree_hash: "tree999".to_string(),
                    ci_pipeline_id: 1,
                    test_pass_count: 1,
                    ci_exit_code: 0,
                })),
                egress_request: None,
                mitigation_notes: "ok".to_string(),
            }
        }
    }

    let edl = r#"
@enterprise UsageTrack {
    $ledger Treasury<USD> { init: 500, floor: 100, role: operating }
    $ledger AiCapacity_agy<CALLS> { init: 200, floor: 0 }
    $ledger AiCapacity_agy_tokens<TOKENS> { init: 100000, floor: 0 }
    #entity Work { id: string }
    ~fsm #Work: [OPEN -> DONE | FAILED] start: 1 end: [DONE, FAILED]
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "agy"
        scope: ["work/*"]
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
    let ws_dir = std::env::temp_dir().join(format!("usage_audit_ws_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws_dir);
    let journal = Arc::new(RwLock::new(WormAuditJournal::new()));

    let sup = AutonomousRuntimeSupervisor::new(
        k.clone(),
        Arc::new(Gateway::new(k.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(MockUsageBackend),
        WorkspaceSandboxManager::new(ws_dir.clone()),
        journal.clone(),
        ast,
        edl.to_string(),
        SigningKey::from_bytes(&[7u8; 32]),
    );

    let rep = sup.tick_once(1).expect("tick executes");
    assert_eq!(rep.executed_tasks, 1);

    let kg = k.read().unwrap();
    assert_eq!(kg.resource_headroom(&ai_capacity_ledger("agy")), Some(199));
    assert_eq!(kg.resource_headroom(&ai_tokens_ledger("agy")), Some(99_580));
    assert_eq!(kg.total_system_capital(), 500);

    let j = journal.read().unwrap();
    let committed = j
        .records()
        .iter()
        .find(|r| r.event_type == "SUPERVISOR_TASK_COMMITTED")
        .expect("audit record recorded");
    let committed_payload: serde_json::Value =
        serde_json::from_str(&committed.payload_json).expect("audit payload json");
    assert_eq!(committed_payload["usage"]["provider"], "agy");
    assert_eq!(committed_payload["usage"]["total_tokens"], 420);
    assert_eq!(committed_payload["usage"]["reported_cost_micros"], 1250);
    let _ = std::fs::remove_dir_all(ws_dir);
}

#[test]
fn exhausted_ai_capacity_defers_dispatch_without_failing_or_aborting() {
    use ed25519_dalek::SigningKey;
    use edl_compliance::WormAuditJournal;
    use edl_gateway::{Gateway, RecordingOutboxTransport};
    use edl_runtime::{ai_capacity_ledger, WorkspaceSandboxManager};
    use edsc_cli::supervisor::AutonomousRuntimeSupervisor;

    let edl = r#"
@enterprise ExhaustionDefer {
    $ledger Treasury<USD> { init: 500, floor: 100, role: operating }
    $ledger AiCapacity_claude<CALLS> { init: 1, floor: 0 }
    $ledger AiCapacity_agy<CALLS> { init: 1, floor: 0 }
    #entity Work { id: string }
    ~fsm #Work: [OPEN -> DONE | FAILED] start: 1 end: [DONE, FAILED]
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["work/*"]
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
    {
        let mut kg = k.write().unwrap();
        // Establish today's capacity baseline before draining all calls to 0.
        kg.refill_ai_capacity();
        kg.consume_resource(&ai_capacity_ledger("claude"), 1).unwrap();
        kg.consume_resource(&ai_capacity_ledger("agy"), 1).unwrap();
    }

    let ws_dir = std::env::temp_dir().join(format!("exhaustion_defer_ws_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&ws_dir);
    let backend = Arc::new(
        ProductionDriverBackend::new("ExhaustionDefer", false)
            .with_require_live_ai(true)
            .with_cli_fallback_provider(Some(CliProviderKind::Agy))
            .with_resource_kernel(k.clone()),
    );
    let gw = Arc::new(Gateway::new(k.clone()));
    let sup = AutonomousRuntimeSupervisor::new(
        k.clone(),
        gw.clone(),
        Arc::new(RecordingOutboxTransport::ok(200)),
        backend,
        WorkspaceSandboxManager::new(ws_dir.clone()),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        edl.to_string(),
        SigningKey::from_bytes(&[9u8; 32]),
    );

    let rep = sup.tick_once(4).expect("tick must defer cleanly");
    assert_eq!(rep.executed_tasks, 0);
    assert_eq!(rep.failed_tasks, 0, "must not fail tasks while all AI capacity is 0");
    assert_eq!(gw.anomaly_resolver.incident_count(), 0, "must not spam live-AI anomalies");
    let vitals = k.read().unwrap().vitals.clone();
    let total_failed: u64 = vitals.days.values().map(|d| d.tasks_failed).sum();
    let total_aborts: u64 = vitals.days.values().map(|d| d.dispatch_aborts).sum();
    let total_dispatches: u64 = vitals.days.values().map(|d| d.dispatches).sum();
    assert_eq!(total_failed, 0);
    assert_eq!(total_aborts, 0);
    assert_eq!(total_dispatches, 0);
    let _ = std::fs::remove_dir_all(ws_dir);
}

#[test]
fn account_pool_cooldown_rotates_past_eligibility_and_auth_failures() {
    use edl_drivers::{AccountPool, AccountProfile};

    assert_eq!(
        ProductionDriverBackend::detect_account_unavailable_cooldown_sec(
            "error: Eligibility check failed: Your current account is not eligible for Antigravity."
        ),
        Some(3600)
    );
    assert_eq!(
        ProductionDriverBackend::detect_account_unavailable_cooldown_sec(
            "Authentication required. Please visit the URL to log in: https://accounts.google.com/o/oauth2/auth"
        ),
        Some(3600)
    );
    assert_eq!(
        ProductionDriverBackend::detect_account_unavailable_cooldown_sec("Not logged in"),
        Some(3600)
    );
    assert!(ProductionDriverBackend::detect_account_unavailable_cooldown_sec("Individual quota reached. Resets in 1h.").is_some());
    assert_eq!(
        ProductionDriverBackend::detect_account_unavailable_cooldown_sec("normal task compilation error"),
        None
    );

    let pool = AccountPool::new(vec![
        AccountProfile::new("host:agy-default", CliProviderKind::Agy),
        AccountProfile::new("host:agy-pro2", CliProviderKind::Agy),
    ]);
    let first = pool.lease_account(&CliProviderKind::Agy, 1).expect("first lease");
    pool.release_lease(&first);
    let cd = ProductionDriverBackend::detect_account_unavailable_cooldown_sec(
        "Eligibility check failed: Your current account is not eligible for Antigravity.",
    )
    .unwrap();
    pool.mark_account_cooldown(&first.account_id, cd);
    let second = pool.lease_account(&CliProviderKind::Agy, 2).expect("failover lease");
    assert_ne!(second.account_id, first.account_id);
    pool.release_lease(&second);
}
