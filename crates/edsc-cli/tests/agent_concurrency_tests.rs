//! Agent concurrency cap: a tick never runs more agent tasks at once than
//! `EDSC_MAX_PARALLEL_AGENTS`, and capped work is deferred to later waves rather than lost.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, PendingTask, TaskClaim, WorkspaceSandboxManager};
use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, TaskWorkerBackend, WorkerExecutionOutcome};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

const MICRO_1K: &str = include_str!("../../../examples/autosaas_micro_1k.edl");

/// Records how many tasks execute at the same moment.
#[derive(Debug, Default)]
struct PeakConcurrencyBackend {
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    runs: AtomicUsize,
}

impl TaskWorkerBackend for PeakConcurrencyBackend {
    fn execute_task(
        &self,
        _task: &PendingTask,
        claim: &TaskClaim,
        _workspace: &std::path::Path,
        actor_driver: &str,
    ) -> WorkerExecutionOutcome {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        // Hold the slot long enough for unbounded scheduling to overlap every task.
        std::thread::sleep(std::time::Duration::from_millis(40));
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.runs.fetch_add(1, Ordering::SeqCst);
        WorkerExecutionOutcome {
            passed: true,
            latency_sec: 0.04,
            output_payload: json!({ "task_id": claim.task_id }),
            proof: Some(edl_assurance::ExecutionProof::Single(edl_assurance::SingleActorProof::CliExecutionProof {
                actor_name: claim.actor_name.clone(),
                driver_name: actor_driver.to_string(),
                execution_digest: "sha256:test".to_string(),
                workspace_merkle_root: "ws:test".to_string(),
                duration_ms: 40,
                exit_code: 0,
            })),
            egress_request: None,
            mitigation_notes: String::new(),
        }
    }
}

/// One test owns the environment variable (tests in a binary run in parallel).
#[test]
fn a_tick_never_exceeds_the_agent_cap_and_defers_the_rest() {
    std::env::remove_var("EDSC_MAX_PARALLEL_AGENTS");
    assert_eq!(AutonomousRuntimeSupervisor::max_parallel_agents(), 4, "safe default");
    std::env::set_var("EDSC_MAX_PARALLEL_AGENTS", "0");
    assert_eq!(AutonomousRuntimeSupervisor::max_parallel_agents(), 1, "floor of one");
    std::env::set_var("EDSC_MAX_PARALLEL_AGENTS", "2");
    assert_eq!(AutonomousRuntimeSupervisor::max_parallel_agents(), 2);

    let ast = parse_edl(MICRO_1K).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).expect("links"), None)));
    // Six queues owned by six different AI actors, so nothing else serializes them.
    let queues = [
        "#SupportTicket<NEW>",
        "#InboundLead<DISCOVERED>",
        "#CloudIncident<DETECTED>",
        "#ProductFeature<BACKLOG>",
        "#EnterpriseAmendment<PROPOSED>",
        "#SkillAdoption<DISCOVERED>",
    ];
    for q in queues {
        kernel.write().unwrap().inject_tokens(q, 1).expect(q);
    }

    let backend = Arc::new(PeakConcurrencyBackend::default());
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        backend.clone(),
        WorkspaceSandboxManager::new(std::env::temp_dir().join(format!("agent_cap_ws_{}", std::process::id()))),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        MICRO_1K.to_string(),
        SigningKey::from_bytes(&[5u8; 32]),
    );

    sup.tick_once(20).expect("tick");

    assert!(backend.peak.load(Ordering::SeqCst) <= 2, "peak concurrency {} exceeded the cap", backend.peak.load(Ordering::SeqCst));
    assert_eq!(backend.runs.load(Ordering::SeqCst), queues.len(), "capped work must run in later waves, not be dropped");
}
