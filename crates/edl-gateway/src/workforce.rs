//! Sandbox human API connector (Phase 5): deterministic simulated external workers take a
//! brief through the whole lifecycle (brief, lease sized by the SLA, deliverable, independent
//! review, payout) using exactly the kernel paths a real connector uses: `claim_task`,
//! `submit_task` with an execution proof, `review_task`. Nothing here is specific to humans;
//! a sandbox worker can stand in for any actor seat. No network, no clock, no randomness.

use edl_assurance::{ExecutionProof, SingleActorProof};
use edl_runtime::{LiveCloudKernel, TaskSubmission};

/// A simulated worker bound to an actor seat.
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxWorker {
    pub actor: String,
    pub driver: String,
    /// Share of deliverables (percent) the reviewer approves.
    pub quality_pct: u64,
    /// Time to deliver, in hours.
    pub hours_per_task: f64,
}

/// How one brief ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxOutcome {
    /// Delivered; paid without review (not required) or after an approval.
    Paid { task_id: u64, reviewed: bool },
    /// Delivered; the independent reviewer rejected it (no payout, conduct recorded).
    Rejected { task_id: u64 },
    /// Not delivered within the lease (the SLA); the work returned to the queue.
    LeaseExpired { task_id: u64 },
}

/// A sandbox market: workers and the reviewer seat that judges their deliverables.
#[derive(Debug, Clone, PartialEq)]
pub struct SandboxMarket {
    pub workers: Vec<SandboxWorker>,
    pub reviewer: String,
    deliveries: u64,
}

impl SandboxMarket {
    pub fn new(workers: Vec<SandboxWorker>, reviewer: &str) -> Self {
        Self { workers, reviewer: reviewer.to_string(), deliveries: 0 }
    }

    /// Runs the next brief for `worker` (index) end to end.
    pub fn run(&mut self, k: &mut LiveCloudKernel, worker: usize) -> Result<SandboxOutcome, crate::GatewayError> {
        self.run_inner(k, worker).map_err(crate::GatewayError::Domain)
    }

    fn run_inner(&mut self, k: &mut LiveCloudKernel, worker: usize) -> Result<SandboxOutcome, String> {
        let w = self.workers.get(worker).cloned().ok_or("unknown sandbox worker")?;
        let claim = k.claim_task(&w.actor)?;
        let done_at = claim.leased_at_sec + w.hours_per_task * 3600.0;
        k.advance_clock(done_at)?;
        if done_at >= claim.leased_at_sec + claim.ttl_sec {
            k.reap_expired_claims();
            return Ok(SandboxOutcome::LeaseExpired { task_id: claim.task_id });
        }
        self.deliveries += 1;
        let duration_ms = (w.hours_per_task * 3_600_000.0) as u64;
        k.submit_task(TaskSubmission {
            task_id: claim.task_id,
            transition_id: claim.transition_id,
            actor_name: w.actor.clone(),
            passed: true,
            latency_sec: w.hours_per_task * 3600.0,
            payload: serde_json::json!({ "deliverable": format!("sandbox-{}", self.deliveries) }),
            signature_hex: None,
            proof: Some(ExecutionProof::Single(SingleActorProof::CliExecutionProof {
                actor_name: w.actor.clone(),
                driver_name: w.driver.clone(),
                execution_digest: format!("sha256:sandbox_delivery_{}", self.deliveries),
                workspace_merkle_root: format!("merkle:sandbox_{}", self.deliveries),
                duration_ms,
                exit_code: 0,
            })),
        })?;
        if !k.pending_reviews.contains_key(&claim.task_id) {
            return Ok(SandboxOutcome::Paid { task_id: claim.task_id, reviewed: false });
        }
        // Deterministic quality: the n-th delivery passes when (n * 19) mod 100 < quality.
        let approve = (self.deliveries * 19) % 100 < w.quality_pct;
        k.review_task(claim.task_id, &self.reviewer, approve)?;
        Ok(if approve {
            SandboxOutcome::Paid { task_id: claim.task_id, reviewed: true }
        } else {
            SandboxOutcome::Rejected { task_id: claim.task_id }
        })
    }
}
