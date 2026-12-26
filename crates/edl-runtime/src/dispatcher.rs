use crate::bayesian::AgentCompetencyTensor;
use crate::task_queue::{StandardizedTask, TaskPriorityQueue};
use edl_ast::{ActorDecl, RiskTier};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DispatcherError {
    #[error("TASK_NOT_FOUND: Task {0} does not exist")]
    TaskNotFound(u64),
    #[error("INVALID_FENCING_TOKEN: Stale fencing token {0} for task {1}")]
    InvalidFencingToken(u64, u64),
    #[error("LEASE_EXPIRED: Task {0} lease has expired at {1:.1}s")]
    LeaseExpired(u64, f64),
    #[error("NO_QUALIFIED_WORKERS: No available workers meet the risk/scope constraints for task {0}")]
    NoQualifiedWorkers(u64),
}

/// Active task lease with monotonically increasing fencing token and heartbeat TTL
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskLease {
    pub task_id: u64,
    pub fencing_token: u64,
    pub leased_actor: String,
    pub worker_id: u32,
    pub leased_at_sec: f64,
    pub ttl_sec: f64,
}

impl TaskLease {
    pub fn is_expired(&self, now_sec: f64) -> bool {
        now_sec > self.leased_at_sec + self.ttl_sec
    }
}

/// Dead-letter queue entry for tasks that exhausted retries or timed out repeatedly
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeadLetterEntry {
    pub task: StandardizedTask,
    pub failure_count: u32,
    pub reason: String,
    pub escalation_target: Option<String>,
    pub dead_lettered_at_sec: f64,
}

/// Candidate worker descriptor for dispatch matchmaking
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateWorker<'a> {
    pub actor: &'a ActorDecl,
    pub worker_id: u32,
    pub is_busy: bool,
    pub active_leases_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ReconcileOutcome {
    CompletedSuccess { actor: String, pass_rate: f64 },
    CompletedFailure { actor: String, retry_allowed: bool },
    EscalatedToSupervisor { supervisor: String },
}

/// Autonomous 5-Stage Task Dispatcher and Scheduler
#[derive(Debug, Clone, Default)]
pub struct AutonomousTaskDispatcher {
    pub queue: TaskPriorityQueue,
    pub tensor: AgentCompetencyTensor,
    pub active_leases: HashMap<u64, TaskLease>,
    pub dead_letter_queue: Vec<DeadLetterEntry>,
    task_retries: HashMap<u64, u32>,
    fencing_counter: u64,
}

impl AutonomousTaskDispatcher {
    pub fn new() -> Self {
        Self {
            queue: TaskPriorityQueue::new(),
            tensor: AgentCompetencyTensor::new(),
            active_leases: HashMap::new(),
            dead_letter_queue: Vec::new(),
            task_retries: HashMap::new(),
            fencing_counter: 1,
        }
    }

    /// Enqueues a standardized task into the multi-queue priority heap
    pub fn enqueue_task(&mut self, task: StandardizedTask) {
        self.queue.push(task);
    }

    /// Executes the 5-phase dispatch pipeline to match the highest priority task
    /// to the best-qualified autonomous worker.
    pub fn dispatch_next<'a>(
        &mut self,
        now_sec: f64,
        candidates: &[CandidateWorker<'a>],
    ) -> Result<Option<(StandardizedTask, TaskLease)>, DispatcherError> {
        // Phase 1: Dequeue highest priority task via Weighted Fair Queuing (WFQ)
        let task = match self.queue.pop_next(now_sec) {
            Some(t) => t,
            None => return Ok(None),
        };

        // Phase 2: Hard Filtering (Taints, Scopes, Seniority & Risk ceilings)
        let mut eligible_candidates = Vec::new();
        for candidate in candidates {
            if candidate.is_busy {
                continue;
            }

            // Target Actor check (if task specifies an exact actor)
            if let Some(ref target) = task.actor_target {
                if candidate.actor.name != *target {
                    continue;
                }
            }

            // Critical work needs the declared `critical_change` skill; a title never qualifies.
            if task.risk == RiskTier::Critical {
                let is_principal = candidate.actor.skills.iter().any(|c| c == "critical_change");
                if !is_principal {
                    continue;
                }
            }

            // Scope verification
            if !task.authorized_scopes.is_empty() {
                let actor_scope = &candidate.actor.scope;
                if !actor_scope.is_empty()
                    && !actor_scope.iter().any(|s| s == "*" || s == "crates/*")
                {
                    // Check if at least one required scope matches
                    let scope_matched = task.authorized_scopes.iter().any(|req| {
                        actor_scope
                            .iter()
                            .any(|s| req.starts_with(s.trim_end_matches('*')))
                    });
                    if !scope_matched {
                        continue;
                    }
                }
            }

            eligible_candidates.push(candidate);
        }

        if eligible_candidates.is_empty() {
            // Re-enqueue task if no workers are currently available/qualified
            self.queue.push(task);
            return Ok(None);
        }

        // Phase 3: Soft Scoring & Matchmaking via Competency Tensor
        let mut best_candidate = eligible_candidates[0];
        let mut highest_match_score = -f64::INFINITY;

        for candidate in eligible_candidates {
            let pass_rate = self.tensor.empirical_pass_rate(
                &candidate.actor.name,
                task.category,
                task.difficulty,
            );
            // Least loaded bonus (inverse of active lease count)
            let load_penalty = candidate.active_leases_count as f64 * 0.1;
            let match_score = pass_rate - load_penalty;

            if match_score > highest_match_score {
                highest_match_score = match_score;
                best_candidate = candidate;
            }
        }

        // Phase 4: Atomic Lease with Monotonic Fencing Token & TTL
        self.fencing_counter += 1;
        let fencing_token = self.fencing_counter;
        let ttl_sec = (task.sla_seconds as f64).clamp(30.0, 300.0);

        let lease = TaskLease {
            task_id: task.task_id,
            fencing_token,
            leased_actor: best_candidate.actor.name.clone(),
            worker_id: best_candidate.worker_id,
            leased_at_sec: now_sec,
            ttl_sec,
        };

        self.active_leases.insert(task.task_id, lease.clone());
        Ok(Some((task, lease)))
    }

    /// Extends a lease heartbeat TTL
    pub fn heartbeat(
        &mut self,
        task_id: u64,
        fencing_token: u64,
        now_sec: f64,
        extend_ttl_sec: f64,
    ) -> Result<(), DispatcherError> {
        let lease = self
            .active_leases
            .get_mut(&task_id)
            .ok_or(DispatcherError::TaskNotFound(task_id))?;

        if lease.fencing_token != fencing_token {
            return Err(DispatcherError::InvalidFencingToken(fencing_token, task_id));
        }

        if lease.is_expired(now_sec) {
            return Err(DispatcherError::LeaseExpired(task_id, lease.leased_at_sec + lease.ttl_sec));
        }

        lease.leased_at_sec = now_sec;
        lease.ttl_sec = extend_ttl_sec.max(10.0);
        Ok(())
    }

    /// Reconciles task completion outcome, updating competency moments and managing DLQ retries
    pub fn reconcile_completion(
        &mut self,
        task: &StandardizedTask,
        fencing_token: u64,
        passed: bool,
        latency_sec: f64,
        now_sec: f64,
        supervisor_opt: Option<&str>,
    ) -> Result<ReconcileOutcome, DispatcherError> {
        let lease = self
            .active_leases
            .remove(&task.task_id)
            .ok_or(DispatcherError::TaskNotFound(task.task_id))?;

        if lease.fencing_token != fencing_token {
            return Err(DispatcherError::InvalidFencingToken(
                fencing_token,
                task.task_id,
            ));
        }

        // Phase 5: Feedback loop into 3D Competency Tensor
        self.tensor.observe_outcome(
            &lease.leased_actor,
            task.category,
            task.difficulty,
            latency_sec,
            passed,
        );

        let current_pass_rate = self.tensor.empirical_pass_rate(
            &lease.leased_actor,
            task.category,
            task.difficulty,
        );

        if passed {
            self.task_retries.remove(&task.task_id);
            Ok(ReconcileOutcome::CompletedSuccess {
                actor: lease.leased_actor,
                pass_rate: current_pass_rate,
            })
        } else {
            let retries = self.task_retries.entry(task.task_id).or_insert(0);
            *retries += 1;

            if *retries >= 3 {
                // Exhausted retries -> Dead-Letter Queue and Auto-Escalation
                // Escalate to the declared supervisor; with none declared the entry waits in the
                // dead-letter queue for whoever the design routes it to (no default identity).
                let supervisor = supervisor_opt.unwrap_or_default().to_string();
                self.dead_letter_queue.push(DeadLetterEntry {
                    task: task.clone(),
                    failure_count: *retries,
                    reason: "Task failed formal verification 3 times consecutively".to_string(),
                    escalation_target: supervisor_opt.map(str::to_string),
                    dead_lettered_at_sec: now_sec,
                });
                self.task_retries.remove(&task.task_id);
                Ok(ReconcileOutcome::EscalatedToSupervisor { supervisor })
            } else {
                // Re-enqueue for retry
                self.queue.push(task.clone());
                Ok(ReconcileOutcome::CompletedFailure {
                    actor: lease.leased_actor,
                    retry_allowed: true,
                })
            }
        }
    }

    /// Drains expired leases and places overdue tasks into retry or DLQ
    pub fn drain_expired_leases(&mut self, now_sec: f64) -> Vec<StandardizedTask> {
        let mut expired_task_ids = Vec::new();
        for (id, lease) in &self.active_leases {
            if lease.is_expired(now_sec) {
                expired_task_ids.push(*id);
            }
        }

        let mut expired_tasks = Vec::new();
        for id in expired_task_ids {
            if let Some(lease) = self.active_leases.remove(&id) {
                let retries = self.task_retries.entry(id).or_insert(0);
                *retries += 1;
                let task = StandardizedTask::new(
                    id,
                    0,
                    Some(&lease.leased_actor),
                    "timeout_recovery",
                    edl_ast::TaskDomain::SiteReliability,
                    edl_ast::TaskCategory::IncidentMitigation,
                    edl_ast::DifficultyBand::D3Component,
                    edl_ast::AccuracyTier::Strict,
                    RiskTier::High,
                    60,
                    0.0,
                    now_sec,
                    "timeout_trace",
                );
                self.dead_letter_queue.push(DeadLetterEntry {
                    task: task.clone(),
                    failure_count: *retries,
                    reason: format!("Heartbeat TTL expired at epoch {:.1}s", now_sec),
                    escalation_target: Some("sre_commander".to_string()),
                    dead_lettered_at_sec: now_sec,
                });
                expired_tasks.push(task);
            }
        }

        expired_tasks
    }
}

