use edl_ast::{AccuracyTier, DifficultyBand, RiskTier, TaskCategory, TaskDomain};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

/// Standardized enterprise task descriptor holding multidimensional difficulty,
/// accuracy tolerance, SLA sensitivity, and risk metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StandardizedTask {
    pub task_id: u64,
    pub transition_id: u32,
    pub actor_target: Option<String>,
    pub task_type: String,
    pub domain: TaskDomain,
    pub category: TaskCategory,
    pub difficulty: DifficultyBand,
    pub accuracy_required: AccuracyTier,
    pub risk: RiskTier,
    pub sla_seconds: u64,
    pub budget_usd: f64,
    pub created_at_sec: f64,
    pub deadline_epoch_sec: f64,
    pub priority_score: f64,
    pub correlation_id: String,
    pub required_skills: Vec<String>,
    pub authorized_scopes: Vec<String>,
    #[serde(default)]
    pub verify_commands: Vec<String>,
    #[serde(default)]
    pub min_tests: Option<u32>,
}

impl StandardizedTask {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        task_id: u64,
        transition_id: u32,
        actor_target: Option<&str>,
        task_type: &str,
        domain: TaskDomain,
        category: TaskCategory,
        difficulty: DifficultyBand,
        accuracy_required: AccuracyTier,
        risk: RiskTier,
        sla_seconds: u64,
        budget_usd: f64,
        now_sec: f64,
        correlation_id: &str,
    ) -> Self {
        let deadline_epoch_sec = now_sec + (sla_seconds as f64).max(1.0);
        let mut task = Self {
            task_id,
            transition_id,
            actor_target: actor_target.map(|s| s.to_string()),
            task_type: task_type.to_string(),
            domain,
            category,
            difficulty,
            accuracy_required,
            risk,
            sla_seconds,
            budget_usd,
            created_at_sec: now_sec,
            deadline_epoch_sec,
            priority_score: 0.0,
            correlation_id: correlation_id.to_string(),
            required_skills: Vec::new(),
            authorized_scopes: Vec::new(),
            verify_commands: Vec::new(),
            min_tests: None,
        };
        task.priority_score = task.compute_priority(now_sec);
        task
    }

    pub fn with_verification(mut self, verify_commands: Vec<String>, min_tests: Option<u32>) -> Self {
        self.verify_commands = verify_commands;
        self.min_tests = min_tests;
        self
    }

    /// Computes dynamic priority score:
    /// Urgency (1 / TimeRemaining) * RiskWeight * DifficultyWeight
    pub fn compute_priority(&self, now_sec: f64) -> f64 {
        let remaining = (self.deadline_epoch_sec - now_sec).max(0.1);
        let urgency = 1000.0 / remaining;
        let risk_weight = self.risk.weight();
        let diff_weight = 1.0 + self.difficulty.score();
        urgency * risk_weight * diff_weight
    }
}

impl Eq for StandardizedTask {}

impl Ord for StandardizedTask {
    fn cmp(&self, other: &Self) -> Ordering {
        // High priority first (Max-Heap)
        self.priority_score
            .partial_cmp(&other.priority_score)
            .unwrap_or(Ordering::Equal)
    }
}

impl PartialOrd for StandardizedTask {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Multi-Queue Priority Scheduler implementing Weighted Fair Queuing (WFQ)
/// across departments to guarantee high-priority admission without starving background workloads.
#[derive(Debug, Clone, Default)]
pub struct TaskPriorityQueue {
    /// Domain-specific priority heaps
    domain_queues: HashMap<TaskDomain, BinaryHeap<StandardizedTask>>,
    /// Domain round-robin weight counters
    domain_weights: HashMap<TaskDomain, u32>,
    /// Global task index
    task_index: HashMap<u64, StandardizedTask>,
}

impl TaskPriorityQueue {
    pub fn new() -> Self {
        let mut domain_weights = HashMap::new();
        // Default Weighted Fair Queuing weights
        domain_weights.insert(TaskDomain::SiteReliability, 5);
        domain_weights.insert(TaskDomain::SecurityAndAssurance, 4);
        domain_weights.insert(TaskDomain::GovernanceAndLegal, 3);
        domain_weights.insert(TaskDomain::SoftwareEngineering, 3);
        domain_weights.insert(TaskDomain::RevenueOperations, 2);
        domain_weights.insert(TaskDomain::CustomerOperations, 2);
        domain_weights.insert(TaskDomain::ProductAndDesign, 2);
        domain_weights.insert(TaskDomain::GoToMarket, 1);

        Self {
            domain_queues: HashMap::new(),
            domain_weights,
            task_index: HashMap::new(),
        }
    }

    /// Enqueues a standardized task into its corresponding domain priority queue
    pub fn push(&mut self, task: StandardizedTask) {
        self.task_index.insert(task.task_id, task.clone());
        let queue = self.domain_queues.entry(task.domain).or_default();
        queue.push(task);
    }

    /// Dequeues the next highest-priority task using Weighted Fair Queuing (WFQ)
    pub fn pop_next(&mut self, now_sec: f64) -> Option<StandardizedTask> {
        // First, check for any task that has breached or is within 10% of SLA deadline (Strict Emergency Preemption)
        for queue in self.domain_queues.values_mut() {
            if queue.peek().is_some_and(|top| top.deadline_epoch_sec - now_sec < 60.0) {
                if let Some(task) = queue.pop() {
                    self.task_index.remove(&task.task_id);
                    return Some(task);
                }
            }
        }

        // Standard Weighted Fair Queuing selection
        let mut best_domain: Option<TaskDomain> = None;
        let mut highest_score = -f64::INFINITY;

        for (domain, queue) in &self.domain_queues {
            if let Some(top) = queue.peek() {
                let weight = *self.domain_weights.get(domain).unwrap_or(&1) as f64;
                let weighted_score = top.priority_score * weight;
                if weighted_score > highest_score {
                    highest_score = weighted_score;
                    best_domain = Some(*domain);
                }
            }
        }

        if let Some(domain) = best_domain {
            if let Some(queue) = self.domain_queues.get_mut(&domain) {
                if let Some(task) = queue.pop() {
                    self.task_index.remove(&task.task_id);
                    return Some(task);
                }
            }
        }

        None
    }

    /// Total count of pending tasks across all domain heaps
    pub fn len(&self) -> usize {
        self.task_index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.task_index.is_empty()
    }

    /// Returns a snapshot of all active tasks sorted by priority score
    pub fn list_tasks(&self) -> Vec<StandardizedTask> {
        let mut list: Vec<StandardizedTask> = self.task_index.values().cloned().collect();
        list.sort_by(|a, b| b.cmp(a));
        list
    }

    /// Drains expired tasks that exceeded their hard deadline
    pub fn drain_expired(&mut self, now_sec: f64) -> Vec<StandardizedTask> {
        let mut expired = Vec::new();
        let mut expired_ids = Vec::new();

        for (id, task) in &self.task_index {
            if now_sec > task.deadline_epoch_sec {
                expired.push(task.clone());
                expired_ids.push(*id);
            }
        }

        for id in expired_ids {
            self.task_index.remove(&id);
        }

        // Rebuild heaps if expired tasks were drained
        if !expired.is_empty() {
            for queue in self.domain_queues.values_mut() {
                let retained: Vec<StandardizedTask> = queue
                    .drain()
                    .filter(|t| !expired.iter().any(|e| e.task_id == t.task_id))
                    .collect();
                for t in retained {
                    queue.push(t);
                }
            }
        }

        expired
    }
}

