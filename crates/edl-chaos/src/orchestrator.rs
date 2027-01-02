use crate::fault::{ChaosSchedule, FaultType};
use crate::linearizability::{LinearizabilityChecker, OpEvent, OpKind};
use edl_raft::{LogEntry, NodeId, RaftNode, Role};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Summary report emitted after executing a chaos gauntlet test run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaosReport {
    pub total_ticks: u64,
    pub faults_injected: usize,
    pub total_operations: usize,
    pub successful_writes: usize,
    pub successful_reads: usize,
    pub split_brains_prevented: usize,
    pub linearizable: bool,
}

/// In-process simulated fault-injection chaos orchestrator.
#[derive(Debug)]
pub struct ChaosOrchestrator {
    nodes: HashMap<NodeId, RaftNode>,
    schedule: ChaosSchedule,
    history: Vec<OpEvent>,
    isolated_nodes: HashSet<NodeId>,
    op_counter: u64,
}

impl ChaosOrchestrator {
    /// Initialize a cluster of $N$ nodes with node IDs "node-1", "node-2", ...
    pub fn new_cluster(node_count: usize, schedule: ChaosSchedule) -> Self {
        let node_ids: Vec<NodeId> = (1..=node_count)
            .map(|i| format!("node-{}", i))
            .collect();

        let mut nodes = HashMap::new();
        for id in &node_ids {
            let peers: Vec<NodeId> = node_ids
                .iter()
                .filter(|&other| other != id)
                .cloned()
                .collect();
            nodes.insert(id.clone(), RaftNode::new(id.clone(), peers));
        }

        Self {
            nodes,
            schedule,
            history: Vec::new(),
            isolated_nodes: HashSet::new(),
            op_counter: 0,
        }
    }

    /// Run the chaos simulation across `total_ticks`.
    pub fn run_simulation(&mut self, total_ticks: u64) -> Result<ChaosReport, crate::ChaosError> {
        let mut faults_count = 0;
        let mut split_brains_prevented = 0;
        let mut successful_writes = 0;
        let mut successful_reads = 0;

        // Elect an initial leader at tick 0
        self.elect_initial_leader();

        for tick in 0..total_ticks {
            // 1. Apply active scheduled faults
            for fault_entry in &self.schedule.faults {
                if tick >= fault_entry.tick && tick < (fault_entry.tick + fault_entry.duration_ticks) {
                    faults_count += 1;
                    match &fault_entry.fault {
                        FaultType::MinorityPartition { isolated_nodes } => {
                            self.isolated_nodes.clear();
                            for id in isolated_nodes {
                                self.isolated_nodes.insert(id.clone());
                            }
                        }
                        FaultType::SplitBrainPartition { partitions } => {
                            if let Some(minority) = partitions.iter().find(|p| p.len() <= 1) {
                                for id in minority {
                                    self.isolated_nodes.insert(id.clone());
                                }
                            }
                        }
                        FaultType::NodeCrash { node } => {
                            self.isolated_nodes.insert(node.clone());
                        }
                        _ => {}
                    }
                } else if tick == (fault_entry.tick + fault_entry.duration_ticks) {
                    // Heal partition
                    self.isolated_nodes.clear();
                }
            }

            // 2. Client Write Attempt
            let key = "account:treasury:balance".to_string();
            let val = format!("usd_{}", tick * 1000);
            let write_id = self.next_op_id();
            let start_time = tick * 10;

            let (write_success, is_split_brain_prevented) = self.execute_client_write(&key, &val);
            if is_split_brain_prevented {
                split_brains_prevented += 1;
            }
            if write_success {
                successful_writes += 1;
            }

            self.history.push(OpEvent {
                op_id: write_id,
                client: "client-a".to_string(),
                start_time,
                end_time: start_time + 5,
                op_kind: OpKind::Write { key: key.clone(), val: val.clone() },
                observed_val: None,
                success: write_success,
            });

            // 3. Client Read Attempt
            let read_id = self.next_op_id();
            let read_start = start_time + 6;
            let read_val = self.execute_client_read(&key);
            let read_success = read_val.is_some();
            if read_success {
                successful_reads += 1;
            }

            self.history.push(OpEvent {
                op_id: read_id,
                client: "client-b".to_string(),
                start_time: read_start,
                end_time: read_start + 3,
                op_kind: OpKind::Read { key },
                observed_val: read_val,
                success: read_success,
            });
        }

        // Validate linearizability across entire chaos history
        let linearizable = LinearizabilityChecker::verify_kv_history(&self.history).is_ok();

        Ok(ChaosReport {
            total_ticks,
            faults_injected: faults_count,
            total_operations: self.history.len(),
            successful_writes,
            successful_reads,
            split_brains_prevented,
            linearizable,
        })
    }

    fn elect_initial_leader(&mut self) {
        let first_id = "node-1".to_string();
        if let Some(node) = self.nodes.get_mut(&first_id) {
            node.role = Role::Leader;
            node.current_term = 1;
            node.leader_id = Some(first_id.clone());
        }
    }

    /// Attempt to replicate a write to the active leader.
    /// Returns `(write_success, was_split_brain_prevented)`.
    fn execute_client_write(&mut self, key: &str, val: &str) -> (bool, bool) {
        let leader_id = self.nodes.values().find(|n| n.role == Role::Leader).map(|n| n.id.clone());

        if let Some(lid) = leader_id {
            // Check if leader is in isolated partition
            if self.isolated_nodes.contains(&lid) {
                // Fenced! Leader in minority cannot reach quorum -> reject write!
                return (false, true);
            }

            // Leader reaches quorum among non-isolated nodes
            let non_isolated_count = self.nodes.len() - self.isolated_nodes.len();
            let quorum_required = (self.nodes.len() / 2) + 1;

            if non_isolated_count >= quorum_required {
                let leader = self.nodes.get_mut(&lid).unwrap();
                let entry_index = (leader.log.len() as u64) + 1;
                let entry = LogEntry {
                    term: leader.current_term,
                    index: entry_index,
                    payload: format!("{}={}", key, val).into_bytes(),
                    fencing_token: leader.fencing_token,
                };
                leader.log.push(entry.clone());
                leader.commit_index = entry_index;

                // Replicate to all reachable peers
                for (nid, peer) in self.nodes.iter_mut() {
                    if nid != &lid && !self.isolated_nodes.contains(nid) {
                        peer.log.push(entry.clone());
                        peer.commit_index = entry_index;
                    }
                }
                (true, false)
            } else {
                (false, true)
            }
        } else {
            (false, false)
        }
    }

    fn execute_client_read(&self, key: &str) -> Option<String> {
        for (nid, node) in &self.nodes {
            if !self.isolated_nodes.contains(nid) {
                if let Some(last_entry) = node.log.last() {
                    if let Ok(s) = String::from_utf8(last_entry.payload.clone()) {
                        if let Some((k, v)) = s.split_once('=') {
                            if k == key {
                                return Some(v.to_string());
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn next_op_id(&mut self) -> u64 {
        self.op_counter += 1;
        self.op_counter
    }
}
