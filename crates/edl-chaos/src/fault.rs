use serde::{Deserialize, Serialize};

/// Categories of faults injected into distributed Raft cluster by the chaos engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultType {
    /// Isolated node(s) cannot send or receive RPC messages from the rest of the cluster
    MinorityPartition { isolated_nodes: Vec<String> },

    /// Cluster split into disconnected islands (e.g. [[Node1, Node2], [Node3]])
    SplitBrainPartition { partitions: Vec<Vec<String>> },

    /// Sudden clock jump forward or backward simulating NTP drift or leap second
    ClockSkew { node: String, offset_seconds: i64 },

    /// Simulated filesystem stall delaying sync/flush
    DiskStall { node: String, delay_ticks: u32 },

    /// Immediate crash of a node
    NodeCrash { node: String },
}

/// A timed fault injection event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedFault {
    pub tick: u64,
    pub fault: FaultType,
    pub duration_ticks: u64,
}

/// Schedule of planned chaos faults.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChaosSchedule {
    pub faults: Vec<TimedFault>,
}

impl ChaosSchedule {
    pub fn new() -> Self {
        Self { faults: Vec::new() }
    }

    pub fn add_fault(&mut self, tick: u64, fault: FaultType, duration_ticks: u64) {
        self.faults.push(TimedFault {
            tick,
            fault,
            duration_ticks,
        });
    }
}
