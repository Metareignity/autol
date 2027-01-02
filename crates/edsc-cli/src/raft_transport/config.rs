#![forbid(unsafe_code)]

use edl_raft::NodeId;
use edl_runtime::WalRecord;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Identifies which append-only side-WAL a replicated batch belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SideWalKind {
    Idempotency,
    Anomalies,
    Outbox,
    WormAudit,
}

/// Replicated command committed through Raft consensus onto `LiveCloudKernel`, side-WALs,
/// WORM audit journal, and `SubjectVault` (DSAR crypto-shredding parity across cluster nodes).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ReplicationCommand {
    WalBatch(Vec<WalRecord>),
    SideWalLines {
        kind: SideWalKind,
        lines: Vec<String>,
    },
    SubjectVaultSnapshot(Vec<u8>),
    SubjectRecordsSnapshot(Vec<u8>),
}

/// Parses peer specifications (`id@host:port`, `id=host:port`, or `host:port`) into `(NodeId, addr)`.
pub fn parse_peer_specs(specs: &[String]) -> HashMap<NodeId, String> {
    let mut map = HashMap::new();
    for raw in specs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((id, addr)) = trimmed.split_once('@').or_else(|| trimmed.split_once('=')) {
            let id = id.trim();
            let addr = addr.trim();
            if !id.is_empty() && !addr.is_empty() {
                map.insert(id.to_string(), addr.to_string());
            }
        } else {
            map.insert(trimmed.to_string(), trimmed.to_string());
        }
    }
    map
}

pub(super) fn fnv1a_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Configuration for [`AsyncRaftCluster`].
#[derive(Clone)]
pub struct AsyncRaftConfig {
    pub cluster_id: String,
    pub node_id: NodeId,
    pub bind_addr: String,
    pub peers: Vec<String>,
    pub heartbeat_interval: Duration,
    pub election_timeout_base: Duration,
    pub rpc_timeout: Duration,
    /// Optional shared HMAC-SHA256 mesh key authenticating Raft RPC frames on the wire.
    /// Mandatory when running in `--production` with peers configured.
    pub mesh_key: Option<Vec<u8>>,
    /// Optional path for atomic fsync'd Raft hard-state persistence (`current_term`, `voted_for`,
    /// log entries, and snapshot metadata). Survives simultaneous cluster restarts.
    pub state_path: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for AsyncRaftConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncRaftConfig")
            .field("cluster_id", &self.cluster_id)
            .field("node_id", &self.node_id)
            .field("bind_addr", &self.bind_addr)
            .field("peers", &self.peers)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("election_timeout_base", &self.election_timeout_base)
            .field("rpc_timeout", &self.rpc_timeout)
            .field("mesh_key", &self.mesh_key.as_ref().map(|_| "[REDACTED]"))
            .field("state_path", &self.state_path)
            .finish()
    }
}

impl AsyncRaftConfig {
    pub fn new(
        cluster_id: impl Into<String>,
        node_id: impl Into<String>,
        bind_addr: impl Into<String>,
        peers: Vec<String>,
    ) -> Self {
        Self {
            cluster_id: cluster_id.into(),
            node_id: node_id.into(),
            bind_addr: bind_addr.into(),
            peers,
            heartbeat_interval: Duration::from_millis(120),
            election_timeout_base: Duration::from_millis(900),
            rpc_timeout: Duration::from_millis(1500),
            mesh_key: None,
            state_path: None,
        }
    }

    pub fn with_mesh_key(mut self, key: Vec<u8>) -> Self {
        self.mesh_key = (!key.is_empty()).then_some(key);
        self
    }

    pub fn with_state_path(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.state_path = Some(path.into());
        self
    }
}
