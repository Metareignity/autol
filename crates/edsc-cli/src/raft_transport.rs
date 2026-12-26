#![forbid(unsafe_code)]

use edl_raft::{NodeId, RaftNode, RaftPersistedState, RaftRpc, Role};
use edl_runtime::{LiveCloudKernel, MerkleCheckpoint, WalRecord};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_RAFT_FRAME_BYTES: usize = 16 * 1024 * 1024;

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

fn fnv1a_hash(s: &str) -> u64 {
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

/// Tiny fixed-size Raft metadata persisted atomically to `raft_state.json`, split out from the
/// append-only Raft log (`<stem>.log.jsonl`) to eliminate O(log_size) full-file rewrites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RaftMetaState {
    current_term: u64,
    voted_for: Option<NodeId>,
    commit_index: u64,
    last_applied: u64,
    last_snapshot_index: u64,
    last_snapshot_term: u64,
    snapshot_data: Option<Vec<u8>>,
}

impl RaftMetaState {
    fn from_node(n: &RaftNode) -> Self {
        Self {
            current_term: n.current_term,
            voted_for: n.voted_for.clone(),
            commit_index: n.commit_index,
            last_applied: n.last_applied,
            last_snapshot_index: n.last_snapshot_index,
            last_snapshot_term: n.last_snapshot_term,
            snapshot_data: n.snapshot_data.clone(),
        }
    }
}

/// Lightweight fingerprint of durable Raft fields so unchanged heartbeats skip disk I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RaftPersistedFingerprint {
    current_term: u64,
    voted_for: Option<NodeId>,
    last_log_index: u64,
    last_log_term: u64,
    commit_index: u64,
    last_applied: u64,
    last_snapshot_index: u64,
    last_snapshot_term: u64,
}

impl RaftPersistedFingerprint {
    fn from_node(n: &RaftNode) -> Self {
        Self {
            current_term: n.current_term,
            voted_for: n.voted_for.clone(),
            last_log_index: n.last_log_index(),
            last_log_term: n.last_log_term(),
            commit_index: n.commit_index,
            last_applied: n.last_applied,
            last_snapshot_index: n.last_snapshot_index,
            last_snapshot_term: n.last_snapshot_term,
        }
    }

    fn meta_matches(&self, other: &Self) -> bool {
        self.current_term == other.current_term
            && self.voted_for == other.voted_for
            && self.commit_index == other.commit_index
            && self.last_applied == other.last_applied
            && self.last_snapshot_index == other.last_snapshot_index
            && self.last_snapshot_term == other.last_snapshot_term
    }
}

fn raft_log_path_for(state_path: &std::path::Path) -> std::path::PathBuf {
    let stem = state_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("raft_state");
    let filename = format!("{}.log.jsonl", stem);
    match state_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(filename),
        _ => std::path::PathBuf::from(filename),
    }
}

#[derive(Debug)]
struct PersistedStoreCursor {
    fp: Option<RaftPersistedFingerprint>,
    log_file: Option<std::fs::File>,
}

/// Holder for split atomic Raft persistence:
/// - `meta_path` (`raft_state.json`): tiny fixed metadata rewritten atomically only when changed.
/// - `log_path` (`raft_state.log.jsonl`): append-only fsync'd log (rewritten only on truncation/compaction).
#[derive(Debug)]
struct RaftStateStore {
    meta_path: std::path::PathBuf,
    log_path: std::path::PathBuf,
    cursor: Mutex<PersistedStoreCursor>,
}

impl RaftStateStore {
    fn new(meta_path: std::path::PathBuf, initial: Option<RaftPersistedFingerprint>) -> Self {
        let log_path = raft_log_path_for(&meta_path);
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .ok();
        Self {
            meta_path,
            log_path,
            cursor: Mutex::new(PersistedStoreCursor {
                fp: initial,
                log_file,
            }),
        }
    }

    fn persist_if_changed(&self, raft: &Arc<RwLock<RaftNode>>) {
        let Ok(mut cursor) = self.cursor.lock() else { return; };

        let (fp, meta_to_write, log_action) = {
            let Ok(n) = raft.read() else { return; };
            let fp = RaftPersistedFingerprint::from_node(&n);
            if cursor.fp.as_ref() == Some(&fp) {
                return;
            }
            let meta = if cursor.fp.as_ref().is_none_or(|prev| !prev.meta_matches(&fp)) {
                Some(RaftMetaState::from_node(&n))
            } else {
                None
            };

            enum LogWriteAction {
                None,
                Append(Vec<edl_raft::LogEntry>),
                Rewrite(Vec<edl_raft::LogEntry>),
            }

            let action = match cursor.fp {
                Some(ref prev)
                    if prev.last_log_index == fp.last_log_index
                        && prev.last_log_term == fp.last_log_term
                        && prev.last_snapshot_index == fp.last_snapshot_index =>
                {
                    LogWriteAction::None
                }
                Some(ref prev)
                    if prev.last_snapshot_index == fp.last_snapshot_index
                        && fp.last_log_index > prev.last_log_index
                        && n.term_for_index(prev.last_log_index) == prev.last_log_term =>
                {
                    let start_offset = prev.last_log_index.saturating_sub(n.last_snapshot_index) as usize;
                    LogWriteAction::Append(n.log[start_offset.min(n.log.len())..].to_vec())
                }
                _ => LogWriteAction::Rewrite(n.log.clone()),
            };
            let action = match action {
                LogWriteAction::None => None,
                LogWriteAction::Append(entries) => Some((true, entries)),
                LogWriteAction::Rewrite(entries) => Some((false, entries)),
            };
            (fp, meta, action)
        };

        // Always persist log entries BEFORE metadata so metadata never advances past durable log.
        if let Some((is_append, entries)) = log_action {
            let res = if is_append {
                append_raft_log_entries(&self.log_path, &mut cursor.log_file, &entries)
            } else {
                rewrite_raft_log_atomic(&self.log_path, &mut cursor.log_file, &entries)
            };
            if let Err(e) = res {
                eprintln!(
                    "[RAFT PERSISTENCE ERROR] Failed persisting log {}: {}",
                    self.log_path.display(),
                    e
                );
                return;
            }
        }

        if let Some(meta) = meta_to_write {
            if let Err(e) = save_raft_meta_atomic(&self.meta_path, &meta) {
                eprintln!(
                    "[RAFT PERSISTENCE ERROR] Failed saving {}: {}",
                    self.meta_path.display(),
                    e
                );
                return;
            }
        }

        cursor.fp = Some(fp);
    }
}

fn append_raft_log_entries(
    log_path: &std::path::Path,
    handle: &mut Option<std::fs::File>,
    entries: &[edl_raft::LogEntry],
) -> Result<(), std::io::Error> {
    if entries.is_empty() {
        return Ok(());
    }
    if handle.is_none() {
        if let Some(parent) = log_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        *handle = Some(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_path)?,
        );
    }
    let mut buf = Vec::with_capacity(entries.len() * 128);
    for entry in entries {
        let line = serde_json::to_vec(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        buf.extend_from_slice(&line);
        buf.push(b'\n');
    }
    if let Some(ref mut f) = *handle {
        f.write_all(&buf)?;
        f.sync_data()?;
    }
    Ok(())
}

fn rewrite_raft_log_atomic(
    log_path: &std::path::Path,
    handle: &mut Option<std::fs::File>,
    entries: &[edl_raft::LogEntry],
) -> Result<(), std::io::Error> {
    if let Some(parent) = log_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    *handle = None;
    let mut buf = Vec::new();
    for entry in entries {
        let line = serde_json::to_vec(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        buf.extend_from_slice(&line);
        buf.push(b'\n');
    }
    edl_storage::write_atomic(log_path, &buf)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    *handle = Some(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)?,
    );
    Ok(())
}

fn load_raft_state(path: &std::path::Path) -> Result<Option<RaftPersistedState>, std::io::Error> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)?;
    let meta: RaftMetaState = serde_json::from_str(&raw).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Corrupt Raft meta state {}: {}", path.display(), e),
        )
    })?;

    let log_path = raft_log_path_for(path);
    let mut log = Vec::new();
    if log_path.exists() {
        let log_raw = std::fs::read_to_string(&log_path)?;
        let non_empty: Vec<&str> = log_raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        for (idx, line) in non_empty.iter().enumerate() {
            match serde_json::from_str::<edl_raft::LogEntry>(line) {
                Ok(entry) => {
                    if entry.index > meta.last_snapshot_index {
                        log.push(entry);
                    }
                }
                Err(e) if idx + 1 == non_empty.len() && !log_raw.ends_with('\n') => {
                    // Safely drop a single torn partial line at EOF from a sudden power loss.
                    eprintln!(
                        "[RAFT RECOVERY] Dropping truncated EOF line in {}: {}",
                        log_path.display(),
                        e
                    );
                }
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "Corrupt Raft log {} at line {}: {}",
                            log_path.display(),
                            idx + 1,
                            e
                        ),
                    ));
                }
            }
        }
    }

    Ok(Some(RaftPersistedState {
        current_term: meta.current_term,
        voted_for: meta.voted_for,
        log,
        commit_index: meta.commit_index,
        last_applied: meta.last_applied,
        last_snapshot_index: meta.last_snapshot_index,
        last_snapshot_term: meta.last_snapshot_term,
        snapshot_data: meta.snapshot_data,
    }))
}

fn save_raft_meta_atomic(
    path: &std::path::Path,
    meta: &RaftMetaState,
) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec(meta)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    edl_storage::write_atomic(path, &bytes)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(())
}

const RAFT_HMAC_TAG_LEN: usize = 32;

fn compute_frame_mac(key: &[u8], payload: &[u8]) -> Result<[u8; RAFT_HMAC_TAG_LEN], std::io::Error> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    mac.update(payload);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; RAFT_HMAC_TAG_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

async fn write_raft_frame_async(
    stream: &mut tokio::net::TcpStream,
    payload: &[u8],
    mesh_key: Option<&[u8]>,
) -> Result<(), std::io::Error> {
    let len_bytes = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len_bytes).await?;
    if let Some(key) = mesh_key {
        let tag = compute_frame_mac(key, payload)?;
        stream.write_all(&tag).await?;
    }
    stream.write_all(payload).await?;
    stream.flush().await
}

async fn read_raft_frame_async(
    stream: &mut tokio::net::TcpStream,
    mesh_key: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, std::io::Error> {
    use subtle::ConstantTimeEq;
    let mut len_bytes = [0u8; 4];
    if stream.read_exact(&mut len_bytes).await.is_err() {
        return Ok(None);
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_RAFT_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Raft frame exceeds size cap",
        ));
    }
    let mut tag = [0u8; RAFT_HMAC_TAG_LEN];
    if mesh_key.is_some() {
        stream.read_exact(&mut tag).await?;
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    if let Some(key) = mesh_key {
        let expected = compute_frame_mac(key, &buf)?;
        if tag.ct_eq(&expected).unwrap_u8() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "RAFT_FRAME_HMAC_INVALID: rejected unauthenticated or tampered Raft frame",
            ));
        }
    }
    Ok(Some(buf))
}

/// Live consensus status snapshot exposed on `/api/v1/cluster` and `/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterStatusSnapshot {
    pub cluster_id: String,
    pub node_id: NodeId,
    pub raft_addr: String,
    pub role: String,
    pub is_leader: bool,
    pub multi_node: bool,
    pub current_term: u64,
    pub leader_id: Option<NodeId>,
    pub fencing_token: u64,
    pub commit_index: u64,
    pub last_applied: u64,
    pub last_snapshot_index: u64,
    pub peers: HashMap<NodeId, String>,
}

/// Production TCP network transport driver for multi-node Raft clustering.
#[derive(Debug, Clone, Copy, Default)]
pub struct RaftTcpTransport;

impl RaftTcpTransport {
    /// Send a Raft RPC message to a remote peer over TCP and receive the reply.
    pub fn send_rpc(peer_addr: &str, rpc: &RaftRpc) -> Result<RaftRpc, std::io::Error> {
        let mut stream = TcpStream::connect(peer_addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = stream.try_clone()?;
        Self::send_framed_rpc(&mut reader, &mut stream, rpc)
    }

    /// Framing transport: sends length-prefixed JSON RPC and reads length-prefixed reply.
    pub fn send_framed_rpc<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        rpc: &RaftRpc,
    ) -> Result<RaftRpc, std::io::Error> {
        let payload = serde_json::to_vec(rpc)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let len_bytes = (payload.len() as u32).to_be_bytes();
        writer.write_all(&len_bytes)?;
        writer.write_all(&payload)?;
        writer.flush()?;

        let mut resp_len_bytes = [0u8; 4];
        reader.read_exact(&mut resp_len_bytes)?;
        let resp_len = u32::from_be_bytes(resp_len_bytes) as usize;
        if resp_len > MAX_RAFT_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Raft RPC frame exceeds size cap",
            ));
        }

        let mut resp_buf = vec![0u8; resp_len];
        reader.read_exact(&mut resp_buf)?;

        serde_json::from_slice(&resp_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }

    /// Start a headless TCP listener dispatching incoming Raft RPCs to the local Raft state machine.
    pub fn start_server(
        bind_addr: &str,
        node: Arc<RwLock<RaftNode>>,
    ) -> Result<TcpListener, std::io::Error> {
        let listener = TcpListener::bind(bind_addr)?;
        let server_listener = listener.try_clone()?;

        thread::spawn(move || {
            for stream in server_listener.incoming().flatten() {
                let n = node.clone();
                thread::spawn(move || {
                    let _ = Self::handle_client(stream, n);
                });
            }
        });

        Ok(listener)
    }

    fn handle_client(
        mut stream: TcpStream,
        node: Arc<RwLock<RaftNode>>,
    ) -> Result<(), std::io::Error> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = stream.try_clone()?;
        Self::handle_framed_rpc(&mut reader, &mut stream, &node)
    }

    /// Server-side framing: reads length-prefixed request, routes to RaftNode, and writes length-prefixed reply.
    pub fn handle_framed_rpc<R: Read, W: Write>(
        reader: &mut R,
        writer: &mut W,
        node: &Arc<RwLock<RaftNode>>,
    ) -> Result<(), std::io::Error> {
        let mut len_bytes = [0u8; 4];
        if reader.read_exact(&mut len_bytes).is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > MAX_RAFT_FRAME_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Inbound Raft frame exceeds size cap",
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;

        let rpc: RaftRpc = serde_json::from_slice(&buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

        let reply = route_rpc(node, rpc)?;
        let reply_bytes = serde_json::to_vec(&reply)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        let reply_len = (reply_bytes.len() as u32).to_be_bytes();
        writer.write_all(&reply_len)?;
        writer.write_all(&reply_bytes)?;
        writer.flush()?;

        Ok(())
    }

    /// Broadcast heartbeat AppendEntries to all peer socket addresses.
    pub fn broadcast_heartbeats(
        node: &Arc<RwLock<RaftNode>>,
        peer_addrs: &HashMap<NodeId, String>,
    ) -> Vec<(NodeId, Result<RaftRpc, std::io::Error>)> {
        let requests: Vec<(NodeId, String, edl_raft::AppendEntriesArgs)> = {
            let Ok(n) = node.read() else {
                return Vec::new();
            };
            peer_addrs
                .iter()
                .map(|(peer, addr)| (peer.clone(), addr.clone(), n.create_append_entries_for_peer(peer)))
                .collect()
        };

        requests
            .into_iter()
            .map(|(peer, addr, args)| (peer, Self::send_rpc(&addr, &RaftRpc::AppendEntries(args))))
            .collect()
    }
}

fn route_rpc(node: &Arc<RwLock<RaftNode>>, rpc: RaftRpc) -> Result<RaftRpc, std::io::Error> {
    let mut n = node
        .write()
        .map_err(|_| std::io::Error::other("Raft node lock poisoned"))?;
    Ok(match rpc {
        RaftRpc::RequestVote(args) => RaftRpc::RequestVoteReply(n.handle_request_vote(&args)),
        RaftRpc::AppendEntries(args) => {
            RaftRpc::AppendEntriesReply(n.handle_append_entries(&args))
        }
        RaftRpc::InstallSnapshot(args) => {
            RaftRpc::InstallSnapshotReply(n.handle_install_snapshot(&args))
        }
        other => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Unexpected inbound RPC variant: {:?}", other),
            ));
        }
    })
}

async fn send_rpc_async(
    peer_addr: &str,
    rpc: &RaftRpc,
    timeout: Duration,
    mesh_key: Option<&[u8]>,
) -> Result<RaftRpc, std::io::Error> {
    let payload = serde_json::to_vec(rpc)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    tokio::time::timeout(timeout, async {
        let mut stream = tokio::net::TcpStream::connect(peer_addr).await?;
        write_raft_frame_async(&mut stream, &payload, mesh_key).await?;
        let resp_buf = read_raft_frame_async(&mut stream, mesh_key)
            .await?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Raft peer closed connection before replying",
                )
            })?;
        serde_json::from_slice(&resp_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "Raft RPC timed out"))?
}

fn side_wal_path(
    gateway: Option<&Arc<edl_gateway::Gateway>>,
    worm_journal: Option<&Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    kind: SideWalKind,
) -> Option<std::path::PathBuf> {
    match kind {
        SideWalKind::Idempotency => gateway.and_then(|g| g.idempotency.persistence_path.clone()),
        SideWalKind::Anomalies => gateway.and_then(|g| g.anomaly_resolver.wal_path()),
        SideWalKind::Outbox => gateway.and_then(|g| g.outbox.wal_path()),
        SideWalKind::WormAudit => worm_journal
            .and_then(|j| j.read().ok().and_then(|g| g.wal_path())),
    }
}

fn side_wal_idx(kind: SideWalKind) -> usize {
    match kind {
        SideWalKind::Idempotency => 0,
        SideWalKind::Anomalies => 1,
        SideWalKind::Outbox => 2,
        SideWalKind::WormAudit => 3,
    }
}

const ALL_SIDE_WALS: [SideWalKind; 4] = [
    SideWalKind::Idempotency,
    SideWalKind::Anomalies,
    SideWalKind::Outbox,
    SideWalKind::WormAudit,
];

fn current_file_len(path: &std::path::Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn read_new_wal_lines(path: &std::path::Path, offset: u64) -> (Vec<String>, u64) {
    use std::io::{Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return (Vec::new(), offset);
    };
    let Ok(meta_len) = file.metadata().map(|m| m.len()) else {
        return (Vec::new(), offset);
    };
    let start = if offset > meta_len { 0 } else { offset };
    if start == meta_len {
        return (Vec::new(), start);
    }
    if file.seek(SeekFrom::Start(start)).is_err() {
        return (Vec::new(), start);
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() || buf.is_empty() {
        return (Vec::new(), start);
    }
    // Only replicate complete newline-terminated records to avoid splitting an in-flight append.
    let Some(last_nl) = buf.iter().rposition(|b| *b == b'\n') else {
        return (Vec::new(), start);
    };
    let consumed = &buf[..=last_nl];
    let next_offset = start + consumed.len() as u64;
    let text = String::from_utf8_lossy(consumed);
    let lines = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    (lines, next_offset)
}

fn snapshot_side_wal_offsets(
    gateway: Option<&Arc<edl_gateway::Gateway>>,
    worm_journal: Option<&Arc<RwLock<edl_compliance::WormAuditJournal>>>,
) -> [u64; 4] {
    let mut offsets = [0u64; 4];
    for kind in ALL_SIDE_WALS {
        if let Some(p) = side_wal_path(gateway, worm_journal, kind) {
            offsets[side_wal_idx(kind)] = current_file_len(&p);
        }
    }
    offsets
}

fn resync_side_wal_offsets(
    gateway: Option<&Arc<edl_gateway::Gateway>>,
    worm_journal: Option<&Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    side_wal_offsets: &Arc<Mutex<[u64; 4]>>,
) {
    let fresh = snapshot_side_wal_offsets(gateway, worm_journal);
    if let Ok(mut guard) = side_wal_offsets.lock() {
        *guard = fresh;
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_committed_entries(
    raft: &Arc<RwLock<RaftNode>>,
    kernel: &Arc<RwLock<LiveCloudKernel>>,
    gateway: Option<&Arc<edl_gateway::Gateway>>,
    worm_journal: Option<&Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    subject_vault: Option<&SubjectVaultSlot>,
    subject_records: Option<&SubjectRecordsSlot>,
    last_proposed_seq: &Arc<AtomicU64>,
    side_wal_offsets: &Arc<Mutex<[u64; 4]>>,
) {
    let pending_batches: Vec<(u64, ReplicationCommand)> = {
        let mut n = match raft.write() {
            Ok(g) => g,
            Err(_) => return,
        };
        if n.commit_index <= n.last_applied {
            return;
        }
        let mut collected = Vec::new();
        for idx in (n.last_applied + 1)..=n.commit_index {
            if let Some(entry) = n.entry_at(idx) {
                if let Ok(cmd) = serde_json::from_slice::<ReplicationCommand>(&entry.payload) {
                    collected.push((idx, cmd));
                }
            }
        }
        n.last_applied = n.commit_index;
        collected
    };

    if pending_batches.is_empty() {
        return;
    }

    let mut applied_side_wal = false;
    let mut has_kernel_wal = false;
    for (_idx, cmd) in pending_batches {
        match cmd {
            ReplicationCommand::WalBatch(records) => {
                has_kernel_wal = true;
                if let Ok(mut k) = kernel.write() {
                    for rec in records {
                        let _ = k.apply_replicated_record(&rec);
                    }
                }
            }
            ReplicationCommand::SideWalLines { kind, lines } => match kind {
                SideWalKind::WormAudit => {
                    if let Some(wj) = worm_journal {
                        applied_side_wal = true;
                        if let Ok(mut j) = wj.write() {
                            for line in lines {
                                j.apply_replicated_line(&line);
                            }
                        }
                    }
                }
                _ => {
                    if let Some(gw) = gateway {
                        applied_side_wal = true;
                        for line in lines {
                            match kind {
                                SideWalKind::Idempotency => {
                                    gw.idempotency.apply_replicated_line(&line);
                                }
                                SideWalKind::Anomalies => {
                                    gw.anomaly_resolver.apply_replicated_line(&line);
                                }
                                SideWalKind::Outbox => {
                                    gw.outbox.apply_replicated_line(&line);
                                }
                                SideWalKind::WormAudit => {}
                            }
                        }
                    }
                }
            },
            ReplicationCommand::SubjectVaultSnapshot(bytes) => {
                if let Some((sv, persist_path)) = subject_vault {
                    let _ = sv.apply_replicated_snapshot(&bytes, persist_path.as_deref());
                }
            }
            ReplicationCommand::SubjectRecordsSnapshot(bytes) => {
                if let (Some((sr, persist_path)), Ok(incoming)) = (
                    subject_records,
                    serde_json::from_slice::<SubjectRecordsMap>(&bytes),
                ) {
                    if let Ok(mut map) = sr.write() {
                        let filtered: SubjectRecordsMap = incoming
                            .into_iter()
                            .filter(|(subj, _)| {
                                subject_vault.is_none_or(|(sv, _)| !sv.is_shredded(subj))
                            })
                            .collect();
                        *map = filtered;
                        if let Some(p) = persist_path {
                            if let Ok(out) = serde_json::to_vec(&*map) {
                                let _ = edl_storage::write_atomic(p, &out);
                            }
                        }
                    }
                }
            }
        }
    }
    if has_kernel_wal {
        if let Ok(k) = kernel.read() {
            let seq = k.wal.next_seq.saturating_sub(1);
            last_proposed_seq.fetch_max(seq, Ordering::AcqRel);
        }
    }
    if applied_side_wal {
        resync_side_wal_offsets(gateway, worm_journal, side_wal_offsets);
    }
}

fn install_snapshot_into_kernel(
    args: &edl_raft::InstallSnapshotArgs,
    kernel: &Arc<RwLock<LiveCloudKernel>>,
    last_proposed_seq: &Arc<AtomicU64>,
) {
    if let Ok(cp) = serde_json::from_slice::<MerkleCheckpoint>(&args.data) {
        if let Ok(mut k) = kernel.write() {
            let _ = k.apply_snapshot_checkpoint(&cp);
            last_proposed_seq.fetch_max(cp.checkpoint_seq, Ordering::AcqRel);
        }
    }
}

type SubjectVaultSlot = (Arc<edl_kms::SubjectVault>, Option<std::path::PathBuf>);
type SubjectRecordsMap = std::collections::HashMap<String, Vec<edl_kms::EncryptedSubjectField>>;
type SubjectRecordsSlot = (Arc<RwLock<SubjectRecordsMap>>, Option<std::path::PathBuf>);

/// Live multi-node Raft consensus & kernel/side-WAL/WORM replication driver.
#[derive(Debug)]
pub struct AsyncRaftCluster {
    cluster_id: String,
    node_id: NodeId,
    local_addr: SocketAddr,
    peers: HashMap<NodeId, String>,
    raft: Arc<RwLock<RaftNode>>,
    kernel: Arc<RwLock<LiveCloudKernel>>,
    gateway: Option<Arc<edl_gateway::Gateway>>,
    worm_journal: Option<Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    subject_vault: Arc<Mutex<Option<SubjectVaultSlot>>>,
    subject_records: Arc<Mutex<Option<SubjectRecordsSlot>>>,
    is_leader: Arc<AtomicBool>,
    last_proposed_seq: Arc<AtomicU64>,
    side_wal_offsets: Arc<Mutex<[u64; 4]>>,
    last_heartbeat_at: Arc<Mutex<Instant>>,
    shutdown_tx: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    rpc_timeout: Duration,
    election_timeout: Duration,
    mesh_key: Option<Arc<Vec<u8>>>,
    state_store: Option<Arc<RaftStateStore>>,
}

impl AsyncRaftCluster {
    /// Binds an async TCP Raft listener, initializes `RaftNode` state, and spawns both the
    /// inbound RPC loop and the leader-election/WAL-replication loop onto the shared runtime.
    pub fn start(
        cfg: AsyncRaftConfig,
        kernel: Arc<RwLock<LiveCloudKernel>>,
    ) -> Result<Self, std::io::Error> {
        Self::start_with_runtime(cfg, kernel, None, None)
    }

    /// Same as [`Self::start`], and additionally replicates the gateway's append-only side-WALs
    /// (`idempotency.wal`, `anomalies.wal`, `outbox.wal`) over Raft consensus.
    pub fn start_with_gateway(
        cfg: AsyncRaftConfig,
        kernel: Arc<RwLock<LiveCloudKernel>>,
        gateway: Option<Arc<edl_gateway::Gateway>>,
    ) -> Result<Self, std::io::Error> {
        Self::start_with_runtime(cfg, kernel, gateway, None)
    }

    /// Full multi-node replication driver covering kernel WAL, gateway side-WALs, and the
    /// hash-chained WORM audit journal (`worm_audit.jsonl`).
    pub fn start_with_runtime(
        cfg: AsyncRaftConfig,
        kernel: Arc<RwLock<LiveCloudKernel>>,
        gateway: Option<Arc<edl_gateway::Gateway>>,
        worm_journal: Option<Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    ) -> Result<Self, std::io::Error> {
        let peer_map = parse_peer_specs(&cfg.peers);
        let peer_ids: Vec<NodeId> = peer_map.keys().cloned().collect();
        let multi_node = !peer_map.is_empty();

        let mut node = RaftNode::new(cfg.node_id.clone(), peer_ids);
        let mut restored_fp = None;
        if let Some(ref sp) = cfg.state_path {
            if let Some(saved) = load_raft_state(sp)? {
                node.restore_persisted_state(saved);
                restored_fp = Some(RaftPersistedFingerprint::from_node(&node));
            }
        }
        if !multi_node {
            node.role = Role::Leader;
            node.leader_id = Some(cfg.node_id.clone());
            node.current_term = node.current_term.max(1);
            node.fencing_token = node.current_term;
        }
        let state_store = cfg
            .state_path
            .clone()
            .map(|p| Arc::new(RaftStateStore::new(p, restored_fp)));

        let initial_seq = kernel
            .read()
            .map(|k| k.wal.next_seq.saturating_sub(1))
            .unwrap_or(0);

        let raft = Arc::new(RwLock::new(node));
        let is_leader = Arc::new(AtomicBool::new(!multi_node));
        let last_proposed_seq = Arc::new(AtomicU64::new(initial_seq));
        let side_wal_offsets = Arc::new(Mutex::new(snapshot_side_wal_offsets(
            gateway.as_ref(),
            worm_journal.as_ref(),
        )));
        let last_heartbeat_at = Arc::new(Mutex::new(Instant::now()));
        let subject_vault: Arc<Mutex<Option<SubjectVaultSlot>>> =
            Arc::new(Mutex::new(None));
        let subject_records: Arc<Mutex<Option<SubjectRecordsSlot>>> =
            Arc::new(Mutex::new(None));
        let mesh_key: Option<Arc<Vec<u8>>> = cfg.mesh_key.clone().map(Arc::new);

        let listener = crate::http_client::block_on(tokio::net::TcpListener::bind(&cfg.bind_addr))?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        let jitter_ms = (fnv1a_hash(&cfg.node_id) % 500) + 100;
        let election_timeout = cfg.election_timeout_base + Duration::from_millis(jitter_ms);

        let rt = crate::http_client::shared_runtime();

        // 1. Inbound async RPC listener task
        {
            let raft_in = Arc::clone(&raft);
            let kernel_in = Arc::clone(&kernel);
            let gw_in = gateway.clone();
            let wj_in = worm_journal.clone();
            let sv_in = Arc::clone(&subject_vault);
            let sr_in = Arc::clone(&subject_records);
            let is_leader_in = Arc::clone(&is_leader);
            let seq_in = Arc::clone(&last_proposed_seq);
            let sw_in = Arc::clone(&side_wal_offsets);
            let hb_in = Arc::clone(&last_heartbeat_at);
            let mk_in = mesh_key.clone();
            let ss_in = state_store.clone();
            let mut rx_stop = shutdown_rx.clone();

            rt.spawn(async move {
                loop {
                    tokio::select! {
                        changed = rx_stop.changed() => {
                            if changed.is_err() || *rx_stop.borrow() {
                                break;
                            }
                        }
                        accept_res = listener.accept() => {
                            let Ok((mut stream, _)) = accept_res else { break; };
                            let r = Arc::clone(&raft_in);
                            let k = Arc::clone(&kernel_in);
                            let gw = gw_in.clone();
                            let wj = wj_in.clone();
                            let sv = Arc::clone(&sv_in);
                            let sr = Arc::clone(&sr_in);
                            let l = Arc::clone(&is_leader_in);
                            let sq = Arc::clone(&seq_in);
                            let sw = Arc::clone(&sw_in);
                            let hb = Arc::clone(&hb_in);
                            let mk = mk_in.clone();
                            let ss = ss_in.clone();
                            tokio::spawn(async move {
                                let _ = handle_async_connection(&mut stream, &r, &k, gw.as_ref(), wj.as_ref(), &sv, &sr, &l, &sq, &sw, &hb, mk.as_deref().map(Vec::as_slice), ss.as_deref()).await;
                            });
                        }
                    }
                }
            });
        }

        // 2. Periodic leader election & WAL replication loop (only needed when peers exist)
        if multi_node {
            let raft_bg = Arc::clone(&raft);
            let kernel_bg = Arc::clone(&kernel);
            let gw_bg = gateway.clone();
            let wj_bg = worm_journal.clone();
            let peers_bg = peer_map.clone();
            let is_leader_bg = Arc::clone(&is_leader);
            let seq_bg = Arc::clone(&last_proposed_seq);
            let sw_bg = Arc::clone(&side_wal_offsets);
            let hb_bg = Arc::clone(&last_heartbeat_at);
            let hb_interval = cfg.heartbeat_interval;
            let rpc_timeout = cfg.rpc_timeout;
            let mk_bg = mesh_key.clone();
            let ss_bg = state_store.clone();
            let mut rx_stop = shutdown_rx;

            rt.spawn(async move {
                let mut ticker = tokio::time::interval(hb_interval);
                loop {
                    tokio::select! {
                        changed = rx_stop.changed() => {
                            if changed.is_err() || *rx_stop.borrow() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            cluster_tick_async(
                                &raft_bg,
                                &kernel_bg,
                                gw_bg.as_ref(),
                                wj_bg.as_ref(),
                                &peers_bg,
                                &is_leader_bg,
                                &seq_bg,
                                &sw_bg,
                                &hb_bg,
                                election_timeout,
                                rpc_timeout,
                                mk_bg.as_deref().map(Vec::as_slice),
                                ss_bg.as_deref(),
                            )
                            .await;
                        }
                    }
                }
            });
        }

        if let Some(ref ss) = state_store {
            ss.persist_if_changed(&raft);
        }

        Ok(Self {
            cluster_id: cfg.cluster_id,
            node_id: cfg.node_id,
            local_addr,
            peers: peer_map,
            raft,
            kernel,
            gateway,
            worm_journal,
            subject_vault,
            subject_records,
            is_leader,
            last_proposed_seq,
            side_wal_offsets,
            last_heartbeat_at,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            rpc_timeout: cfg.rpc_timeout,
            election_timeout,
            mesh_key,
            state_store,
        })
    }

    /// Attaches a `SubjectVault` so DSAR crypto-shredding snapshots replicate monotonically
    /// across all Raft cluster nodes.
    pub fn attach_subject_vault(
        &self,
        vault: Arc<edl_kms::SubjectVault>,
        persist_path: Option<std::path::PathBuf>,
    ) {
        if let Ok(mut guard) = self.subject_vault.lock() {
            *guard = Some((vault, persist_path));
        }
    }

    /// Proposes the latest `SubjectVault` snapshot onto the Raft log when running as leader.
    pub fn propose_subject_vault_snapshot(&self, vault: &edl_kms::SubjectVault) -> bool {
        let Ok(snap) = vault.snapshot_json_bytes() else {
            return false;
        };
        let Ok(bytes) = serde_json::to_vec(&ReplicationCommand::SubjectVaultSnapshot(snap)) else {
            return false;
        };
        if let Ok(mut n) = self.raft.write() {
            if n.role == Role::Leader && n.propose(bytes).is_ok() {
                return true;
            }
        }
        false
    }

    /// Attaches the encrypted per-subject record store so ciphertext stays synced across Raft.
    pub fn attach_subject_records(
        &self,
        records: Arc<RwLock<SubjectRecordsMap>>,
        persist_path: Option<std::path::PathBuf>,
    ) {
        if let Ok(mut guard) = self.subject_records.lock() {
            *guard = Some((records, persist_path));
        }
    }

    /// Proposes the latest encrypted `subject_records.json` snapshot onto the Raft log when leader.
    pub fn propose_subject_records_snapshot(&self, records: &Arc<RwLock<SubjectRecordsMap>>) -> bool {
        let Ok(map) = records.read() else {
            return false;
        };
        let Ok(snap) = serde_json::to_vec(&*map) else {
            return false;
        };
        let Ok(bytes) = serde_json::to_vec(&ReplicationCommand::SubjectRecordsSnapshot(snap)) else {
            return false;
        };
        if let Ok(mut n) = self.raft.write() {
            if n.role == Role::Leader && n.propose(bytes).is_ok() {
                return true;
            }
        }
        false
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_leader(&self) -> bool {
        self.is_leader.load(Ordering::Acquire)
    }

    pub fn is_leader_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.is_leader)
    }

    /// Forces one immediate replication/election round on the async cluster (useful in tests
    /// or after high-priority leader commits).
    pub fn replicate_step(&self) {
        if self.peers.is_empty() {
            return;
        }
        crate::http_client::block_on(cluster_tick_async(
            &self.raft,
            &self.kernel,
            self.gateway.as_ref(),
            self.worm_journal.as_ref(),
            &self.peers,
            &self.is_leader,
            &self.last_proposed_seq,
            &self.side_wal_offsets,
            &self.last_heartbeat_at,
            self.election_timeout,
            self.rpc_timeout,
            self.mesh_key.as_deref().map(Vec::as_slice),
            self.state_store.as_deref(),
        ));
    }

    /// Compacts Raft log entries up to the latest committed index using a `MerkleCheckpoint`
    /// snapshot so lagging peers can catch up via `InstallSnapshot`.
    pub fn compact_snapshot(&self) {
        let Ok(cp) = self.kernel.read().map(|k| k.compute_merkle_checkpoint()) else {
            return;
        };
        let Ok(cp_bytes) = serde_json::to_vec(&cp) else {
            return;
        };
        if let Ok(mut n) = self.raft.write() {
            let committed = n.commit_index;
            let term = n.term_for_index(committed);
            if committed > n.last_snapshot_index && term > 0 {
                n.compact_log(committed, term, cp_bytes);
            }
        }
        if let Some(ref ss) = self.state_store {
            ss.persist_if_changed(&self.raft);
        }
    }

    pub fn status(&self) -> ClusterStatusSnapshot {
        let n = self.raft.read().ok();
        let (role, term, leader_id, fencing_token, commit_index, last_applied, last_snapshot_index) =
            match n {
                Some(ref g) => (
                    format!("{:?}", g.role),
                    g.current_term,
                    g.leader_id.clone(),
                    g.fencing_token,
                    g.commit_index,
                    g.last_applied,
                    g.last_snapshot_index,
                ),
                None => ("Unknown".to_string(), 0, None, 0, 0, 0, 0),
            };
        ClusterStatusSnapshot {
            cluster_id: self.cluster_id.clone(),
            node_id: self.node_id.clone(),
            raft_addr: self.local_addr.to_string(),
            role,
            is_leader: self.is_leader(),
            multi_node: !self.peers.is_empty(),
            current_term: term,
            leader_id,
            fencing_token,
            commit_index,
            last_applied,
            last_snapshot_index,
            peers: self.peers.clone(),
        }
    }

    pub fn shutdown(&self) {
        if let Some(ref ss) = self.state_store {
            ss.persist_if_changed(&self.raft);
        }
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
        self.is_leader.store(false, Ordering::Release);
    }
}

impl Drop for AsyncRaftCluster {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_async_connection(
    stream: &mut tokio::net::TcpStream,
    raft: &Arc<RwLock<RaftNode>>,
    kernel: &Arc<RwLock<LiveCloudKernel>>,
    gateway: Option<&Arc<edl_gateway::Gateway>>,
    worm_journal: Option<&Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    subject_vault: &Arc<Mutex<Option<SubjectVaultSlot>>>,
    subject_records: &Arc<Mutex<Option<SubjectRecordsSlot>>>,
    is_leader: &Arc<AtomicBool>,
    last_proposed_seq: &Arc<AtomicU64>,
    side_wal_offsets: &Arc<Mutex<[u64; 4]>>,
    last_heartbeat_at: &Arc<Mutex<Instant>>,
    mesh_key: Option<&[u8]>,
    state_store: Option<&RaftStateStore>,
) -> Result<(), std::io::Error> {
    let Some(buf) = read_raft_frame_async(stream, mesh_key).await? else {
        return Ok(());
    };

    let rpc: RaftRpc = serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;

    let snapshot_to_install = match &rpc {
        RaftRpc::InstallSnapshot(args) => Some(args.clone()),
        _ => None,
    };

    let reply = route_rpc(raft, rpc)?;

    let reset_hb = matches!(
        &reply,
        RaftRpc::AppendEntriesReply(r) if r.success
    ) || matches!(
        &reply,
        RaftRpc::RequestVoteReply(r) if r.vote_granted
    ) || matches!(&reply, RaftRpc::InstallSnapshotReply(_));

    if reset_hb {
        if let Ok(mut hb) = last_heartbeat_at.lock() {
            *hb = Instant::now();
        }
    }

    if let Some(args) = snapshot_to_install {
        let should_install = raft
            .read()
            .is_ok_and(|n| n.current_term == args.term && n.last_snapshot_index >= args.last_included_index);
        if should_install {
            install_snapshot_into_kernel(&args, kernel, last_proposed_seq);
        }
    }

    let sv_snap = subject_vault.lock().ok().and_then(|g| g.clone());
    let sr_snap = subject_records.lock().ok().and_then(|g| g.clone());
    apply_committed_entries(
        raft,
        kernel,
        gateway,
        worm_journal,
        sv_snap.as_ref(),
        sr_snap.as_ref(),
        last_proposed_seq,
        side_wal_offsets,
    );

    if let Ok(n) = raft.read() {
        is_leader.store(n.role == Role::Leader, Ordering::Release);
    }

    if let Some(ss) = state_store {
        ss.persist_if_changed(raft);
    }

    let reply_bytes = serde_json::to_vec(&reply)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    write_raft_frame_async(stream, &reply_bytes, mesh_key).await
}

#[allow(clippy::too_many_arguments)]
async fn cluster_tick_async(
    raft: &Arc<RwLock<RaftNode>>,
    kernel: &Arc<RwLock<LiveCloudKernel>>,
    gateway: Option<&Arc<edl_gateway::Gateway>>,
    worm_journal: Option<&Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    peers: &HashMap<NodeId, String>,
    is_leader: &Arc<AtomicBool>,
    last_proposed_seq: &Arc<AtomicU64>,
    side_wal_offsets: &Arc<Mutex<[u64; 4]>>,
    last_heartbeat_at: &Arc<Mutex<Instant>>,
    election_timeout: Duration,
    rpc_timeout: Duration,
    mesh_key: Option<&[u8]>,
    state_store: Option<&RaftStateStore>,
) {
    let role_now = raft.read().map(|n| n.role).unwrap_or(Role::Follower);
    if role_now == Role::Leader {
        // 1. Propose any newly journaled WAL records from leader's LiveCloudKernel
        let prev_seq = last_proposed_seq.load(Ordering::Acquire);
        let new_records = kernel
            .read()
            .map(|k| k.wal_records_after(prev_seq))
            .unwrap_or_default();
        if !new_records.is_empty() {
            let max_seq = new_records.last().map(|r| r.seq()).unwrap_or(prev_seq);
            if let Ok(bytes) = serde_json::to_vec(&ReplicationCommand::WalBatch(new_records)) {
                if let Ok(mut n) = raft.write() {
                    if n.role == Role::Leader && n.propose(bytes).is_ok() {
                        last_proposed_seq.store(max_seq, Ordering::Release);
                    }
                }
            }
        }

        // 1b. Propose any newly appended side-WAL lines (idempotency, anomalies, outbox, WORM)
        for kind in ALL_SIDE_WALS {
            let Some(path) = side_wal_path(gateway, worm_journal, kind) else {
                continue;
            };
            let idx = side_wal_idx(kind);
            let prev_off = side_wal_offsets.lock().map(|g| g[idx]).unwrap_or(0);
            let (lines, next_off) = read_new_wal_lines(&path, prev_off);
            if !lines.is_empty() {
                if let Ok(bytes) =
                    serde_json::to_vec(&ReplicationCommand::SideWalLines { kind, lines })
                {
                    if let Ok(mut n) = raft.write() {
                        if n.role == Role::Leader && n.propose(bytes).is_ok() {
                            if let Ok(mut g) = side_wal_offsets.lock() {
                                g[idx] = next_off;
                            }
                        }
                    }
                }
            }
        }

        // 2. Prepare AppendEntries or InstallSnapshot per peer
        enum OutboundRpc {
            Append(edl_raft::AppendEntriesArgs),
            Snapshot(edl_raft::InstallSnapshotArgs),
        }

        let outbound: Vec<(NodeId, String, OutboundRpc)> = {
            let Ok(n) = raft.read() else { return; };
            if n.role != Role::Leader {
                is_leader.store(false, Ordering::Release);
                return;
            }
            peers
                .iter()
                .map(|(peer, addr)| {
                    if n.needs_snapshot(peer) {
                        if let Some(snap) = n.create_install_snapshot_for_peer() {
                            return (peer.clone(), addr.clone(), OutboundRpc::Snapshot(snap));
                        }
                    }
                    (
                        peer.clone(),
                        addr.clone(),
                        OutboundRpc::Append(n.create_append_entries_for_peer(peer)),
                    )
                })
                .collect()
        };

        // 3. Replicate concurrently without slow followers blocking healthy quorum
        let mut join_set = tokio::task::JoinSet::new();
        for (peer, addr, msg) in outbound {
            let mk_owned = mesh_key.map(|k| k.to_vec());
            join_set.spawn(async move {
                let (snap_idx, rpc) = match msg {
                    OutboundRpc::Append(a) => (None, RaftRpc::AppendEntries(a)),
                    OutboundRpc::Snapshot(s) => {
                        (Some(s.last_included_index), RaftRpc::InstallSnapshot(s))
                    }
                };
                let res = send_rpc_async(&addr, &rpc, rpc_timeout, mk_owned.as_deref()).await;
                (peer, snap_idx, res)
            });
        }

        while let Some(Ok((peer, snap_idx, res))) = join_set.join_next().await {
            let Ok(reply) = res else { continue; };
            if let Ok(mut n) = raft.write() {
                match reply {
                    RaftRpc::AppendEntriesReply(rep) => {
                        let _ = n.process_peer_append_reply(&peer, &rep);
                    }
                    RaftRpc::InstallSnapshotReply(rep) => {
                        if rep.term > n.current_term {
                            n.current_term = rep.term;
                            n.role = Role::Follower;
                            n.voted_for = None;
                            n.fencing_token = rep.term;
                        } else if let Some(idx) = snap_idx {
                            n.mark_snapshot_delivered(&peer, idx);
                        }
                    }
                    _ => {}
                }
                if n.role == Role::Leader {
                    n.last_applied = n.commit_index;
                }
            }
        }

        let still_leader = raft.read().is_ok_and(|n| n.role == Role::Leader);
        is_leader.store(still_leader, Ordering::Release);
        if let Some(ss) = state_store {
            ss.persist_if_changed(raft);
        }
        return;
    }

    // Follower / Candidate: trigger election if heartbeat timeout elapsed
    let expired = last_heartbeat_at
        .lock()
        .is_ok_and(|hb| hb.elapsed() >= election_timeout);
    if !expired {
        return;
    }

    if let Ok(mut hb) = last_heartbeat_at.lock() {
        *hb = Instant::now();
    }

    // Phase 1: Non-disruptive PreVote probe (never bumps term if unreachable or behind).
    let pre_args = {
        let Ok(mut n) = raft.write() else { return; };
        n.start_pre_election()
    };
    let mut pre_set = tokio::task::JoinSet::new();
    for (peer, addr) in peers {
        let args = pre_args.clone();
        let addr_owned = addr.clone();
        let peer_owned = peer.clone();
        let mk_owned = mesh_key.map(|k| k.to_vec());
        pre_set.spawn(async move {
            let res = send_rpc_async(
                &addr_owned,
                &RaftRpc::RequestVote(args),
                rpc_timeout,
                mk_owned.as_deref(),
            )
            .await;
            (peer_owned, res)
        });
    }
    let mut pre_votes = 1usize; // self pre-vote
    while let Some(Ok((_peer, res))) = pre_set.join_next().await {
        if let Ok(RaftRpc::RequestVoteReply(rep)) = res {
            if rep.vote_granted {
                pre_votes += 1;
            }
        }
    }
    let vote_args = {
        let Ok(mut n) = raft.write() else { return; };
        match n.evaluate_pre_election(pre_votes) {
            Some(args) => args,
            None => {
                n.role = Role::Follower;
                return;
            }
        }
    };
    let election_term = vote_args.term;

    let mut join_set = tokio::task::JoinSet::new();
    for (peer, addr) in peers {
        let args = vote_args.clone();
        let addr_owned = addr.clone();
        let peer_owned = peer.clone();
        let mk_owned = mesh_key.map(|k| k.to_vec());
        join_set.spawn(async move {
            let res = send_rpc_async(
                &addr_owned,
                &RaftRpc::RequestVote(args),
                rpc_timeout,
                mk_owned.as_deref(),
            )
            .await;
            (peer_owned, res)
        });
    }

    let mut votes_granted = 1usize; // self-vote
    let mut higher_term = None;
    while let Some(Ok((_peer, res))) = join_set.join_next().await {
        if let Ok(RaftRpc::RequestVoteReply(rep)) = res {
            if rep.term > election_term {
                higher_term = Some(rep.term);
                break;
            }
            if rep.vote_granted && rep.term == election_term {
                votes_granted += 1;
            }
        }
    }

    let promoted = {
        let Ok(mut n) = raft.write() else { return; };
        if let Some(t) = higher_term {
            if t > n.current_term {
                n.current_term = t;
                n.role = Role::Follower;
                n.voted_for = None;
                n.fencing_token = t;
            }
            false
        } else {
            n.evaluate_election(votes_granted)
        }
    };

    if promoted {
        if let Ok(mut k) = kernel.write() {
            k.reconcile_dangling_replicated_locks();
            last_proposed_seq.store(k.wal.next_seq.saturating_sub(1), Ordering::Release);
        }
        resync_side_wal_offsets(gateway, worm_journal, side_wal_offsets);
        is_leader.store(true, Ordering::Release);
    } else {
        is_leader.store(false, Ordering::Release);
    }
    if let Some(ss) = state_store {
        ss.persist_if_changed(raft);
    }
}
