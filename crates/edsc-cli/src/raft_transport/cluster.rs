#![forbid(unsafe_code)]

use super::config::{fnv1a_hash, parse_peer_specs, AsyncRaftConfig, ReplicationCommand, SideWalKind};
use super::state_store::{load_raft_state, RaftPersistedFingerprint, RaftStateStore};
use super::tcp_transport::{read_raft_frame_async, route_rpc, send_rpc_async, write_raft_frame_async};
use edl_raft::{NodeId, RaftNode, RaftRpc, Role};
use edl_runtime::{LiveCloudKernel, MerkleCheckpoint};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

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
