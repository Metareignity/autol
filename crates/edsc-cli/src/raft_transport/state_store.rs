#![forbid(unsafe_code)]

use edl_raft::{NodeId, RaftNode, RaftPersistedState};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::sync::{Arc, Mutex, RwLock};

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
    pub(super) fn from_node(n: &RaftNode) -> Self {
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
pub(super) struct RaftPersistedFingerprint {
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
    pub(super) fn from_node(n: &RaftNode) -> Self {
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
pub(super) struct RaftStateStore {
    meta_path: std::path::PathBuf,
    log_path: std::path::PathBuf,
    cursor: Mutex<PersistedStoreCursor>,
}

impl RaftStateStore {
    pub(super) fn new(meta_path: std::path::PathBuf, initial: Option<RaftPersistedFingerprint>) -> Self {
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

    pub(super) fn persist_if_changed(&self, raft: &Arc<RwLock<RaftNode>>) {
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

pub(super) fn load_raft_state(path: &std::path::Path) -> Result<Option<RaftPersistedState>, std::io::Error> {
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

