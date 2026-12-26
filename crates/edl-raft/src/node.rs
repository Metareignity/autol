use crate::error::RaftError;
use crate::msg::{
    AppendEntriesArgs, AppendEntriesReply, InstallSnapshotArgs, InstallSnapshotReply, LogEntry,
    NodeId, RequestVoteArgs, RequestVoteReply,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Serializable Raft hard state and log/snapshot metadata persisted by the outer transport layer
/// so a simultaneous cluster restart preserves `current_term`, `voted_for`, log entries, and
/// snapshot boundaries (keeping `edl-raft` itself pure with zero disk I/O).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftPersistedState {
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub log: Vec<LogEntry>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub last_snapshot_index: u64,
    pub last_snapshot_term: u64,
    pub snapshot_data: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

/// Raft Consensus State Machine with Quorum Commit, PreVote, CheckQuorum,
/// ReadIndex, Split-Brain Fencing, and Dynamic Log Compaction / Snapshots.
#[derive(Debug, Clone)]
pub struct RaftNode {
    pub id: NodeId,
    pub peers: Vec<NodeId>,
    pub role: Role,
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub log: Vec<LogEntry>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub leader_id: Option<NodeId>,
    pub fencing_token: u64,
    // Dynamic Log Compaction & Snapshot State
    pub last_snapshot_index: u64,
    pub last_snapshot_term: u64,
    pub snapshot_data: Option<Vec<u8>>,
    // Leader state
    pub next_index: HashMap<NodeId, u64>,
    pub match_index: HashMap<NodeId, u64>,
    /// Peers that acknowledged the leader within the current CheckQuorum window.
    pub recent_acks: HashSet<NodeId>,
}

impl RaftNode {
    pub fn new(id: NodeId, peers: Vec<NodeId>) -> Self {
        Self {
            id,
            peers,
            role: Role::Follower,
            current_term: 0,
            voted_for: None,
            log: Vec::new(),
            commit_index: 0,
            last_applied: 0,
            leader_id: None,
            fencing_token: 0,
            last_snapshot_index: 0,
            last_snapshot_term: 0,
            snapshot_data: None,
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            recent_acks: HashSet::new(),
        }
    }

    pub fn cluster_size(&self) -> usize {
        self.peers.len() + 1
    }

    pub fn quorum_size(&self) -> usize {
        (self.cluster_size() / 2) + 1
    }

    fn step_down_to_follower(&mut self, new_term: u64) {
        self.current_term = new_term;
        self.role = Role::Follower;
        self.voted_for = None;
        self.leader_id = None;
        self.fencing_token = new_term;
        self.recent_acks.clear();
    }

    /// Dynamically add a new peer to the Raft cluster.
    pub fn add_peer(&mut self, peer_id: NodeId) {
        if !self.peers.contains(&peer_id) && peer_id != self.id {
            if self.role == Role::Leader {
                let next_idx = self.last_log_index() + 1;
                self.next_index.insert(peer_id.clone(), next_idx);
                self.match_index.insert(peer_id.clone(), 0);
            }
            self.peers.push(peer_id);
        }
    }

    /// Dynamically remove a peer from the Raft cluster.
    pub fn remove_peer(&mut self, peer_id: &str) {
        self.peers.retain(|p| p != peer_id);
        self.next_index.remove(peer_id);
        self.match_index.remove(peer_id);
        self.recent_acks.remove(peer_id);
    }

    /// Starts a non-disruptive `PreVote` probe (matches `tikv/raft-rs` `CAMPAIGN_PRE_ELECTION`).
    /// Does NOT increment `current_term` or mutate `voted_for`, so a partitioned follower
    /// cannot bump cluster terms and force a healthy leader to step down on heal.
    pub fn start_pre_election(&mut self) -> RequestVoteArgs {
        self.role = Role::PreCandidate;
        RequestVoteArgs {
            term: self.current_term + 1,
            candidate_id: self.id.clone(),
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
            pre_vote: true,
        }
    }

    /// Transitions from `PreCandidate` to a real election (`Candidate`) only after a quorum
    /// granted pre-votes; returns `Some(RequestVoteArgs)` when advancing.
    pub fn evaluate_pre_election(&mut self, pre_votes_granted: usize) -> Option<RequestVoteArgs> {
        if self.role == Role::PreCandidate && pre_votes_granted >= self.quorum_size() {
            Some(self.start_election())
        } else {
            None
        }
    }

    /// Transitions to Candidate and prepares RequestVoteArgs broadcast.
    pub fn start_election(&mut self) -> RequestVoteArgs {
        self.role = Role::Candidate;
        self.current_term += 1;
        self.voted_for = Some(self.id.clone());
        self.leader_id = None;
        self.fencing_token = self.current_term;
        self.recent_acks.clear();

        RequestVoteArgs {
            term: self.current_term,
            candidate_id: self.id.clone(),
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
            pre_vote: false,
        }
    }

    /// Processes vote counts. If quorum achieved, becomes Leader.
    pub fn evaluate_election(&mut self, votes_granted: usize) -> bool {
        if self.role == Role::Candidate && votes_granted >= self.quorum_size() {
            self.role = Role::Leader;
            self.leader_id = Some(self.id.clone());
            self.fencing_token = self.current_term;
            self.recent_acks.clear();

            let next_idx = self.last_log_index() + 1;
            for peer in &self.peers {
                self.next_index.insert(peer.clone(), next_idx);
                self.match_index.insert(peer.clone(), 0);
            }
            true
        } else {
            false
        }
    }

    /// `CheckQuorum` check: returns `true` if this leader has heard from a quorum (including
    /// itself) in the current window. If `false`, steps down to `Follower` to prevent an isolated
    /// zombie leader from continuing to serve stale reads or accept proposals.
    pub fn check_quorum(&mut self) -> bool {
        if self.role != Role::Leader {
            return false;
        }
        let active_nodes = 1 + self
            .recent_acks
            .iter()
            .filter(|p| self.peers.contains(*p))
            .count();
        if active_nodes >= self.quorum_size() {
            true
        } else {
            let term = self.current_term;
            self.step_down_to_follower(term);
            false
        }
    }

    /// Clears the `CheckQuorum` ack window at the start of a new heartbeat election cycle.
    pub fn reset_quorum_window(&mut self) {
        self.recent_acks.clear();
    }

    /// Returns a linearizable `ReadIndex` (`commit_index`) only if this node is Leader and
    /// currently holds quorum leadership (`recent_acks` + self >= `quorum_size()`).
    pub fn request_read_index(&self) -> Result<u64, RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader {
                role: format!("{:?}", self.role),
                leader_id: self.leader_id.clone(),
            });
        }
        let active_nodes = 1 + self
            .recent_acks
            .iter()
            .filter(|p| self.peers.contains(*p))
            .count();
        if active_nodes < self.quorum_size() {
            return Err(RaftError::QuorumNotReached {
                needed: self.quorum_size(),
                received: active_nodes,
            });
        }
        Ok(self.commit_index)
    }

    /// Returns `true` when the local state machine has applied through `read_index`.
    pub fn can_serve_linearizable_read(&self, read_index: u64) -> bool {
        self.last_applied >= read_index
    }

    /// Proposes a new transition entry (Leader only).
    pub fn propose(&mut self, payload: Vec<u8>) -> Result<LogEntry, RaftError> {
        if self.role != Role::Leader {
            return Err(RaftError::NotLeader {
                role: format!("{:?}", self.role),
                leader_id: self.leader_id.clone(),
            });
        }

        let index = self.last_log_index() + 1;
        let entry = LogEntry {
            index,
            term: self.current_term,
            payload,
            fencing_token: self.current_term,
        };

        self.log.push(entry.clone());
        Ok(entry)
    }

    /// Prepares an AppendEntriesArgs for a specific peer (underflow-safe).
    pub fn create_append_entries_for_peer(&self, peer: &NodeId) -> AppendEntriesArgs {
        let prev_index = self.next_index.get(peer).copied().unwrap_or(1).saturating_sub(1);
        let prev_term = self.term_for_index(prev_index);

        let entries = if prev_index >= self.last_snapshot_index {
            let offset = (prev_index - self.last_snapshot_index) as usize;
            if offset < self.log.len() {
                self.log[offset..].to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        AppendEntriesArgs {
            term: self.current_term,
            leader_id: self.id.clone(),
            prev_log_index: prev_index,
            prev_log_term: prev_term,
            entries,
            leader_commit: self.commit_index,
        }
    }

    /// Prepares an InstallSnapshotArgs for a lagging follower whose next_index has been compacted.
    pub fn create_install_snapshot_for_peer(&self) -> Option<InstallSnapshotArgs> {
        self.snapshot_data.as_ref().map(|data| InstallSnapshotArgs {
            term: self.current_term,
            leader_id: self.id.clone(),
            last_included_index: self.last_snapshot_index,
            last_included_term: self.last_snapshot_term,
            data: data.clone(),
        })
    }

    fn is_candidate_log_up_to_date(&self, last_log_index: u64, last_log_term: u64) -> bool {
        let my_idx = self.last_log_index();
        let my_term = self.last_log_term();
        last_log_term > my_term || (last_log_term == my_term && last_log_index >= my_idx)
    }

    /// Handles an incoming `RequestVote` or `PreVote` message.
    ///
    /// For `pre_vote == true`, receiver NEVER mutates `current_term`, `role`, `leader_id`, or
    /// `voted_for`, and rejects probes if its own log is newer or `args.term < current_term`.
    pub fn handle_request_vote(&mut self, args: &RequestVoteArgs) -> RequestVoteReply {
        if args.pre_vote {
            let up_to_date = self.is_candidate_log_up_to_date(args.last_log_index, args.last_log_term);
            let vote_granted = args.term >= self.current_term && up_to_date;
            return RequestVoteReply {
                term: self.current_term,
                vote_granted,
            };
        }

        if args.term > self.current_term {
            self.step_down_to_follower(args.term);
        }

        let mut vote_granted = false;
        if args.term == self.current_term
            && (self.voted_for.is_none() || self.voted_for.as_deref() == Some(&args.candidate_id))
            && self.is_candidate_log_up_to_date(args.last_log_index, args.last_log_term)
        {
            vote_granted = true;
            self.voted_for = Some(args.candidate_id.clone());
        }

        RequestVoteReply {
            term: self.current_term,
            vote_granted,
        }
    }

    /// Handles a `PreVote` probe while respecting an active leader lease: if `leader_active` is
    /// `true`, rejects the probe even when the candidate claims a higher term (prevents
    /// disruptive re-joining partitions, matching `tikv/raft-rs`).
    pub fn handle_pre_vote_with_lease(
        &self,
        args: &RequestVoteArgs,
        leader_active: bool,
    ) -> RequestVoteReply {
        if leader_active {
            return RequestVoteReply {
                term: self.current_term,
                vote_granted: false,
            };
        }
        let up_to_date = self.is_candidate_log_up_to_date(args.last_log_index, args.last_log_term);
        RequestVoteReply {
            term: self.current_term,
            vote_granted: args.term >= self.current_term && up_to_date,
        }
    }

    /// Handles an incoming AppendEntries message with contiguous log validation and safe
    /// rejection hints.
    pub fn handle_append_entries(&mut self, args: &AppendEntriesArgs) -> AppendEntriesReply {
        if args.term > self.current_term {
            self.step_down_to_follower(args.term);
        }

        if args.term < self.current_term {
            return AppendEntriesReply {
                term: self.current_term,
                success: false,
                match_index: self.last_log_index(),
            };
        }

        // Valid leader recognized
        self.role = Role::Follower;
        self.leader_id = Some(args.leader_id.clone());
        self.fencing_token = args.term;

        // If prev_log_index falls before our snapshot, reject with last_snapshot_index so the
        // leader advances cleanly instead of comparing against dummy term 0.
        if args.prev_log_index > 0 && args.prev_log_index < self.last_snapshot_index {
            return AppendEntriesReply {
                term: self.current_term,
                success: false,
                match_index: self.last_snapshot_index,
            };
        }

        // Verify prev_log_index / prev_log_term consistency
        if args.prev_log_index > 0 {
            if args.prev_log_index > self.last_log_index() {
                return AppendEntriesReply {
                    term: self.current_term,
                    success: false,
                    match_index: self.last_log_index(),
                };
            }
            let actual_term = self.term_for_index(args.prev_log_index);
            if actual_term != args.prev_log_term {
                return AppendEntriesReply {
                    term: self.current_term,
                    success: false,
                    match_index: args.prev_log_index.saturating_sub(1),
                };
            }
        }

        // Append new entries contiguously, resolving conflicts
        for entry in &args.entries {
            if entry.index <= self.last_snapshot_index {
                continue;
            }
            if entry.index > self.last_log_index() + 1 {
                return AppendEntriesReply {
                    term: self.current_term,
                    success: false,
                    match_index: self.last_log_index(),
                };
            }
            let log_offset = (entry.index - self.last_snapshot_index - 1) as usize;
            if log_offset < self.log.len() {
                if self.log[log_offset].term != entry.term {
                    self.log.truncate(log_offset);
                    self.log.push(entry.clone());
                }
            } else {
                self.log.push(entry.clone());
            }
        }

        // Update commit index
        if args.leader_commit > self.commit_index {
            self.commit_index = args.leader_commit.min(self.last_log_index());
        }

        AppendEntriesReply {
            term: self.current_term,
            success: true,
            match_index: self.last_log_index(),
        }
    }

    /// Handles an incoming InstallSnapshot message from leader.
    pub fn handle_install_snapshot(&mut self, args: &InstallSnapshotArgs) -> InstallSnapshotReply {
        if args.term > self.current_term {
            self.step_down_to_follower(args.term);
        }

        if args.term < self.current_term {
            return InstallSnapshotReply {
                term: self.current_term,
            };
        }

        self.role = Role::Follower;
        self.leader_id = Some(args.leader_id.clone());
        self.fencing_token = args.term;

        self.compact_log(
            args.last_included_index,
            args.last_included_term,
            args.data.clone(),
        );

        InstallSnapshotReply {
            term: self.current_term,
        }
    }

    /// Compacts log entries up to `last_included_index`, recording snapshot data.
    pub fn compact_log(
        &mut self,
        last_included_index: u64,
        last_included_term: u64,
        snapshot_data: Vec<u8>,
    ) {
        if last_included_index <= self.last_snapshot_index {
            return;
        }

        self.log.retain(|e| e.index > last_included_index);
        self.last_snapshot_index = last_included_index;
        self.last_snapshot_term = last_included_term;
        self.snapshot_data = Some(snapshot_data);

        self.commit_index = self.commit_index.max(last_included_index);
        self.last_applied = self.last_applied.max(last_included_index);
    }

    /// Leader processes a peer's AppendEntries reply, records `recent_acks`, and advances
    /// `commit_index` when a current-term entry reaches quorum.
    pub fn process_peer_append_reply(
        &mut self,
        peer: &NodeId,
        reply: &AppendEntriesReply,
    ) -> Option<u64> {
        if self.role != Role::Leader {
            return None;
        }

        if reply.term > self.current_term {
            self.step_down_to_follower(reply.term);
            return None;
        }

        // Any valid reply from the current term proves the peer is reachable.
        self.recent_acks.insert(peer.clone());

        if reply.success {
            self.next_index.insert(peer.clone(), reply.match_index + 1);
            self.match_index.insert(peer.clone(), reply.match_index);

            let mut matches: Vec<u64> = self.match_index.values().copied().collect();
            matches.push(self.last_log_index());
            matches.sort_unstable();

            let quorum_match = matches[matches.len() - self.quorum_size()];
            if quorum_match > self.commit_index && self.term_for_index(quorum_match) == self.current_term {
                self.commit_index = quorum_match;
                return Some(quorum_match);
            }
        } else {
            let current_next = self.next_index.get(peer).copied().unwrap_or(2);
            let backed_up = reply
                .match_index
                .saturating_add(1)
                .min(current_next.saturating_sub(1))
                .max(1);
            self.next_index.insert(peer.clone(), backed_up);
        }

        None
    }

    pub fn last_log_index(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.index)
            .unwrap_or(self.last_snapshot_index)
    }

    pub fn last_log_term(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.term)
            .unwrap_or(self.last_snapshot_term)
    }

    pub fn term_for_index(&self, index: u64) -> u64 {
        if index == 0 {
            0
        } else if index == self.last_snapshot_index {
            self.last_snapshot_term
        } else if index > self.last_snapshot_index {
            let offset = (index - self.last_snapshot_index - 1) as usize;
            if offset < self.log.len() {
                self.log[offset].term
            } else {
                0
            }
        } else {
            0
        }
    }

    pub fn entry_at(&self, index: u64) -> Option<&LogEntry> {
        if index <= self.last_snapshot_index {
            return None;
        }
        let offset = (index - self.last_snapshot_index - 1) as usize;
        self.log.get(offset)
    }

    pub fn needs_snapshot(&self, peer: &NodeId) -> bool {
        if self.snapshot_data.is_none() || self.last_snapshot_index == 0 {
            return false;
        }
        let next_idx = self.next_index.get(peer).copied().unwrap_or(1);
        next_idx <= self.last_snapshot_index
    }

    pub fn mark_snapshot_delivered(&mut self, peer: &NodeId, snapshot_index: u64) {
        self.next_index.insert(peer.clone(), snapshot_index + 1);
        self.match_index
            .entry(peer.clone())
            .and_modify(|m| *m = (*m).max(snapshot_index))
            .or_insert(snapshot_index);
    }

    /// Exports the durable hard state, log entries, and snapshot metadata for atomic persistence.
    pub fn export_persisted_state(&self) -> RaftPersistedState {
        RaftPersistedState {
            current_term: self.current_term,
            voted_for: self.voted_for.clone(),
            log: self.log.clone(),
            commit_index: self.commit_index,
            last_applied: self.last_applied,
            last_snapshot_index: self.last_snapshot_index,
            last_snapshot_term: self.last_snapshot_term,
            snapshot_data: self.snapshot_data.clone(),
        }
    }

    /// Restores durable Raft hard state as a `Follower` (must re-win quorum before leading).
    pub fn restore_persisted_state(&mut self, state: RaftPersistedState) {
        self.role = Role::Follower;
        self.leader_id = None;
        self.current_term = state.current_term;
        self.fencing_token = state.current_term;
        self.voted_for = state.voted_for;
        self.log = state.log;
        self.last_snapshot_index = state.last_snapshot_index;
        self.last_snapshot_term = state.last_snapshot_term;
        self.snapshot_data = state.snapshot_data;
        let last_idx = self.last_log_index();
        self.commit_index = state.commit_index.min(last_idx);
        self.last_applied = state.last_applied.min(self.commit_index);
        self.next_index.clear();
        self.match_index.clear();
        self.recent_acks.clear();
    }

    /// Verifies that an actuation fencing token is current (rejects split-brain zombie leaders).
    pub fn verify_fencing_token(&self, token: u64) -> Result<(), RaftError> {
        if token < self.fencing_token {
            Err(RaftError::StaleFencingToken {
                rejected_term: token,
                current_term: self.fencing_token,
            })
        } else {
            Ok(())
        }
    }
}
