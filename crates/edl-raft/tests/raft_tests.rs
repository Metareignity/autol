use edl_raft::{RaftNode, Role};

#[test]
fn test_leader_election_quorum_majority() {
    let mut node1 = RaftNode::new("node-1".into(), vec!["node-2".into(), "node-3".into()]);
    let mut node2 = RaftNode::new("node-2".into(), vec!["node-1".into(), "node-3".into()]);
    let mut node3 = RaftNode::new("node-3".into(), vec!["node-1".into(), "node-2".into()]);

    assert_eq!(node1.quorum_size(), 2);

    // Node 1 starts election
    let vote_args = node1.start_election();
    assert_eq!(node1.role, Role::Candidate);
    assert_eq!(node1.current_term, 1);

    // Node 2 votes for Node 1
    let vote_reply2 = node2.handle_request_vote(&vote_args);
    assert!(vote_reply2.vote_granted);

    // Node 3 votes for Node 1
    let vote_reply3 = node3.handle_request_vote(&vote_args);
    assert!(vote_reply3.vote_granted);

    // Node 1 tallies votes (votes = 1 from self + 1 from node2 = 2 >= quorum)
    let won = node1.evaluate_election(3);
    assert!(won);
    assert_eq!(node1.role, Role::Leader);
    assert_eq!(node1.leader_id, Some("node-1".into()));

    // Leader sends heartbeats
    let heartbeat = node1.create_append_entries_for_peer(&"node-2".into());
    let append_reply = node2.handle_append_entries(&heartbeat);
    assert!(append_reply.success);
    assert_eq!(node2.role, Role::Follower);
    assert_eq!(node2.leader_id, Some("node-1".into()));
}

#[test]
fn test_log_replication_and_quorum_commit() {
    let mut node1 = RaftNode::new("node-1".into(), vec!["node-2".into(), "node-3".into()]);
    let mut node2 = RaftNode::new("node-2".into(), vec!["node-1".into(), "node-3".into()]);
    let mut node3 = RaftNode::new("node-3".into(), vec!["node-1".into(), "node-2".into()]);

    // Fast-track Node 1 to Leader
    node1.start_election();
    node1.evaluate_election(3);
    assert_eq!(node1.role, Role::Leader);

    // Leader proposes transition
    let entry = node1.propose(b"FireTransition:DeploySoftware".to_vec()).expect("propose");
    assert_eq!(entry.index, 1);
    assert_eq!(node1.commit_index, 0); // Not committed yet until quorum acknowledges

    // Replicate to Node 2
    let append_args_2 = node1.create_append_entries_for_peer(&"node-2".into());
    let reply_2 = node2.handle_append_entries(&append_args_2);
    assert!(reply_2.success);

    // Leader processes Node 2's acknowledgment (quorum of 2 nodes reached: node-1 + node-2)
    let newly_committed = node1.process_peer_append_reply(&"node-2".into(), &reply_2);
    assert_eq!(newly_committed, Some(1));
    assert_eq!(node1.commit_index, 1, "Log index 1 must be committed upon quorum acknowledgment");

    // Replicate to Node 3 (now receives leader_commit = 1)
    let append_args_3 = node1.create_append_entries_for_peer(&"node-3".into());
    let reply_3 = node3.handle_append_entries(&append_args_3);
    assert!(reply_3.success);
    assert_eq!(node3.commit_index, 1, "Follower advances commit_index to match leader");
}

#[test]
fn test_split_brain_partition_fencing() {
    let mut node1 = RaftNode::new("node-1".into(), vec!["node-2".into(), "node-3".into()]);
    let mut node2 = RaftNode::new("node-2".into(), vec!["node-1".into(), "node-3".into()]);
    let mut node3 = RaftNode::new("node-3".into(), vec!["node-1".into(), "node-2".into()]);

    // Initial state: Node 1 is leader in Term 1
    node1.start_election();
    node1.evaluate_election(3);
    assert_eq!(node1.current_term, 1);
    assert_eq!(node1.fencing_token, 1);

    // Initial heartbeats replicate Term 1 to followers
    let hb2 = node1.create_append_entries_for_peer(&"node-2".into());
    node2.handle_append_entries(&hb2);
    let hb3 = node1.create_append_entries_for_peer(&"node-3".into());
    node3.handle_append_entries(&hb3);
    assert_eq!(node2.current_term, 1);
    assert_eq!(node3.current_term, 1);

    // SIMULATE NETWORK PARTITION:
    // Partition A: [node-1] (minority: 1 node)
    // Partition B: [node-2, node-3] (majority: 2 nodes)

    // Node 2 detects timeout and starts election in Partition B
    let vote_args_2 = node2.start_election();
    assert_eq!(vote_args_2.term, 2);

    // Node 3 votes for Node 2
    let reply_3 = node3.handle_request_vote(&vote_args_2);
    assert!(reply_3.vote_granted);

    // Node 2 becomes new Leader in Term 2
    let won = node2.evaluate_election(2); // node-2 + node-3 = 2 >= quorum
    assert!(won);
    assert_eq!(node2.role, Role::Leader);
    assert_eq!(node2.current_term, 2);
    assert_eq!(node2.fencing_token, 2);

    // Node 2 successfully commits transition in Term 2
    let _entry_new = node2.propose(b"FireInTerm2".to_vec()).expect("propose");
    let append_to_3 = node2.create_append_entries_for_peer(&"node-3".into());
    let reply_from_3 = node3.handle_append_entries(&append_to_3);
    assert!(reply_from_3.success);
    node2.process_peer_append_reply(&"node-3".into(), &reply_from_3);
    assert_eq!(node2.commit_index, 1);

    // Isolated former leader (Node 1) carries stale fencing token 1
    let stale_token = node1.fencing_token;
    assert_eq!(stale_token, 1);

    // Actuation guard rejects stale fencing token against the new term
    assert!(node2.verify_fencing_token(stale_token).is_err(), "Must reject stale leader fencing token");

    // PARTITION HEALS: Node 2 sends AppendEntries to Node 1 with Term 2
    let append_to_1 = node2.create_append_entries_for_peer(&"node-1".into());
    let reply_from_1 = node1.handle_append_entries(&append_to_1);

    // Node 1 recognizes higher Term 2 and immediately steps down to Follower
    assert_eq!(node1.role, Role::Follower);
    assert_eq!(node1.current_term, 2);
    assert_eq!(node1.leader_id, Some("node-2".into()));
    assert!(reply_from_1.success);
}

#[test]
fn test_dynamic_log_compaction_and_install_snapshot() {
    let mut leader = RaftNode::new("leader".into(), vec!["follower".into()]);
    let mut follower = RaftNode::new("follower".into(), vec!["leader".into()]);

    leader.start_election();
    leader.evaluate_election(2);
    assert_eq!(leader.role, Role::Leader);

    // Propose 10 entries
    for i in 1..=10 {
        leader.propose(format!("Command-{}", i).into_bytes()).unwrap();
    }
    assert_eq!(leader.last_log_index(), 10);
    assert_eq!(leader.log.len(), 10);

    // Leader compacts log entries 1..=6 into snapshot
    let snapshot_data = b"StateRoot:10-Transactions-Applied".to_vec();
    leader.compact_log(6, 1, snapshot_data.clone());

    // Only entries 7, 8, 9, 10 remain in RAM
    assert_eq!(leader.log.len(), 4);
    assert_eq!(leader.last_snapshot_index, 6);
    assert_eq!(leader.last_log_index(), 10);

    // Leader generates InstallSnapshot RPC for lagging follower
    let install_rpc = leader.create_install_snapshot_for_peer().expect("Snapshot RPC");
    assert_eq!(install_rpc.last_included_index, 6);
    assert_eq!(install_rpc.last_included_term, 1);

    // Follower installs snapshot
    let reply = follower.handle_install_snapshot(&install_rpc);
    assert_eq!(reply.term, 1);
    assert_eq!(follower.last_snapshot_index, 6);
    assert_eq!(follower.commit_index, 6);
    assert_eq!(follower.snapshot_data, Some(snapshot_data));
}

#[test]
fn test_prevote_prevents_partitioned_node_from_disrupting_active_leader() {
    let mut leader = RaftNode::new("n1".into(), vec!["n2".into(), "n3".into()]);
    let mut follower = RaftNode::new("n2".into(), vec!["n1".into(), "n3".into()]);
    let mut partitioned = RaftNode::new("n3".into(), vec!["n1".into(), "n2".into()]);

    leader.start_election();
    leader.evaluate_election(3);
    let hb = leader.create_append_entries_for_peer(&"n2".into());
    follower.handle_append_entries(&hb);
    partitioned.handle_append_entries(&hb);
    leader.propose(b"tx1".to_vec()).unwrap();
    let app = leader.create_append_entries_for_peer(&"n2".into());
    let rep = follower.handle_append_entries(&app);
    leader.process_peer_append_reply(&"n2".into(), &rep);

    // Partitioned node runs PreVote without bumping current_term or voted_for.
    let pre = partitioned.start_pre_election();
    assert!(pre.pre_vote);
    assert_eq!(partitioned.role, Role::PreCandidate);
    assert_eq!(partitioned.current_term, 1, "PreVote must not bump sender term");

    // Active follower rejects PreVote while leader lease is active.
    let lease_reply = follower.handle_pre_vote_with_lease(&pre, true);
    assert!(!lease_reply.vote_granted);

    // Even without lease check, leader with newer log rejects PreVote without stepping down!
    let leader_reply = leader.handle_request_vote(&pre);
    assert!(!leader_reply.vote_granted);
    assert_eq!(leader.role, Role::Leader);
    assert_eq!(leader.current_term, 1);

    // Partitioned node stays PreCandidate and cannot start a disruptive election.
    assert!(partitioned.evaluate_pre_election(1).is_none());
    assert_eq!(partitioned.current_term, 1);
}

#[test]
fn test_check_quorum_and_read_index_fence_isolated_leader() {
    let mut n1 = RaftNode::new("n1".into(), vec!["n2".into(), "n3".into()]);
    let mut n2 = RaftNode::new("n2".into(), vec!["n1".into(), "n3".into()]);

    n1.start_election();
    n1.evaluate_election(2);
    assert!(n1.request_read_index().is_err(), "no quorum ack yet in current window");

    n1.propose(b"cmd".to_vec()).unwrap();
    let app = n1.create_append_entries_for_peer(&"n2".into());
    let rep = n2.handle_append_entries(&app);
    n1.process_peer_append_reply(&"n2".into(), &rep);

    assert!(n1.check_quorum(), "n1 + n2 reaches quorum");
    let ridx = n1.request_read_index().expect("linearizable read index");
    assert_eq!(ridx, 1);
    assert!(!n1.can_serve_linearizable_read(ridx), "last_applied=0 < read_index=1");
    n1.last_applied = 1;
    assert!(n1.can_serve_linearizable_read(ridx));

    // New heartbeat window with zero peer replies -> leader loses quorum and steps down!
    n1.reset_quorum_window();
    assert!(!n1.check_quorum());
    assert_eq!(n1.role, Role::Follower);
    assert_eq!(n1.leader_id, None, "step-down must clear stale leader_id");
}

#[test]
fn test_append_entries_rejects_log_gaps_and_handles_snapshot_boundary() {
    use edl_raft::{AppendEntriesArgs, LogEntry};

    let mut follower = RaftNode::new("f".into(), vec!["l".into()]);
    follower.compact_log(5, 1, b"snap".to_vec());

    // prev_log_index < last_snapshot_index returns snapshot boundary hint safely.
    let old = AppendEntriesArgs {
        term: 1,
        leader_id: "l".into(),
        prev_log_index: 3,
        prev_log_term: 1,
        entries: vec![],
        leader_commit: 5,
    };
    let rep = follower.handle_append_entries(&old);
    assert!(!rep.success);
    assert_eq!(rep.match_index, 5);

    // Log gap (index 7 when last_log_index == 5) must be rejected instead of corrupting vec.
    let gapped = AppendEntriesArgs {
        term: 1,
        leader_id: "l".into(),
        prev_log_index: 5,
        prev_log_term: 1,
        entries: vec![LogEntry {
            index: 7,
            term: 1,
            payload: b"gap".to_vec(),
            fencing_token: 1,
        }],
        leader_commit: 5,
    };
    let rep = follower.handle_append_entries(&gapped);
    assert!(!rep.success);
    assert_eq!(follower.last_log_index(), 5);
}

#[test]
fn persisted_state_round_trip_preserves_term_vote_log_and_snapshot() {
    let mut leader = RaftNode::new("n1".into(), vec!["n2".into(), "n3".into()]);
    leader.start_election();
    leader.evaluate_election(2);
    leader.propose(b"cmd-1".to_vec()).unwrap();
    leader.propose(b"cmd-2".to_vec()).unwrap();
    leader.commit_index = 2;
    leader.last_applied = 2;
    leader.compact_log(1, 1, b"snap-1".to_vec());

    let exported = leader.export_persisted_state();

    let mut restarted = RaftNode::new("n1".into(), vec!["n2".into(), "n3".into()]);
    restarted.restore_persisted_state(exported);

    assert_eq!(restarted.role, Role::Follower, "restarted node must re-win quorum");
    assert_eq!(restarted.leader_id, None);
    assert_eq!(restarted.current_term, 1);
    assert_eq!(restarted.fencing_token, 1);
    assert_eq!(restarted.voted_for.as_deref(), Some("n1"));
    assert_eq!(restarted.last_snapshot_index, 1);
    assert_eq!(restarted.last_snapshot_term, 1);
    assert_eq!(restarted.snapshot_data.as_deref(), Some(b"snap-1".as_slice()));
    assert_eq!(restarted.last_log_index(), 2);
    assert_eq!(restarted.commit_index, 2);
    assert_eq!(restarted.last_applied, 2);
}
