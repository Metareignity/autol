use edl_raft::{NodeId, RaftNode, RaftRpc, Role};
use edsc_cli::RaftTcpTransport;
use std::io::Cursor;
use std::sync::{Arc, RwLock};

#[test]
fn test_raft_framed_network_transport_vote_and_replication() {
    let node1_id: NodeId = "node-1".to_string();
    let node2_id: NodeId = "node-2".to_string();

    let node1 = Arc::new(RwLock::new(RaftNode::new(
        node1_id.clone(),
        vec![node2_id.clone()],
    )));
    let node2 = Arc::new(RwLock::new(RaftNode::new(
        node2_id.clone(),
        vec![node1_id.clone()],
    )));

    // 1. Node 1 starts election
    let vote_args = {
        let mut n1 = node1.write().unwrap();
        n1.start_election()
    };

    // 2. Transmit framed RequestVote RPC from Node 1 to Node 2
    let vote_rpc = RaftRpc::RequestVote(vote_args);
    let mut client_to_server = Vec::new();
    let mut server_response = Vec::new();

    // Client serializes framed RPC to wire buffer
    let payload = serde_json::to_vec(&vote_rpc).unwrap();
    let len_bytes = (payload.len() as u32).to_be_bytes();
    client_to_server.extend_from_slice(&len_bytes);
    client_to_server.extend_from_slice(&payload);

    // Server reads from wire buffer and processes framed RPC
    let mut wire_reader = Cursor::new(client_to_server);
    RaftTcpTransport::handle_framed_rpc(&mut wire_reader, &mut server_response, &node2)
        .expect("Server handles framed RequestVote");

    // Client parses framed response from wire buffer
    let mut resp_reader = Cursor::new(server_response);
    // Simulate client reading response
    let mut resp_len_bytes = [0u8; 4];
    std::io::Read::read_exact(&mut resp_reader, &mut resp_len_bytes).unwrap();
    let resp_len = u32::from_be_bytes(resp_len_bytes) as usize;
    let mut resp_buf = vec![0u8; resp_len];
    std::io::Read::read_exact(&mut resp_reader, &mut resp_buf).unwrap();
    let reply: RaftRpc = serde_json::from_slice(&resp_buf).unwrap();

    match reply {
        RaftRpc::RequestVoteReply(rep) => {
            assert!(rep.vote_granted, "Node 2 must grant vote to Node 1");
            let mut n1 = node1.write().unwrap();
            let won = n1.evaluate_election(2);
            assert!(won, "Node 1 must win election with quorum");
            assert_eq!(n1.role, Role::Leader);
        }
        other => panic!("Expected RequestVoteReply, got {:?}", other),
    }

    // 3. Leader appends client command and prepares AppendEntries for Node 2
    let append_args = {
        let mut n1 = node1.write().unwrap();
        let _ = n1.propose(b"SET ledger.treasury = 500000".to_vec());
        n1.create_append_entries_for_peer(&node2_id)
    };

    let append_rpc = RaftRpc::AppendEntries(append_args);
    let mut c_to_s = Vec::new();
    let mut s_resp = Vec::new();

    let p_bytes = serde_json::to_vec(&append_rpc).unwrap();
    c_to_s.extend_from_slice(&(p_bytes.len() as u32).to_be_bytes());
    c_to_s.extend_from_slice(&p_bytes);

    let mut w_reader = Cursor::new(c_to_s);
    RaftTcpTransport::handle_framed_rpc(&mut w_reader, &mut s_resp, &node2)
        .expect("Server handles framed AppendEntries");

    let mut r_reader = Cursor::new(s_resp);
    let mut r_len_bytes = [0u8; 4];
    std::io::Read::read_exact(&mut r_reader, &mut r_len_bytes).unwrap();
    let r_len = u32::from_be_bytes(r_len_bytes) as usize;
    let mut r_buf = vec![0u8; r_len];
    std::io::Read::read_exact(&mut r_reader, &mut r_buf).unwrap();
    let rep_rpc: RaftRpc = serde_json::from_slice(&r_buf).unwrap();

    match rep_rpc {
        RaftRpc::AppendEntriesReply(rep) => {
            assert!(rep.success, "Node 2 must accept AppendEntries from leader");
            assert_eq!(rep.match_index, 1);
        }
        other => panic!("Expected AppendEntriesReply, got {:?}", other),
    }

    // 4. Dynamic Cluster Reconfiguration (Joint Consensus)
    {
        let mut n1 = node1.write().unwrap();
        n1.add_peer("node-3".to_string());
        assert_eq!(n1.cluster_size(), 3);
        assert_eq!(n1.quorum_size(), 2);

        n1.remove_peer("node-3");
        assert_eq!(n1.cluster_size(), 2);
    }
}
