#![forbid(unsafe_code)]

use edl_chaos::{ChaosOrchestrator, ChaosSchedule, FaultType, LinearizabilityChecker, OpEvent, OpKind, TimedFault};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edl_telemetry::TelemetryEngine;
use edsc_cli::raft_transport::{AsyncRaftCluster, AsyncRaftConfig};
use edsc_cli::server::router::handle_request_with_state;
use edsc_cli::server::state::ServerRuntimeState;
use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::{Arc, RwLock};
use std::time::Duration;

const TEST_EDL: &str = r#"@enterprise MultiNodeTest {
    $ledger Cash<USD> { init: 10000, floor: 0, burn_rate_daily: 100, role: operating }
    #entity Job { id: string }
    ~fsm #Job: [QUEUED -> DONE] end: [DONE]
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        allow_tools: ["worker:run"]
        deny_tools: ["treasury:*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #entity Offboarding { id: string }
    ~fsm #Offboarding: [OPEN -> REVOKED] end: [REVOKED]
    *human hr_steward {
        headcount: 1
        shifts: 1
        wage_daily: 100
        allow_tools: ["hr:revoke"]
        deny_tools: ["treasury:*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #Offboarding<OPEN> -> *hr_steward ok: -> #Offboarding<REVOKED> err: ?escalate -> #Offboarding<OPEN>
    !revoke_on #Offboarding<REVOKED> performer
    #Job<QUEUED> -> *worker
        spend: $Cash => 25
        ok: -> #Job<DONE>
        err: ?escalate -> #Job<QUEUED>
}"#;

fn reserve_localhost_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port"))
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().expect("local_addr").port())
        .collect()
}

fn compile_live_kernel() -> Arc<RwLock<LiveCloudKernel>> {
    let ast = parse_edl(TEST_EDL).expect("valid EDL");
    edl_checker::check_ast(&ast).expect("valid checker");
    let net = CyberneticPetriNet::link(&ast).expect("link net");
    Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)))
}

struct ClusterNodeHandle {
    node_id: String,
    kernel: Arc<RwLock<LiveCloudKernel>>,
    cluster: Arc<AsyncRaftCluster>,
    server_state: Arc<ServerRuntimeState>,
}

fn start_three_node_cluster(cluster_id: &str) -> Vec<ClusterNodeHandle> {
    let ports = reserve_localhost_ports(3);
    let specs: Vec<(String, String)> = (0..3)
        .map(|i| (format!("node-{}", i + 1), format!("127.0.0.1:{}", ports[i])))
        .collect();

    let mut nodes = Vec::with_capacity(3);
    for i in 0..3 {
        let (ref self_id, ref self_addr) = specs[i];
        let peers: Vec<String> = specs
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != i)
            .map(|(_, (id, addr))| format!("{}@{}", id, addr))
            .collect();
        let mut cfg = AsyncRaftConfig::new(cluster_id, self_id.clone(), self_addr.clone(), peers);
        cfg.heartbeat_interval = Duration::from_millis(20);
        cfg.election_timeout_base = Duration::from_millis(60);
        cfg.rpc_timeout = Duration::from_millis(500);

        let kernel = compile_live_kernel();
        let cluster = Arc::new(AsyncRaftCluster::start(cfg, Arc::clone(&kernel)).expect("start raft cluster"));
        let telemetry = Arc::new(RwLock::new(TelemetryEngine::default()));
        let server_state = Arc::new(
            ServerRuntimeState::new(Arc::clone(&kernel), telemetry).with_cluster(Arc::clone(&cluster)),
        );
        nodes.push(ClusterNodeHandle {
            node_id: self_id.clone(),
            kernel,
            cluster,
            server_state,
        });
    }
    nodes
}

fn wait_until(mut cond: impl FnMut() -> bool + Send, max_ticks: usize) -> bool {
    edsc_cli::http_client::block_on(async {
        let mut ticker = tokio::time::interval(Duration::from_millis(25));
        for _ in 0..max_ticks {
            ticker.tick().await;
            if cond() {
                return true;
            }
        }
        false
    })
}

fn cash_balance(k: &LiveCloudKernel) -> Option<i128> {
    k.compute_merkle_checkpoint()
        .place_balances
        .into_iter()
        .find_map(|(name, bal)| (name == "$Cash").then_some(bal))
}

#[test]
fn three_node_cluster_replicates_wal_batches_and_fences_follower_http_writes() {
    let nodes = start_three_node_cluster("autol-test-replication");

    // 1. Elect a single leader and wait for initial AppendEntries heartbeat across all nodes
    let elected = wait_until(
        || {
            let leaders: Vec<&str> = nodes
                .iter()
                .filter(|n| n.cluster.is_leader())
                .map(|n| n.node_id.as_str())
                .collect();
            leaders.len() == 1
                && nodes
                    .iter()
                    .all(|n| n.cluster.status().leader_id.as_deref() == Some(leaders[0]))
        },
        240,
    );
    assert!(elected, "3-node Raft cluster must elect exactly one leader");

    let leader_idx = nodes
        .iter()
        .position(|n| n.cluster.is_leader())
        .expect("leader present");
    let follower_idx = (leader_idx + 1) % 3;

    // 2. Verify /api/v1/cluster, /metrics, and HTTP 503 NOT_LEADER fencing on follower
    let headers = HashMap::new();
    let (st_cluster, _, body_cluster) = handle_request_with_state(
        "GET",
        "/api/v1/cluster",
        &headers,
        b"",
        &nodes[follower_idx].server_state,
    );
    assert_eq!(st_cluster, 200);
    let cluster_json: serde_json::Value = serde_json::from_slice(&body_cluster).expect("json");
    assert_eq!(cluster_json["mode"], "multi-node");
    assert_eq!(
        cluster_json["cluster"]["leader_id"].as_str(),
        Some(nodes[leader_idx].node_id.as_str())
    );

    let (st_metrics_leader, _, body_metrics_leader) = handle_request_with_state(
        "GET",
        "/metrics",
        &headers,
        b"",
        &nodes[leader_idx].server_state,
    );
    assert_eq!(st_metrics_leader, 200);
    let leader_metrics = String::from_utf8_lossy(&body_metrics_leader);
    assert!(leader_metrics.contains("edsc_raft_is_leader 1"));

    let (st_metrics_fol, _, body_metrics_fol) = handle_request_with_state(
        "GET",
        "/metrics",
        &headers,
        b"",
        &nodes[follower_idx].server_state,
    );
    assert_eq!(st_metrics_fol, 200);
    let fol_metrics = String::from_utf8_lossy(&body_metrics_fol);
    assert!(fol_metrics.contains("edsc_raft_is_leader 0"));

    let (st_post_fol, _, body_post_fol) = handle_request_with_state(
        "POST",
        "/api/v1/cycle/tick",
        &headers,
        b"{}",
        &nodes[follower_idx].server_state,
    );
    assert_eq!(st_post_fol, 503);
    let reject_json: serde_json::Value = serde_json::from_slice(&body_post_fol).expect("json");
    assert_eq!(reject_json["error"], "NOT_LEADER");

    // 3. Mutate state on leader through journaled kernel primitives
    {
        let mut lk = nodes[leader_idx].kernel.write().expect("leader write");
        lk.inject_tokens("#Job<QUEUED>", 2)
            .expect("inject tokens");
        lk.deposit_capital("$Cash", 500)
            .expect("deposit");
        lk.charge_operating_cost("$Cash", 125, "cloud-compute")
            .expect("charge");
    }
    nodes[leader_idx].cluster.replicate_step();

    let (expected_seq, expected_root, expected_cash) = {
        let lk = nodes[leader_idx].kernel.read().expect("leader read");
        (
            lk.wal.next_seq,
            lk.compute_merkle_checkpoint().state_root_hash,
            cash_balance(&lk),
        )
    };
    assert_eq!(expected_cash, Some(10375));

    // 4. Verify bit-for-bit convergence across all 3 replicas
    let converged = wait_until(
        || {
            nodes.iter().all(|n| {
                let k = n.kernel.read().expect("read");
                k.wal.next_seq == expected_seq
                    && k.compute_merkle_checkpoint().state_root_hash == expected_root
                    && cash_balance(&k) == expected_cash
            })
        },
        200,
    );
    assert!(
        converged,
        "All followers must converge bit-for-bit to leader WAL seq {} and state root {}",
        expected_seq, expected_root
    );

    // 5. Compact Raft snapshot cleanly
    nodes[leader_idx].cluster.compact_snapshot();
    assert!(nodes[leader_idx].cluster.status().last_snapshot_index >= 1);

    for n in &nodes {
        n.cluster.shutdown();
    }
}

#[test]
fn leader_failover_elects_new_leader_and_passes_chaos_linearizability() {
    // 1. Verify simulated multi-fault chaos schedule via edl_chaos::ChaosOrchestrator
    let schedule = ChaosSchedule {
        faults: vec![
            TimedFault {
                tick: 3,
                duration_ticks: 4,
                fault: FaultType::MinorityPartition {
                    isolated_nodes: vec!["node-2".to_string()],
                },
            },
            TimedFault {
                tick: 10,
                duration_ticks: 3,
                fault: FaultType::NodeCrash {
                    node: "node-1".to_string(),
                },
            },
        ],
    };
    let mut chaos = ChaosOrchestrator::new_cluster(3, schedule);
    let report = chaos.run_simulation(20).expect("chaos simulation passes");
    assert!(report.linearizable);
    assert!(report.successful_writes > 0);

    // 2. Live 3-node loopback failover test
    let nodes = start_three_node_cluster("autol-test-failover");
    assert!(
        wait_until(
            || nodes.iter().filter(|n| n.cluster.is_leader()).count() == 1,
            240
        ),
        "initial quorum election failed"
    );

    let first_leader_idx = nodes
        .iter()
        .position(|n| n.cluster.is_leader())
        .expect("initial leader");
    let first_term = nodes[first_leader_idx].cluster.status().current_term;

    // Seed a commit before crashing the initial leader, track linearizable history
    let mut history = Vec::new();
    {
        let mut lk = nodes[first_leader_idx].kernel.write().expect("write");
        lk.deposit_capital("$Cash", 250)
            .expect("deposit");
    }
    nodes[first_leader_idx].cluster.replicate_step();
    history.push(OpEvent {
        op_id: 1,
        client: "c1".to_string(),
        start_time: 0,
        end_time: 10,
        op_kind: OpKind::Write {
            key: "cash".to_string(),
            val: "10250".to_string(),
        },
        observed_val: Some("10250".to_string()),
        success: true,
    });

    assert!(
        wait_until(
            || {
                nodes
                    .iter()
                    .all(|n| cash_balance(&n.kernel.read().expect("read")) == Some(10250))
            },
            200
        ),
        "pre-crash commit did not replicate to all replicas"
    );

    // Crash the first leader!
    nodes[first_leader_idx].cluster.shutdown();

    let survivors: Vec<usize> = (0..3).filter(|&i| i != first_leader_idx).collect();

    // Remaining 2 healthy nodes hold quorum (2/3) and must elect a new leader with higher term
    let reelected = wait_until(
        || {
            survivors.iter().any(|&idx| {
                let st = nodes[idx].cluster.status();
                st.is_leader && st.current_term > first_term
            })
        },
        300,
    );
    assert!(
        reelected,
        "2 remaining nodes out of 3 must elect a new leader in higher term after crash"
    );

    let new_leader_idx = *survivors
        .iter()
        .find(|&&idx| nodes[idx].cluster.is_leader())
        .expect("new leader");
    let new_follower_idx = *survivors
        .iter()
        .find(|&&idx| idx != new_leader_idx)
        .expect("surviving follower");

    // Read current linearizable value from surviving quorum
    let read_val = cash_balance(&nodes[new_leader_idx].kernel.read().expect("read"))
        .expect("balance");
    history.push(OpEvent {
        op_id: 2,
        client: "c1".to_string(),
        start_time: 11,
        end_time: 15,
        op_kind: OpKind::Read {
            key: "cash".to_string(),
        },
        observed_val: Some(read_val.to_string()),
        success: true,
    });

    // Write new committed revenue on the newly elected leader
    {
        let mut lk = nodes[new_leader_idx].kernel.write().expect("write");
        lk.deposit_capital("$Cash", 100)
            .expect("deposit");
    }
    nodes[new_leader_idx].cluster.replicate_step();
    history.push(OpEvent {
        op_id: 3,
        client: "c2".to_string(),
        start_time: 20,
        end_time: 30,
        op_kind: OpKind::Write {
            key: "cash".to_string(),
            val: "10350".to_string(),
        },
        observed_val: Some("10350".to_string()),
        success: true,
    });

    let quorum_converged = wait_until(
        || {
            let l_root = nodes[new_leader_idx]
                .kernel
                .read()
                .expect("read")
                .compute_merkle_checkpoint()
                .state_root_hash;
            let f_k = nodes[new_follower_idx].kernel.read().expect("read");
            cash_balance(&f_k) == Some(10350)
                && f_k.compute_merkle_checkpoint().state_root_hash == l_root
        },
        200,
    );
    assert!(
        quorum_converged,
        "surviving follower must replicate post-failover state from new leader"
    );

    let post_failover_val = cash_balance(&nodes[new_follower_idx].kernel.read().expect("read"))
        .expect("balance");
    history.push(OpEvent {
        op_id: 4,
        client: "c2".to_string(),
        start_time: 31,
        end_time: 40,
        op_kind: OpKind::Read {
            key: "cash".to_string(),
        },
        observed_val: Some(post_failover_val.to_string()),
        success: true,
    });

    LinearizabilityChecker::verify_kv_history(&history)
        .expect("post-failover history must be strictly linearizable");

    for n in &nodes {
        n.cluster.shutdown();
    }
}

#[test]
fn snapshot_checkpoint_sync_and_dangling_lock_reconciliation() {
    let leader_k = compile_live_kernel();
    let lagging_k = compile_live_kernel();

    let (cp, expected_seq, recs) = {
        let mut lk = leader_k.write().expect("write");
        lk.inject_tokens("#Job<QUEUED>", 1).expect("inject");
        let _claim = lk.claim_task("worker").expect("claim");
        lk.deposit_capital("$Cash", 400).expect("deposit");
        (
            lk.compute_merkle_checkpoint(),
            lk.wal.next_seq,
            lk.wal_records_after(0),
        )
    };

    // Snapshot catch-up restores state root & WAL sequence on a lagging follower
    {
        let mut fk = lagging_k.write().expect("write");
        fk.apply_snapshot_checkpoint(&cp).expect("apply snapshot");
        assert_eq!(fk.wal.next_seq, expected_seq);
        // Checkpoint after claim + deposit held 10000 - 25 + 400 = 10375
        assert_eq!(cash_balance(&fk), Some(10375));
    }

    // Replicating uncommitted claim lock records then promoting reconciles the orphan lock
    let promoted_k = compile_live_kernel();
    {
        let mut pk = promoted_k.write().expect("write");
        for r in &recs {
            pk.apply_replicated_record(r).expect("apply replicated");
        }
        assert_eq!(cash_balance(&pk), Some(10375));
        let reconciled = pk.reconcile_dangling_replicated_locks();
        assert_eq!(reconciled, 1);
        assert_eq!(cash_balance(&pk), Some(10400));
    }
}

#[test]
fn three_node_cluster_replicates_gateway_side_wals() {
    let base_dir = std::env::temp_dir().join(format!(
        "autol_raft_sidewal_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    let ports = reserve_localhost_ports(3);
    let specs: Vec<(String, String)> = (0..3)
        .map(|i| (format!("sw-{}", i + 1), format!("127.0.0.1:{}", ports[i])))
        .collect();

    struct SwNode {
        node_id: String,
        gateway: Arc<edl_gateway::Gateway>,
        worm: Arc<RwLock<edl_compliance::WormAuditJournal>>,
        cluster: Arc<AsyncRaftCluster>,
    }

    let mut nodes = Vec::with_capacity(3);
    for i in 0..3 {
        let dir = base_dir.join(format!("node-{}", i + 1));
        std::fs::create_dir_all(&dir).expect("create node dir");
        let (ref self_id, ref self_addr) = specs[i];
        let peers: Vec<String> = specs
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != i)
            .map(|(_, (id, addr))| format!("{}@{}", id, addr))
            .collect();
        let mut cfg = AsyncRaftConfig::new("autol-sidewal", self_id.clone(), self_addr.clone(), peers);
        cfg.heartbeat_interval = Duration::from_millis(20);
        cfg.election_timeout_base = Duration::from_millis(60);
        cfg.rpc_timeout = Duration::from_millis(500);

        let kernel = compile_live_kernel();
        let gateway = Arc::new(
            edl_gateway::Gateway::new(Arc::clone(&kernel))
                .with_wal_persistence(dir.join("idempotency.wal"))
                .with_anomaly_wal(dir.join("anomalies.wal"))
                .with_outbox_wal(dir.join("outbox.wal")),
        );
        let worm = Arc::new(RwLock::new(
            edl_compliance::WormAuditJournal::with_persistence(dir.join("worm_audit.jsonl"))
                .expect("open worm audit journal"),
        ));
        let cluster = Arc::new(
            AsyncRaftCluster::start_with_runtime(
                cfg,
                kernel,
                Some(Arc::clone(&gateway)),
                Some(Arc::clone(&worm)),
            )
            .expect("start raft cluster with gateway + worm"),
        );
        nodes.push(SwNode {
            node_id: self_id.clone(),
            gateway,
            worm,
            cluster,
        });
    }

    let elected = wait_until(
        || {
            let leaders: Vec<&str> = nodes
                .iter()
                .filter(|n| n.cluster.is_leader())
                .map(|n| n.node_id.as_str())
                .collect();
            leaders.len() == 1
                && nodes
                    .iter()
                    .all(|n| n.cluster.status().leader_id.as_deref() == Some(leaders[0]))
        },
        240,
    );
    assert!(elected, "cluster must elect exactly one leader");

    let leader_idx = nodes.iter().position(|n| n.cluster.is_leader()).unwrap();
    let follower_idx = (leader_idx + 1) % 3;

    // 1. Write an idempotency key on the leader
    nodes[leader_idx]
        .gateway
        .idempotency
        .check_and_record("evt-replicated-1")
        .expect("fresh idempotency key on leader");

    // 2. Write an anomaly incident on the leader
    nodes[leader_idx]
        .gateway
        .anomaly_resolver
        .save_incident(&edl_gateway::CapturedFailureIncident {
            fingerprint: "fp-replicated-1".to_string(),
            category: edl_gateway::FailureCategory::EgressViolationOrTimeout,
            source: "stripe_webhook".to_string(),
            error_detail: "timeout contacting upstream".to_string(),
            captured_at_sec: 123.0,
            occurrence_count: 1,
            status: edl_gateway::ResolutionStatus::Captured,
        })
        .expect("save anomaly incident on leader");

    // 3. Write an outbox entry on the leader
    let dispatch = edl_gateway::EgressDispatchResult {
        transition_id: 1,
        target_tool: "slack".to_string(),
        action: "post_message".to_string(),
        status: "QUEUED".to_string(),
        outbound_payload: serde_json::json!({
            "endpoint": "https://hooks.example.test/services/1",
            "method": "POST",
            "text": "hello"
        }),
    };
    nodes[leader_idx]
        .gateway
        .outbox
        .enqueue_dispatch(&dispatch, 123.0, 3)
        .expect("enqueue outbox on leader");

    // 4. Write a WORM audit record on the leader
    nodes[leader_idx].worm.write().unwrap().append(
        1700000123,
        "ComplianceCheck",
        "system",
        "{\"ok\":true}",
        None,
    );

    // Verify all 3 gateway side-WALs AND the hash-chained WORM journal replicate to the follower
    let synced = wait_until(
        || {
            let fgw = &nodes[follower_idx].gateway;
            let has_idem = fgw.idempotency.check_and_record("evt-replicated-1").is_err();
            let has_anom = !fgw.anomaly_resolver.list_incidents().is_empty();
            let has_outbox = !fgw.outbox.list_entries().is_empty();
            let has_worm = nodes[follower_idx]
                .worm
                .read()
                .is_ok_and(|j| j.len() == 1 && j.verify_integrity().is_ok());
            has_idem && has_anom && has_outbox && has_worm
        },
        240,
    );
    for n in &nodes {
        n.cluster.shutdown();
    }
    let _ = std::fs::remove_dir_all(&base_dir);
    assert!(synced, "all three gateway side-WALs must replicate from leader to follower");
}

#[test]
fn hmac_authenticated_raft_cluster_replicates_with_matching_key_and_rejects_mismatch() {
    let ports = reserve_localhost_ports(2);
    let a_addr = format!("127.0.0.1:{}", ports[0]);
    let b_addr = format!("127.0.0.1:{}", ports[1]);

    // Matching mesh keys elect leader normally.
    let mut cfg_a = AsyncRaftConfig::new("hmac-ok", "n1", a_addr.clone(), vec![format!("n2@{b_addr}")])
        .with_mesh_key(b"shared-secret-mesh-key-32bytes!!".to_vec());
    cfg_a.heartbeat_interval = Duration::from_millis(20);
    cfg_a.election_timeout_base = Duration::from_millis(60);
    cfg_a.rpc_timeout = Duration::from_millis(400);

    let mut cfg_b = AsyncRaftConfig::new("hmac-ok", "n2", b_addr.clone(), vec![format!("n1@{a_addr}")])
        .with_mesh_key(b"shared-secret-mesh-key-32bytes!!".to_vec());
    cfg_b.heartbeat_interval = Duration::from_millis(20);
    cfg_b.election_timeout_base = Duration::from_millis(60);
    cfg_b.rpc_timeout = Duration::from_millis(400);

    let ca = AsyncRaftCluster::start(cfg_a, compile_live_kernel()).expect("start n1");
    let cb = AsyncRaftCluster::start(cfg_b, compile_live_kernel()).expect("start n2");
    let elected = wait_until(|| ca.is_leader() || cb.is_leader(), 160);
    ca.shutdown();
    cb.shutdown();
    assert!(elected, "nodes with matching HMAC mesh key must elect a leader");

    // Mismatched mesh keys fail closed (neither node can obtain votes).
    let ports2 = reserve_localhost_ports(2);
    let c_addr = format!("127.0.0.1:{}", ports2[0]);
    let d_addr = format!("127.0.0.1:{}", ports2[1]);
    let mut cfg_c = AsyncRaftConfig::new("hmac-bad", "m1", c_addr.clone(), vec![format!("m2@{d_addr}")])
        .with_mesh_key(b"key-alpha-xxxxxxxxxxxxxxxxxxxxxx".to_vec());
    cfg_c.heartbeat_interval = Duration::from_millis(20);
    cfg_c.election_timeout_base = Duration::from_millis(60);
    cfg_c.rpc_timeout = Duration::from_millis(300);

    let mut cfg_d = AsyncRaftConfig::new("hmac-bad", "m2", d_addr.clone(), vec![format!("m1@{c_addr}")])
        .with_mesh_key(b"key-bravo-yyyyyyyyyyyyyyyyyyyyyy".to_vec());
    cfg_d.heartbeat_interval = Duration::from_millis(20);
    cfg_d.election_timeout_base = Duration::from_millis(60);
    cfg_d.rpc_timeout = Duration::from_millis(300);

    let cc = AsyncRaftCluster::start(cfg_c, compile_live_kernel()).expect("start m1");
    let cd = AsyncRaftCluster::start(cfg_d, compile_live_kernel()).expect("start m2");
    let bad_elected = wait_until(|| cc.is_leader() || cd.is_leader(), 20);
    cc.shutdown();
    cd.shutdown();
    assert!(!bad_elected, "nodes with mismatched HMAC mesh keys must NOT elect a leader");
}

#[test]
fn raft_hard_state_persists_across_simultaneous_cluster_restart() {
    let base = std::env::temp_dir().join(format!("autol_raft_persist_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create temp dir");
    let state_a = base.join("n1.raft_state.json");
    let state_b = base.join("n2.raft_state.json");

    let ports = reserve_localhost_ports(2);
    let a_addr = format!("127.0.0.1:{}", ports[0]);
    let b_addr = format!("127.0.0.1:{}", ports[1]);

    let make_cfg = |id: &str, bind: &str, peer: &str, state_path: std::path::PathBuf| {
        let mut cfg = AsyncRaftConfig::new("persist-test", id, bind, vec![peer.to_string()])
            .with_state_path(state_path);
        cfg.heartbeat_interval = Duration::from_millis(20);
        cfg.election_timeout_base = Duration::from_millis(60);
        cfg.rpc_timeout = Duration::from_millis(400);
        cfg
    };

    let ca = AsyncRaftCluster::start(
        make_cfg("n1", &a_addr, &format!("n2@{b_addr}"), state_a.clone()),
        compile_live_kernel(),
    )
    .expect("start n1");
    let cb = AsyncRaftCluster::start(
        make_cfg("n2", &b_addr, &format!("n1@{a_addr}"), state_b.clone()),
        compile_live_kernel(),
    )
    .expect("start n2");

    assert!(wait_until(|| ca.is_leader() || cb.is_leader(), 160));
    let term_before = ca.status().current_term.max(cb.status().current_term);
    assert!(term_before >= 1);

    // Trigger at least one replicated entry so append-only log file is exercised.
    if ca.is_leader() {
        ca.replicate_step();
    } else {
        cb.replicate_step();
    }

    // Simultaneous full-cluster shutdown.
    ca.shutdown();
    cb.shutdown();
    assert!(state_a.is_file(), "n1 raft_state.json must be persisted");
    assert!(state_b.is_file(), "n2 raft_state.json must be persisted");
    assert!(
        base.join("n1.raft_state.log.jsonl").is_file(),
        "n1 append-only Raft log file must exist"
    );
    assert!(
        base.join("n2.raft_state.log.jsonl").is_file(),
        "n2 append-only Raft log file must exist"
    );

    // Restart both nodes with new ephemeral ports and verify term does NOT reset to 0.
    let ports2 = reserve_localhost_ports(2);
    let a2 = format!("127.0.0.1:{}", ports2[0]);
    let b2 = format!("127.0.0.1:{}", ports2[1]);
    let ca2 = AsyncRaftCluster::start(
        make_cfg("n1", &a2, &format!("n2@{b2}"), state_a),
        compile_live_kernel(),
    )
    .expect("restart n1");
    let cb2 = AsyncRaftCluster::start(
        make_cfg("n2", &b2, &format!("n1@{a2}"), state_b),
        compile_live_kernel(),
    )
    .expect("restart n2");

    let term_after = ca2.status().current_term.max(cb2.status().current_term);
    assert!(
        term_after >= term_before,
        "persisted Raft term must survive full restart (before={}, after={})",
        term_before,
        term_after
    );
    assert!(wait_until(|| ca2.is_leader() || cb2.is_leader(), 160));
    ca2.shutdown();
    cb2.shutdown();
    let _ = std::fs::remove_dir_all(&base);
}
