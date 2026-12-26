use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edsc_cli::server::handle_request;
use serde_json::json;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Instant;

#[test]
fn test_rwlock_massive_concurrent_readers_scaling() {
    let edl = r#"
@enterprise ScaledConcurrencyCorp {
    $ledger Treasury<USD> { init: 5000000, floor: 10000, role: operating }
    $ledger Operations<USD> { init: 1000000, floor: 5000 }

    #entity Request { id: string }
    ~fsm #Request: [RECEIVED -> PROCESSED] end: [PROCESSED]

    *machine Dispatcher {
        driver: "concurrency-tester"
        ~dist {
            latency: LogNormal(1.0, 0.2),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    #Request<RECEIVED> -> *Dispatcher
        spend: $Treasury => 100
        ok: -> #Request<PROCESSED>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    // Pre-populate 50 tokens
    {
        let mut k = kernel.write().unwrap();
        let pid = k.net.find_place_by_name("#Request<RECEIVED>").unwrap();
        if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
            k.net.places[pid.0 as usize].kind
        {
            *count = 50;
        }
    }

    // Spawn 50 reader threads simultaneously querying read-only endpoints (/health, /api/v1/state, /api/v1/actors, /api/v1/tasks/pending)
    let start_time = Instant::now();
    let num_readers = 50;
    let iterations_per_thread = 20; // 1,000 total concurrent reads

    let mut handles = Vec::new();
    for thread_idx in 0..num_readers {
        let k = kernel.clone();
        let handle = thread::spawn(move || {
            for iter in 0..iterations_per_thread {
                let path = match (thread_idx + iter) % 4 {
                    0 => "/health",
                    1 => "/api/v1/state",
                    2 => "/api/v1/actors",
                    _ => "/api/v1/tasks/pending",
                };
                let (code, resp) = handle_request("GET", path, &[], k.clone());
                assert_eq!(
                    code, 200,
                    "Thread {} failed on iter {} path {}",
                    thread_idx, iter, path
                );
                assert!(!resp.is_null());
            }
        });
        handles.push(handle);
    }

    for h in handles {
        h.join().expect("Reader thread panicked");
    }

    let elapsed = start_time.elapsed();
    println!(
        "50 concurrent reader threads (1,000 requests) completed in {:?}",
        elapsed
    );
    assert!(
        elapsed.as_secs() < 5,
        "Massive concurrent readers took too long: {:?}",
        elapsed
    );
}

#[test]
fn test_rwlock_concurrent_readers_and_writers_interleaving() {
    let edl = r#"
@enterprise ConcurrentReadWriteCorp {
    $ledger Treasury<USD> { init: 10000000, floor: 1000, role: operating }

    #entity WorkItem { id: string }
    ~fsm #WorkItem: [QUEUED -> DONE] end: [DONE]

    *machine Worker {
        driver: "ai-worker"
        ~dist {
            latency: LogNormal(0.5, 0.1),
            pass: Beta(9.0, 1.0),
            cost: Gamma(1.0, 1.0)
        }
    }

    #WorkItem<QUEUED> -> *Worker
        spend: $Treasury => 50
        ok: -> #WorkItem<DONE>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    // Pre-populate 100 queued items
    {
        let mut k = kernel.write().unwrap();
        let pid = k.net.find_place_by_name("#WorkItem<QUEUED>").unwrap();
        if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
            k.net.places[pid.0 as usize].kind
        {
            *count = 100;
        }
    }

    // 20 reader threads + 5 writer threads
    let mut reader_handles = Vec::new();
    for _ in 0..20 {
        let k = kernel.clone();
        reader_handles.push(thread::spawn(move || {
            for _ in 0..30 {
                let (code, health) = handle_request("GET", "/health", &[], k.clone());
                assert_eq!(code, 200);
                assert_eq!(health["status"], "ONLINE");
                let (code2, state) = handle_request("GET", "/api/v1/state", &[], k.clone());
                assert_eq!(code2, 200);
                assert!(state["places"].is_array());
            }
        }));
    }

    let mut writer_handles = Vec::new();
    for _ in 0..5 {
        let k = kernel.clone();
        writer_handles.push(thread::spawn(move || {
            for _ in 0..10 {
                // Autonomous cycle tick
                let tick_body = serde_json::to_vec(&json!({ "max_dispatches": 1 })).unwrap();
                let (code, resp) =
                    handle_request("POST", "/api/v1/cycle/tick", &tick_body, k.clone());
                assert_eq!(code, 200);
                assert_eq!(resp["status"], "TICK_COMPLETED");
            }
        }));
    }

    for h in reader_handles {
        h.join().expect("Reader thread failed");
    }
    for h in writer_handles {
        h.join().expect("Writer thread failed");
    }

    // Verify state integrity after interleaved concurrent execution
    let k = kernel.read().unwrap();
    let treasury_pid = k.net.find_place_by_name("$Treasury").unwrap();
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } =
        k.net.places[treasury_pid.0 as usize].kind
    {
        // 5 writers * 10 ticks = 50 dispatches, each spent 50 => 2,500 total spend
        assert_eq!(
            balance,
            10000000 - 2500,
            "Treasury conservation must hold exactly under concurrency"
        );
    }
}

#[test]
fn test_partitioned_concurrent_cycle_disjoint_holons() {
    let edl = r#"
@enterprise DisjointHolonsCorp {
    // Holon 1: Hardware Division
    $ledger HwTreasury<USD> { init: 500000, floor: 0 }
    #entity Chip { id: string }
    ~fsm #Chip: [RAW -> BAKED] end: [BAKED]
    *machine Foundry {
        driver: "foundry-bot"
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(10.0, 0.5), cost: Gamma(1.0, 1.0) }
    }
    #Chip<RAW> -> *Foundry
        spend: $HwTreasury => 200
        ok: -> #Chip<BAKED>

    // Holon 2: Cloud Software Division (completely disjoint read/write set)
    $ledger CloudTreasury<USD> { init: 800000, floor: 0 }
    #entity Job { id: string }
    ~fsm #Job: [QUEUED -> FINISHED] end: [FINISHED]
    *machine Serverless {
        driver: "lambda-bot"
        ~dist { latency: LogNormal(0.5, 0.1), pass: Beta(10.0, 0.5), cost: Gamma(1.0, 1.0) }
    }
    #Job<QUEUED> -> *Serverless
        spend: $CloudTreasury => 50
        ok: -> #Job<FINISHED>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let mut kernel = LiveCloudKernel::new(net, None);

    // Verify Bernstein disjointness partitions
    assert!(
        kernel
            .net
            .are_transitions_disjoint(edl_ir::TransitionId(0), edl_ir::TransitionId(1)),
        "Foundry and Serverless must be pairwise disjoint"
    );
    let groups = kernel.net.partition_disjoint_transition_groups();
    assert_eq!(
        groups.len(),
        1,
        "Because all transitions are pairwise disjoint, they pack into 1 parallel execution shard"
    );
    assert_eq!(
        groups[0].len(),
        2,
        "Shard 0 contains both disjoint transitions"
    );

    // Pre-populate both queues
    let raw_chip_pid = kernel.net.find_place_by_name("#Chip<RAW>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[raw_chip_pid.0 as usize].kind
    {
        *count = 10;
    }

    let queued_job_pid = kernel.net.find_place_by_name("#Job<QUEUED>").unwrap();
    if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
        kernel.net.places[queued_job_pid.0 as usize].kind
    {
        *count = 10;
    }

    // Run partitioned concurrent cycle
    let dispatched = kernel
        .run_partitioned_concurrent_cycle(10)
        .expect("Partitioned cycle must succeed");
    assert_eq!(
        dispatched, 2,
        "Should dispatch from both disjoint holons in parallel"
    );

    // Verify balances
    let hw_pid = kernel.net.find_place_by_name("$HwTreasury").unwrap();
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } =
        kernel.net.places[hw_pid.0 as usize].kind
    {
        assert_eq!(balance, 500000 - 200);
    }
    let cloud_pid = kernel.net.find_place_by_name("$CloudTreasury").unwrap();
    if let edl_ir::PlaceKind::LinearLedger { balance, .. } =
        kernel.net.places[cloud_pid.0 as usize].kind
    {
        assert_eq!(balance, 800000 - 50);
    }
}

#[test]
fn test_conflicting_transitions_partition_into_separate_shards() {
    let edl = r#"
@enterprise ConflictingTransitionsCorp {
    $ledger SharedTreasury<USD> { init: 500000, floor: 0 }
    #entity Item { id: string }
    ~fsm #Item: [PENDING -> DONE] end: [DONE]

    *machine WorkerA { driver: "bot-a" ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(10.0, 0.5), cost: Gamma(1.0, 1.0) } }
    *machine WorkerB { driver: "bot-b" ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(10.0, 0.5), cost: Gamma(1.0, 1.0) } }

    #Item<PENDING> -> *WorkerA
        spend: $SharedTreasury => 100
        ok: -> #Item<DONE>

    #Item<PENDING> -> *WorkerB
        spend: $SharedTreasury => 200
        ok: -> #Item<DONE>
}
"#;
    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    assert!(
        !net.are_transitions_disjoint(edl_ir::TransitionId(0), edl_ir::TransitionId(1)),
        "WorkerA and WorkerB conflict on SharedTreasury and #Item<PENDING>"
    );
    let groups = net.partition_disjoint_transition_groups();
    assert_eq!(groups.len(), 2, "Conflicting transitions must be segregated into 2 separate sequential shards to prevent race conditions");
}
