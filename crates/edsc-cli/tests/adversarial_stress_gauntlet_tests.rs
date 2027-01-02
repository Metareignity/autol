use edl_gateway::{Gateway, GatewayError};
use edl_ir::{
    DynamicWeight, EnterprisePetriNet, Place, PlaceId, PlaceKind, SpendArc, Transition,
    TransitionId, TransitionTargetKind,
};
use edl_kms::{EnvelopeEngine, MockKmsProvider};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_proof::{ProofError, StateSpaceModelChecker};
use edl_runtime::LiveCloudKernel;
use edl_storage::StorageEngine;
use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::SystemTime;

// =========================================================================
// 1. Malicious Invariant Probe: Rejection of Floor Breaches & Negative Spends
// =========================================================================
#[test]
fn test_gauntlet_malicious_invariant_rejection() {
    let places = vec![
        Place {
            id: PlaceId(0),
            name: "$Treasury".to_string(),
            kind: PlaceKind::LinearLedger {
                balance: 1000,
                floor: 500,
                burn_rate_daily: 0.0,
                unit: "USD".to_string(),
            },
        },
        Place {
            id: PlaceId(1),
            name: "#Task<PENDING>".to_string(),
            kind: PlaceKind::EntityQueue {
                count: 5,
                entity: "Task".to_string(),
                state: "PENDING".to_string(),
            },
        },
        Place {
            id: PlaceId(2),
            name: "#Task<DONE>".to_string(),
            kind: PlaceKind::EntityQueue {
                count: 0,
                entity: "Task".to_string(),
                state: "DONE".to_string(),
            },
        },
    ];

    // Transition 0: spends 800 from $Treasury (1000 - 800 = 200 < floor 500 => BREACH!)
    let transition_breach = Transition {
        id: TransitionId(0),
        name: "MaliciousSpendTransition".to_string(),
        source_place: PlaceId(1),
        target: TransitionTargetKind::DirectState(PlaceId(2)),
        spends: vec![SpendArc {
            place: PlaceId(0),
            weight: DynamicWeight::Fixed(800),
        }],
        settles: Vec::new(),
        ok_place: Some(PlaceId(2)),
        err_place: None,
        guard: None,
        inhibitors: Vec::new(),
        when_branches: Vec::new(),
        task: None,
    };

    let net_breach = EnterprisePetriNet {
        name: "MaliciousFloorBreachNet".to_string(),
        places: places.clone(),
        transitions: vec![transition_breach],
    };

    let breach_res = StateSpaceModelChecker::verify_state_space(&net_breach, 50, 10);
    assert!(
        breach_res.is_err(),
        "Model checker must reject enterprise transition that breaches floor"
    );
    match breach_res.unwrap_err() {
        ProofError::FloorViolation { place, balance, floor } => {
            assert_eq!(place, "$Treasury");
            assert_eq!(balance, 200);
            assert_eq!(floor, 500);
        }
        other => panic!("Expected FloorViolation, got {:?}", other),
    }

    // Transition 1: Malicious negative spend (-500 to print money out of thin air)
    let transition_money_printer = Transition {
        id: TransitionId(1),
        name: "MoneyPrinterTransition".to_string(),
        source_place: PlaceId(1),
        target: TransitionTargetKind::DirectState(PlaceId(2)),
        spends: vec![SpendArc {
            place: PlaceId(0),
            weight: DynamicWeight::Fixed(-500),
        }],
        settles: Vec::new(),
        ok_place: Some(PlaceId(2)),
        err_place: None,
        guard: None,
        inhibitors: Vec::new(),
        when_branches: Vec::new(),
        task: None,
    };

    let net_printer = EnterprisePetriNet {
        name: "MoneyPrinterNet".to_string(),
        places,
        transitions: vec![transition_money_printer],
    };

    let printer_res = StateSpaceModelChecker::verify_state_space(&net_printer, 50, 10);
    assert!(
        printer_res.is_err(),
        "Model checker must reject negative spends that print un-backed capital"
    );
    match printer_res.unwrap_err() {
        ProofError::ConservationViolation { transition, delta } => {
            assert_eq!(transition, "MoneyPrinterTransition");
            assert_eq!(delta, -500);
        }
        other => panic!("Expected ConservationViolation, got {:?}", other),
    }
}

// =========================================================================
// 2. Storage Forensics & Bit-Flip Tamper Attack
// =========================================================================
#[test]
fn test_gauntlet_forensic_sstable_bitflip_tamper_detection() {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp_dir = std::env::temp_dir().join(format!("edsc_tamper_gauntlet_{}", now));
    fs::create_dir_all(&temp_dir).unwrap();

    let kms_provider = Arc::new(MockKmsProvider::new());
    kms_provider.provision_random_kek("master-kek-001");
    let envelope_engine = edsc_cli::kms_sealer::KmsEnvelopeSealer::into_arc(Arc::new(
        EnvelopeEngine::new(kms_provider, "master-kek-001"),
    ));

    let storage = StorageEngine::open_encrypted(&temp_dir, envelope_engine.clone()).expect("open storage");

    // Write 50 records with sensitive strings
    for i in 0..50 {
        let key = format!("credit_card_{:04}", i).into_bytes();
        let val = format!("SECRET_CVV_AND_PAN_DATA_{:06}", i).into_bytes();
        storage.put(&key, &val).unwrap();
    }
    // Flush MemTable to disk as an encrypted SSTable
    storage.flush_memtable().unwrap();

    // 1. Forensic string search: assert "SECRET_CVV" does NOT exist in plaintext on disk
    let mut found_plaintext = false;
    for entry in fs::read_dir(&temp_dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let file_bytes = fs::read(&path).unwrap();
        if file_bytes.windows(10).any(|w| w == b"SECRET_CVV") {
            found_plaintext = true;
            break;
        }
    }
    assert!(
        !found_plaintext,
        "Forensic violation: plaintext sensitive data detected in on-disk storage files!"
    );

    // 2. Bit-Flip Attack: Locate the SSTable file on disk and flip a byte in ciphertext block
    let sst_path = fs::read_dir(&temp_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|ext| ext == "sst"))
        .expect("SSTable file must exist on disk");

    let mut sst_bytes = fs::read(&sst_path).unwrap();
    assert!(sst_bytes.len() > 100);
    // Mutate byte in the data block
    sst_bytes[64] ^= 0xFF;
    fs::write(&sst_path, sst_bytes).unwrap();

    // Reopen storage engine: opening with a tampered SSTable must immediately trigger DecryptionFailed
    let reopen_result = StorageEngine::open_encrypted(&temp_dir, envelope_engine);
    assert!(
        reopen_result.is_err(),
        "Tampered ciphertext bit must be caught by AEAD integrity tag on open!"
    );
    match reopen_result.unwrap_err() {
        edl_storage::StorageError::Encryption(msg)
            if msg == edl_kms::KmsError::DecryptionFailed.to_string() => {}
        other => panic!("Expected Encryption(DecryptionFailed), got {:?}", other),
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

// =========================================================================
// 3. High-Concurrency Write Blaster (Thread Contention & Conservation)
// =========================================================================
#[test]
fn test_gauntlet_high_concurrency_write_blaster() {
    let edl = r#"
@enterprise ConcurrencyStressCorp {
    $ledger Treasury<USD> { init: 5000000, floor: 1000, role: operating }
    #entity Job { id: string }
    ~fsm #Job: [QUEUED -> DONE] end: [DONE]

    *machine Worker {
        driver: "ai-worker"
        ~dist { latency: LogNormal(0.5, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Job<QUEUED> -> *Worker
        spend: $Treasury => 100
        ok: -> #Job<DONE>
}
"#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    // Pre-populate 500 tokens in #Job<QUEUED>
    {
        let mut k = kernel.write().unwrap();
        let pid = k.net.find_place_by_name("#Job<QUEUED>").unwrap();
        if let edl_ir::PlaceKind::EntityQueue { ref mut count, .. } =
            k.net.places[pid.0 as usize].kind
        {
            *count = 500;
        }
    }

    let initial_capital = kernel.read().unwrap().total_system_capital();
    let num_threads = 10;
    let iterations_per_thread = 20;

    let mut handles = Vec::new();
    for _ in 0..num_threads {
        let k = kernel.clone();
        let handle = thread::spawn(move || {
            for _ in 0..iterations_per_thread {
                let mut guard = k.write().unwrap();
                let _ = guard.run_autonomous_cycle(1);
            }
        });
        handles.push(handle);
    }

    for h in handles {
        h.join().expect("Worker thread panicked under concurrency");
    }

    let final_kernel = kernel.read().unwrap();
    let final_capital = final_kernel.total_system_capital();
    let treasury_pid = final_kernel.net.find_place_by_name("$Treasury").unwrap();
    let ending_balance = match final_kernel.net.places[treasury_pid.0 as usize].kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("Expected LinearLedger"),
    };

    println!(
        "\n[CONCURRENCY BLASTER] Initial: ${}, Final: ${}, Ending Treasury: ${}",
        initial_capital, final_capital, ending_balance
    );

    assert_eq!(
        final_capital, ending_balance,
        "System capital must equal treasury balance (no leaked tokens)"
    );
    assert!(
        ending_balance >= 1000,
        "Treasury balance must never breach floor ($1000)"
    );
}

// =========================================================================
// 4. Ingress Payload Fuzzing (Quarantine of Malicious / Injected Payloads)
// =========================================================================
#[test]
fn test_gauntlet_ingress_membrane_fuzzing() {
    let edl = r#"
@enterprise FuzzCorp {
    $ledger Treasury<USD> { init: 1000000, floor: 1000, role: operating }
    #entity Invoice { id: string }
    ~fsm #Invoice: [SUBMITTED -> PAID] end: [SUBMITTED, PAID]
}
"#;
    let ast = parse_edl(edl).expect("Failed to parse");
    let net = CyberneticPetriNet::link(&ast).expect("Failed to link");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(net, None)));

    let mut gateway = Gateway::new(kernel);
    gateway = gateway.with_strict_signatures(true);

    let malicious_payloads: Vec<(&str, Vec<u8>)> = vec![
        ("null_byte_in_body", b"{\"action\": \"pay\0ment\", \"amount\": 100}".to_vec()),
        ("sql_injection", b"{\"invoice_id\": \"1'; DROP TABLE ledgers; --\"}".to_vec()),
        ("script_tag_injection", b"{\"notes\": \"<script>alert('xss')</script>\"}".to_vec()),
        ("command_injection", b"{\"filename\": \"$(rm -rf /)\"}".to_vec()),
        ("path_traversal", b"{\"path\": \"../../../../etc/passwd\"}".to_vec()),
        ("oversized_empty_json", b"{\"data\": [\"\"], \"pad\": 0}".to_vec()),
    ];

    let headers = HashMap::new(); // Missing signature in strict mode

    for (name, payload) in malicious_payloads {
        let result = gateway.handle_ingress("lago", &headers, &payload);
        assert!(
            result.is_err(),
            "Malicious payload '{}' must be rejected by membrane",
            name
        );
        match result.unwrap_err() {
            GatewayError::MissingSignature(_)
            | GatewayError::InvalidSignature(_)
            | GatewayError::SanitizationFailed(_)
            | GatewayError::General(_) => {}
            other => panic!("Unexpected error type for payload '{}': {:?}", name, other),
        }
    }
}
