use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;
use edl_storage::StorageEngine;
use std::sync::Arc;

#[test]
fn test_live_kernel_lsm_storage_persistence_and_recovery() {
    let temp_dir = std::env::temp_dir().join(format!("autol_test_lsm_{}", rand::random::<u64>()));
    let _ = std::fs::remove_dir_all(&temp_dir);

    let storage_engine = Arc::new(StorageEngine::open(&temp_dir).expect("open storage engine"));

    let source = include_str!("../../../templates/saas_company.edl");
    let ast = parse_edl(source).expect("parse EDL");
    let net = CyberneticPetriNet::link(&ast).expect("link net");

    let mut kernel = LiveCloudKernel::new(net.clone(), None).with_storage_engine(storage_engine.clone());

    // Deposit capital into Treasury
    kernel
        .deposit_capital("$Treasury", 500_000)
        .expect("deposit capital");

    // Create a checkpoint - this writes to LSM Storage and flushes MemTable
    let checkpoint = kernel.create_checkpoint_and_compact_wal();
    assert_eq!(checkpoint.checkpoint_seq, 1);

    // Verify key in LSM engine directly
    let latest_bytes = storage_engine
        .get(b"checkpoint:latest")
        .expect("get checkpoint")
        .expect("checkpoint present in storage");
    assert!(!latest_bytes.is_empty());

    // Recover into a brand new kernel from storage engine
    let recovered_kernel = LiveCloudKernel::recover_from_storage(storage_engine, net, None)
        .expect("recover from storage");

    let treas_pid = recovered_kernel
        .net
        .find_place_by_name("$Treasury")
        .expect("treasury pid");
    match recovered_kernel.net.places[treas_pid.0 as usize].kind {
        PlaceKind::LinearLedger { balance, .. } => {
            assert!(
                balance >= 500_000,
                "Recovered balance {} must preserve deposited capital",
                balance
            );
        }
        _ => panic!("Expected LinearLedger"),
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}
