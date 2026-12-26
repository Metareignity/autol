use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::LiveCloudKernel;

const SAAS_EDL: &str = include_str!("../../../templates/saas_company.edl");

#[test]
fn test_state_machine_deterministic_replay_purity() {
    let ast = parse_edl(SAAS_EDL).expect("Valid test EDL");
    check_ast(&ast).expect("Passes static verification");
    let net = CyberneticPetriNet::link(&ast).expect("Linker pass");
    let mut kernel = LiveCloudKernel::new(net.clone(), None);

    // 1. Mutate state via explicit inputs across multiple departments
    kernel.inject_tokens("#Feature<BACKLOG>", 10).expect("Inject feature tokens");
    kernel.inject_tokens("#SupportTicket<NEW>", 5).expect("Inject support tokens");
    kernel.deposit_capital("$Treasury", 150_000).expect("Deposit capital");
    kernel.deposit_capital("$CloudInfra", 50_000).expect("Deposit compute");
    kernel.set_register_value("DevConcurrency", 250).expect("Set register");


    // 2. Snapshot Merkle checkpoint
    let original_checkpoint = kernel.compute_merkle_checkpoint();
    let records = kernel.wal.records.clone();
    assert!(!records.is_empty(), "WAL should have captured state transitions");

    // 3. Instantiate fresh kernel from identical net
    let mut replayed_kernel = LiveCloudKernel::new(net, None);

    // 4. Replay event log into the second kernel
    for rec in &records {
        replayed_kernel.replay_wal_record(rec).expect("Replay record succeeds");
    }

    // 5. Compute replayed Merkle checkpoint
    let replayed_checkpoint = replayed_kernel.compute_merkle_checkpoint();

    // 6. Assert exact mathematical equivalence
    assert_eq!(
        replayed_checkpoint.state_root_hash,
        original_checkpoint.state_root_hash,
        "Replayed state root hash must match original down to the bit!"
    );
    assert_eq!(
        replayed_checkpoint.total_ledger_capital,
        original_checkpoint.total_ledger_capital,
        "Replayed ledger capital must be strictly conserved!"
    );
    assert_eq!(
        replayed_checkpoint.place_balances,
        original_checkpoint.place_balances,
        "All 43 place balances must be bit-for-bit identical!"
    );
    assert_eq!(
        replayed_checkpoint.register_values,
        original_checkpoint.register_values,
        "All register states must be identical!"
    );
}
