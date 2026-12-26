use edl_kernel::prov::ProvLedger;

#[test]
fn test_prov_ledger_hash_chain_integrity() {
    let mut ledger = ProvLedger::new();
    ledger.record_event(
        1.0,
        "SPECIFIED->*BuilderSwarm",
        "claude-3-7-sonnet",
        "#Feature<BUILT>",
        50,
        true,
    );
    ledger.record_event(
        2.5,
        "BUILT->*RedTeamAuditor",
        "semgrep",
        "#Feature<AUDITED>",
        10,
        true,
    );
    ledger.record_event(
        3.0,
        "AUDITED->#Feature<SHIPPED>",
        "direct-engine",
        "#Feature<SHIPPED>",
        1500,
        true,
    );

    assert_eq!(ledger.events.len(), 3);
    assert!(ledger.verify_chain(), "Valid chain should verify");

    // Tamper with second event
    ledger.events[1].ledger_delta_usd += 1;
    assert!(
        !ledger.verify_chain(),
        "Tampered chain must fail verification"
    );
}
