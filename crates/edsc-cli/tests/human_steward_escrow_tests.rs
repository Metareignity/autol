use ed25519_dalek::SigningKey;
use edl_assurance::{HumanDecisionCard, HumanStewardDriver};
use edsc_cli::{
    hex_decode, hex_encode, parse_signing_key, sign_decision_card, verify_decision_signature,
};

#[test]
fn test_steward_sign_and_verify_valid_card() {
    let raw_seed = [7u8; 32];
    let signing_key = SigningKey::from_bytes(&raw_seed);

    let card = HumanDecisionCard::with_nonce_and_ttl(
        "CARD-CAPEX-9001",
        75000,
        true,
        42,
        Some(1800000000.0),
    );

    let payload = sign_decision_card(&card, &signing_key, 12);
    assert_eq!(payload.transition_id, 12);
    assert_eq!(payload.card.card_id, "CARD-CAPEX-9001");
    assert!(payload.verified);

    // Verify via edsc_cli helper
    let verified = verify_decision_signature(&payload).expect("verify");
    assert!(verified);

    // Verify directly with edl_assurance::HumanStewardDriver
    let verifying_key = signing_key.verifying_key();
    let driver = HumanStewardDriver::new(verifying_key);
    let sig_bytes = hex_decode(&payload.signature_hex).expect("decode sig");
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let driver_verified = driver.verify_decision(&card, &sig_arr).expect("driver verify");
    assert!(driver_verified);
}

#[test]
fn test_steward_sign_tampered_payload_rejected() {
    let raw_seed = [42u8; 32];
    let signing_key = SigningKey::from_bytes(&raw_seed);

    let card = HumanDecisionCard::new("CARD-PAYROLL-10", 25000, true);
    let mut payload = sign_decision_card(&card, &signing_key, 1);

    // Tamper with card amount
    payload.card.proposed_spend_usd = 9999999;
    let res = verify_decision_signature(&payload);
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("verification failed"));
}

#[test]
fn test_parse_signing_key_from_hex_and_raw() {
    let raw_seed = [0x5au8; 32];
    let hex_str = hex_encode(&raw_seed);

    let key_from_hex = parse_signing_key(&hex_str).expect("from hex");
    assert_eq!(key_from_hex.to_bytes(), raw_seed);

    // 0x prefix
    let key_from_0x_hex = parse_signing_key(&format!("0x{}", hex_str)).expect("from 0x hex");
    assert_eq!(key_from_0x_hex.to_bytes(), raw_seed);

    // Invalid length
    assert!(parse_signing_key("deadbeef").is_err());
}
