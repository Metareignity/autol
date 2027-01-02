use ed25519_dalek::{Signer, SigningKey};
use edl_assurance::{HumanDecisionCard, MultiSigHumanStewardDriver};
use rand::rngs::OsRng;

#[test]
fn test_multisig_2_of_3_quorum() {
    let mut csprng = OsRng;
    let key1 = SigningKey::generate(&mut csprng);
    let key2 = SigningKey::generate(&mut csprng);
    let key3 = SigningKey::generate(&mut csprng);

    let v_keys = vec![
        key1.verifying_key(),
        key2.verifying_key(),
        key3.verifying_key(),
    ];

    let driver = MultiSigHumanStewardDriver::new(v_keys, 2); // 2 of 3 required!

    let card = HumanDecisionCard::new("BOARD-RES-42", 100_000, true);
    let payload = card.signing_payload();

    // 1. Only 1 signature provided -> Fails quorum
    let sig1 = key1.sign(&payload).to_bytes();
    let res_1 = driver.verify_decision(&card, &[(0, sig1)]);
    assert!(res_1.is_err(), "Must reject with only 1 signature");

    // 2. Two valid signatures (Key 1 and Key 3) -> Reaches quorum
    let sig3 = key3.sign(&payload).to_bytes();
    let res_2 = driver.verify_decision(&card, &[(0, sig1), (2, sig3)]);
    assert_eq!(res_2, Ok(true), "Must approve with 2 valid signatures");

    // 3. Duplicate key signature (Key 1 signed twice) -> Fails quorum
    let res_dup = driver.verify_decision(&card, &[(0, sig1), (0, sig1)]);
    assert!(
        res_dup.is_err(),
        "Duplicate key signature must not count twice"
    );
}
