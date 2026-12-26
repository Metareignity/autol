use ed25519_dalek::SigningKey;
use edl_compliance::{ComplianceError, Soc2Reporter, WormAuditJournal};
use rand::rngs::OsRng;

#[test]
fn test_worm_journal_hash_chaining_and_signatures() {
    let mut rng = OsRng;
    let steward_key = SigningKey::generate(&mut rng);
    let verifying_key = steward_key.verifying_key();

    let mut journal = WormAuditJournal::new();

    let r0 = journal.append(
        1000,
        "GenesisMarking",
        "system-bootstrap",
        "{\"treasury\": 10000000}",
        Some(&steward_key),
    );
    assert_eq!(r0.sequence, 0);
    assert_eq!(r0.prev_hash, [0u8; 32]);
    r0.verify_signature(&verifying_key).expect("Signature verifies");

    let r1 = journal.append(
        1010,
        "TransitionFired",
        "treasury-steward-1",
        "{\"transition\": \"PaySalary\", \"amount\": 50000}",
        Some(&steward_key),
    );
    assert_eq!(r1.sequence, 1);
    assert_eq!(r1.prev_hash, r0.entry_hash);
    r1.verify_signature(&verifying_key).expect("Signature verifies");

    let r2 = journal.append(
        1020,
        "TopologyHotSwap",
        "enterprise-architect-sam",
        "{\"new_net_hash\": \"abcdef123456\"}",
        None,
    );
    assert_eq!(r2.sequence, 2);
    assert_eq!(r2.prev_hash, r1.entry_hash);

    // Full integrity check
    assert!(journal.verify_integrity().is_ok());
}

#[test]
fn test_worm_tampering_detection() {
    let mut journal = WormAuditJournal::new();
    journal.append(100, "EventA", "steward", "payload_a", None);
    journal.append(101, "EventB", "steward", "payload_b", None);
    journal.append(102, "EventC", "steward", "payload_c", None);

    assert!(journal.verify_integrity().is_ok());

    // 1. Corrupt payload of middle record (real roundtrip through WormAuditJournal JSON)
    let mut val = serde_json::to_value(&journal).expect("serialize journal");
    val["records"][1]["payload_json"] = serde_json::json!("hacked_payload_b");
    let hacked_journal: WormAuditJournal =
        serde_json::from_value(val).expect("deserialize tampered journal");
    let err = hacked_journal.verify_integrity().unwrap_err();
    assert!(matches!(err, ComplianceError::CorruptedRecordDigest { sequence: 1 }));

    // 2. Tamper sequence number (gap/reorder attack)
    let mut seq_val = serde_json::to_value(&journal).expect("serialize journal");
    seq_val["records"][2]["sequence"] = serde_json::json!(9);
    let seq_tampered: WormAuditJournal =
        serde_json::from_value(seq_val).expect("deserialize seq tampered journal");
    assert!(matches!(
        seq_tampered.verify_integrity(),
        Err(ComplianceError::TamperedHashChain { sequence: 9, .. })
    ));

    // 3. Length-prefixed digest prevents boundary-shift collision
    let d1 = edl_compliance::WormRecord::compute_digest(0, 10, "FOO", "BAR", "x", &[0u8; 32]);
    let d2 = edl_compliance::WormRecord::compute_digest(0, 10, "FO", "OBAR", "x", &[0u8; 32]);
    assert_ne!(d1, d2);
}

#[test]
fn test_worm_merkle_root_and_inclusion_proofs() {
    let mut journal = WormAuditJournal::new();
    assert_eq!(journal.merkle_root(), [0u8; 32]);
    assert!(journal.merkle_proof(0).is_none());

    for i in 0..5 {
        journal.append(100 + i, "Ev", "actor", format!("{{\"i\":{i}}}"), None);
    }
    let root = journal.merkle_root();
    assert_ne!(root, [0u8; 32]);

    for idx in 0..5 {
        let proof = journal.merkle_proof(idx).expect("proof exists");
        let leaf = journal.records()[idx].entry_hash;
        assert!(WormAuditJournal::verify_merkle_proof(&leaf, &proof, &root));
        let mut wrong_leaf = leaf;
        wrong_leaf[0] ^= 0xFF;
        assert!(!WormAuditJournal::verify_merkle_proof(&wrong_leaf, &proof, &root));
    }
}

#[test]
fn test_pii_pan_precedence_and_secret_redaction() {
    // 13-digit Luhn-valid number starting with 23 must NOT be classified as a Mastercard 2-series PAN.
    assert!(edl_compliance::is_luhn_pan("2300000000002"));
    assert!(!edl_compliance::is_payment_card_pan("2300000000002"));

    let msg = "auth=Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.sig1234567890 aws=AKIAIOSFODNN7EXAMPLE gh=ghp_1234567890abcdefghij ok=hello";
    let clean = edl_compliance::redact_common_secrets(msg);
    assert!(!clean.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!clean.contains("ghp_1234567890abcdefghij"));
    assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(clean.contains("ok=hello"));
}

#[test]
fn test_soc2_report_generation() {
    let mut journal = WormAuditJournal::new();
    journal.append(500, "MarkingUpdate", "system", "{}", None);

    let report = Soc2Reporter::generate_report(
        "AutoCorpSaaS",
        &journal,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        1700000000,
    );

    assert_eq!(report.overall_status, edl_compliance::soc2::STATUS_EVIDENCE_READY);
    assert!(report.disclaimer.contains("Not a SOC 2 report"));
    assert_eq!(report.criteria["A1.2"].status, "CONTROL_IMPLEMENTED_EFFECTIVENESS_UNVERIFIED");
    assert_eq!(report.enterprise_name, "AutoCorpSaaS");
    assert!(report.criteria.contains_key("CC6.1"));
    assert!(report.criteria.contains_key("CC6.6"));
    assert!(report.criteria.contains_key("CC6.8"));
    assert!(report.criteria.contains_key("A1.2"));
    assert!(report.criteria.contains_key("PI1.1"));

    // Serialize to JSON
    let json_output = serde_json::to_string_pretty(&report).expect("JSON serialize");
    assert!(json_output.contains("Logical Access Controls"));
    assert!(!json_output.contains("\"COMPLIANT\""));
}

#[test]
fn test_soc2_report_status_reflects_evidence() {
    let empty = WormAuditJournal::new();
    let report = Soc2Reporter::generate_report("Empty", &empty, "00", 1);
    assert_eq!(report.overall_status, edl_compliance::soc2::STATUS_NO_EVIDENCE);
}
