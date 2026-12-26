use ed25519_dalek::SigningKey;
use edl_compliance::{
    render_compliance_pack, render_compliance_pack_signed, verify_compliance_pack_dir,
    CompliancePackInput,
};
use rand::rngs::OsRng;
use std::path::PathBuf;

fn sample_input() -> CompliancePackInput {
    CompliancePackInput {
        enterprise_name: "VerifyPackTest".into(),
        ruleset_version: 15,
        generated_at_sec: 1_700_000_000,
        profiles: vec!["SOC2".into(), "GDPR".into()],
        ai_actors: vec!["worker (claude)".into()],
        sensitive_fields: vec!["#Ticket.email: @pii".into()],
        decision_gates: vec![],
        revocation_rules: 1,
        worm_head_hash_hex: "deadbeef".into(),
        worm_record_count: 3,
    }
}

fn write_pack(label: &str, files: &[(String, String)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "autol_pack_verify_{}_{}",
        label,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp pack dir");
    for (name, body) in files {
        std::fs::write(dir.join(name), body).expect("write pack file");
    }
    dir
}

#[test]
fn signed_pack_verifies_and_detects_tampering_or_wrong_key() {
    let key = SigningKey::generate(&mut OsRng);
    let pk_hex: String = key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let files = render_compliance_pack_signed(&sample_input(), Some(&key));
    let dir = write_pack("signed", &files);

    // 1. Valid pack verifies with and without pubkey pin.
    let rep = verify_compliance_pack_dir(&dir, Some(&pk_hex), false).expect("valid signed pack");
    assert!(rep.signature_verified);
    assert_eq!(rep.algorithm, "ed25519");
    assert_eq!(rep.enterprise, "VerifyPackTest");

    // 2. Wrong pubkey pin fails closed.
    let wrong_pk = "00".repeat(32);
    assert!(verify_compliance_pack_dir(&dir, Some(&wrong_pk), false).is_err());

    // 3. Tampering with any file fails SHA-256 manifest check.
    let policies = dir.join("policies.md");
    std::fs::write(&policies, "TAMPERED").expect("tamper file");
    assert!(verify_compliance_pack_dir(&dir, None, false).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unsigned_pack_fails_closed_unless_explicitly_allowed() {
    let files = render_compliance_pack(&sample_input());
    let dir = write_pack("unsigned", &files);

    assert!(verify_compliance_pack_dir(&dir, None, false).is_err());
    let rep = verify_compliance_pack_dir(&dir, None, true).expect("allow unsigned explicitly");
    assert!(!rep.signature_verified);
    assert_eq!(rep.algorithm, "sha256-unsigned");

    let _ = std::fs::remove_dir_all(&dir);
}
