use edl_kms::{EnvelopeEngine, KmsError, LocalKekProvider, SubjectVault};
use std::sync::Arc;

#[test]
fn envelope_rewrap_rotates_kek_without_touching_ciphertext() {
    let provider = Arc::new(LocalKekProvider::new());
    provider.provision_random_kek("autol-kek-v1");
    provider.provision_random_kek("autol-kek-v2");
    assert_eq!(provider.key_ids(), vec!["autol-kek-v1", "autol-kek-v2"]);

    let engine = EnvelopeEngine::new(provider.clone(), "autol-kek-v1");
    let plaintext = b"top-secret-enterprise-ledger-snapshot";
    let aad = b"sst_000042.sst";
    let (ciphertext, footer_v1) = engine.encrypt_payload(plaintext, aad).expect("encrypt v1");
    assert_eq!(footer_v1.key_id, "autol-kek-v1");

    // Rewrap footer onto v2 without decrypting or modifying ciphertext.
    let footer_v2 = engine
        .rewrap_footer(&footer_v1, "autol-kek-v2")
        .expect("rewrap v1 -> v2");
    assert_eq!(footer_v2.key_id, "autol-kek-v2");
    assert_eq!(footer_v2.nonce, footer_v1.nonce);
    assert_eq!(footer_v2.tag, footer_v1.tag);
    assert_ne!(footer_v2.wrapped_dek, footer_v1.wrapped_dek);

    // Retire & zero old v1 KEK: old footer fails closed, rewrapped v2 footer still decrypts!
    assert!(provider.remove_kek("autol-kek-v1"));
    assert!(!provider.has_key("autol-kek-v1"));
    assert!(matches!(
        engine.decrypt_payload(&ciphertext, &footer_v1, aad),
        Err(KmsError::KeyNotFound(_))
    ));
    let decrypted = engine
        .decrypt_payload(&ciphertext, &footer_v2, aad)
        .expect("decrypt with rotated v2");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn subject_vault_rewrap_all_enables_zero_downtime_kek_retirement() {
    let provider = Arc::new(LocalKekProvider::new());
    provider.provision_random_kek("kek-v1");
    provider.provision_random_kek("kek-v2");

    let mut vault = SubjectVault::new(provider.clone(), "kek-v1");
    let rec = vault
        .encrypt_field("cust-1", "email", b"alice@example.com")
        .expect("encrypt email");
    assert_eq!(rec.key_id, "kek-v1");

    let rewrapped = vault.rewrap_all("kek-v2").expect("rewrap all subjects");
    assert_eq!(rewrapped, 1);
    assert_eq!(vault.rewrap_all("kek-v2").expect("idempotent rewrap"), 0);

    // Retire kek-v1 -> original ciphertext record STILL decrypts seamlessly!
    assert!(provider.remove_kek("kek-v1"));
    let plain = vault.decrypt_field(&rec).expect("decrypt after v1 retired");
    assert_eq!(plain, b"alice@example.com");

    // Persistence round-trip keeps per-subject KEK mapping intact.
    let dir = std::env::temp_dir().join(format!("autol_sv_rewrap_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("subject_vault.json");
    vault.save_to_path(&path).expect("save atomically");
    let reloaded = SubjectVault::load_from_path(provider.clone(), "kek-v2", &path).expect("reload");
    assert_eq!(reloaded.decrypt_field(&rec).unwrap(), b"alice@example.com");

    // Snapshot missing explicit dek_key_ids must fail closed (no legacy fallback shim).
    let legacy_bytes = br#"{"deks":{"cust-1":[1,2,3]},"dek_key_ids":{},"shredded":[]}"#;
    assert!(matches!(
        reloaded.apply_replicated_snapshot(legacy_bytes, None),
        Err(KmsError::ProviderError(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}
