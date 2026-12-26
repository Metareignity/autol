//! Tests for external Vault Transit KMS provider and integration with SubjectVault.

use edl_kms::vault::{b64_decode, b64_encode, VaultHttpTransport, VaultTransitConfig, VaultTransitKmsProvider};
use edl_kms::{KmsError, KmsProvider, SubjectVault};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Debug, Default)]
struct MockVault {
    store: Mutex<HashMap<String, Vec<u8>>>,
    seen_urls: Mutex<Vec<String>>,
}

impl VaultHttpTransport for MockVault {
    fn post_json(
        &self,
        url: &str,
        vault_token: &str,
        _namespace: Option<&str>,
        body: &Value,
    ) -> Result<Value, KmsError> {
        assert_eq!(vault_token, "s.test_vault_token");
        self.seen_urls.lock().unwrap().push(url.to_string());
        let mut store = self.store.lock().unwrap();
        if url.contains("/datakey/plaintext/") {
            let dek = vec![0x42u8; 32];
            let handle = format!("vault:v1:dek_{}", store.len() + 1);
            store.insert(handle.clone(), dek.clone());
            Ok(json!({ "data": { "plaintext": b64_encode(&dek), "ciphertext": handle } }))
        } else if url.contains("/encrypt/") {
            let plain = b64_decode(body["plaintext"].as_str().unwrap())?;
            let handle = format!("vault:v1:enc_{}", store.len() + 1);
            store.insert(handle.clone(), plain);
            Ok(json!({ "data": { "ciphertext": handle } }))
        } else if url.contains("/decrypt/") {
            let handle = body["ciphertext"].as_str().unwrap();
            let plain = store.get(handle).ok_or(KmsError::DecryptionFailed)?;
            Ok(json!({ "data": { "plaintext": b64_encode(plain) } }))
        } else {
            Err(KmsError::ProviderError(format!("unexpected url: {url}")))
        }
    }
}

#[test]
fn vault_transit_redacts_token_and_round_trips_subject_vault() {
    let provider = VaultTransitKmsProvider::new(
        VaultTransitConfig::new("https://vault.internal:8200").with_namespace("autol"),
        "s.test_vault_token",
        Box::new(MockVault::default()),
    );
    let dbg = format!("{provider:?}");
    assert!(!dbg.contains("s.test_vault_token"));
    assert!(dbg.contains("[REDACTED]"));

    let wrapped = provider.wrap_key("autol-kek", &[9u8; 32]).unwrap();
    assert_eq!(provider.unwrap_key("autol-kek", &wrapped).unwrap(), vec![9u8; 32]);

    // End-to-end SubjectVault crypto-shredding backed by Vault Transit
    let sv = SubjectVault::new(Arc::new(provider), "autol-kek");
    let sealed = sv.encrypt_field("cust_99", "email", b"cust@corp.example").unwrap();
    assert_eq!(sv.decrypt_field(&sealed).unwrap(), b"cust@corp.example");
    assert!(sv.shred_subject("cust_99"));
    assert!(sv.decrypt_field(&sealed).is_err());
}
