use edl_kms::{
    EncryptedEnvelopeFooter, EnvelopeCipher, EnvelopeEngine, KmsError, KmsProvider,
    MockKmsProvider,
};
use std::sync::Arc;

#[test]
fn test_cipher_encrypt_decrypt_roundtrip() {
    let key = [0x42u8; 32];
    let nonce = [0x13u8; 12];
    let aad = b"tenant-finance-wal-segment-001";
    let plaintext = b"CRITICAL_FINANCIAL_TRANSACTION_STATE_PAYLOAD_1000000_USD";

    let (ciphertext, tag) = EnvelopeCipher::encrypt(&key, &nonce, aad, plaintext).expect("encrypt");
    assert_ne!(ciphertext, plaintext);
    assert_eq!(ciphertext.len(), plaintext.len());

    let decrypted = EnvelopeCipher::decrypt(&key, &nonce, aad, &ciphertext, &tag)
        .expect("Decryption should succeed");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_cipher_tampering_detection() {
    let key = [0x77u8; 32];
    let nonce = [0x88u8; 12];
    let aad = b"context-aad";
    let plaintext = b"Hello, Zero-Trust Enterprise!";

    let (mut ciphertext, tag) = EnvelopeCipher::encrypt(&key, &nonce, aad, plaintext).expect("encrypt");

    // 1. Bit flip in ciphertext
    ciphertext[0] ^= 0x01;
    let err = EnvelopeCipher::decrypt(&key, &nonce, aad, &ciphertext, &tag).unwrap_err();
    assert_eq!(err, KmsError::DecryptionFailed);
    ciphertext[0] ^= 0x01; // Restore

    // 2. Tampered AAD
    let wrong_aad = b"hacked-context-aad";
    let err2 = EnvelopeCipher::decrypt(&key, &nonce, wrong_aad, &ciphertext, &tag).unwrap_err();
    assert_eq!(err2, KmsError::DecryptionFailed);

    // 3. Wrong nonce
    let wrong_nonce = [0x99u8; 12];
    let err3 = EnvelopeCipher::decrypt(&key, &wrong_nonce, aad, &ciphertext, &tag).unwrap_err();
    assert_eq!(err3, KmsError::DecryptionFailed);

    // 4. Tampered tag
    let mut bad_tag = tag;
    bad_tag[15] ^= 0x80;
    let err4 = EnvelopeCipher::decrypt(&key, &nonce, aad, &ciphertext, &bad_tag).unwrap_err();
    assert_eq!(err4, KmsError::DecryptionFailed);
}

/// RFC 8439 Section 2.8.2 AEAD_CHACHA20_POLY1305 test vector.
#[test]
fn test_cipher_matches_rfc8439_vector() {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 0x80 + i as u8;
    }
    let nonce = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
    let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    let (ciphertext, tag) = EnvelopeCipher::encrypt(&key, &nonce, &aad, plaintext).expect("encrypt");
    assert_eq!(
        &ciphertext[..16],
        &[0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2]
    );
    assert_eq!(
        tag,
        [0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91]
    );
}

#[test]
fn test_local_kek_provider_from_hex() {
    let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let provider = edl_kms::LocalKekProvider::from_hex("kek-v1", hex).expect("valid hex KEK");
    let dk = provider.generate_data_key("kek-v1").expect("DEK");
    assert_eq!(provider.unwrap_key("kek-v1", &dk.wrapped).expect("unwrap"), dk.plaintext);

    // Same KEK material in a fresh provider (process restart) can unwrap the DEK.
    let restarted = edl_kms::LocalKekProvider::from_hex("kek-v1", hex).expect("valid hex KEK");
    assert_eq!(restarted.unwrap_key("kek-v1", &dk.wrapped).expect("unwrap"), dk.plaintext);

    assert!(edl_kms::LocalKekProvider::from_hex("kek-v1", "abcd").is_err());
    assert!(edl_kms::LocalKekProvider::from_hex("kek-v1", &"zz".repeat(32)).is_err());
}

#[test]
fn test_mock_kms_provider_envelope_cycle() {
    let provider = MockKmsProvider::new();
    let kek_id = provider.provision_random_kek("master-kek-2026");

    let data_key = provider
        .generate_data_key(&kek_id)
        .expect("DEK generation succeeds");
    assert_ne!(data_key.plaintext, [0u8; 32]);
    assert_eq!(data_key.wrapped.len(), 60);

    let unwrapped = provider
        .unwrap_key(&kek_id, &data_key.wrapped)
        .expect("Unwrapping succeeds");
    assert_eq!(unwrapped, data_key.plaintext);

    // Non-existent KEK error
    let err = provider.unwrap_key("non-existent-kek", &data_key.wrapped).unwrap_err();
    assert!(matches!(err, KmsError::KeyNotFound(_)));
}

#[test]
fn test_envelope_footer_binary_serialization() {
    let footer = EncryptedEnvelopeFooter {
        key_id: "corp-master-kek-v1".to_string(),
        wrapped_dek: vec![0xaa; 60],
        nonce: [0x55; 12],
        tag: [0x77; 16],
    };

    let encoded = footer.encode();
    let decoded = EncryptedEnvelopeFooter::decode(&encoded).expect("Decode valid footer");
    assert_eq!(decoded, footer);

    // Corrupted magic
    let mut corrupted = encoded.clone();
    corrupted[0] = b'X';
    let err = EncryptedEnvelopeFooter::decode(&corrupted).unwrap_err();
    assert!(matches!(err, KmsError::CorruptedEnvelope(_)));
}

#[test]
fn test_envelope_engine_end_to_end() {
    let mock_kms = Arc::new(MockKmsProvider::new());
    let kek_id = mock_kms.provision_random_kek("enterprise-kek-finance");
    let engine = EnvelopeEngine::new(mock_kms.clone(), kek_id);

    let original_payload = b"{\"marking\": [{\"place\": 1, \"tokens\": 5000000}]}";
    let aad = b"sstable-000042.sst";

    // Encrypt
    let (ciphertext, footer) = engine
        .encrypt_payload(original_payload, aad)
        .expect("Encryption succeeds");
    assert_ne!(ciphertext, original_payload);

    // Decrypt
    let decrypted = engine
        .decrypt_payload(&ciphertext, &footer, aad)
        .expect("Decryption succeeds");
    assert_eq!(decrypted, original_payload);

    // Tampered payload fails
    let mut tampered = ciphertext.clone();
    tampered[10] ^= 0xff;
    let err = engine.decrypt_payload(&tampered, &footer, aad).unwrap_err();
    assert_eq!(err, KmsError::DecryptionFailed);
}
