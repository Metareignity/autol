use edl_storage::{BloomFilter, DurableWal, StorageEngine};
use std::fs;
use std::path::PathBuf;

fn temp_storage_dir(test_name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("autol_storage_test_{}", test_name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_bloom_filter_zero_false_negatives() {
    let mut bloom = BloomFilter::new(1000, 0.01);
    for i in 0..1000 {
        let key = format!("user:account:{}", i);
        bloom.insert(key.as_bytes());
    }

    // Zero false negatives: every inserted key must return true
    for i in 0..1000 {
        let key = format!("user:account:{}", i);
        assert!(bloom.may_contain(key.as_bytes()), "False negative for key {}", key);
    }

    // False positives should be very low (< 3%)
    let mut false_positives = 0;
    for i in 1000..3000 {
        let key = format!("user:account:{}", i);
        if bloom.may_contain(key.as_bytes()) {
            false_positives += 1;
        }
    }
    let fp_rate = false_positives as f64 / 2000.0;
    assert!(fp_rate < 0.03, "False positive rate too high: {}", fp_rate);
}

#[test]
fn test_wal_append_sync_and_recover() {
    let dir = temp_storage_dir("wal_recovery");
    let wal_path = dir.join("test.wal");

    {
        let mut wal = DurableWal::open(&wal_path).expect("open wal");
        wal.append_put(b"k1", b"v1").expect("append put");
        wal.append_put(b"k2", b"v2").expect("append put");
        wal.append_delete(b"k1").expect("append delete");
        wal.append_put(b"k3", b"v3").expect("append put");
        wal.sync().expect("sync wal");
    }

    let recovered = DurableWal::recover(&wal_path).expect("recover wal");
    assert_eq!(recovered.len(), 4);
    assert_eq!(recovered[0], (b"k1".to_vec(), Some(b"v1".to_vec())));
    assert_eq!(recovered[1], (b"k2".to_vec(), Some(b"v2".to_vec())));
    assert_eq!(recovered[2], (b"k1".to_vec(), None)); // tombstone
    assert_eq!(recovered[3], (b"k3".to_vec(), Some(b"v3".to_vec())));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_storage_engine_lsm_flush_compaction_and_lookup() {
    let dir = temp_storage_dir("lsm_engine");

    {
        let mut engine = StorageEngine::open(&dir).expect("open storage engine");
        // Lower threshold to force flushes
        engine.set_memtable_threshold(256);

        // Insert batch of keys
        for i in 0..50 {
            let k = format!("place:token:{:04}", i);
            let v = format!("value_payload_{}", i);
            engine.put(k.as_bytes(), v.as_bytes()).expect("put");
        }

        // Verify keys can be read back from MemTable or SSTable
        for i in 0..50 {
            let k = format!("place:token:{:04}", i);
            let expected_val = format!("value_payload_{}", i);
            let val = engine.get(k.as_bytes()).expect("get").expect("found key");
            assert_eq!(val, expected_val.as_bytes());
        }

        // Flush active memtable to create SSTables
        engine.flush_memtable().expect("flush");
        assert!(engine.sstable_count() >= 1);

        // Delete some keys
        engine.delete(b"place:token:0005").expect("delete");
        engine.delete(b"place:token:0010").expect("delete");

        // Verify deleted keys return None
        assert_eq!(engine.get(b"place:token:0005").expect("get"), None);
        assert_eq!(engine.get(b"place:token:0010").expect("get"), None);

        // Non-deleted keys still exist
        assert!(engine.get(b"place:token:0000").expect("get").is_some());
        assert!(engine.get(b"place:token:0020").expect("get").is_some());

        // Insert more to create second SSTable
        for i in 50..100 {
            let k = format!("place:token:{:04}", i);
            let v = format!("value_payload_{}", i);
            engine.put(k.as_bytes(), v.as_bytes()).expect("put");
        }
        engine.flush_memtable().expect("flush 2");
        assert!(engine.sstable_count() >= 2);

        // Run compaction
        engine.compact().expect("compaction");
        assert_eq!(engine.sstable_count(), 1);

        // After compaction, tombstones are purged and active data persists
        assert_eq!(engine.get(b"place:token:0005").expect("get"), None);
        assert!(engine.get(b"place:token:0000").expect("get").is_some());
        assert!(engine.get(b"place:token:0099").expect("get").is_some());
    }

    // Test Crash Recovery: reopen engine from disk
    {
        let engine = StorageEngine::open(&dir).expect("reopen storage engine");
        assert!(engine.get(b"place:token:0000").expect("get").is_some());
        assert_eq!(engine.get(b"place:token:0005").expect("get"), None);
        assert!(engine.get(b"place:token:0099").expect("get").is_some());
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_encrypted_storage_engine_zero_plaintext_at_rest() {
    use edl_kms::{EncryptedEnvelopeFooter, EnvelopeEngine, MockKmsProvider};
    use edl_storage::EnvelopeSealer;
    use std::sync::Arc;

    #[derive(Debug)]
    struct TestKmsSealer(Arc<EnvelopeEngine>);
    impl EnvelopeSealer for TestKmsSealer {
        fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), edl_storage::StorageError> {
            let (ct, footer) = self
                .0
                .encrypt_payload(plaintext, aad)
                .map_err(|e| edl_storage::StorageError::Encryption(e.to_string()))?;
            Ok((ct, footer.encode()))
        }
        fn unseal(&self, ciphertext: &[u8], footer: &[u8], aad: &[u8]) -> Result<Vec<u8>, edl_storage::StorageError> {
            let decoded = EncryptedEnvelopeFooter::decode(footer)
                .map_err(|e| edl_storage::StorageError::Encryption(e.to_string()))?;
            self.0
                .decrypt_payload(ciphertext, &decoded, aad)
                .map_err(|e| edl_storage::StorageError::Encryption(e.to_string()))
        }
    }

    let dir = temp_storage_dir("kms_encrypted_lsm");
    let kms = Arc::new(MockKmsProvider::new());
    let kek_id = kms.provision_random_kek("enterprise-kek-finance-2026");
    let envelope_engine: Arc<dyn EnvelopeSealer> =
        Arc::new(TestKmsSealer(Arc::new(EnvelopeEngine::new(kms.clone(), kek_id))));

    let secret_key = b"treasury:vault:0001";
    let secret_val = b"HIGHLY_CONFIDENTIAL_100_MILLION_USD_DEPOSIT";

    {
        let engine = StorageEngine::open_encrypted(&dir, envelope_engine.clone())
            .expect("open encrypted engine");
        assert!(engine.is_encrypted());

        engine.put(secret_key, secret_val).expect("put sensitive key");
        engine.flush_memtable().expect("flush memtable to encrypted SSTable");

        let retrieved = engine.get(secret_key).expect("get").expect("found key");
        assert_eq!(retrieved, secret_val);
    }

    // Inspect files directly on disk to prove zero-plaintext at rest
    let entries = fs::read_dir(&dir).unwrap();
    let mut found_sst = false;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("sst") {
            found_sst = true;
            let raw_disk_bytes = fs::read(&path).expect("read raw sst from disk");

            // Zero-plaintext guarantee: secret string must not exist anywhere on disk
            let secret_val_slice = secret_val.as_slice();
            let has_leak = raw_disk_bytes
                .windows(secret_val_slice.len())
                .any(|window| window == secret_val_slice);
            assert!(!has_leak, "Plaintext value leak detected in raw SSTable on disk!");

            let secret_key_slice = secret_key.as_slice();
            let key_leak = raw_disk_bytes
                .windows(secret_key_slice.len())
                .any(|window| window == secret_key_slice);
            assert!(!key_leak, "Plaintext key leak detected in raw SSTable on disk!");
        }
    }
    assert!(found_sst, "Expected at least one SSTable on disk");

    // Reopen without KMS provider must fail or refuse to decrypt
    let unencrypted_attempt = StorageEngine::open(&dir);
    assert!(unencrypted_attempt.is_err() || unencrypted_attempt.unwrap().get(secret_key).is_err());

    // Reopen with valid KMS key succeeds seamlessly
    {
        let engine = StorageEngine::open_encrypted(&dir, envelope_engine)
            .expect("reopen with valid KMS succeeds");
        let retrieved = engine.get(secret_key).expect("get").expect("found key");
        assert_eq!(retrieved, secret_val);
    }

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_open_over_1100_legacy_sstables_without_emfile_and_auto_compacts() {
    use edl_storage::manifest::MANIFEST_FILE;
    use edl_storage::SSTableWriter;

    let dir = temp_storage_dir("many_sstables_no_emfile");
    let count = 1100u64;

    // Simulate a legacy pre-MANIFEST directory with 1,100 unencrypted SSTables (> ulimit -n 1024).
    for i in 1..=count {
        let k = format!("k:{i:04}").into_bytes();
        let v = Some(format!("v:{i:04}").into_bytes());
        let path = dir.join(format!("sst_{i:06}.sst"));
        SSTableWriter::new(path)
            .write_entries(vec![(&k, &v)])
            .expect("write legacy sst");
    }

    let reopened = StorageEngine::open(&dir).expect("reopen 1,100 SSTables without EMFILE");
    assert!(dir.join(MANIFEST_FILE).is_file(), "MANIFEST must be created on boot");
    assert_eq!(
        reopened.sstable_count(),
        1,
        "legacy pile above compaction threshold must auto-compact into 1 SSTable"
    );
    assert_eq!(reopened.get(b"k:0001").expect("get first"), Some(b"v:0001".to_vec()));
    assert_eq!(reopened.get(b"k:0550").expect("get middle"), Some(b"v:0550".to_vec()));
    assert_eq!(reopened.get(b"k:1100").expect("get last"), Some(b"v:1100".to_vec()));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_manifest_cleans_orphans_and_fails_closed_on_corruption() {
    use edl_storage::manifest::MANIFEST_FILE;
    use edl_storage::StorageError;

    let dir = temp_storage_dir("manifest_orphans_and_corrupt");
    {
        let engine = StorageEngine::open(&dir).expect("open");
        engine.put(b"alpha", b"1").expect("put");
        engine.flush_memtable().expect("flush");
    }
    assert!(dir.join(MANIFEST_FILE).is_file());

    // Drop an orphaned .tmp file and an unlisted sst file as if a crash hit mid-flush.
    let orphan_tmp = dir.join("sst_000099.sst.tmp");
    let orphan_sst = dir.join("sst_000099.sst");
    fs::write(&orphan_tmp, b"partial-junk").unwrap();
    fs::write(&orphan_sst, b"unlisted-junk").unwrap();

    {
        let engine = StorageEngine::open(&dir).expect("reopen cleans orphans");
        assert!(!orphan_tmp.exists(), "orphan .tmp must be deleted");
        assert!(!orphan_sst.exists(), "unlisted .sst must be deleted");
        assert_eq!(engine.get(b"alpha").expect("get"), Some(b"1".to_vec()));
    }

    // Corrupt MANIFEST by flipping 1 byte -> must fail closed.
    let mpath = dir.join(MANIFEST_FILE);
    let mut raw = fs::read(&mpath).unwrap();
    raw[0] ^= 0xFF;
    fs::write(&mpath, raw).unwrap();
    assert!(matches!(
        StorageEngine::open(&dir),
        Err(StorageError::CorruptedManifest(_))
    ));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_wal_truncates_partial_tail_and_rejects_corrupt_checksum() {
    use edl_storage::{DurableWal, StorageError};
    use std::io::Write;

    let dir = temp_storage_dir("wal_partial_tail");
    let wal_path = dir.join("current.wal");
    {
        let mut wal = DurableWal::open(&wal_path).expect("open wal");
        wal.append_put(b"k1", b"v1").expect("put 1");
        wal.append_put(b"k2", b"v2").expect("put 2");
        wal.sync().expect("sync");
    }
    let valid_len = fs::metadata(&wal_path).unwrap().len();

    // Append a partial record simulating power loss mid-write.
    {
        let mut f = fs::OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&20u32.to_le_bytes()).unwrap();
        f.write_all(b"half").unwrap();
        f.sync_all().unwrap();
    }
    let recovered = DurableWal::recover(&wal_path).expect("partial tail recovers cleanly");
    assert_eq!(
        recovered,
        vec![
            (b"k1".to_vec(), Some(b"v1".to_vec())),
            (b"k2".to_vec(), Some(b"v2".to_vec())),
        ]
    );
    assert_eq!(
        fs::metadata(&wal_path).unwrap().len(),
        valid_len,
        "truncated partial tail must be trimmed back to last valid offset"
    );

    // Corrupt a byte inside a complete record -> must fail closed.
    let mut bytes = fs::read(&wal_path).unwrap();
    bytes[5] ^= 0x01;
    fs::write(&wal_path, bytes).unwrap();
    assert!(matches!(
        DurableWal::recover(&wal_path),
        Err(StorageError::CorruptedWal(_))
    ));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn test_auto_compaction_triggers_on_flush_threshold() {
    let dir = temp_storage_dir("auto_compact_flush");
    let mut engine = StorageEngine::open(&dir).expect("open");
    engine.set_compaction_threshold(3);

    for i in 0..10u32 {
        engine
            .put(format!("k:{i}").as_bytes(), format!("v:{i}").as_bytes())
            .expect("put");
        engine.flush_memtable().expect("flush");
        assert!(
            engine.sstable_count() <= 3,
            "sstable_count ({}) must never stay above threshold (3)",
            engine.sstable_count()
        );
    }

    for i in 0..10u32 {
        assert_eq!(
            engine.get(format!("k:{i}").as_bytes()).expect("get"),
            Some(format!("v:{i}").into_bytes())
        );
    }

    let _ = fs::remove_dir_all(dir);
}
