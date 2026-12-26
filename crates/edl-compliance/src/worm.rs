use crate::error::ComplianceError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn hash_hex(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{:02x}", b)).collect()
}

fn merkle_leaf_hash(entry_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(entry_hash);
    hasher.finalize().into()
}

fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// An immutable, tamper-evident audit record conforming to SEC Rule 17a-4 and FINRA WORM requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormRecord {
    pub sequence: u64,
    pub timestamp_sec: u64,
    pub event_type: String,
    pub actor_subject: String,
    pub payload_json: String,
    pub prev_hash: [u8; 32],
    pub entry_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steward_signature: Option<Vec<u8>>,
}

impl WormRecord {
    /// Compute the cryptographic SHA-256 digest over this record's canonical length-prefixed fields.
    /// Length-prefixing prevents boundary-shift collisions between variable-length fields.
    pub fn compute_digest(
        sequence: u64,
        timestamp_sec: u64,
        event_type: &str,
        actor_subject: &str,
        payload_json: &str,
        prev_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(sequence.to_be_bytes());
        hasher.update(timestamp_sec.to_be_bytes());
        for field in [
            event_type.as_bytes(),
            actor_subject.as_bytes(),
            payload_json.as_bytes(),
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hasher.update(prev_hash);
        hasher.finalize().into()
    }

    /// Verify signature if present.
    pub fn verify_signature(&self, public_key: &VerifyingKey) -> Result<(), ComplianceError> {
        if let Some(ref sig_bytes) = self.steward_signature {
            if sig_bytes.len() != 64 {
                return Err(ComplianceError::InvalidStewardSignature {
                    sequence: self.sequence,
                });
            }
            let arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
                ComplianceError::InvalidStewardSignature {
                    sequence: self.sequence,
                }
            })?;
            let sig = Signature::from_bytes(&arr);
            public_key
                .verify(&self.entry_hash, &sig)
                .map_err(|_| ComplianceError::InvalidStewardSignature {
                    sequence: self.sequence,
                })?;
        }
        Ok(())
    }
}

/// Tamper-evident, forward-secure Write-Once-Read-Many (WORM) audit journal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WormAuditJournal {
    records: Vec<WormRecord>,
    last_hash: [u8; 32],
    #[serde(skip)]
    wal_path: Option<std::path::PathBuf>,
}

impl WormAuditJournal {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            last_hash: [0u8; 32],
            wal_path: None,
        }
    }

    /// Creates a persistent WORM audit journal backed by an append-only JSONL file.
    /// Existing records are replayed and their sequence continuity + SHA-256 hash chain are
    /// verified on load. I/O read errors fail closed rather than silently truncating history.
    pub fn with_persistence<P: AsRef<std::path::Path>>(path: P) -> Result<Self, ComplianceError> {
        use std::io::{BufRead, BufReader};
        let p = path.as_ref().to_path_buf();
        let mut journal = Self {
            records: Vec::new(),
            last_hash: [0u8; 32],
            wal_path: Some(p.clone()),
        };
        if p.exists() {
            let file = std::fs::File::open(&p).map_err(|e| {
                ComplianceError::Io(format!("Failed opening WORM journal: {}", e))
            })?;
            for line_res in BufReader::new(file).lines() {
                let line = line_res.map_err(|e| {
                    ComplianceError::Io(format!("Failed reading WORM journal line: {}", e))
                })?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rec: WormRecord = serde_json::from_str(trimmed).map_err(|e| {
                    ComplianceError::Serialization(format!("Corrupt WORM JSONL record: {}", e))
                })?;
                let expected_seq = journal.records.len() as u64;
                if rec.sequence != expected_seq || rec.prev_hash != journal.last_hash {
                    return Err(ComplianceError::TamperedHashChain {
                        sequence: rec.sequence,
                        expected_prev: hash_hex(&journal.last_hash),
                        found_prev: hash_hex(&rec.prev_hash),
                    });
                }
                journal.last_hash = rec.entry_hash;
                journal.records.push(rec);
            }
            journal.verify_integrity()?;
        }
        Ok(journal)
    }

    pub fn wal_path(&self) -> Option<std::path::PathBuf> {
        self.wal_path.clone()
    }

    fn persist_record(&self, record: &WormRecord) {
        use std::io::Write;
        let Some(ref p) = self.wal_path else {
            return;
        };
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            if let Ok(line) = serde_json::to_string(record) {
                let _ = writeln!(file, "{}", line);
                let _ = file.sync_data();
            }
        }
    }

    /// Idempotently applies a replicated WORM record received from Raft consensus after verifying
    /// its sequence continuity and SHA-256 hash chain link.
    pub fn apply_replicated_line(&mut self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Ok(rec) = serde_json::from_str::<WormRecord>(trimmed) else {
            return false;
        };
        if rec.sequence != self.records.len() as u64 || rec.prev_hash != self.last_hash {
            return false;
        }
        let expected = WormRecord::compute_digest(
            rec.sequence,
            rec.timestamp_sec,
            &rec.event_type,
            &rec.actor_subject,
            &rec.payload_json,
            &rec.prev_hash,
        );
        if rec.entry_hash != expected {
            return false;
        }
        self.last_hash = rec.entry_hash;
        self.persist_record(&rec);
        self.records.push(rec);
        true
    }

    /// Append a new immutable entry to the WORM journal.
    pub fn append(
        &mut self,
        timestamp_sec: u64,
        event_type: impl Into<String>,
        actor_subject: impl Into<String>,
        payload_json: impl Into<String>,
        steward_key: Option<&SigningKey>,
    ) -> WormRecord {
        let sequence = self.records.len() as u64;
        let event_type_str = event_type.into();
        let actor_str = actor_subject.into();
        let payload_str = payload_json.into();

        let entry_hash = WormRecord::compute_digest(
            sequence,
            timestamp_sec,
            &event_type_str,
            &actor_str,
            &payload_str,
            &self.last_hash,
        );

        let steward_signature = steward_key.map(|key| key.sign(&entry_hash).to_bytes().to_vec());

        let record = WormRecord {
            sequence,
            timestamp_sec,
            event_type: event_type_str,
            actor_subject: actor_str,
            payload_json: payload_str,
            prev_hash: self.last_hash,
            entry_hash,
            steward_signature,
        };

        self.last_hash = entry_hash;
        self.persist_record(&record);
        self.records.push(record.clone());
        record
    }

    /// Scrubs sensitive fields, high-confidence secret tokens, and Luhn-valid payment card
    /// numbers (PANs) before hashing and appending to the immutable WORM journal.
    #[allow(clippy::too_many_arguments)]
    pub fn append_scrubbed(
        &mut self,
        timestamp_sec: u64,
        event_type: impl Into<String>,
        actor_subject: impl Into<String>,
        payload_json: &str,
        sensitive_fields: &[&str],
        subject_ref: &str,
        steward_key: Option<&SigningKey>,
    ) -> WormRecord {
        let secret_clean = crate::pii::redact_common_secrets(payload_json);
        let pan_clean = crate::pii::redact_luhn_pans(&secret_clean);
        let scrubbed = crate::pii::scrub_sensitive_payload(&pan_clean, sensitive_fields, subject_ref);
        self.append(timestamp_sec, event_type, actor_subject, scrubbed, steward_key)
    }

    /// Retrieve all records in the journal.
    pub fn records(&self) -> &[WormRecord] {
        &self.records
    }

    /// Total entries in the journal.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the journal is empty.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Current head hash of the cryptographic hash chain.
    pub fn head_hash(&self) -> [u8; 32] {
        self.last_hash
    }

    /// Computes a domain-separated SHA-256 Merkle root over all journal entry hashes
    /// (`0x00` leaf prefix, `0x01` internal node prefix; odd node duplicated).
    /// Modeled after `codenotary/immudb`'s verifiable append-only history tree.
    pub fn merkle_root(&self) -> [u8; 32] {
        if self.records.is_empty() {
            return [0u8; 32];
        }
        let mut level: Vec<[u8; 32]> = self
            .records
            .iter()
            .map(|r| merkle_leaf_hash(&r.entry_hash))
            .collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                next.push(merkle_node_hash(&left, &right));
            }
            level = next;
        }
        level[0]
    }

    /// Produces a Merkle inclusion proof as `(sibling_hash, sibling_is_left)` steps
    /// from the leaf at `index` up to [`Self::merkle_root`].
    pub fn merkle_proof(&self, mut index: usize) -> Option<Vec<([u8; 32], bool)>> {
        if index >= self.records.len() {
            return None;
        }
        let mut level: Vec<[u8; 32]> = self
            .records
            .iter()
            .map(|r| merkle_leaf_hash(&r.entry_hash))
            .collect();
        let mut proof = Vec::new();
        while level.len() > 1 {
            if index.is_multiple_of(2) {
                let sibling = if index + 1 < level.len() {
                    level[index + 1]
                } else {
                    level[index]
                };
                proof.push((sibling, false));
            } else {
                proof.push((level[index - 1], true));
            }
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            for pair in level.chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                next.push(merkle_node_hash(&left, &right));
            }
            level = next;
            index /= 2;
        }
        Some(proof)
    }

    /// Verifies a Merkle inclusion proof produced by [`Self::merkle_proof`].
    pub fn verify_merkle_proof(
        entry_hash: &[u8; 32],
        proof: &[([u8; 32], bool)],
        expected_root: &[u8; 32],
    ) -> bool {
        let mut acc = merkle_leaf_hash(entry_hash);
        for (sibling, is_left) in proof {
            acc = if *is_left {
                merkle_node_hash(sibling, &acc)
            } else {
                merkle_node_hash(&acc, sibling)
            };
        }
        &acc == expected_root
    }

    /// Full verification pass: ensures contiguous sequence numbers and intact SHA-256 chain.
    pub fn verify_integrity(&self) -> Result<(), ComplianceError> {
        let mut expected_prev = [0u8; 32];

        for (idx, record) in self.records.iter().enumerate() {
            if record.sequence != idx as u64 {
                return Err(ComplianceError::TamperedHashChain {
                    sequence: record.sequence,
                    expected_prev: hash_hex(&expected_prev),
                    found_prev: hash_hex(&record.prev_hash),
                });
            }

            if record.prev_hash != expected_prev {
                return Err(ComplianceError::TamperedHashChain {
                    sequence: record.sequence,
                    expected_prev: hash_hex(&expected_prev),
                    found_prev: hash_hex(&record.prev_hash),
                });
            }

            let recomputed = WormRecord::compute_digest(
                record.sequence,
                record.timestamp_sec,
                &record.event_type,
                &record.actor_subject,
                &record.payload_json,
                &record.prev_hash,
            );

            if recomputed != record.entry_hash {
                return Err(ComplianceError::CorruptedRecordDigest {
                    sequence: record.sequence,
                });
            }

            expected_prev = record.entry_hash;
        }

        if self.last_hash != expected_prev {
            return Err(ComplianceError::TamperedHashChain {
                sequence: self.records.len() as u64,
                expected_prev: hash_hex(&expected_prev),
                found_prev: hash_hex(&self.last_hash),
            });
        }

        Ok(())
    }
}
