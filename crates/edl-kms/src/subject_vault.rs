//! Per-subject DEK vault with crypto-shredding for GDPR / CCPA / DPDP / HIPAA right to erasure,
//! plus OpenBao Transit-style KEK tracking and zero-downtime `rewrap_all`.
//!
//! Sensitive fields (`@pii`, `@phi`, `@cui`) are encrypted under a subject-specific 256-bit DEK
//! wrapped by any [`KmsProvider`]. Calling [`SubjectVault::shred_subject`] permanently removes the
//! subject's wrapped DEK so every encrypted record for that subject becomes unrecoverable while
//! immutable WORM audit hash chains stay intact.

use crate::cipher::EnvelopeCipher;
use crate::error::KmsError;
use crate::provider::KmsProvider;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::{Arc, RwLock};

/// Ciphertext record stored outside the immutable WORM journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSubjectField {
    pub subject_ref: String,
    pub field_name: String,
    pub key_id: String,
    pub nonce: [u8; EnvelopeCipher::NONCE_LEN],
    pub tag: [u8; EnvelopeCipher::TAG_LEN],
    pub ciphertext: Vec<u8>,
}

/// Thread-safe vault managing per-subject wrapped DEKs, KEK rotation/rewrap, and irreversible
/// crypto-shredding.
#[derive(Debug, Clone)]
pub struct SubjectVault {
    kms: Arc<dyn KmsProvider>,
    kek_id: String,
    deks: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    /// Per-subject KEK ID that actually wrapped that subject's DEK (enables zero-downtime rotation).
    dek_key_ids: Arc<RwLock<HashMap<String, String>>>,
    shredded: Arc<RwLock<HashSet<String>>>,
}

impl SubjectVault {
    pub fn new(kms: Arc<dyn KmsProvider>, kek_id: impl Into<String>) -> Self {
        Self {
            kms,
            kek_id: kek_id.into(),
            deks: Arc::new(RwLock::new(HashMap::new())),
            dek_key_ids: Arc::new(RwLock::new(HashMap::new())),
            shredded: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    fn effective_kek_for(&self, subject_ref: &str) -> String {
        self.dek_key_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(subject_ref)
            .cloned()
            .unwrap_or_else(|| self.kek_id.clone())
    }

    fn get_or_create_dek(&self, subject_ref: &str) -> Result<([u8; 32], String), KmsError> {
        if self
            .shredded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(subject_ref)
        {
            return Err(KmsError::ProviderError(format!(
                "Subject '{subject_ref}' has been crypto-shredded"
            )));
        }
        if let Some(wrapped) = self
            .deks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(subject_ref)
            .cloned()
        {
            let wrapping_kek = self.effective_kek_for(subject_ref);
            let mut plain = self.kms.unwrap_key(&wrapping_kek, &wrapped)?;
            if plain.len() != 32 {
                plain.fill(0);
                return Err(KmsError::DecryptionFailed);
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&plain);
            plain.fill(0);
            return Ok((arr, wrapping_kek));
        }
        let dk = self.kms.generate_data_key(&self.kek_id)?;
        let arr = dk.plaintext;
        let wrapped = dk.wrapped.clone();
        self.deks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(subject_ref.to_string(), wrapped);
        self.dek_key_ids
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(subject_ref.to_string(), self.kek_id.clone());
        Ok((arr, self.kek_id.clone()))
    }

    /// Encrypts a sensitive field value under `subject_ref`'s DEK with AAD binding subject + field.
    pub fn encrypt_field(
        &self,
        subject_ref: &str,
        field_name: &str,
        plaintext: &[u8],
    ) -> Result<EncryptedSubjectField, KmsError> {
        let (mut dek, wrapping_kek) = self.get_or_create_dek(subject_ref)?;
        let mut nonce = [0u8; EnvelopeCipher::NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let aad = format!("{subject_ref}:{field_name}");
        let res = EnvelopeCipher::encrypt(&dek, &nonce, aad.as_bytes(), plaintext);
        dek.fill(0);
        let (ciphertext, tag) = res?;
        Ok(EncryptedSubjectField {
            subject_ref: subject_ref.to_string(),
            field_name: field_name.to_string(),
            key_id: wrapping_kek,
            nonce,
            tag,
            ciphertext,
        })
    }

    /// Decrypts a field encrypted with [`Self::encrypt_field`]. Fails after [`Self::shred_subject`].
    /// Works seamlessly across KEK rotations because it unwraps using the subject's current KEK ID.
    pub fn decrypt_field(&self, rec: &EncryptedSubjectField) -> Result<Vec<u8>, KmsError> {
        let wrapped = self
            .deks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&rec.subject_ref)
            .cloned()
            .ok_or_else(|| {
                KmsError::ProviderError(format!(
                    "Subject DEK unavailable (missing or shredded): {}",
                    rec.subject_ref
                ))
            })?;
        let wrapping_kek = self
            .dek_key_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&rec.subject_ref)
            .cloned()
            .unwrap_or_else(|| rec.key_id.clone());
        let mut plain = self.kms.unwrap_key(&wrapping_kek, &wrapped)?;
        if plain.len() != 32 {
            plain.fill(0);
            return Err(KmsError::DecryptionFailed);
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&plain);
        plain.fill(0);
        let aad = format!("{}:{}", rec.subject_ref, rec.field_name);
        let res = EnvelopeCipher::decrypt(&dek, &rec.nonce, aad.as_bytes(), &rec.ciphertext, &rec.tag);
        dek.fill(0);
        res
    }

    /// Re-wraps every active subject's DEK under `new_kek_id` without decrypting or modifying any
    /// stored field ciphertext (zero-downtime KEK rotation). Returns the number of DEKs rewrapped.
    pub fn rewrap_all(&mut self, new_kek_id: impl Into<String>) -> Result<usize, KmsError> {
        let target = new_kek_id.into();
        let target = target.trim().to_string();
        if target.is_empty() {
            return Err(KmsError::ProviderError(
                "Target kek_id for rewrap must not be empty".to_string(),
            ));
        }

        let entries: Vec<(String, Vec<u8>, String)> = {
            let deks = self.deks.read().unwrap_or_else(|e| e.into_inner());
            let kids = self.dek_key_ids.read().unwrap_or_else(|e| e.into_inner());
            deks.iter()
                .map(|(s, w)| {
                    let kid = kids.get(s).cloned().unwrap_or_else(|| self.kek_id.clone());
                    (s.clone(), w.clone(), kid)
                })
                .collect()
        };

        let mut rewrapped_updates = Vec::new();
        for (subj, wrapped, old_kid) in entries {
            if old_kid == target {
                continue;
            }
            let mut plain = self.kms.unwrap_key(&old_kid, &wrapped)?;
            if plain.len() != 32 {
                let got = plain.len();
                plain.fill(0);
                return Err(KmsError::InvalidKeyLength { expected: 32, got });
            }
            let wrap_res = self.kms.wrap_key(&target, &plain);
            plain.fill(0);
            let new_wrapped = wrap_res?;
            rewrapped_updates.push((subj, new_wrapped));
        }

        let count = rewrapped_updates.len();
        {
            let mut deks = self.deks.write().unwrap_or_else(|e| e.into_inner());
            let mut kids = self.dek_key_ids.write().unwrap_or_else(|e| e.into_inner());
            for (subj, new_wrapped) in rewrapped_updates {
                if let Some(mut old) = deks.insert(subj.clone(), new_wrapped) {
                    old.fill(0);
                }
                kids.insert(subj, target.clone());
            }
        }
        self.kek_id = target;
        Ok(count)
    }

    /// Irreversibly destroys the subject's wrapped DEK (crypto-shredding).
    /// Returns `true` if a key was present and erased.
    pub fn shred_subject(&self, subject_ref: &str) -> bool {
        let removed = self
            .deks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(subject_ref)
            .map(|mut buf| {
                buf.fill(0);
                true
            })
            .unwrap_or(false);
        self.dek_key_ids
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(subject_ref);
        self.shredded
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(subject_ref.to_string());
        removed
    }

    pub fn is_shredded(&self, subject_ref: &str) -> bool {
        self.shredded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(subject_ref)
    }

    /// Persists only KEK-wrapped DEKs, their wrapping KEK IDs, and the shredded subject set
    /// atomically (`flush` + `sync_all` + `rename` + Unix dir `fsync`).
    /// Plaintext DEKs are never written to disk.
    pub fn save_to_path(&self, path: &std::path::Path) -> Result<(), KmsError> {
        let json = self.snapshot_json_bytes()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| KmsError::ProviderError(e.to_string()))?;
        }
        static SUBJECT_VAULT_TMP_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let seq = SUBJECT_VAULT_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_name = format!(
            "{}.{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("subject_vault.json"),
            std::process::id(),
            seq
        );
        let tmp = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
            _ => std::path::PathBuf::from(tmp_name),
        };
        let write_res = (|| -> std::io::Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)?;
            file.write_all(&json)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(KmsError::ProviderError(e.to_string()));
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(KmsError::ProviderError(e.to_string()));
        }
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }

    /// Serializes KEK-wrapped DEKs, their wrapping KEK IDs, and the shredded set as a single JSON
    /// snapshot for Raft replication. Plaintext DEKs are never emitted.
    pub fn snapshot_json_bytes(&self) -> Result<Vec<u8>, KmsError> {
        #[derive(Serialize)]
        struct Snapshot {
            kek_id: String,
            deks: HashMap<String, Vec<u8>>,
            dek_key_ids: HashMap<String, String>,
            shredded: Vec<String>,
        }
        let deks = self.deks.read().unwrap_or_else(|e| e.into_inner()).clone();
        let dek_key_ids = self
            .dek_key_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut shredded: Vec<String> = self
            .shredded
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        shredded.sort();
        serde_json::to_vec_pretty(&Snapshot {
            kek_id: self.kek_id.clone(),
            deks,
            dek_key_ids,
            shredded,
        })
        .map_err(|e| KmsError::ProviderError(e.to_string()))
    }

    /// Monotonically merges a replicated `SubjectVault` snapshot received from Raft consensus.
    /// Shredded subjects are permanently removed even if an older snapshot contained their DEK.
    pub fn apply_replicated_snapshot(
        &self,
        bytes: &[u8],
        persist_path: Option<&std::path::Path>,
    ) -> Result<(), KmsError> {
        #[derive(Deserialize)]
        struct Snapshot {
            deks: HashMap<String, Vec<u8>>,
            dek_key_ids: HashMap<String, String>,
            shredded: Vec<String>,
        }
        let snap: Snapshot =
            serde_json::from_slice(bytes).map_err(|e| KmsError::ProviderError(e.to_string()))?;
        for subj in snap.deks.keys() {
            if !snap.dek_key_ids.contains_key(subj) {
                return Err(KmsError::ProviderError(format!(
                    "SubjectVault snapshot missing dek_key_id for subject '{}'",
                    subj
                )));
            }
        }
        {
            let mut shredded = self.shredded.write().unwrap_or_else(|e| e.into_inner());
            for s in snap.shredded {
                shredded.insert(s);
            }
            let mut deks = self.deks.write().unwrap_or_else(|e| e.into_inner());
            let mut kids = self.dek_key_ids.write().unwrap_or_else(|e| e.into_inner());
            for (subj, wrapped) in snap.deks {
                if !shredded.contains(&subj) {
                    if let Some(kid) = snap.dek_key_ids.get(&subj).cloned() {
                        deks.entry(subj.clone()).or_insert(wrapped);
                        kids.entry(subj).or_insert(kid);
                    }
                }
            }
            for s in shredded.iter() {
                if let Some(mut old) = deks.remove(s) {
                    old.fill(0);
                }
                kids.remove(s);
            }
        }
        if let Some(p) = persist_path {
            self.save_to_path(p)?;
        }
        Ok(())
    }

    /// Loads a persisted `SubjectVault` snapshot (KEK-wrapped DEKs + shredded set).
    pub fn load_from_path(
        kms: Arc<dyn KmsProvider>,
        kek_id: impl Into<String>,
        path: &std::path::Path,
    ) -> Result<Self, KmsError> {
        let kek_id = kek_id.into();
        if !path.exists() {
            return Ok(Self::new(kms, kek_id));
        }
        #[derive(Deserialize)]
        struct Snapshot {
            deks: HashMap<String, Vec<u8>>,
            dek_key_ids: HashMap<String, String>,
            shredded: Vec<String>,
        }
        let bytes = std::fs::read(path).map_err(|e| KmsError::ProviderError(e.to_string()))?;
        let snap: Snapshot =
            serde_json::from_slice(&bytes).map_err(|e| KmsError::ProviderError(e.to_string()))?;
        for subj in snap.deks.keys() {
            if !snap.dek_key_ids.contains_key(subj) {
                return Err(KmsError::ProviderError(format!(
                    "SubjectVault file missing dek_key_id for subject '{}'",
                    subj
                )));
            }
        }
        Ok(Self {
            kms,
            kek_id,
            deks: Arc::new(RwLock::new(snap.deks)),
            dek_key_ids: Arc::new(RwLock::new(snap.dek_key_ids)),
            shredded: Arc::new(RwLock::new(snap.shredded.into_iter().collect())),
        })
    }
}
