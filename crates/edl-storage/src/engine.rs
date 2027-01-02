use crate::compactor::Compactor;
use crate::error::StorageError;
use crate::manifest::{
    cleanup_orphaned_files, parse_sst_id, retry_transient_io, sst_path_for_id, Manifest,
};
use crate::memtable::MemTable;
use crate::sstable::{SSTableReader, SSTableWriter};
use crate::wal::DurableWal;
use crate::sealer::EnvelopeSealer;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

const DEFAULT_MEMTABLE_THRESHOLD_BYTES: usize = 4 * 1024 * 1024; // 4MB
const DEFAULT_COMPACTION_THRESHOLD: usize = 8;

/// Industrial-grade LSM-Tree Storage Engine with MemTable, WAL, checksummed `MANIFEST`,
/// automatic compaction, crash-safe SSTable swaps, and optional KMS envelope encryption.
#[derive(Debug)]
pub struct StorageEngine {
    data_dir: PathBuf,
    active_memtable: Arc<RwLock<MemTable>>,
    wal: Arc<Mutex<DurableWal>>,
    sstables: Arc<RwLock<Vec<SSTableReader>>>,
    next_sst_id: Arc<Mutex<u64>>,
    memtable_threshold: usize,
    compaction_threshold: usize,
    envelope_engine: Option<Arc<dyn EnvelopeSealer>>,
}

impl StorageEngine {
    /// Opens or creates a new unencrypted LSM-Tree storage engine in `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_internal(data_dir, None)
    }

    /// Opens or creates a KMS envelope-encrypted LSM-Tree storage engine in `data_dir`.
    pub fn open_encrypted(
        data_dir: impl AsRef<Path>,
        envelope_engine: Arc<dyn EnvelopeSealer>,
    ) -> Result<Self, StorageError> {
        Self::open_internal(data_dir, Some(envelope_engine))
    }

    fn open_internal(
        data_dir: impl AsRef<Path>,
        envelope_engine: Option<Arc<dyn EnvelopeSealer>>,
    ) -> Result<Self, StorageError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        fs::create_dir_all(&data_dir)?;

        let wal_path = data_dir.join("current.wal");

        // Recover uncompacted entries from WAL (truncating any partial EOF tail from a crash).
        let recovered = DurableWal::recover_with_kms(&wal_path, envelope_engine.clone())?;
        let mut memtable = MemTable::new();
        for (k, v) in recovered {
            match v {
                Some(val) => memtable.put(k, val),
                None => memtable.delete(k),
            }
        }

        let wal = if let Some(ref engine) = envelope_engine {
            DurableWal::open_encrypted(&wal_path, engine.clone())?
        } else {
            DurableWal::open(&wal_path)?
        };

        // Load authoritative SSTable set from MANIFEST; on first upgrade from a pre-manifest
        // directory, adopt existing valid `sst_*.sst` files and persist MANIFEST atomically.
        let (active_ids, next_sst_id) = match Manifest::load(&data_dir)? {
            Some(manifest) => {
                let mut ids = manifest.active_sst_ids;
                ids.sort_unstable();
                ids.dedup();
                cleanup_orphaned_files(&data_dir, Some(&ids));
                let next = manifest
                    .next_sst_id
                    .max(ids.last().copied().unwrap_or(0).saturating_add(1));
                (ids, next)
            }
            None => {
                let mut ids = Vec::new();
                if let Ok(entries) = fs::read_dir(&data_dir) {
                    for entry in entries.flatten() {
                        if let Some(id) = parse_sst_id(&entry.path()) {
                            ids.push(id);
                        }
                    }
                }
                ids.sort_unstable();
                ids.dedup();
                let next = ids.last().copied().unwrap_or(0).saturating_add(1);
                let manifest = Manifest::new(next, ids.clone());
                manifest.save(&data_dir)?;
                cleanup_orphaned_files(&data_dir, Some(&ids));
                (ids, next)
            }
        };

        let mut sstables = Vec::with_capacity(active_ids.len());
        for id in active_ids {
            let p = sst_path_for_id(&data_dir, id);
            let reader = SSTableReader::open_with_kms(p, envelope_engine.clone())?;
            sstables.push(reader);
        }

        let engine = Self {
            data_dir,
            active_memtable: Arc::new(RwLock::new(memtable)),
            wal: Arc::new(Mutex::new(wal)),
            sstables: Arc::new(RwLock::new(sstables)),
            next_sst_id: Arc::new(Mutex::new(next_sst_id)),
            memtable_threshold: DEFAULT_MEMTABLE_THRESHOLD_BYTES,
            compaction_threshold: DEFAULT_COMPACTION_THRESHOLD,
            envelope_engine,
        };

        if engine.sstable_count() > engine.compaction_threshold {
            engine.compact()?;
        }

        Ok(engine)
    }

    /// Sets the MemTable flush threshold in bytes (useful for testing).
    pub fn set_memtable_threshold(&mut self, threshold: usize) {
        self.memtable_threshold = threshold;
    }

    /// Sets the maximum number of active SSTables before automatic compaction runs.
    pub fn set_compaction_threshold(&mut self, threshold: usize) {
        self.compaction_threshold = threshold.max(1);
    }

    /// Whether this storage engine is protected by KMS envelope encryption.
    pub fn is_encrypted(&self) -> bool {
        self.envelope_engine.is_some()
    }

    /// Writes or updates a key-value pair with WAL durability.
    pub fn put(&self, key: &[u8], val: &[u8]) -> Result<(), StorageError> {
        {
            let mut wal = self
                .wal
                .lock()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            wal.append_put(key, val)?;
            wal.sync()?;
        }
        let should_flush = {
            let mut mem = self
                .active_memtable
                .write()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            mem.put(key.to_vec(), val.to_vec());
            mem.estimated_size_bytes() >= self.memtable_threshold
        };
        if should_flush {
            self.flush_memtable()?;
        }
        Ok(())
    }

    /// Deletes a key by recording a tombstone in the WAL and MemTable.
    pub fn delete(&self, key: &[u8]) -> Result<(), StorageError> {
        {
            let mut wal = self
                .wal
                .lock()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            wal.append_delete(key)?;
            wal.sync()?;
        }
        let should_flush = {
            let mut mem = self
                .active_memtable
                .write()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            mem.delete(key.to_vec());
            mem.estimated_size_bytes() >= self.memtable_threshold
        };
        if should_flush {
            self.flush_memtable()?;
        }
        Ok(())
    }

    /// Point lookup: MemTable -> SSTables (newest to oldest).
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        {
            let mem = self
                .active_memtable
                .read()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            if let Some(entry) = mem.get(key) {
                return Ok(entry);
            }
        }

        {
            let mut sstables = self
                .sstables
                .write()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            for sst in sstables.iter_mut().rev() {
                if let Some(entry) = sst.get(key)? {
                    return Ok(entry);
                }
            }
        }

        Ok(None)
    }

    /// Flushes the active MemTable into a new immutable SSTable, updates `MANIFEST` atomically,
    /// resets the WAL, and automatically compacts when `sstable_count() > compaction_threshold`.
    pub fn flush_memtable(&self) -> Result<(), StorageError> {
        let (entries, is_empty) = {
            let mem = self
                .active_memtable
                .read()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            let items: Vec<(Vec<u8>, Option<Vec<u8>>)> =
                mem.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            (items, mem.is_empty())
        };

        if is_empty {
            return Ok(());
        }

        let sst_id = {
            let mut id_lock = self
                .next_sst_id
                .lock()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            let id = *id_lock;
            *id_lock = id_lock.saturating_add(1);
            id
        };

        let sst_path = sst_path_for_id(&self.data_dir, sst_id);
        let writer = if let Some(ref engine) = self.envelope_engine {
            SSTableWriter::new_encrypted(&sst_path, engine.clone())
        } else {
            SSTableWriter::new(&sst_path)
        };
        let borrowed_entries: Vec<(&Vec<u8>, &Option<Vec<u8>>)> =
            entries.iter().map(|(k, v)| (k, v)).collect();
        let reader = writer.write_entries(borrowed_entries)?;

        // Durably persist MANIFEST before exposing the new SSTable or discarding the WAL.
        let count_after_flush = {
            let mut sstables = self
                .sstables
                .write()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            let mut active_ids: Vec<u64> = sstables
                .iter()
                .filter_map(|s| parse_sst_id(s.path()))
                .collect();
            active_ids.push(sst_id);
            let next_id = self
                .next_sst_id
                .lock()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            Manifest::new(*next_id, active_ids).save(&self.data_dir)?;
            sstables.push(reader);
            sstables.len()
        };

        {
            let mut mem = self
                .active_memtable
                .write()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            *mem = MemTable::new();
        }
        {
            let mut wal = self
                .wal
                .lock()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            let wal_path = self.data_dir.join("current.wal");
            let _ = retry_transient_io(|| fs::remove_file(&wal_path));
            *wal = if let Some(ref engine) = self.envelope_engine {
                DurableWal::open_encrypted(&wal_path, engine.clone())?
            } else {
                DurableWal::open(&wal_path)?
            };
        }

        if count_after_flush > self.compaction_threshold {
            self.compact()?;
        }

        Ok(())
    }

    /// Runs crash-safe full compaction across all active SSTables:
    /// 1. Write the merged SSTable atomically via `.tmp` -> `sync_all` -> `rename`.
    /// 2. Atomically replace `MANIFEST` with the single new SSTable ID.
    /// 3. Swap the in-memory reader list.
    /// 4. Delete superseded SSTable files only after `MANIFEST` is durable.
    pub fn compact(&self) -> Result<(), StorageError> {
        let mut sstables = self
            .sstables
            .write()
            .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
        if sstables.len() < 2 {
            return Ok(());
        }

        let (sst_id, next_id) = {
            let mut id_lock = self
                .next_sst_id
                .lock()
                .map_err(|e| StorageError::LockPoisoned(e.to_string()))?;
            let id = *id_lock;
            let next = id_lock.saturating_add(1);
            *id_lock = next;
            (id, next)
        };

        let out_path = sst_path_for_id(&self.data_dir, sst_id);
        let compacted_reader =
            Compactor::compact_with_kms(&mut sstables, &out_path, self.envelope_engine.clone())?;

        // Persist the new authoritative MANIFEST before deleting any old SSTable files.
        Manifest::new(next_id, vec![sst_id]).save(&self.data_dir)?;

        let old_paths: Vec<PathBuf> = sstables.iter().map(|s| s.path().to_path_buf()).collect();
        *sstables = vec![compacted_reader];
        drop(sstables);

        for p in old_paths {
            if p != out_path {
                let _ = retry_transient_io(|| fs::remove_file(&p));
            }
        }
        Ok(())
    }

    pub fn sstable_count(&self) -> usize {
        self.sstables.read().map(|s| s.len()).unwrap_or(0)
    }
}
