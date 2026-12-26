use crate::error::StorageError;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MANIFEST_FILE: &str = "MANIFEST";
const MANIFEST_MAGIC: [u8; 8] = *b"EDSCMNF1";
const MANIFEST_VERSION: u32 = 1;
const MANIFEST_HEADER_LEN: usize = 8 + 4 + 8 + 4; // magic + version + next_sst_id + count
const MANIFEST_HASH_LEN: usize = 32;

/// Checksummed, atomically replaced metadata tracking the exact active SSTable set.
///
/// Design invariant inspired by version-manifest LSM engines: old SSTables are never
/// deleted until the new `MANIFEST` referencing the replacement SSTable is durably synced
/// and atomically renamed into place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub next_sst_id: u64,
    pub active_sst_ids: Vec<u64>,
}

impl Manifest {
    pub fn new(next_sst_id: u64, active_sst_ids: Vec<u64>) -> Self {
        Self {
            next_sst_id,
            active_sst_ids,
        }
    }

    pub fn load(data_dir: &Path) -> Result<Option<Self>, StorageError> {
        let path = data_dir.join(MANIFEST_FILE);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StorageError::Io(e)),
        };
        Self::decode(&bytes).map(Some)
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), StorageError> {
        fs::create_dir_all(data_dir)?;
        let encoded = self.encode();
        write_atomic(&data_dir.join(MANIFEST_FILE), &encoded)
    }

    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            MANIFEST_HEADER_LEN + self.active_sst_ids.len() * 8 + MANIFEST_HASH_LEN,
        );
        buf.extend_from_slice(&MANIFEST_MAGIC);
        buf.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.next_sst_id.to_le_bytes());
        buf.extend_from_slice(&(self.active_sst_ids.len() as u32).to_le_bytes());
        for &id in &self.active_sst_ids {
            buf.extend_from_slice(&id.to_le_bytes());
        }
        let digest = Sha256::digest(&buf);
        buf.extend_from_slice(&digest);
        buf
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() < MANIFEST_HEADER_LEN + MANIFEST_HASH_LEN {
            return Err(StorageError::CorruptedManifest(
                "Manifest file shorter than header + SHA-256 trailer".to_string(),
            ));
        }
        let body_len = bytes.len() - MANIFEST_HASH_LEN;
        let (body, expected_hash) = bytes.split_at(body_len);
        let computed = Sha256::digest(body);
        if computed.as_slice() != expected_hash {
            return Err(StorageError::CorruptedManifest(
                "Manifest SHA-256 checksum mismatch".to_string(),
            ));
        }
        if body[0..8] != MANIFEST_MAGIC {
            return Err(StorageError::CorruptedManifest(
                "Invalid manifest magic header".to_string(),
            ));
        }
        let version = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        if version != MANIFEST_VERSION {
            return Err(StorageError::CorruptedManifest(format!(
                "Unsupported manifest version {version}"
            )));
        }
        let next_sst_id = u64::from_le_bytes([
            body[12], body[13], body[14], body[15], body[16], body[17], body[18], body[19],
        ]);
        let count = u32::from_le_bytes([body[20], body[21], body[22], body[23]]) as usize;
        let expected_body_len = MANIFEST_HEADER_LEN
            .checked_add(
                count
                    .checked_mul(8)
                    .ok_or_else(|| StorageError::CorruptedManifest("Manifest count overflow".into()))?,
            )
            .ok_or_else(|| StorageError::CorruptedManifest("Manifest length overflow".into()))?;
        if body.len() != expected_body_len {
            return Err(StorageError::CorruptedManifest(
                "Manifest body length does not match entry count".to_string(),
            ));
        }
        let mut active_sst_ids = Vec::with_capacity(count);
        let mut cur = MANIFEST_HEADER_LEN;
        for _ in 0..count {
            let id = u64::from_le_bytes([
                body[cur],
                body[cur + 1],
                body[cur + 2],
                body[cur + 3],
                body[cur + 4],
                body[cur + 5],
                body[cur + 6],
                body[cur + 7],
            ]);
            active_sst_ids.push(id);
            cur += 8;
        }
        Ok(Self {
            next_sst_id,
            active_sst_ids,
        })
    }
}

/// Parses an SSTable numeric ID from a filename shaped `sst_<id>.sst`.
pub fn parse_sst_id(path: &Path) -> Option<u64> {
    if path.extension().and_then(|s| s.to_str()) != Some("sst") {
        return None;
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .and_then(|stem| stem.strip_prefix("sst_"))
        .and_then(|suffix| suffix.parse::<u64>().ok())
}

pub fn sst_path_for_id(data_dir: &Path, id: u64) -> PathBuf {
    data_dir.join(format!("sst_{:06}.sst", id))
}

/// Removes leftover `*.tmp` files and (when `active_ids` is `Some`) any `sst_*.sst` files not
/// present in the authoritative manifest.
pub fn cleanup_orphaned_files(data_dir: &Path, active_ids: Option<&[u64]>) {
    let keep: Option<HashSet<u64>> = active_ids.map(|ids| ids.iter().copied().collect());
    let Ok(entries) = fs::read_dir(data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let is_tmp = p.extension().and_then(|s| s.to_str()) == Some("tmp");
        if is_tmp {
            let _ = retry_transient_io(|| fs::remove_file(&p));
            continue;
        }
        if let Some(ref active) = keep {
            if let Some(id) = parse_sst_id(&p) {
                if !active.contains(&id) {
                    let _ = retry_transient_io(|| fs::remove_file(&p));
                }
            }
        }
    }
}

static ATOMIC_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Atomically writes `bytes` to `path` via a unique sibling `.<pid>.<seq>.tmp` file, `flush()`,
/// `sync_all()`, atomic `rename()` (with transient Windows sharing-error retry), and Unix parent
/// directory `fsync`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(
        "{}.{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("storage_file"),
        std::process::id(),
        seq
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(e));
    }

    if let Err(e) = retry_transient_io(|| fs::rename(&tmp_path, path)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io(e));
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fsync_directory(parent)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn fsync_directory(path: &Path) -> Result<(), StorageError> {
    let dir = std::fs::File::open(path)?;
    dir.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
pub fn fsync_directory(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

/// Retries transient Windows file-sharing errors (`ERROR_ACCESS_DENIED`, `SHARING_VIOLATION`,
/// `LOCK_VIOLATION`, `USER_MAPPED_FILE`).
pub fn retry_transient_io<T>(mut op: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    #[cfg(windows)]
    {
        const MAX_ATTEMPTS: u32 = 10;
        let mut delay = std::time::Duration::from_millis(1);
        for _ in 1..MAX_ATTEMPTS {
            match op() {
                Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33 | 1224)) => {
                    std::thread::sleep(delay);
                    delay *= 2;
                }
                result => return result,
            }
        }
    }
    op()
}
