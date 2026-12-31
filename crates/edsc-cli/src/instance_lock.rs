#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const INSTANCE_LOCK_FILENAME: &str = "instance.lock";

#[derive(Debug, Error)]
pub enum InstanceLockError {
    #[error("INSTANCE_LOCK_IO_ERROR at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "DATA_DIR_ALREADY_IN_USE: '{lock_path}' is exclusively held by {holder}. Stop that process or use a separate --data-dir."
    )]
    AlreadyLocked { lock_path: PathBuf, holder: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceLockInfo {
    pub pid: u32,
    pub role: String,
    pub port: Option<u16>,
    pub started_unix_sec: u64,
}

/// Exclusive OS-enforced advisory lock on `<data_dir>/instance.lock`.
///
/// Prevents multiple `edsc daemon` / `edsc mcp --data-dir` processes from racing on `kernel.wal`
/// or `lsm_storage`. Because it uses `std::fs::File::try_lock`, the OS releases the lock
/// automatically on process exit or `SIGKILL` (no stale lock files).
#[derive(Debug)]
pub struct DataDirLock {
    file: File,
    path: PathBuf,
    info: InstanceLockInfo,
}

impl DataDirLock {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn info(&self) -> &InstanceLockInfo {
        &self.info
    }

    /// Explicitly drops the lock handle (same effect as dropping `DataDirLock`).
    pub fn release(self) {
        drop(self.file);
    }
}

/// Acquires an exclusive non-blocking lock on `<data_dir>/instance.lock`.
pub fn acquire_data_dir_lock(
    data_dir: &Path,
    role: &str,
    port: Option<u16>,
) -> Result<DataDirLock, InstanceLockError> {
    fs::create_dir_all(data_dir).map_err(|source| InstanceLockError::Io {
        path: data_dir.to_path_buf(),
        source,
    })?;
    let lock_path = data_dir.join(INSTANCE_LOCK_FILENAME);
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|source| InstanceLockError::Io {
            path: lock_path.clone(),
            source,
        })?;

    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            let holder = describe_lock_holder(&lock_path);
            return Err(InstanceLockError::AlreadyLocked { lock_path, holder });
        }
        Err(TryLockError::Error(source)) => {
            return Err(InstanceLockError::Io {
                path: lock_path,
                source,
            });
        }
    }

    let started_unix_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let info = InstanceLockInfo {
        pid: std::process::id(),
        role: role.to_string(),
        port,
        started_unix_sec,
    };
    let payload = serde_json::to_vec_pretty(&info).unwrap_or_default();
    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(0));
    let _ = file.write_all(&payload);
    let _ = file.flush();

    Ok(DataDirLock {
        file,
        path: lock_path,
        info,
    })
}

fn describe_lock_holder(lock_path: &Path) -> String {
    // On Windows, reading a byte-range locked file from another handle may fail with
    // ERROR_LOCK_VIOLATION; fall back cleanly to a generic message in that case.
    let Ok(mut f) = File::open(lock_path) else {
        return "another running edsc process".to_string();
    };
    let mut buf = String::new();
    if f.read_to_string(&mut buf).is_err() {
        return "another running edsc process".to_string();
    }
    if let Ok(info) = serde_json::from_str::<InstanceLockInfo>(&buf) {
        match info.port {
            Some(p) => format!("pid {} (role='{}', port={})", info.pid, info.role, p),
            None => format!("pid {} (role='{}')", info.pid, info.role),
        }
    } else {
        "another running edsc process".to_string()
    }
}
