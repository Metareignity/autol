#![forbid(unsafe_code)]

use crate::instance_lock::{INSTANCE_LOCK_FILENAME, InstanceLockInfo};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const DAEMON_META_FILENAME: &str = "daemon.json";
pub const DAEMON_LOG_FILENAME: &str = "daemon.log";

#[derive(Debug, Error)]
pub enum DaemonCtlError {
    #[error("DAEMON_CTL_IO_ERROR at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("DAEMON_CTL_JSON_ERROR: {0}")]
    Json(#[from] serde_json::Error),
    #[error("DAEMON_ALREADY_RUNNING: data-dir '{data_dir}' is already active ({holder})")]
    AlreadyRunning { data_dir: PathBuf, holder: String },
    #[error("DAEMON_START_FAILED: process exited or did not become healthy on port {port}. Inspect log: {log_path}\n{log_tail}")]
    StartFailed {
        port: u16,
        log_path: PathBuf,
        log_tail: String,
    },
    #[error("DAEMON_NOT_RUNNING: no active daemon registered at '{data_dir}'")]
    NotRunning { data_dir: PathBuf },
    #[error("DAEMON_STOP_REFUSED: {0}")]
    StopRefused(String),
    #[error("DAEMON_STOP_TIMEOUT: process pid {pid} still holds '{lock_path}'")]
    StopTimeout { pid: u32, lock_path: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonMetadata {
    pub pid: u32,
    pub port: u16,
    pub edl_path: PathBuf,
    pub data_dir: PathBuf,
    pub log_path: PathBuf,
    pub production: bool,
    pub started_unix_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusReport {
    pub status: String,
    pub running: bool,
    pub lock_held: bool,
    pub healthy: bool,
    pub ready: bool,
    pub data_dir: PathBuf,
    pub metadata: Option<DaemonMetadata>,
    pub url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DaemonStartOptions {
    pub edl_path: PathBuf,
    pub data_dir: PathBuf,
    pub port: u16,
    pub production: bool,
    pub env_file: Option<PathBuf>,
    pub upstreams: Option<PathBuf>,
    pub kms_provider: Option<String>,
    pub ready_timeout: Duration,
}

fn is_data_dir_locked(data_dir: &Path) -> bool {
    let lock_path = data_dir.join(INSTANCE_LOCK_FILENAME);
    if !lock_path.exists() {
        return false;
    }
    let Ok(f) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
        return true;
    };
    match f.try_lock() {
        Ok(()) => {
            drop(f);
            false
        }
        Err(fs::TryLockError::WouldBlock) => true,
        Err(fs::TryLockError::Error(_)) => true,
    }
}

fn probe_http_status(port: u16, path: &str) -> Option<u16> {
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(700)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        path, port
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = [0u8; 128];
    let n = stream.read(&mut buf).ok()?;
    let first_line = std::str::from_utf8(&buf[..n]).ok()?.lines().next()?;
    first_line.split_whitespace().nth(1)?.parse::<u16>().ok()
}

fn read_metadata(data_dir: &Path) -> Option<DaemonMetadata> {
    let raw = fs::read_to_string(data_dir.join(DAEMON_META_FILENAME)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_lock_info(data_dir: &Path) -> Option<InstanceLockInfo> {
    let raw = fs::read_to_string(data_dir.join(INSTANCE_LOCK_FILENAME)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_log_tail(log_path: &Path, max_bytes: usize) -> String {
    let Ok(bytes) = fs::read(log_path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(max_bytes);
    String::from_utf8_lossy(&bytes[start..]).trim().to_string()
}

/// Inspects `<data_dir>/daemon.json`, OS advisory lock, and loopback `/healthz` + `/readyz`.
pub fn inspect_daemon_status(data_dir: &Path) -> DaemonStatusReport {
    let lock_held = is_data_dir_locked(data_dir);
    let metadata = read_metadata(data_dir);
    let (healthy, ready, url) = if let Some(ref meta) = metadata {
        let h = probe_http_status(meta.port, "/healthz") == Some(200);
        let r = probe_http_status(meta.port, "/readyz") == Some(200);
        (h, r, Some(format!("http://127.0.0.1:{}", meta.port)))
    } else {
        (false, false, None)
    };
    let running = lock_held && healthy;
    let status = if running && ready {
        "running_ready"
    } else if running {
        "running_not_ready"
    } else if lock_held {
        "locked_unhealthy"
    } else if metadata.is_some() {
        "stopped_stale_metadata"
    } else {
        "stopped"
    }
    .to_string();

    DaemonStatusReport {
        status,
        running,
        lock_held,
        healthy,
        ready,
        data_dir: data_dir.to_path_buf(),
        metadata,
        url,
    }
}

/// Spawns a detached `edsc daemon` process owning `<data_dir>/instance.lock` and logs to
/// `<data_dir>/daemon.log`. Never runs inside `agent-mcp --pure-designer`.
pub fn start_detached_daemon(
    edsc_bin: &Path,
    opts: &DaemonStartOptions,
) -> Result<DaemonMetadata, DaemonCtlError> {
    fs::create_dir_all(&opts.data_dir).map_err(|source| DaemonCtlError::Io {
        path: opts.data_dir.clone(),
        source,
    })?;
    if is_data_dir_locked(&opts.data_dir) {
        let holder = read_lock_info(&opts.data_dir)
            .map(|i| format!("pid {} (role='{}', port={:?})", i.pid, i.role, i.port))
            .unwrap_or_else(|| "another running edsc process".to_string());
        return Err(DaemonCtlError::AlreadyRunning {
            data_dir: opts.data_dir.clone(),
            holder,
        });
    }

    let log_path = opts.data_dir.join(DAEMON_LOG_FILENAME);
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|source| DaemonCtlError::Io {
            path: log_path.clone(),
            source,
        })?;
    let err_file = log_file.try_clone().map_err(|source| DaemonCtlError::Io {
        path: log_path.clone(),
        source,
    })?;

    let mut cmd = Command::new(edsc_bin);
    cmd.arg("daemon")
        .arg(&opts.edl_path)
        .arg("--data-dir")
        .arg(&opts.data_dir)
        .arg("--port")
        .arg(opts.port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file));
    if opts.production {
        cmd.arg("--production");
    }
    if let Some(ref env_file) = opts.env_file {
        cmd.arg("--env-file").arg(env_file);
    }
    if let Some(ref upstreams) = opts.upstreams {
        cmd.arg("--upstreams").arg(upstreams);
    }
    if let Some(ref kms) = opts.kms_provider {
        cmd.arg("--kms-provider").arg(kms);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }

    let mut child = cmd.spawn().map_err(|source| DaemonCtlError::Io {
        path: edsc_bin.to_path_buf(),
        source,
    })?;
    let pid = child.id();

    let deadline = Instant::now() + opts.ready_timeout;
    let mut healthy = false;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return Err(DaemonCtlError::StartFailed {
                port: opts.port,
                log_path: log_path.clone(),
                log_tail: read_log_tail(&log_path, 2048),
            });
        }
        if probe_http_status(opts.port, "/healthz") == Some(200) {
            healthy = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    if !healthy {
        let _ = child.kill();
        let _ = child.wait();
        return Err(DaemonCtlError::StartFailed {
            port: opts.port,
            log_path: log_path.clone(),
            log_tail: read_log_tail(&log_path, 2048),
        });
    }

    let started_unix_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = DaemonMetadata {
        pid,
        port: opts.port,
        edl_path: opts.edl_path.clone(),
        data_dir: opts.data_dir.clone(),
        log_path,
        production: opts.production,
        started_unix_sec,
    };
    let bytes = serde_json::to_vec_pretty(&meta)?;
    let meta_path = opts.data_dir.join(DAEMON_META_FILENAME);
    edl_storage::write_atomic(&meta_path, &bytes).map_err(|e| DaemonCtlError::Io {
        path: meta_path,
        source: std::io::Error::other(e.to_string()),
    })?;
    Ok(meta)
}

/// Stops the daemon registered in `<data_dir>/daemon.json` and waits for `<data_dir>/instance.lock`
/// to be released by the OS.
pub fn stop_detached_daemon(data_dir: &Path, timeout: Duration) -> Result<DaemonMetadata, DaemonCtlError> {
    let meta = read_metadata(data_dir).ok_or_else(|| DaemonCtlError::NotRunning {
        data_dir: data_dir.to_path_buf(),
    })?;
    let meta_path = data_dir.join(DAEMON_META_FILENAME);
    if !is_data_dir_locked(data_dir) {
        let _ = fs::remove_file(&meta_path);
        return Err(DaemonCtlError::NotRunning {
            data_dir: data_dir.to_path_buf(),
        });
    }
    if meta.pid <= 1 || meta.pid == std::process::id() {
        return Err(DaemonCtlError::StopRefused(format!(
            "Refusing to terminate unsafe pid {}",
            meta.pid
        )));
    }

    terminate_pid(meta.pid)?;

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_data_dir_locked(data_dir) {
            let _ = fs::remove_file(&meta_path);
            return Ok(meta);
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Err(DaemonCtlError::StopTimeout {
        pid: meta.pid,
        lock_path: data_dir.join(INSTANCE_LOCK_FILENAME),
    })
}

fn terminate_pid(pid: u32) -> Result<(), DaemonCtlError> {
    #[cfg(windows)]
    {
        let status = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|source| DaemonCtlError::Io {
                path: PathBuf::from("taskkill"),
                source,
            })?;
        if !status.success() {
            return Err(DaemonCtlError::StopRefused(format!(
                "taskkill returned exit status {} for pid {}",
                status, pid
            )));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let status = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|source| DaemonCtlError::Io {
                path: PathBuf::from("kill"),
                source,
            })?;
        if !status.success() {
            return Err(DaemonCtlError::StopRefused(format!(
                "kill -TERM returned exit status {} for pid {}",
                status, pid
            )));
        }
        Ok(())
    }
}
