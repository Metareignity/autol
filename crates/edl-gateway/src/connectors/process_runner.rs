#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::time::Duration;

/// Request passed to a [`ConnectorProcessRunner`] without shell interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRunnerRequest {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Vec<u8>,
    pub timeout_ms: u64,
}

/// Output captured from a [`ConnectorProcessRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRunnerOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Abstraction over sandboxed subprocess execution for CLI, container, Kubernetes, and package
/// connectors, mirroring [`EgressHttpTransport`].
pub trait ConnectorProcessRunner: Send + Sync + std::fmt::Debug {
    fn run(&self, req: &ProcessRunnerRequest) -> Result<ProcessRunnerOutput, String>;
}

const FORBIDDEN_SHELL_BINS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
];

fn validate_program_identifier(program: &str) -> Result<(), String> {
    let trimmed = program.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("RUNNER_INVALID_PROGRAM: empty or control characters in program".to_string());
    }
    let file_name = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if FORBIDDEN_SHELL_BINS.contains(&file_name.as_str()) {
        return Err(format!(
            "RUNNER_SHELL_FORBIDDEN: direct binary execution only (shell '{}' blocked)",
            file_name
        ));
    }
    Ok(())
}

pub(crate) fn is_secret_env_key(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    up.starts_with("WEBHOOK_")
        || up.starts_with("GITEA_ACCESS_TOKEN")
        || up.ends_with("_SECRET")
        || up.ends_with("_API_KEY")
        || up.ends_with("_TOKEN")
        || up.ends_with("_PRIVATE_KEY")
        || up.contains("KMS_KEK")
        || up.contains("MESH_KEY")
        || up.contains("CLIENT_SECRET")
        || up.contains("REFRESH_TOKEN")
}

/// Production direct-exec subprocess runner: zero shell invocation, strips control-plane secrets
/// from the child environment, and enforces bounded execution timeouts.
#[derive(Debug, Default)]
pub struct SandboxedProcessRunner;

impl ConnectorProcessRunner for SandboxedProcessRunner {
    fn run(&self, req: &ProcessRunnerRequest) -> Result<ProcessRunnerOutput, String> {
        validate_program_identifier(&req.program)?;
        for arg in &req.args {
            if arg.contains('\0') {
                return Err("RUNNER_INVALID_ARG: NUL byte in process argument".to_string());
            }
        }
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args);
        for (k, _) in std::env::vars() {
            if is_secret_env_key(&k) {
                cmd.env_remove(&k);
            }
        }
        cmd.stdin(if req.stdin.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        });
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("RUNNER_SPAWN_FAILED ({}): {}", req.program, e))?;
        if !req.stdin.is_empty() {
            if let Some(mut stdin_pipe) = child.stdin.take() {
                stdin_pipe
                    .write_all(&req.stdin)
                    .map_err(|e| format!("RUNNER_STDIN_ERROR: {}", e))?;
            }
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        let timeout = Duration::from_millis(req.timeout_ms.clamp(100, 120_000));
        let out = rx
            .recv_timeout(timeout)
            .map_err(|_| format!("RUNNER_TIMEOUT: '{}' exceeded {}ms", req.program, timeout.as_millis()))?
            .map_err(|e| format!("RUNNER_WAIT_FAILED: {}", e))?;
        Ok(ProcessRunnerOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Deterministic test recorder for [`ConnectorProcessRunner`].
#[derive(Debug, Default)]
pub struct RecordingProcessRunner {
    calls: Mutex<Vec<ProcessRunnerRequest>>,
    canned_stdout: String,
    exit_code: i32,
}

impl RecordingProcessRunner {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            canned_stdout: stdout.into(),
            exit_code: 0,
        }
    }

    pub fn failing(exit_code: i32, stderr_msg: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            canned_stdout: stderr_msg.into(),
            exit_code,
        }
    }

    pub fn recorded_calls(&self) -> Vec<ProcessRunnerRequest> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ConnectorProcessRunner for RecordingProcessRunner {
    fn run(&self, req: &ProcessRunnerRequest) -> Result<ProcessRunnerOutput, String> {
        validate_program_identifier(&req.program)?;
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(req.clone());
        }
        if self.exit_code == 0 {
            Ok(ProcessRunnerOutput {
                exit_code: 0,
                stdout: self.canned_stdout.clone(),
                stderr: String::new(),
            })
        } else {
            Ok(ProcessRunnerOutput {
                exit_code: self.exit_code,
                stdout: String::new(),
                stderr: self.canned_stdout.clone(),
            })
        }
    }
}

