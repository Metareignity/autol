//! Allowlisted lazy CLI auto-installer.
//!
//! Only providers with `CliProviderKind::supports_headless() == true` and a fixed package entry
//! in [`CLI_INSTALL_SPECS`] may be installed. Arbitrary shell strings from EDL or prompts are never
//! executed. Installed tools persist under `EDSC_CLI_TOOLS_DIR` (default `/app/data/cli-tools`).

use crate::cli::CliProviderKind;
use crate::error::DriverError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

/// Fixed, allowlisted package specification for an auto-installable headless CLI harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliInstallSpec {
    pub bin_name: &'static str,
    pub package_mgr: &'static str,
    pub package: &'static str,
    pub default_version: &'static str,
}

/// Predicate matching a `CliProviderKind` to an allowlisted install specification.
pub type ProviderMatcher = fn(&CliProviderKind) -> bool;

/// Static allowlist of verified headless CLI harnesses and their official packages.
pub const CLI_INSTALL_SPECS: &[(ProviderMatcher, CliInstallSpec)] = &[
    (
        |p| matches!(p, CliProviderKind::OpenCode),
        CliInstallSpec {
            bin_name: "opencode",
            package_mgr: "npm",
            package: "opencode-ai",
            default_version: "latest",
        },
    ),
    (
        |p| matches!(p, CliProviderKind::Codex),
        CliInstallSpec {
            bin_name: "codex",
            package_mgr: "npm",
            package: "@openai/codex",
            default_version: "latest",
        },
    ),
    (
        |p| matches!(p, CliProviderKind::Claude | CliProviderKind::ClaudeTeams),
        CliInstallSpec {
            bin_name: "claude",
            package_mgr: "npm",
            package: "@anthropic-ai/claude-code",
            default_version: "latest",
        },
    ),
];

/// Returns the allowlisted install spec only for verified headless providers.
pub fn lookup_install_spec(provider: &CliProviderKind) -> Option<CliInstallSpec> {
    if !provider.supports_headless() {
        return None;
    }
    CLI_INSTALL_SPECS
        .iter()
        .find(|(pred, _)| pred(provider))
        .map(|(_, spec)| spec.clone())
}

/// True when `EDSC_AUTO_INSTALL_CLIS` is set to `1`, `true`, or `yes`.
pub fn auto_install_enabled() -> bool {
    std::env::var("EDSC_AUTO_INSTALL_CLIS")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Persistent prefix directory for lazily installed CLIs.
pub fn cli_tools_root() -> PathBuf {
    if let Ok(dir) = std::env::var("EDSC_CLI_TOOLS_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(unix)]
    {
        PathBuf::from("/app/data/cli-tools")
    }
    #[cfg(windows)]
    {
        PathBuf::from("target/cli-tools")
    }
}

/// Binary directory inside `root` where `npm install -g --prefix <root>` places executables.
pub fn cli_tools_bin_dir(root: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        root.join("bin")
    }
    #[cfg(windows)]
    {
        root.to_path_buf()
    }
}

/// Returns the persisted binary path if it already exists inside `root`.
pub fn find_in_tools_dir(provider: &CliProviderKind, root: &Path) -> Option<PathBuf> {
    let spec = lookup_install_spec(provider)?;
    let bin_dir = cli_tools_bin_dir(root);
    #[cfg(windows)]
    let candidates = [
        bin_dir.join(format!("{}.cmd", spec.bin_name)),
        bin_dir.join(format!("{}.exe", spec.bin_name)),
        bin_dir.join(spec.bin_name),
    ];
    #[cfg(unix)]
    let candidates = [bin_dir.join(spec.bin_name)];
    candidates.into_iter().find(|p| p.is_file())
}

/// Builds the exact non-shell command arguments for installing `spec` into `root`.
pub fn build_install_args(spec: &CliInstallSpec, root: &Path) -> Vec<String> {
    let pkg_ref = format!("{}@{}", spec.package, spec.default_version);
    vec![
        "install".to_string(),
        "-g".to_string(),
        "--prefix".to_string(),
        root.to_string_lossy().into_owned(),
        pkg_ref,
    ]
}

/// Runner abstraction so unit tests never hit the network.
pub trait InstallRunner: Send + Sync + std::fmt::Debug {
    fn run_install(&self, program: &str, args: &[String]) -> Result<(), DriverError>;
}

/// Production runner executing `npm` directly without a shell.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemInstallRunner;

impl InstallRunner for SystemInstallRunner {
    fn run_install(&self, program: &str, args: &[String]) -> Result<(), DriverError> {
        let out = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| DriverError::CliExecutionFailed(format!("Failed to launch {program}: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(DriverError::CliExecutionFailed(format!(
                "{program} install failed (code {:?}): {}",
                out.status.code(),
                stderr.trim()
            )));
        }
        Ok(())
    }
}

fn provider_lock(key: &str) -> &'static Mutex<()> {
    static LOCKS: OnceLock<Mutex<HashMap<String, &'static Mutex<()>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(key.to_string())
        .or_insert_with(|| Box::leak(Box::new(Mutex::new(()))))
}

/// Ensures `provider` is installed under `root` (when allowlisted and headless-capable).
/// Returns `Ok(Some(path))` if installed or already present, `Ok(None)` if not eligible/disabled.
pub fn ensure_installed_with_runner(
    provider: &CliProviderKind,
    root: &Path,
    enabled: bool,
    runner: &dyn InstallRunner,
) -> Result<Option<PathBuf>, DriverError> {
    let Some(spec) = lookup_install_spec(provider) else {
        return Ok(None);
    };
    let _guard = provider_lock(spec.bin_name)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = find_in_tools_dir(provider, root) {
        return Ok(Some(existing));
    }
    if !enabled {
        return Ok(None);
    }
    std::fs::create_dir_all(root).map_err(|e| {
        DriverError::CliExecutionFailed(format!("Failed to create {}: {e}", root.display()))
    })?;
    let args = build_install_args(&spec, root);
    runner.run_install(spec.package_mgr, &args)?;
    Ok(find_in_tools_dir(provider, root)
        .or_else(|| Some(cli_tools_bin_dir(root).join(spec.bin_name))))
}

/// Convenience entry point used by `ProductionDriverBackend` at runtime.
pub fn ensure_installed_if_enabled(provider: &CliProviderKind) -> Option<PathBuf> {
    let root = cli_tools_root();
    if let Some(existing) = find_in_tools_dir(provider, &root) {
        return Some(existing);
    }
    if !auto_install_enabled() {
        return None;
    }
    match ensure_installed_with_runner(provider, &root, true, &SystemInstallRunner) {
        Ok(path) => path,
        Err(e) => {
            eprintln!("[CLI_INSTALLER] auto-install failed for {provider}: {e}");
            None
        }
    }
}
