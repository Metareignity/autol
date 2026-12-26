//! Safety and behavior tests for the allowlisted lazy CLI auto-installer.

use edl_drivers::{
    build_install_args, cli_tools_bin_dir, ensure_installed_with_runner, lookup_install_spec,
    CliProviderKind, DriverError, InstallRunner,
};
use std::sync::Mutex;

#[derive(Debug, Default)]
struct MockInstaller {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl InstallRunner for MockInstaller {
    fn run_install(&self, program: &str, args: &[String]) -> Result<(), DriverError> {
        self.calls
            .lock()
            .unwrap()
            .push((program.to_string(), args.to_vec()));
        Ok(())
    }
}

#[test]
fn rejects_interactive_and_unlisted_providers() {
    for p in [
        CliProviderKind::Gemini,
        CliProviderKind::Aider,
        CliProviderKind::Hermes,
        CliProviderKind::Copilot,
        CliProviderKind::Cursor,
        CliProviderKind::Custom("arbitrary;rm -rf /".into()),
    ] {
        assert!(
            lookup_install_spec(&p).is_none(),
            "provider {p} must not be auto-installable"
        );
    }
}

#[test]
fn allows_verified_headless_providers_and_builds_safe_args() {
    let spec = lookup_install_spec(&CliProviderKind::OpenCode).expect("opencode spec");
    assert_eq!(spec.package_mgr, "npm");
    assert_eq!(spec.package, "opencode-ai");
    assert!(lookup_install_spec(&CliProviderKind::Codex).is_some());
    assert!(lookup_install_spec(&CliProviderKind::Claude).is_some());

    let root = std::env::temp_dir().join("autol_cli_inst_args");
    let args = build_install_args(&spec, &root);
    assert_eq!(args[0], "install");
    assert_eq!(args[1], "-g");
    assert_eq!(args[2], "--prefix");
    assert_eq!(args[3], root.to_string_lossy());
    assert_eq!(args[4], "opencode-ai@latest");
}

#[test]
fn ensure_installed_respects_enabled_flag_and_persists_reuse() {
    let root = std::env::temp_dir().join("autol_cli_inst_test");
    let _ = std::fs::remove_dir_all(&root);
    let runner = MockInstaller::default();

    // Disabled -> does not run npm
    let res = ensure_installed_with_runner(&CliProviderKind::OpenCode, &root, false, &runner).unwrap();
    assert!(res.is_none());
    assert!(runner.calls.lock().unwrap().is_empty());

    // Enabled -> runs npm once
    let res = ensure_installed_with_runner(&CliProviderKind::OpenCode, &root, true, &runner).unwrap();
    assert!(res.is_some());
    assert_eq!(runner.calls.lock().unwrap().len(), 1);

    // Pre-existing binary in tools bin dir -> skips re-install
    let bin_dir = cli_tools_bin_dir(&root);
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake_bin = bin_dir.join("opencode");
    std::fs::write(&fake_bin, b"#!/bin/sh\necho ok\n").unwrap();
    let res = ensure_installed_with_runner(&CliProviderKind::OpenCode, &root, true, &runner).unwrap();
    assert_eq!(res.as_deref(), Some(fake_bin.as_path()));
    assert_eq!(runner.calls.lock().unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&root);
}
