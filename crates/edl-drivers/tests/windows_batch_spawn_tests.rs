use edl_drivers::cli::CliAgentDriver;
use std::path::{Path, PathBuf};

/// Body of a standard npm `cmd-shim` wrapper (as generated for e.g. `npm i -g @openai/codex`).
const NPM_SHIM: &str = "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\n\r\nendLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\"  \"%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js\" %*\r\n";

#[test]
fn npm_cmd_shim_resolves_to_node_script() {
    let shim = Path::new("C:/npm-global/codex.cmd");
    let (program, script) =
        CliAgentDriver::parse_npm_cmd_shim(shim, NPM_SHIM).expect("npm shim recognised");
    assert_eq!(program, PathBuf::from("node"));
    let script = script.to_string_lossy().replace('\\', "/");
    assert!(script.ends_with("node_modules/@openai/codex/bin/codex.js"), "{script}");
}

#[test]
fn non_npm_batch_files_are_not_treated_as_shims() {
    let shim = Path::new("C:/bin/agy.cmd");
    assert!(CliAgentDriver::parse_npm_cmd_shim(shim, "@echo off\r\necho %*\r\n").is_none());
}

#[test]
fn newlines_are_flattened_for_batch_arguments() {
    let out = CliAgentDriver::flatten_newlines(vec![
        "line one\r\nline two\nline three\rend".to_string(),
        "--prompt".to_string(),
    ]);
    assert_eq!(out, vec!["line one line two line three end".to_string(), "--prompt".to_string()]);
}
