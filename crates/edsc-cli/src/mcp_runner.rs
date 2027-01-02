use crate::agent_scaffold::AgentMcpServer;
use crate::steward::parse_signing_key;
use edl_designer::DesignerMcpServer;
use edl_gateway::{
    register_builtin_connectors_lazily, set_global_connector_vault, ConnectorVault, JsonRpcError,
    JsonRpcResponse, McpMultiplexer, McpServer, VaultError,
};
use edl_linker::CyberneticPetriNet;
use edl_runtime::LiveCloudKernel;
use edl_wasm_guard::WasmConstitutionEngine;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Arc;

/// Opens `<data_dir>/connector_vault.edlk` and registers it as the process-wide global vault.
pub fn open_and_register_connector_vault(
    data_dir: &Path,
    strict_production: bool,
) -> Result<Arc<ConnectorVault>, VaultError> {
    let vault = Arc::new(ConnectorVault::open_for_data_dir(data_dir, strict_production)?);
    set_global_connector_vault(Some(Arc::clone(&vault)));
    Ok(vault)
}

/// Opens or recovers `<data_dir>/{checkpoint_latest.json,kernel.wal}` with consistent cold-boot
/// genesis and WAL persistence across `edsc daemon` and `edsc mcp --data-dir`.
pub fn recover_or_init_kernel(
    net: CyberneticPetriNet,
    data_dir: &Path,
    wasm_guard: Option<WasmConstitutionEngine>,
    strict_steward_mode: bool,
) -> Result<LiveCloudKernel, crate::CliError> {
    recover_or_init_kernel_inner(net, data_dir, wasm_guard, strict_steward_mode)
        .map_err(crate::CliError::Mcp)
}

fn recover_or_init_kernel_inner(
    net: CyberneticPetriNet,
    data_dir: &Path,
    wasm_guard: Option<WasmConstitutionEngine>,
    strict_steward_mode: bool,
) -> Result<LiveCloudKernel, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("Failed creating data directory {}: {}", data_dir.display(), e))?;
    let wal_path = data_dir.join("kernel.wal");
    let latest_cp_path = data_dir.join("checkpoint_latest.json");
    let mut kernel = LiveCloudKernel::new(net, wasm_guard);
    kernel.strict_steward_mode = strict_steward_mode;
    if latest_cp_path.exists() || wal_path.exists() {
        kernel = kernel.recover_from_disk(
            latest_cp_path.exists().then_some(latest_cp_path.as_path()),
            wal_path.exists().then_some(wal_path.as_path()),
        )?;
    } else {
        kernel.initialize_live_genesis();
    }
    kernel.wal.persist_to(wal_path);
    Ok(kernel)
}

/// Shared builder for `DesignerMcpServer` reused by `edsc designer-mcp` and `edsc agent-mcp`.
pub fn build_designer_mcp_server(
    name: &str,
    file: Option<&Path>,
    sign_key: Option<&Path>,
    key_id: String,
) -> Result<DesignerMcpServer, crate::CliError> {
    build_designer_mcp_server_inner(name, file, sign_key, key_id)
        .map_err(crate::CliError::Mcp)
}

fn build_designer_mcp_server_inner(
    name: &str,
    file: Option<&Path>,
    sign_key: Option<&Path>,
    key_id: String,
) -> Result<DesignerMcpServer, String> {
    let mut server = DesignerMcpServer::new(name);
    if let Some(path) = file {
        let src = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
        server = server.with_default_edl(src);
    }
    if let Some(key_path) = sign_key {
        let raw_key = std::fs::read_to_string(key_path)
            .map_err(|e| format!("Failed to read signing key {}: {}", key_path.display(), e))?;
        let sk = parse_signing_key(&raw_key)
            .map_err(|e| format!("Invalid Ed25519 signing key: {}", e))?;
        server = server.with_signing_key(key_id, sk);
    }
    Ok(server)
}

/// Shared MCP multiplexer bootstrap used by both `edsc mcp` (stdio) and `edsc daemon` (HTTP).
/// Loads optional `mcp_upstreams.json` servers and attaches the on-disk connector catalog lazily.
pub fn build_mcp_multiplexer(
    upstreams_path: Option<&Path>,
) -> Result<(McpMultiplexer, Vec<String>, usize), crate::CliError> {
    build_mcp_multiplexer_inner(upstreams_path).map_err(crate::CliError::Mcp)
}

fn build_mcp_multiplexer_inner(
    upstreams_path: Option<&Path>,
) -> Result<(McpMultiplexer, Vec<String>, usize), String> {
    let mut warnings = Vec::new();
    let multiplexer = if let Some(up_path) = upstreams_path {
        let content = std::fs::read_to_string(up_path)
            .map_err(|e| format!("Failed reading {}: {}", up_path.display(), e))?;
        let (m, w) = McpMultiplexer::from_upstreams_json(&content)?;
        warnings = w;
        m
    } else {
        McpMultiplexer::new("__")
    };
    let builtin_count = register_builtin_connectors_lazily(&multiplexer);
    Ok((multiplexer, warnings, builtin_count))
}

fn run_jsonrpc_stdio_loop<R: BufRead, W: Write, F, Resp>(
    mut reader: R,
    mut writer: W,
    handle: F,
) -> Result<usize, std::io::Error>
where
    F: Fn(&[u8]) -> Result<Resp, String>,
    Resp: serde::Serialize,
{
    let mut line = String::new();
    let mut processed_count = 0;

    while reader.read_line(&mut line)? > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            match handle(trimmed.as_bytes()) {
                Ok(resp) => {
                    let resp_json = serde_json::to_string(&resp)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    writeln!(writer, "{}", resp_json)?;
                    writer.flush()?;
                    processed_count += 1;
                }
                Err(e) => {
                    let err_resp = JsonRpcResponse {
                        jsonrpc: "2.0".to_string(),
                        id: serde_json::Value::Null,
                        result: None,
                        error: Some(JsonRpcError {
                            code: -32700,
                            message: format!("Parse error: {}", e),
                            data: None,
                        }),
                    };
                    let resp_json = serde_json::to_string(&err_resp)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    writeln!(writer, "{}", resp_json)?;
                    writer.flush()?;
                    processed_count += 1;
                }
            }
        }
        line.clear();
    }

    Ok(processed_count)
}

/// Headless Worker Model Context Protocol (MCP) JSON-RPC 2.0 loop over stdio.
///
/// Exposes runtime task claims, task submission, state queries, fuel metering, and dual control.
pub fn run_mcp_stdio<R: BufRead, W: Write>(
    server: &McpServer,
    reader: R,
    writer: W,
) -> Result<usize, std::io::Error> {
    run_jsonrpc_stdio_loop(reader, writer, |bytes| server.handle_request(bytes).map_err(|e| e.to_string()))
}

/// Pure Designer Model Context Protocol (MCP) JSON-RPC 2.0 loop over stdio.
///
/// Strictly separated from worker execution: exposes `.edl` check, Monte Carlo simulation,
/// formal proofs, `VerifiedEnterpriseBundle` compilation, and workflow evolution synthesis.
pub fn run_designer_mcp_stdio<R: BufRead, W: Write>(
    server: &DesignerMcpServer,
    reader: R,
    writer: W,
) -> Result<usize, std::io::Error> {
    run_jsonrpc_stdio_loop(reader, writer, |bytes| server.handle_request(bytes).map_err(|e| e.to_string()))
}

/// Unified Agent Control & Design MCP JSON-RPC 2.0 loop over stdio (`edsc agent-mcp`).
pub fn run_agent_mcp_stdio<R: BufRead, W: Write>(
    server: &AgentMcpServer,
    reader: R,
    writer: W,
) -> Result<usize, std::io::Error> {
    run_jsonrpc_stdio_loop(reader, writer, |bytes| server.handle_request(bytes).map_err(|e| e.to_string()))
}
