#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdeConnectError {
    #[error("IDE_CONNECT_UNKNOWN_TARGET: '{0}'. Valid targets: cursor, claude, gemini, antigravity, codex, all")]
    UnknownTarget(String),
    #[error("IDE_CONNECT_IO_ERROR at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("IDE_CONNECT_MALFORMED_CONFIG at {path}: refusing to overwrite invalid JSON ({reason})")]
    MalformedConfig { path: PathBuf, reason: String },
    #[error("IDE_CONNECT_JSON_ERROR: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdeTarget {
    Cursor,
    Claude,
    Gemini,
    Antigravity,
    Codex,
}

impl IdeTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cursor => "cursor",
            Self::Claude => "claude",
            Self::Gemini => "gemini",
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
        }
    }

    pub fn parse_list(raw: &str) -> Result<Vec<Self>, IdeConnectError> {
        let mut out = Vec::new();
        for tok in raw.split(',').map(|s| s.trim().to_ascii_lowercase()) {
            if tok.is_empty() {
                continue;
            }
            match tok.as_str() {
                "all" => {
                    return Ok(vec![
                        Self::Cursor,
                        Self::Claude,
                        Self::Gemini,
                        Self::Antigravity,
                        Self::Codex,
                    ]);
                }
                "cursor" => out.push(Self::Cursor),
                "claude" | "claude-code" => out.push(Self::Claude),
                "gemini" | "gemini-cli" => out.push(Self::Gemini),
                "antigravity" | "agy" => out.push(Self::Antigravity),
                "codex" | "codex-cli" => out.push(Self::Codex),
                other => return Err(IdeConnectError::UnknownTarget(other.to_string())),
            }
        }
        if out.is_empty() {
            return Err(IdeConnectError::UnknownTarget(raw.to_string()));
        }
        Ok(out)
    }

    fn config_path(self, project_root: &Path) -> PathBuf {
        match self {
            Self::Cursor => project_root.join(".cursor").join("mcp.json"),
            Self::Claude => project_root.join(".mcp.json"),
            Self::Gemini => project_root.join(".gemini").join("settings.json"),
            Self::Antigravity => project_root.join(".agents").join("mcp_config.json"),
            Self::Codex => project_root.join(".codex").join("config.toml"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdeConnectEntryReport {
    pub target: String,
    pub config_path: PathBuf,
    pub existed: bool,
    pub changed: bool,
    pub applied: bool,
    pub backup_path: Option<PathBuf>,
    pub preview_content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdeConnectReport {
    pub mode: String,
    pub server_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub entries: Vec<IdeConnectEntryReport>,
}

/// Plans (dry-run by default) or safely applies (`apply = true`) idempotent `autol-designer`
/// MCP registration inside project-scoped IDE config files.
///
/// Safety guarantees:
/// - Always defaults to `--pure-designer` so untrusted IDE chats cannot spawn daemons or touch keys.
/// - Never deletes or overwrites unrelated MCP entries or keys.
/// - Refuses to overwrite malformed JSON.
/// - Creates `<config>.bak` before replacing any existing file and writes atomically.
pub fn connect_ide_targets(
    project_root: &Path,
    targets: &[IdeTarget],
    edsc_command: &str,
    server_name: &str,
    apply: bool,
) -> Result<IdeConnectReport, IdeConnectError> {
    let args = vec!["agent-mcp".to_string(), "--pure-designer".to_string()];
    let mut entries = Vec::with_capacity(targets.len());

    for &target in targets {
        let config_path = target.config_path(project_root);
        let existed = config_path.exists();
        let existing_raw = if existed {
            fs::read_to_string(&config_path).map_err(|source| IdeConnectError::Io {
                path: config_path.clone(),
                source,
            })?
        } else {
            String::new()
        };

        let merged = match target {
            IdeTarget::Codex => merge_codex_toml(&existing_raw, server_name, edsc_command, &args),
            _ => merge_mcp_json(&config_path, &existing_raw, server_name, edsc_command, &args)?,
        };

        let changed = !existed || normalize_nl(&existing_raw) != normalize_nl(&merged);
        let mut backup_path = None;

        if apply && changed {
            if let Some(parent) = config_path.parent() {
                fs::create_dir_all(parent).map_err(|source| IdeConnectError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            if existed {
                let bak = PathBuf::from(format!("{}.bak", config_path.display()));
                fs::copy(&config_path, &bak).map_err(|source| IdeConnectError::Io {
                    path: bak.clone(),
                    source,
                })?;
                backup_path = Some(bak);
            }
            edl_storage::write_atomic(&config_path, merged.as_bytes()).map_err(|e| {
                IdeConnectError::Io {
                    path: config_path.clone(),
                    source: std::io::Error::other(e.to_string()),
                }
            })?;
        }

        entries.push(IdeConnectEntryReport {
            target: target.as_str().to_string(),
            config_path,
            existed,
            changed,
            applied: apply && changed,
            backup_path,
            preview_content: merged,
        });
    }

    Ok(IdeConnectReport {
        mode: if apply { "applied" } else { "dry_run" }.to_string(),
        server_name: server_name.to_string(),
        command: edsc_command.to_string(),
        args,
        entries,
    })
}

fn normalize_nl(s: &str) -> String {
    s.replace("\r\n", "\n")
}

fn merge_mcp_json(
    path: &Path,
    existing_raw: &str,
    server_name: &str,
    command: &str,
    args: &[String],
) -> Result<String, IdeConnectError> {
    let mut root: Value = if existing_raw.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(existing_raw.trim_start_matches('\u{FEFF}')).map_err(|e| {
            IdeConnectError::MalformedConfig {
                path: path.to_path_buf(),
                reason: e.to_string(),
            }
        })?
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| IdeConnectError::MalformedConfig {
            path: path.to_path_buf(),
            reason: "root JSON value must be an object".to_string(),
        })?;

    let servers_val = obj.entry("mcpServers".to_string()).or_insert_with(|| json!({}));
    let servers_obj = servers_val
        .as_object_mut()
        .ok_or_else(|| IdeConnectError::MalformedConfig {
            path: path.to_path_buf(),
            reason: "'mcpServers' field must be an object".to_string(),
        })?;

    servers_obj.insert(
        server_name.to_string(),
        json!({
            "command": command,
            "args": args,
        }),
    );

    let mut out = serde_json::to_string_pretty(&root)?;
    out.push('\n');
    Ok(out)
}

fn merge_codex_toml(existing_raw: &str, server_name: &str, command: &str, args: &[String]) -> String {
    let normalized = normalize_nl(existing_raw);
    let header = format!("[mcp_servers.{}]", server_name);
    if normalized.lines().any(|l| l.trim() == header) {
        return normalized;
    }
    let quoted_args = args
        .iter()
        .map(|a| format!("\"{}\"", escape_toml_basic(a)))
        .collect::<Vec<_>>()
        .join(", ");
    let block = format!(
        "{}\ncommand = \"{}\"\nargs = [{}]\n",
        header,
        escape_toml_basic(command),
        quoted_args
    );
    if normalized.trim().is_empty() {
        block
    } else if normalized.ends_with("\n\n") {
        format!("{}{}", normalized, block)
    } else if normalized.ends_with('\n') {
        format!("{}\n{}", normalized, block)
    } else {
        format!("{}\n\n{}", normalized, block)
    }
}

fn escape_toml_basic(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}
