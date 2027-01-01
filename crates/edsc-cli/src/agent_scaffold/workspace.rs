#![forbid(unsafe_code)]

use super::{company_brain_template, AgentScaffoldError, ScaffoldBundle};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolWorkspacePaths {
    pub autol_dir: PathBuf,
    pub edl_path: PathBuf,
    pub company_brain_path: PathBuf,
    pub mcp_upstreams_path: PathBuf,
    pub env_example_path: PathBuf,
    pub state_dir: PathBuf,
    pub proof_dir: PathBuf,
    pub gitignore_path: PathBuf,
}

/// Writes a generated `.edl`, `mcp_upstreams.json`, and `.env.connectors.example` strictly
/// inside `<project_root>/.autol/`, creating `state/`, `proof/`, and a safe `.autol/.gitignore`.
/// Never touches or overwrites root `AGENTS.md`, `CLAUDE.md`, or `.mcp.json`.
pub fn write_autol_workspace(
    project_root: &Path,
    bundle: &ScaffoldBundle,
) -> Result<AutolWorkspacePaths, AgentScaffoldError> {
    let autol_dir = project_root.join(".autol");
    let state_dir = autol_dir.join("state");
    let proof_dir = autol_dir.join("proof");
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&proof_dir)?;

    let edl_path = autol_dir.join("enterprise.edl");
    let company_brain_path = autol_dir.join("company.md");
    let mcp_upstreams_path = autol_dir.join("mcp_upstreams.json");
    let env_example_path = autol_dir.join(".env.connectors.example");
    let gitignore_path = autol_dir.join(".gitignore");

    std::fs::write(&edl_path, &bundle.edl_source)?;
    if !company_brain_path.exists() {
        std::fs::write(
            &company_brain_path,
            company_brain_template(&bundle.enterprise_name),
        )?;
    }
    std::fs::write(&mcp_upstreams_path, &bundle.mcp_upstreams_json)?;

    let mut env_body = String::from("# Connector & Upstream Credentials (fill values; never commit real secrets)\n");
    for k in &bundle.required_env_vars {
        env_body.push_str(&format!("{}=\n", k));
    }
    std::fs::write(&env_example_path, env_body)?;

    if !gitignore_path.exists() {
        std::fs::write(
            &gitignore_path,
            "state/\n*.key\n*.jwt\nlive.env\n.env\n.env.*\n!.env.connectors.example\n",
        )?;
    }

    Ok(AutolWorkspacePaths {
        autol_dir,
        edl_path,
        company_brain_path,
        mcp_upstreams_path,
        env_example_path,
        state_dir,
        proof_dir,
        gitignore_path,
    })
}

/// Writes a generated `.edl`, `mcp_upstreams.json`, and `.env.connectors.example` to `output_dir`.
pub fn write_scaffold_dir(
    output_dir: &Path,
    bundle: &ScaffoldBundle,
) -> Result<(PathBuf, PathBuf, PathBuf), AgentScaffoldError> {
    std::fs::create_dir_all(output_dir)?;
    let slug = bundle.enterprise_name.to_ascii_lowercase();
    let edl_path = output_dir.join(format!("{}.edl", slug));
    let mcp_path = output_dir.join("mcp_upstreams.json");
    let env_path = output_dir.join(".env.connectors.example");

    std::fs::write(&edl_path, &bundle.edl_source)?;
    std::fs::write(&mcp_path, &bundle.mcp_upstreams_json)?;

    let mut env_body = String::from("# Connector & Upstream Credentials (fill values; never commit real secrets)\n");
    for k in &bundle.required_env_vars {
        env_body.push_str(&format!("{}=\n", k));
    }
    std::fs::write(&env_path, env_body)?;

    Ok((edl_path, mcp_path, env_path))
}
