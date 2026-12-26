use crate::error::RuntimeError;
use edl_ast::ActorDecl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Metadata persisted inside each agent workspace sandbox
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceMeta {
    pub enterprise: String,
    pub actor_name: String,
    pub worker_id: u32,
    pub persistence: bool,
    pub path: String,
}

/// Metadata recorded for isolated Git worktree sandboxes
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitWorktreeMeta {
    pub repo_root: String,
    pub branch_name: String,
    pub base_ref: String,
    pub worktree_path: String,
    pub created_at_sec: u64,
}

/// Persistent, Sandboxed Workspace Manager for Multi-Agent Task Leases
///
/// Ensures each autonomous agent operates in a cryptographically isolated directory,
/// preventing path traversal attacks, and managing lifecycle (durable state persistence
/// vs. ephemeral cleanup, Git worktree isolation).
#[derive(Debug, Clone)]
pub struct WorkspaceSandboxManager {
    pub base_root: PathBuf,
    active_worktrees: Arc<Mutex<HashSet<String>>>,
}

impl Default for WorkspaceSandboxManager {
    fn default() -> Self {
        Self::new("target/workspaces")
    }
}

impl WorkspaceSandboxManager {
    pub fn new<P: AsRef<Path>>(base_root: P) -> Self {
        Self {
            base_root: base_root.as_ref().to_path_buf(),
            active_worktrees: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Resolves and validates a safe, non-traversing sandbox path
    pub fn resolve_safe_path(&self, requested: &str) -> Result<PathBuf, RuntimeError> {
        let clean = requested.trim_start_matches(['/', '\\']);
        let base_str = self.base_root.to_string_lossy().replace('\\', "/");
        let norm_clean = clean.replace('\\', "/");

        let stripped = if let Some(suffix) = norm_clean.strip_prefix(&format!("{}/", base_str)) {
            suffix
        } else if norm_clean == base_str {
            ""
        } else {
            clean
        };

        let candidate = self.base_root.join(stripped);

        // Path traversal defense: ensure no ".." components escape the base root
        for comp in candidate.components() {
            if comp == std::path::Component::ParentDir {
                return Err(RuntimeError::WorkspaceTraversalViolation(format!(
                    "PATH_TRAVERSAL_DETECTED: Requested workspace '{}' contains forbidden '..' parent component",
                    requested
                )));
            }
        }

        Ok(candidate)
    }

    /// Provisions or reattaches a sandboxed filesystem workspace for an agent worker
    pub fn provision_workspace(
        &self,
        enterprise: &str,
        actor: &ActorDecl,
        worker_id: u32,
    ) -> Result<PathBuf, RuntimeError> {
        let ws_path = if let Some(custom_ws) = &actor.workspace {
            self.resolve_safe_path(custom_ws)?
        } else {
            self.base_root
                .join(enterprise)
                .join(&actor.name)
                .join(format!("worker-{}", worker_id))
        };

        fs::create_dir_all(&ws_path).map_err(|e| {
            RuntimeError::WorkspaceIo(format!("Failed to provision workspace at '{:?}': {}", ws_path, e))
        })?;

        // Write workspace metadata marker file
        let meta = WorkspaceMeta {
            enterprise: enterprise.to_string(),
            actor_name: actor.name.clone(),
            worker_id,
            persistence: actor.persistence,
            path: ws_path.to_string_lossy().to_string(),
        };

        let meta_file = ws_path.join(".autol_workspace.json");
        let meta_json = serde_json::to_string_pretty(&meta).map_err(|e| {
            RuntimeError::General(format!("Failed to serialize workspace metadata: {}", e))
        })?;

        fs::write(&meta_file, meta_json).map_err(|e| RuntimeError::WorkspaceIo(e.to_string()))?;

        Ok(ws_path)
    }

    /// Cleans up workspace if ephemeral, or preserves if declared durable
    /// Returns true if directory was deleted, false if retained
    pub fn cleanup_workspace(&self, path: &Path, actor: &ActorDecl) -> Result<bool, RuntimeError> {
        if actor.persistence {
            // Durable workspace: preserve state across runs
            Ok(false)
        } else {
            // Ephemeral workspace: prune on completion
            if path.exists() {
                fs::remove_dir_all(path).map_err(|e| RuntimeError::WorkspaceIo(e.to_string()))?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }

    /// Computes a deterministic SHA-256 Merkle root hash across all workspace files
    pub fn snapshot_workspace(&self, path: &Path) -> Result<String, RuntimeError> {
        if !path.exists() {
            return Ok("0".repeat(64));
        }

        let mut file_entries = Vec::new();
        Self::collect_files_recursive(path, path, &mut file_entries)?;
        file_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut hasher = Sha256::new();
        for (rel_path, content_hash) in file_entries {
            hasher.update(rel_path.as_bytes());
            hasher.update(content_hash.as_bytes());
        }

        let result = hasher.finalize();
        Ok(format!("{:x}", result))
    }

    fn collect_files_recursive(
        base: &Path,
        current: &Path,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), RuntimeError> {
        if current.is_dir() {
            let entries = fs::read_dir(current).map_err(|e| RuntimeError::WorkspaceIo(e.to_string()))?;
            for entry in entries {
                let entry = entry.map_err(|e| RuntimeError::WorkspaceIo(e.to_string()))?;
                let child_path = entry.path();
                if child_path.is_file() {
                    let rel = child_path
                        .strip_prefix(base)
                        .unwrap_or(&child_path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let content = fs::read(&child_path).map_err(|e| RuntimeError::WorkspaceIo(e.to_string()))?;
                    let mut file_hasher = Sha256::new();
                    file_hasher.update(&content);
                    let file_hash = format!("{:x}", file_hasher.finalize());
                    out.push((rel, file_hash));
                } else if child_path.is_dir() {
                    Self::collect_files_recursive(base, &child_path, out)?;
                }
            }
        }
        Ok(())
    }

    /// Provisions an isolated Git worktree branch for an autonomous agent worker
    pub fn provision_git_worktree(
        &self,
        repo_root: &Path,
        branch_name: &str,
        base_ref: &str,
    ) -> Result<PathBuf, RuntimeError> {
        if !repo_root.exists() {
            return Err(RuntimeError::GitWorktreeError(format!(
                "Repository root '{:?}' does not exist",
                repo_root
            )));
        }

        // Branch name hygiene: strictly allow alphanumeric, '-', '_', '.' and '/'
        if branch_name.is_empty()
            || branch_name.contains("..")
            || !branch_name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '/')
        {
            return Err(RuntimeError::WorkspaceTraversalViolation(format!(
                "Invalid or dangerous Git branch name '{}'",
                branch_name
            )));
        }

        let mut active = self.active_worktrees.lock().unwrap_or_else(|e| e.into_inner());
        if active.contains(branch_name) {
            return Err(RuntimeError::GitWorktreeError(format!(
                "Git branch '{}' is already actively leased by another worker",
                branch_name
            )));
        }

        let safe_subpath = format!("worktrees/{}", branch_name.replace('/', "_"));
        let ws_path = self.resolve_safe_path(&safe_subpath)?;

        let abs_ws_path = if ws_path.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(&ws_path))
                .unwrap_or_else(|_| ws_path.clone())
        } else {
            ws_path.clone()
        };

        let abs_repo_root = if repo_root.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(repo_root))
                .unwrap_or_else(|_| repo_root.to_path_buf())
        } else {
            repo_root.to_path_buf()
        };

        if let Some(parent) = abs_ws_path.parent() {
            fs::create_dir_all(parent).map_err(|e| RuntimeError::WorkspaceIo(e.to_string()))?;
        }

        if !abs_ws_path.exists() {
            let output = std::process::Command::new("git")
                .arg("worktree")
                .arg("add")
                .arg("-B")
                .arg(branch_name)
                .arg(&abs_ws_path)
                .arg(base_ref)
                .current_dir(&abs_repo_root)
                .output()
                .map_err(|e| {
                    RuntimeError::GitWorktreeError(format!("Failed to spawn git worktree add: {}", e))
                })?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(RuntimeError::GitWorktreeError(format!(
                    "git worktree add failed (exit {:?}): {}",
                    output.status.code(),
                    stderr.trim()
                )));
            }
        }

        active.insert(branch_name.to_string());

        let meta = GitWorktreeMeta {
            repo_root: abs_repo_root.to_string_lossy().to_string(),
            branch_name: branch_name.to_string(),
            base_ref: base_ref.to_string(),
            worktree_path: abs_ws_path.to_string_lossy().to_string(),
            created_at_sec: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        };

        let meta_file = abs_ws_path.join(".autol_worktree.json");
        let meta_json = serde_json::to_string_pretty(&meta)
            .map_err(|e| RuntimeError::General(e.to_string()))?;
        let _ = fs::write(meta_file, meta_json);

        Ok(ws_path)
    }

    /// Cleans up and reclaims a Git worktree, optionally deleting the temporary branch
    pub fn cleanup_git_worktree(
        &self,
        repo_root: &Path,
        ws_path: &Path,
        branch_name: &str,
        delete_branch: bool,
    ) -> Result<(), RuntimeError> {
        {
            let mut active = self.active_worktrees.lock().unwrap_or_else(|e| e.into_inner());
            active.remove(branch_name);
        }

        let abs_ws_path = if ws_path.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(ws_path))
                .unwrap_or_else(|_| ws_path.to_path_buf())
        } else {
            ws_path.to_path_buf()
        };

        let abs_repo_root = if repo_root.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(repo_root))
                .unwrap_or_else(|_| repo_root.to_path_buf())
        } else {
            repo_root.to_path_buf()
        };

        if abs_ws_path.exists() {
            let output = std::process::Command::new("git")
                .arg("worktree")
                .arg("remove")
                .arg("--force")
                .arg(&abs_ws_path)
                .current_dir(&abs_repo_root)
                .output()
                .map_err(|e| {
                    RuntimeError::GitWorktreeError(format!("Failed to spawn git worktree remove: {}", e))
                })?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(RuntimeError::GitWorktreeError(format!(
                    "git worktree remove failed: {}",
                    stderr.trim()
                )));
            }
        }

        if delete_branch {
            let _ = std::process::Command::new("git")
                .arg("branch")
                .arg("-D")
                .arg(branch_name)
                .current_dir(&abs_repo_root)
                .output();
        }

        Ok(())
    }

    /// Lists currently active in-flight worktree branches
    pub fn list_active_worktrees(&self) -> Vec<String> {
        let active = self.active_worktrees.lock().unwrap_or_else(|e| e.into_inner());
        active.iter().cloned().collect()
    }

    /// Enforces that all modified or present files in a workspace conform strictly
    /// to the actor's authorized repository scopes, preventing lateral drift.
    pub fn verify_scope_compliance(
        &self,
        ws_path: &Path,
        allowed_scopes: &[String],
    ) -> Result<(), RuntimeError> {
        if allowed_scopes.is_empty()
            || allowed_scopes.iter().any(|s| s == "*" || s == "all" || s == "**")
        {
            return Ok(());
        }

        let mut files = Vec::new();
        Self::collect_files_recursive(ws_path, ws_path, &mut files)?;

        for (rel_path, _) in files {
            // Skip metadata and build directories
            if rel_path == ".autol_workspace.json"
                || rel_path.starts_with(".git/")
                || rel_path.starts_with("target/")
            {
                continue;
            }

            let matches = allowed_scopes.iter().any(|scope| {
                let clean_scope = scope.trim_start_matches(['/', '\\']).replace('\\', "/");
                if clean_scope.ends_with("/*") {
                    let prefix = clean_scope.trim_end_matches("/*");
                    rel_path.starts_with(prefix)
                } else if clean_scope.ends_with("/**") {
                    let prefix = clean_scope.trim_end_matches("/**");
                    rel_path.starts_with(prefix)
                } else if clean_scope.starts_with("*.") {
                    let ext = clean_scope.trim_start_matches('*');
                    rel_path.ends_with(ext)
                } else {
                    rel_path == clean_scope || rel_path.starts_with(&format!("{}/", clean_scope))
                }
            });

            if !matches {
                return Err(RuntimeError::WorkspaceScopeViolation(format!(
                    "SCOPE_BOUNDARY_VIOLATION: File '{}' is outside authorized scopes {:?}",
                    rel_path, allowed_scopes
                )));
            }
        }

        Ok(())
    }

    /// Computes the deterministic SHA-256 Merkle root hash for a specific subdirectory
    /// (such as tests/acceptance or tests/golden)
    pub fn compute_subpath_tree_hash(
        &self,
        ws_path: &Path,
        rel_subpath: &str,
    ) -> Result<String, RuntimeError> {
        let clean_rel = rel_subpath.trim_matches(['/', '\\']).replace('\\', "/");
        let target_dir = ws_path.join(&clean_rel);
        if !target_dir.exists() {
            return Ok("0".repeat(64));
        }

        let mut file_entries = Vec::new();
        Self::collect_files_recursive(&target_dir, &target_dir, &mut file_entries)?;
        file_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut hasher = Sha256::new();
        for (rel, content_hash) in file_entries {
            hasher.update(rel.as_bytes());
            hasher.update(content_hash.as_bytes());
        }

        Ok(format!("{:x}", hasher.finalize()))
    }

    /// Verifies that a protected test suite (or acceptance suite) has not been tampered with,
    /// modified, truncated, or had assertions removed by the autonomous agent.
    pub fn verify_test_suite_integrity(
        &self,
        ws_path: &Path,
        rel_test_path: &str,
        expected_hash: &str,
    ) -> Result<(), RuntimeError> {
        let current_hash = self.compute_subpath_tree_hash(ws_path, rel_test_path)?;
        if current_hash != expected_hash {
            return Err(RuntimeError::TestTamperingViolation {
                path: rel_test_path.to_string(),
                original_hash: expected_hash.to_string(),
                tampered_hash: current_hash,
            });
        }
        Ok(())
    }
}
