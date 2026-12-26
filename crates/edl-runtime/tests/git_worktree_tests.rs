use edl_runtime::WorkspaceSandboxManager;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn test_git_worktree_branch_name_sanitization_and_collision() {
    let manager = WorkspaceSandboxManager::new("target/test_git_worktrees");

    let repo_root = PathBuf::from("target/test_dummy_repo");
    let _ = fs::create_dir_all(&repo_root);

    // 1. Path traversal or injection in branch name rejected
    assert!(manager
        .provision_git_worktree(&repo_root, "../evil_branch", "main")
        .is_err());
    assert!(manager
        .provision_git_worktree(&repo_root, "feature/../../root", "main")
        .is_err());
    assert!(manager
        .provision_git_worktree(&repo_root, "branch;rm -rf", "main")
        .is_err());

    let _ = fs::remove_dir_all(&repo_root);
}

#[test]
fn test_git_worktree_lifecycle_with_merkle_snapshot() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let test_dir = std::env::temp_dir().join(format!("autol_repo_{}", now));
    let active_ws = std::env::temp_dir().join(format!("autol_ws_{}", now));

    fs::create_dir_all(&test_dir).expect("create test repo dir");

    // Initialize real git repo
    let status = Command::new("git")
        .arg("init")
        .current_dir(&test_dir)
        .status()
        .expect("git init");
    assert!(status.success());

    // Configure test author
    let _ = Command::new("git")
        .args(["config", "user.email", "test@autol.local"])
        .current_dir(&test_dir)
        .status();
    let _ = Command::new("git")
        .args(["config", "user.name", "AutoL Test"])
        .current_dir(&test_dir)
        .status();

    // Create initial commit
    let readme = test_dir.join("README.md");
    fs::write(&readme, "# AutoL Test Repo\n").expect("write readme");

    let add_status = Command::new("git")
        .args(["add", "README.md"])
        .current_dir(&test_dir)
        .status()
        .expect("git add");
    assert!(add_status.success());

    let commit = Command::new("git")
        .args(["commit", "-m", "Initial commit"])
        .current_dir(&test_dir)
        .status()
        .expect("initial commit");
    assert!(commit.success());

    let manager = WorkspaceSandboxManager::new(&active_ws);

    // 1. Provision a worktree for an autonomous worker
    let branch = "agent-worker-feature-1";
    let ws_path = manager
        .provision_git_worktree(&test_dir, branch, "HEAD")
        .expect("provision worktree");

    assert!(ws_path.exists());
    assert!(ws_path.join(".autol_worktree.json").exists());
    assert_eq!(manager.list_active_worktrees(), vec![branch.to_string()]);

    // 2. Concurrency guard: attempting to lease the same branch fails
    let double_lease = manager.provision_git_worktree(&test_dir, branch, "HEAD");
    assert!(double_lease.is_err());

    // 3. Merkle snapshot before edits
    let hash_before = manager.snapshot_workspace(&ws_path).expect("snapshot before");

    // Agent performs edits inside isolated worktree
    let agent_file = ws_path.join("agent_output.rs");
    fs::write(&agent_file, "pub fn compute() -> i32 { 42 }\n").expect("agent write");

    // Merkle snapshot after edits
    let hash_after = manager.snapshot_workspace(&ws_path).expect("snapshot after");
    assert_ne!(hash_before, hash_after);

    // 4. Cleanup worktree
    manager
        .cleanup_git_worktree(&test_dir, &ws_path, branch, true)
        .expect("cleanup worktree");

    assert!(!ws_path.exists());
    assert!(manager.list_active_worktrees().is_empty());

    // Clean up test repo
    let _ = fs::remove_dir_all(&test_dir);
    let _ = fs::remove_dir_all(&active_ws);
}
