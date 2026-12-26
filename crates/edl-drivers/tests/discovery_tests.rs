use edl_drivers::cli::{AccountPool, CliProviderKind};
use edl_drivers::discovery::HostCredentialScanner;
use std::env;
use std::fs;

#[test]
fn test_scan_directory_tree() {
    let temp_dir = env::temp_dir().join(format!("edl_discovery_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();

    fs::create_dir_all(temp_dir.join(".gemini")).unwrap();
    fs::create_dir_all(temp_dir.join(".claude")).unwrap();
    fs::create_dir_all(temp_dir.join(".codex")).unwrap();
    fs::create_dir_all(temp_dir.join(".hermes")).unwrap();
    fs::create_dir_all(temp_dir.join(".dsh")).unwrap();
    fs::create_dir_all(temp_dir.join(".opencode")).unwrap();
    fs::create_dir_all(temp_dir.join(".cursor")).unwrap();
    fs::create_dir_all(temp_dir.join(".aider")).unwrap();

    let discovered = HostCredentialScanner::scan_directory_tree(&temp_dir);
    assert_eq!(discovered.len(), 8);

    let providers: Vec<CliProviderKind> = discovered.into_iter().map(|p| p.provider).collect();
    assert!(providers.contains(&CliProviderKind::Agy));
    assert!(providers.contains(&CliProviderKind::Claude));
    assert!(providers.contains(&CliProviderKind::Codex));
    assert!(providers.contains(&CliProviderKind::Hermes));
    assert!(providers.contains(&CliProviderKind::DeepSeek));
    assert!(providers.contains(&CliProviderKind::OpenCode));
    assert!(providers.contains(&CliProviderKind::Cursor));
    assert!(providers.contains(&CliProviderKind::Aider));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_auto_populate_pool() {
    let pool = AccountPool::default();
    assert_eq!(pool.total_accounts(), 0);

    let count = HostCredentialScanner::auto_populate_pool(&pool);
    // Even if local user has no credentials, function executes gracefully
    assert_eq!(pool.total_accounts(), count);
}

#[test]
fn test_has_oauth_session_markers() {
    let base = env::temp_dir().join(format!("edl_oauth_check_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let empty_codex = base.join("empty_codex");
    let logged_codex = base.join("logged_codex");
    let logged_claude = base.join("logged_claude");
    fs::create_dir_all(&empty_codex).unwrap();
    fs::create_dir_all(&logged_codex).unwrap();
    fs::create_dir_all(&logged_claude).unwrap();

    assert!(!HostCredentialScanner::has_oauth_session(
        &CliProviderKind::Codex,
        &empty_codex
    ));

    fs::write(logged_codex.join("auth.json"), r#"{"auth_mode":"chatgpt"}"#).unwrap();
    assert!(HostCredentialScanner::has_oauth_session(
        &CliProviderKind::Codex,
        &logged_codex
    ));

    assert!(!HostCredentialScanner::has_oauth_session(
        &CliProviderKind::Claude,
        &empty_codex
    ));
    fs::write(
        logged_claude.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"tok"}}"#,
    )
    .unwrap();
    assert!(HostCredentialScanner::has_oauth_session(
        &CliProviderKind::Claude,
        &logged_claude
    ));

    let agy_empty_nested = base.join("agy_empty_nested");
    let agy_pro2 = base.join("agy_pro2");
    fs::create_dir_all(agy_empty_nested.join(".gemini")).unwrap();
    fs::create_dir_all(agy_pro2.join(".gemini").join("antigravity-cli")).unwrap();
    assert!(!HostCredentialScanner::has_oauth_session(
        &CliProviderKind::Agy,
        &agy_empty_nested
    ));
    assert!(HostCredentialScanner::has_oauth_session(
        &CliProviderKind::Agy,
        &agy_pro2
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_scan_local_config_dirs_discovers_initialized_agy_profiles() {
    let fake_home = env::temp_dir().join(format!("edl_agy_profiles_{}", std::process::id()));
    let _ = fs::remove_dir_all(&fake_home);

    let default_gemini = fake_home.join(".gemini");
    let pro2 = default_gemini.join("profiles").join("pro2");
    let pro3 = default_gemini.join("profiles").join("pro3");
    let empty_profile = default_gemini.join("profiles").join("empty_uninitialized");

    fs::create_dir_all(pro2.join(".gemini").join("antigravity-cli")).unwrap();
    fs::create_dir_all(pro3.join(".gemini").join("antigravity-cli")).unwrap();
    fs::create_dir_all(&empty_profile).unwrap();

    let profiles = HostCredentialScanner::scan_local_config_dirs_in(&fake_home);
    let agy_ids: Vec<String> = profiles
        .into_iter()
        .filter(|p| p.provider == CliProviderKind::Agy)
        .map(|p| p.account_id)
        .collect();

    assert!(agy_ids.contains(&"host:agy-default".to_string()));
    assert!(agy_ids.contains(&"host:agy-pro2".to_string()));
    assert!(agy_ids.contains(&"host:agy-pro3".to_string()));
    assert!(!agy_ids.contains(&"host:agy-empty_uninitialized".to_string()));

    let _ = fs::remove_dir_all(&fake_home);
}
