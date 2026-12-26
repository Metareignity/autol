use crate::cli::{AccountPool, AccountProfile, CliProviderKind};
use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};

/// Host credential auto-discovery scanner
///
/// Scans host filesystem directories (~/.gemini, ~/.claude, ~/.codex, ~/.hermes, ~/.dsh, etc.)
/// and ambient environment variables to discover available AI CLI agent accounts and API credentials.
#[derive(Debug, Clone, Default)]
pub struct HostCredentialScanner;

impl HostCredentialScanner {
    pub fn new() -> Self {
        Self
    }

    /// Resolves user's home directory across Windows and Unix platforms
    pub fn resolve_home_dir() -> Option<PathBuf> {
        if let Ok(profile) = env::var("USERPROFILE") {
            let path = PathBuf::from(profile);
            if path.exists() {
                return Some(path);
            }
        }
        if let Ok(home) = env::var("HOME") {
            let path = PathBuf::from(home);
            if path.exists() {
                return Some(path);
            }
        }
        None
    }

    /// Scans standard local user configuration directories for all supported CLI providers
    pub fn scan_local_config_dirs() -> Vec<AccountProfile> {
        let Some(home) = Self::resolve_home_dir() else {
            return Vec::new();
        };
        Self::scan_local_config_dirs_in(&home)
    }

    /// Scans CLI provider configuration directories under an explicit home directory
    pub fn scan_local_config_dirs_in(home: &Path) -> Vec<AccountProfile> {
        let mut profiles = Vec::new();

        // Directory mappings for all providers
        let dir_mappings: &[(&str, CliProviderKind, &str)] = &[
            (".gemini", CliProviderKind::Agy, "agy-default"),
            (".gemini", CliProviderKind::Gemini, "gemini-default"),
            (".claude", CliProviderKind::Claude, "claude-default"),
            (".codex", CliProviderKind::Codex, "codex-default"),
            (".hermes", CliProviderKind::Hermes, "hermes-default"),
            (".dsh", CliProviderKind::DeepSeek, "dsh-default"),
            (".opencode", CliProviderKind::OpenCode, "opencode-default"),
            (".cursor", CliProviderKind::Cursor, "cursor-default"),
            (".aider", CliProviderKind::Aider, "aider-default"),
            (".kiro", CliProviderKind::Kiro, "kiro-default"),
            (".pi", CliProviderKind::Pi, "pi-default"),
            (".omp", CliProviderKind::Omp, "omp-default"),
            (".goose", CliProviderKind::Goose, "goose-default"),
            (".amp", CliProviderKind::Amp, "amp-default"),
            (".kilo", CliProviderKind::Kilo, "kilo-default"),
            (".cline", CliProviderKind::Cline, "cline-default"),
            (".crush", CliProviderKind::Crush, "crush-default"),
            (".codebuddy", CliProviderKind::CodeBuddy, "codebuddy-default"),
            (".openclaude", CliProviderKind::OpenClaude, "openclaude-default"),
            (".openclaw", CliProviderKind::OpenClaw, "openclaw-default"),
            (".autohand", CliProviderKind::Autohand, "autohand-default"),
            (".trae", CliProviderKind::Trae, "trae-default"),
            (".mimo", CliProviderKind::MimoCode, "mimo-default"),
            (".qoder", CliProviderKind::Qoder, "qoder-default"),
            (".copilot", CliProviderKind::Copilot, "copilot-default"),
            (".grok", CliProviderKind::Grok, "grok-default"),
            (".devin", CliProviderKind::Devin, "devin-default"),
            (".muse", CliProviderKind::Muse, "muse-default"),
            (".zcode", CliProviderKind::ZCode, "zcode-default"),
            (".jcode", CliProviderKind::JCode, "jcode-default"),
            (".qwen", CliProviderKind::Qwen, "qwen-default"),
            (".kimi", CliProviderKind::Kimi, "kimi-default"),
            (".vibe", CliProviderKind::Mistral, "mistral-default"),
            (".mistral", CliProviderKind::Mistral, "mistral-default"),
            (".continue", CliProviderKind::Continue, "continue-default"),
            (".droid", CliProviderKind::Droid, "droid-default"),
            (".prime-agent", CliProviderKind::PrimeAgent, "prime-default"),
        ];

        for (dir_name, provider, account_id) in dir_mappings {
            let target = home.join(dir_name);
            if target.exists() {
                profiles.push(
                    AccountProfile::new(&format!("host:{}", account_id), provider.clone())
                        .with_config_dir(&target),
                );
            }
        }

        // Special handling: Antigravity multi-profile scanner (~/.gemini/profiles/*)
        let gemini_profiles = home.join(".gemini").join("profiles");
        if gemini_profiles.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&gemini_profiles) {
                let mut profile_dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_dir() && Self::has_oauth_session(&CliProviderKind::Agy, p)
                    })
                    .collect();
                profile_dirs.sort();
                for profile_path in profile_dirs {
                    let name = profile_path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if !name.is_empty() {
                        profiles.push(
                            AccountProfile::new(
                                &format!("host:agy-{}", name),
                                CliProviderKind::Agy,
                            )
                            .with_config_dir(profile_path),
                        );
                    }
                }
            }
        }

        profiles
    }

    /// Scans ambient environment variables for API keys and endpoint hosts
    pub fn scan_environment() -> Vec<AccountProfile> {
        let mut profiles = Vec::new();

        // Gemini / Google
        if let Ok(key) = env::var("GEMINI_API_KEY").or_else(|_| env::var("GOOGLE_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:gemini-api", CliProviderKind::Agy)
                        .with_env_var("GEMINI_API_KEY", &key),
                );
            }
        }

        // Anthropic
        if let Ok(key) = env::var("ANTHROPIC_API_KEY").or_else(|_| env::var("EDSC_ANTHROPIC_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:anthropic-api", CliProviderKind::Claude)
                        .with_env_var("ANTHROPIC_API_KEY", &key),
                );
            }
        }

        // OpenAI
        if let Ok(key) = env::var("OPENAI_API_KEY").or_else(|_| env::var("EDSC_OPENAI_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:openai-api", CliProviderKind::Codex)
                        .with_env_var("OPENAI_API_KEY", &key),
                );
            }
        }

        // DeepSeek
        if let Ok(key) = env::var("DEEPSEEK_API_KEY").or_else(|_| env::var("EDSC_DEEPSEEK_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:deepseek-api", CliProviderKind::DeepSeek)
                        .with_env_var("DEEPSEEK_API_KEY", &key),
                );
            }
        }

        // Groq
        if let Ok(key) = env::var("GROQ_API_KEY").or_else(|_| env::var("EDSC_GROQ_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:groq-api", CliProviderKind::Custom("groq".to_string()))
                        .with_env_var("GROQ_API_KEY", &key),
                );
            }
        }

        // Grok / xAI
        if let Ok(key) = env::var("GROK_API_KEY").or_else(|_| env::var("XAI_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:grok-api", CliProviderKind::Grok)
                        .with_env_var("GROK_API_KEY", &key),
                );
            }
        }

        // Mistral
        if let Ok(key) = env::var("MISTRAL_API_KEY").or_else(|_| env::var("EDSC_MISTRAL_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:mistral-api", CliProviderKind::Mistral)
                        .with_env_var("MISTRAL_API_KEY", &key),
                );
            }
        }

        // GitHub Copilot
        if let Ok(key) = env::var("COPILOT_API_KEY").or_else(|_| env::var("GITHUB_TOKEN")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:copilot-api", CliProviderKind::Copilot)
                        .with_env_var("COPILOT_API_KEY", &key),
                );
            }
        }

        // Devin
        if let Ok(key) = env::var("DEVIN_API_KEY") {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:devin-api", CliProviderKind::Devin)
                        .with_env_var("DEVIN_API_KEY", &key),
                );
            }
        }

        // Kimi / Moonshot
        if let Ok(key) = env::var("KIMI_API_KEY").or_else(|_| env::var("MOONSHOT_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:kimi-api", CliProviderKind::Kimi)
                        .with_env_var("KIMI_API_KEY", &key),
                );
            }
        }

        // Qwen / DashScope
        if let Ok(key) = env::var("QWEN_API_KEY").or_else(|_| env::var("DASHSCOPE_API_KEY")) {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:qwen-api", CliProviderKind::Qwen)
                        .with_env_var("QWEN_API_KEY", &key),
                );
            }
        }

        // Hermes
        if let Ok(key) = env::var("HERMES_API_KEY") {
            if !key.is_empty() {
                profiles.push(
                    AccountProfile::new("env:hermes-api", CliProviderKind::Hermes)
                        .with_env_var("HERMES_API_KEY", &key),
                );
            }
        }

        // Ollama Host
        if let Ok(host) = env::var("OLLAMA_HOST") {
            if !host.is_empty() {
                profiles.push(AccountProfile::new(&host, CliProviderKind::Ollama));
            }
        }

        profiles
    }

    /// Returns true if `config_dir` contains provider OAuth/session credentials on disk
    /// (e.g. `~/.codex/auth.json`, `~/.claude` auth state, or `~/.gemini` OAuth creds).
    pub fn has_oauth_session(provider: &CliProviderKind, config_dir: &Path) -> bool {
        if !config_dir.is_dir() {
            return false;
        }
        match provider {
            CliProviderKind::Codex => config_dir.join("auth.json").is_file(),
            CliProviderKind::Claude
            | CliProviderKind::ClaudeTeams
            | CliProviderKind::OpenClaude => {
                config_dir.join(".credentials.json").is_file()
                    || config_dir.join("credentials.json").is_file()
                    || std::fs::read_dir(config_dir).is_ok_and(|mut r| r.next().is_some())
            }
            CliProviderKind::Gemini | CliProviderKind::Agy => {
                let nested_gemini = config_dir.join(".gemini");
                let target = if nested_gemini.is_dir() {
                    nested_gemini.as_path()
                } else {
                    config_dir
                };
                target.join("oauth_creds.json").is_file()
                    || target.join("google_accounts.json").is_file()
                    || target.join("antigravity-cli").is_dir()
                    || target.join("profiles").is_dir()
                    || std::fs::read_dir(target).is_ok_and(|mut r| r.next().is_some())
            }
            _ => std::fs::read_dir(config_dir).is_ok_and(|mut r| r.next().is_some()),
        }
    }

    /// Scans local user home directories and returns verified non-empty OAuth/session accounts.
    pub fn discovered_oauth_sessions() -> Vec<(CliProviderKind, String, PathBuf)> {
        Self::scan_local_config_dirs()
            .into_iter()
            .filter_map(|p| {
                let dir = p.config_dir?;
                if Self::has_oauth_session(&p.provider, &dir) {
                    Some((p.provider, p.account_id, dir))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Scans both directory profiles and ambient environment, returning all unique profiles
    pub fn scan_all() -> Vec<AccountProfile> {
        let mut all = Self::scan_local_config_dirs();
        all.extend(Self::scan_environment());

        let mut seen = HashSet::new();
        all.retain(|p| seen.insert(p.account_id.clone()));
        all
    }

    /// Scans the host and automatically populates the provided AccountPool
    pub fn auto_populate_pool(pool: &AccountPool) -> usize {
        let discovered = Self::scan_all();
        let count = discovered.len();
        for profile in discovered {
            pool.register_account(profile);
        }
        count
    }

    /// Helper for scanning a custom root directory (e.g. for testing or isolated environments)
    pub fn scan_directory_tree<P: AsRef<Path>>(root: P) -> Vec<AccountProfile> {
        let mut profiles = Vec::new();
        let root = root.as_ref();

        let mappings: &[(&str, CliProviderKind, &str)] = &[
            (".gemini", CliProviderKind::Agy, "agy-custom"),
            (".claude", CliProviderKind::Claude, "claude-custom"),
            (".codex", CliProviderKind::Codex, "codex-custom"),
            (".hermes", CliProviderKind::Hermes, "hermes-custom"),
            (".dsh", CliProviderKind::DeepSeek, "dsh-custom"),
            (".opencode", CliProviderKind::OpenCode, "opencode-custom"),
            (".cursor", CliProviderKind::Cursor, "cursor-custom"),
            (".aider", CliProviderKind::Aider, "aider-custom"),
            (".kiro", CliProviderKind::Kiro, "kiro-custom"),
            (".pi", CliProviderKind::Pi, "pi-custom"),
            (".omp", CliProviderKind::Omp, "omp-custom"),
            (".goose", CliProviderKind::Goose, "goose-custom"),
            (".amp", CliProviderKind::Amp, "amp-custom"),
            (".kilo", CliProviderKind::Kilo, "kilo-custom"),
            (".cline", CliProviderKind::Cline, "cline-custom"),
            (".crush", CliProviderKind::Crush, "crush-custom"),
            (".copilot", CliProviderKind::Copilot, "copilot-custom"),
            (".grok", CliProviderKind::Grok, "grok-custom"),
            (".devin", CliProviderKind::Devin, "devin-custom"),
            (".trae", CliProviderKind::Trae, "trae-custom"),
            (".qwen", CliProviderKind::Qwen, "qwen-custom"),
            (".kimi", CliProviderKind::Kimi, "kimi-custom"),
            (".mistral", CliProviderKind::Mistral, "mistral-custom"),
        ];

        for (dir_name, provider, acc_prefix) in mappings {
            let target = root.join(dir_name);
            if target.exists() {
                profiles.push(
                    AccountProfile::new(
                        &format!("custom:{}-{}", acc_prefix, target.display()),
                        provider.clone(),
                    )
                    .with_config_dir(&target),
                );
            }
        }

        profiles
    }
}
