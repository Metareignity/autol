use crate::error::DriverError;
use edl_assurance::proof::SingleActorProof;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Prompt delivery and interaction mode for heterogeneous CLI agent runners
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PromptInjectionMode {
    /// Delivered as direct command-line arguments (e.g. claude, codex, pi, droid)
    Argv,
    /// Delivered after a '--' separator flag (e.g. devin, trae, grok, prime-agent)
    ArgvWithSeparator,
    /// Delivered via dedicated '--prompt' flag (e.g. agy, opencode, opencode2, mimo)
    FlagPrompt,
    /// Delivered via interactive '-i' / '--interactive' flag (e.g. copilot, gemini, qoder)
    FlagInteractive,
    /// Piped directly into stdin upon startup (e.g. aider, goose, amp, kilo, cline, kimi)
    StdinAfterStart,
    /// Delivered via Hermes startup query protocol
    HermesQuery,
}

/// Vendor API key variables that multi-model agent CLIs would silently bill against.
pub const ALL_VENDOR_LLM_KEYS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "DEEPSEEK_API_KEY",
    "XAI_API_KEY",
    "GROK_API_KEY",
    "MISTRAL_API_KEY",
    "OPENROUTER_API_KEY",
    "GROQ_API_KEY",
    "TOGETHER_API_KEY",
    "FIREWORKS_API_KEY",
    "DASHSCOPE_API_KEY",
    "MOONSHOT_API_KEY",
    "AZURE_OPENAI_API_KEY",
];

/// AI agent CLI providers. Only those with [`CliProviderKind::supports_headless`] are used for
/// unattended work.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CliProviderKind {
    // Flagship & Big Tech
    Agy,             // Antigravity (Google / agy)
    Claude,          // Claude Code (Anthropic)
    ClaudeTeams,     // Claude Agent Teams (claude)
    Codex,           // Codex CLI (OpenAI)
    Gemini,          // Gemini CLI
    Copilot,         // GitHub Copilot CLI
    Grok,            // Grok CLI (xAI)
    Devin,           // Devin CLI (Cognition)
    Cursor,          // Cursor Agent CLI (cursor-agent)
    Rovo,            // Atlassian Rovo Dev CLI (acli rovodev run)
    Muse,            // Meta Muse CLI

    // Frontier Open & Independent Agent Harnesses
    Hermes,          // Nous Research Hermes Agent
    DeepSeek,        // DeepSeek Harness (dsh-tui / dsh)
    OpenCode,        // OpenCode CLI
    OpenCode2,       // OpenCode 2 Standalone
    OpenClaude,      // OpenClaude CLI
    OpenClaw,        // OpenClaw CLI
    Aider,           // Aider CLI
    Goose,           // Block Goose CLI
    Amp,             // Amp CLI
    Kilo,            // Kilocode CLI
    Kiro,            // Kiro CLI (kiro-cli)
    Crush,           // Charm Crush CLI
    Aug,             // Auggie CLI (auggie)
    Cline,           // Cline CLI
    Codebuff,        // Codebuff CLI
    Freebuff,        // Freebuff CLI
    CommandCode,     // Command Code CLI
    Continue,        // Continue CLI (cn)
    Droid,           // Factory Droid CLI
    Pi,              // Pi CLI (pi.dev)
    Omp,             // OMP CLI (omp.sh)
    PrimeAgent,      // Prime Intellect Agent
    Autohand,        // Autohand Code CLI
    CodeBuddy,       // CodeBuddy (cbc)
    Trae,            // ByteDance Trae CLI (traecli)
    Ante,            // Antigma Labs Ante CLI
    MimoCode,        // MiMo Code CLI (mimo)
    Qoder,           // Qoder CLI (qodercli)
    QoderCn,         // Qoder CLI China (qoderclicn)
    ZCode,           // Z.ai ZCode CLI
    JCode,           // JCode CLI

    // Regional / Asian Frontier
    Qwen,            // Alibaba Qwen Code (qwen / qwen-code)
    Kimi,            // Moonshot Kimi (kimi / kimi-code)
    Mistral,         // Mistral Vibe (vibe / mistral-vibe)

    // Local Inference & Extensible
    Ollama,          // Ollama Local Daemon
    Custom(String),  // Extensible Custom Runner
}

impl CliProviderKind {
    /// Canonical display name for the CLI provider
    pub fn display_name(&self) -> &str {
        match self {
            CliProviderKind::Agy => "Antigravity",
            CliProviderKind::Claude => "Claude",
            CliProviderKind::ClaudeTeams => "Claude Agent Teams",
            CliProviderKind::Codex => "Codex",
            CliProviderKind::Gemini => "Gemini",
            CliProviderKind::Copilot => "GitHub Copilot",
            CliProviderKind::Grok => "Grok",
            CliProviderKind::Devin => "Devin",
            CliProviderKind::Cursor => "Cursor",
            CliProviderKind::Rovo => "Rovo Dev",
            CliProviderKind::Muse => "Muse",
            CliProviderKind::Hermes => "Hermes",
            CliProviderKind::DeepSeek => "DeepSeek Harness",
            CliProviderKind::OpenCode => "OpenCode",
            CliProviderKind::OpenCode2 => "OpenCode 2",
            CliProviderKind::OpenClaude => "OpenClaude",
            CliProviderKind::OpenClaw => "OpenClaw",
            CliProviderKind::Aider => "Aider",
            CliProviderKind::Goose => "Goose",
            CliProviderKind::Amp => "Amp",
            CliProviderKind::Kilo => "Kilocode",
            CliProviderKind::Kiro => "Kiro",
            CliProviderKind::Crush => "Charm",
            CliProviderKind::Aug => "Auggie",
            CliProviderKind::Cline => "Cline",
            CliProviderKind::Codebuff => "Codebuff",
            CliProviderKind::Freebuff => "Freebuff",
            CliProviderKind::CommandCode => "Command Code",
            CliProviderKind::Continue => "Continue",
            CliProviderKind::Droid => "Droid",
            CliProviderKind::Pi => "Pi",
            CliProviderKind::Omp => "OMP",
            CliProviderKind::PrimeAgent => "Prime Agent",
            CliProviderKind::Autohand => "Autohand Code",
            CliProviderKind::CodeBuddy => "CodeBuddy",
            CliProviderKind::Trae => "Trae",
            CliProviderKind::Ante => "Ante",
            CliProviderKind::MimoCode => "MiMo Code",
            CliProviderKind::Qoder => "Qoder CLI",
            CliProviderKind::QoderCn => "Qoder CLI China",
            CliProviderKind::ZCode => "ZCode",
            CliProviderKind::JCode => "Jcode",
            CliProviderKind::Qwen => "Qwen Code",
            CliProviderKind::Kimi => "Kimi",
            CliProviderKind::Mistral => "Mistral Vibe",
            CliProviderKind::Ollama => "Ollama",
            CliProviderKind::Custom(s) => s.as_str(),
        }
    }

    /// True when AutoL has a verified non-interactive (one-shot) invocation for this provider:
    /// agy (`--prompt --output-format json`), claude (`-p`), codex (`exec`), opencode (`run`), or an
    /// operator-configured custom executable. Other providers default to interactive TUI modes,
    /// which would wait for a human, so unattended work never routes there.
    pub fn supports_headless(&self) -> bool {
        matches!(
            self,
            CliProviderKind::Agy
                | CliProviderKind::Claude
                | CliProviderKind::ClaudeTeams
                | CliProviderKind::Codex
                | CliProviderKind::OpenCode
                | CliProviderKind::Custom(_)
        )
    }

    /// Prompt injection delivery mode for the given agent runner
    pub fn prompt_injection_mode(&self) -> PromptInjectionMode {
        match self {
            CliProviderKind::Claude
            | CliProviderKind::ClaudeTeams
            | CliProviderKind::Codex
            | CliProviderKind::OpenCode
            | CliProviderKind::Pi
            | CliProviderKind::Omp
            | CliProviderKind::Droid
            | CliProviderKind::OpenClaude => PromptInjectionMode::Argv,

            CliProviderKind::Devin
            | CliProviderKind::Grok
            | CliProviderKind::Trae
            | CliProviderKind::PrimeAgent => PromptInjectionMode::ArgvWithSeparator,

            CliProviderKind::Agy
            | CliProviderKind::OpenCode2
            | CliProviderKind::MimoCode => PromptInjectionMode::FlagPrompt,

            CliProviderKind::Gemini
            | CliProviderKind::Copilot
            | CliProviderKind::Qoder
            | CliProviderKind::QoderCn => PromptInjectionMode::FlagInteractive,

            CliProviderKind::Hermes => PromptInjectionMode::HermesQuery,

            CliProviderKind::Cursor
            | CliProviderKind::Rovo
            | CliProviderKind::Muse
            | CliProviderKind::DeepSeek
            | CliProviderKind::OpenClaw
            | CliProviderKind::Aider
            | CliProviderKind::Goose
            | CliProviderKind::Amp
            | CliProviderKind::Kilo
            | CliProviderKind::Kiro
            | CliProviderKind::Crush
            | CliProviderKind::Aug
            | CliProviderKind::Cline
            | CliProviderKind::Codebuff
            | CliProviderKind::Freebuff
            | CliProviderKind::CommandCode
            | CliProviderKind::Continue
            | CliProviderKind::Autohand
            | CliProviderKind::CodeBuddy
            | CliProviderKind::Ante
            | CliProviderKind::ZCode
            | CliProviderKind::JCode
            | CliProviderKind::Qwen
            | CliProviderKind::Kimi
            | CliProviderKind::Mistral
            | CliProviderKind::Ollama
            | CliProviderKind::Custom(_) => PromptInjectionMode::StdinAfterStart,
        }
    }

    /// Default suppression command-line arguments (update checks, release notes, etc.)
    pub fn default_suppression_args(&self) -> Vec<String> {
        match self {
            CliProviderKind::Codex => vec![
                "-c".to_string(),
                "check_for_update_on_startup=false".to_string(),
            ],
            CliProviderKind::Aider => vec![
                "--no-check-update".to_string(),
                "--no-show-release-notes".to_string(),
            ],
            CliProviderKind::Cursor => vec!["--disable-auto-update".to_string()],
            CliProviderKind::OpenCode2 => vec!["--standalone".to_string()],
            CliProviderKind::CommandCode => vec!["--trust".to_string()],
            CliProviderKind::Muse => vec!["--trust-workspace".to_string()],
            CliProviderKind::Hermes => vec!["--tui".to_string()],
            _ => Vec::new(),
        }
    }
}

impl fmt::Display for CliProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliProviderKind::Agy => write!(f, "agy"),
            CliProviderKind::Claude => write!(f, "claude"),
            CliProviderKind::ClaudeTeams => write!(f, "claude-agent-teams"),
            CliProviderKind::Codex => write!(f, "codex"),
            CliProviderKind::Gemini => write!(f, "gemini"),
            CliProviderKind::Copilot => write!(f, "copilot"),
            CliProviderKind::Grok => write!(f, "grok"),
            CliProviderKind::Devin => write!(f, "devin"),
            CliProviderKind::Cursor => write!(f, "cursor"),
            CliProviderKind::Rovo => write!(f, "rovo"),
            CliProviderKind::Muse => write!(f, "muse"),
            CliProviderKind::Hermes => write!(f, "hermes"),
            CliProviderKind::DeepSeek => write!(f, "dsh"),
            CliProviderKind::OpenCode => write!(f, "opencode"),
            CliProviderKind::OpenCode2 => write!(f, "opencode2"),
            CliProviderKind::OpenClaude => write!(f, "openclaude"),
            CliProviderKind::OpenClaw => write!(f, "openclaw"),
            CliProviderKind::Aider => write!(f, "aider"),
            CliProviderKind::Goose => write!(f, "goose"),
            CliProviderKind::Amp => write!(f, "amp"),
            CliProviderKind::Kilo => write!(f, "kilo"),
            CliProviderKind::Kiro => write!(f, "kiro"),
            CliProviderKind::Crush => write!(f, "crush"),
            CliProviderKind::Aug => write!(f, "aug"),
            CliProviderKind::Cline => write!(f, "cline"),
            CliProviderKind::Codebuff => write!(f, "codebuff"),
            CliProviderKind::Freebuff => write!(f, "freebuff"),
            CliProviderKind::CommandCode => write!(f, "command-code"),
            CliProviderKind::Continue => write!(f, "continue"),
            CliProviderKind::Droid => write!(f, "droid"),
            CliProviderKind::Pi => write!(f, "pi"),
            CliProviderKind::Omp => write!(f, "omp"),
            CliProviderKind::PrimeAgent => write!(f, "prime-agent"),
            CliProviderKind::Autohand => write!(f, "autohand"),
            CliProviderKind::CodeBuddy => write!(f, "codebuddy"),
            CliProviderKind::Trae => write!(f, "trae"),
            CliProviderKind::Ante => write!(f, "ante"),
            CliProviderKind::MimoCode => write!(f, "mimo-code"),
            CliProviderKind::Qoder => write!(f, "qoder"),
            CliProviderKind::QoderCn => write!(f, "qoder-cn"),
            CliProviderKind::ZCode => write!(f, "zcode"),
            CliProviderKind::JCode => write!(f, "jcode"),
            CliProviderKind::Qwen => write!(f, "qwen-code"),
            CliProviderKind::Kimi => write!(f, "kimi"),
            CliProviderKind::Mistral => write!(f, "mistral-vibe"),
            CliProviderKind::Ollama => write!(f, "ollama"),
            CliProviderKind::Custom(s) => write!(f, "{}", s),
        }
    }
}

impl FromStr for CliProviderKind {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_lowercase();
        Ok(match lower.as_str() {
            "agy" | "antigravity" => CliProviderKind::Agy,
            "claude" | "claude-code" => CliProviderKind::Claude,
            "claude-teams" | "claude-agent-teams" => CliProviderKind::ClaudeTeams,
            "codex" | "openai-codex" => CliProviderKind::Codex,
            "gemini" => CliProviderKind::Gemini,
            "copilot" | "github-copilot" => CliProviderKind::Copilot,
            "grok" | "xai" => CliProviderKind::Grok,
            "devin" => CliProviderKind::Devin,
            "cursor" | "cursor-agent" => CliProviderKind::Cursor,
            "rovo" | "rovo-dev" | "acli" => CliProviderKind::Rovo,
            "muse" => CliProviderKind::Muse,
            "hermes" | "hermes-agent" => CliProviderKind::Hermes,
            "deepseek" | "dsh" | "deepseek-harness" | "dsh-tui" | "dst" => CliProviderKind::DeepSeek,
            "opencode" => CliProviderKind::OpenCode,
            "opencode2" => CliProviderKind::OpenCode2,
            "openclaude" => CliProviderKind::OpenClaude,
            "openclaw" => CliProviderKind::OpenClaw,
            "aider" => CliProviderKind::Aider,
            "goose" => CliProviderKind::Goose,
            "amp" => CliProviderKind::Amp,
            "kilo" | "kilocode" => CliProviderKind::Kilo,
            "kiro" | "kiro-cli" => CliProviderKind::Kiro,
            "crush" | "charm" => CliProviderKind::Crush,
            "aug" | "auggie" => CliProviderKind::Aug,
            "cline" => CliProviderKind::Cline,
            "codebuff" => CliProviderKind::Codebuff,
            "freebuff" => CliProviderKind::Freebuff,
            "command-code" => CliProviderKind::CommandCode,
            "continue" | "cn" => CliProviderKind::Continue,
            "droid" | "factory-droid" => CliProviderKind::Droid,
            "pi" => CliProviderKind::Pi,
            "omp" => CliProviderKind::Omp,
            "prime-agent" | "prime" => CliProviderKind::PrimeAgent,
            "autohand" => CliProviderKind::Autohand,
            "codebuddy" | "cbc" => CliProviderKind::CodeBuddy,
            "trae" | "traecli" => CliProviderKind::Trae,
            "ante" => CliProviderKind::Ante,
            "mimo" | "mimo-code" => CliProviderKind::MimoCode,
            "qoder" | "qodercli" => CliProviderKind::Qoder,
            "qoder-cn" | "qoderclicn" | "qodercn" => CliProviderKind::QoderCn,
            "zcode" | "zcode-cli" => CliProviderKind::ZCode,
            "jcode" => CliProviderKind::JCode,
            "qwen" | "qwen-code" => CliProviderKind::Qwen,
            "kimi" | "kimi-code" => CliProviderKind::Kimi,
            "mistral" | "mistral-vibe" | "vibe" => CliProviderKind::Mistral,
            "ollama" => CliProviderKind::Ollama,
            _ => CliProviderKind::Custom(s.to_string()),
        })
    }
}

/// An account profile managed inside the driver pool
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountProfile {
    pub account_id: String,
    pub provider: CliProviderKind,
    pub config_dir: Option<PathBuf>,
    pub env_vars: HashMap<String, String>,
}

impl AccountProfile {
    pub fn new(account_id: &str, provider: CliProviderKind) -> Self {
        Self {
            account_id: account_id.to_string(),
            provider,
            config_dir: None,
            env_vars: HashMap::new(),
        }
    }

    pub fn with_config_dir<P: AsRef<Path>>(mut self, path: P) -> Self {
        self.config_dir = Some(path.as_ref().to_path_buf());
        self
    }

    pub fn with_env_var(mut self, key: &str, value: &str) -> Self {
        self.env_vars.insert(key.to_string(), value.to_string());
        self
    }
}

/// An active lease of an account from the pool for a specific worker
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountLease {
    pub account_id: String,
    pub provider: CliProviderKind,
    pub env_patch: HashMap<String, String>,
    pub worker_id: u32,
    pub leased_at_epoch_sec: u64,
}

/// Thread-safe multi-account manager implementing least-loaded leasing
#[derive(Debug, Clone, Default)]
pub struct AccountPool {
    profiles: Arc<Mutex<Vec<AccountProfile>>>,
    active_leases: Arc<Mutex<HashMap<String, Vec<u32>>>>,
    total_leases: Arc<Mutex<HashMap<String, u64>>>,
    cooldowns: Arc<Mutex<HashMap<String, u64>>>,
}

impl AccountPool {
    pub fn new(profiles: Vec<AccountProfile>) -> Self {
        Self {
            profiles: Arc::new(Mutex::new(profiles)),
            active_leases: Arc::new(Mutex::new(HashMap::new())),
            total_leases: Arc::new(Mutex::new(HashMap::new())),
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn current_epoch_sec() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Places `account_id` into quota/rate-limit cooldown for `cooldown_sec` seconds.
    pub fn mark_account_cooldown(&self, account_id: &str, cooldown_sec: u64) {
        let until = Self::current_epoch_sec().saturating_add(cooldown_sec.max(1));
        if let Ok(mut map) = self.cooldowns.lock() {
            map.insert(account_id.to_string(), until);
        }
    }

    /// Returns true if `account_id` is currently in quota cooldown.
    pub fn is_account_in_cooldown(&self, account_id: &str) -> bool {
        let now = Self::current_epoch_sec();
        self.cooldowns
            .lock()
            .ok()
            .and_then(|map| map.get(account_id).copied())
            .is_some_and(|until| now < until)
    }

    /// Registers a new account profile dynamically
    pub fn register_account(&self, profile: AccountProfile) {
        let mut profiles = self.profiles.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = profiles.iter_mut().find(|p| p.account_id == profile.account_id) {
            *existing = profile;
        } else {
            profiles.push(profile);
        }
    }

    /// Resolves the isolated home directory for non-default Antigravity CLI profiles so `agy.exe`
    /// keeps `.gemini`, AppData secret stores, and file-based OAuth tokens isolated per account.
    fn resolve_agy_isolated_home(account_id: &str, config_dir: &Path) -> Option<PathBuf> {
        if account_id == "host:agy-default" {
            return None;
        }
        if crate::discovery::HostCredentialScanner::resolve_home_dir()
            .is_some_and(|home| home.join(".gemini") == config_dir)
        {
            return None;
        }
        if config_dir
            .file_name()
            .is_some_and(|name| name == ".gemini")
        {
            if let Some(parent) = config_dir.parent() {
                if !parent.as_os_str().is_empty() {
                    return Some(parent.to_path_buf());
                }
            }
        }
        Some(config_dir.to_path_buf())
    }

    /// Leases an available account using least-loaded round-robin selection
    pub fn lease_account(
        &self,
        provider: &CliProviderKind,
        worker_id: u32,
    ) -> Result<AccountLease, DriverError> {
        let profiles = self.profiles.lock().unwrap_or_else(|e| e.into_inner());
        let mut leases = self.active_leases.lock().unwrap_or_else(|e| e.into_inner());
        let mut totals = self.total_leases.lock().unwrap_or_else(|e| e.into_inner());

        let eligible: Vec<&AccountProfile> = profiles
            .iter()
            .filter(|p| &p.provider == provider)
            .collect();

        if eligible.is_empty() {
            return Err(DriverError::AccountPoolExhausted(format!(
                "No accounts configured for provider '{}'",
                provider
            )));
        }

        let now_sec = Self::current_epoch_sec();
        let ready: Vec<&AccountProfile> = {
            let mut cd = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
            cd.retain(|_, until| now_sec < *until);
            eligible
                .iter()
                .copied()
                .filter(|p| !cd.contains_key(&p.account_id))
                .collect()
        };

        if ready.is_empty() {
            return Err(DriverError::AccountPoolExhausted(format!(
                "All accounts for provider '{}' are currently in quota cooldown",
                provider
            )));
        }

        // Pick account with minimum active leases, then fewest cumulative leases for sequential
        // round-robin fairness, breaking remaining ties deterministically by account_id.
        let chosen = ready
            .iter()
            .min_by(|a, b| {
                let load_a = leases.get(&a.account_id).map(|v| v.len()).unwrap_or(0);
                let load_b = leases.get(&b.account_id).map(|v| v.len()).unwrap_or(0);
                let total_a = totals.get(&a.account_id).copied().unwrap_or(0);
                let total_b = totals.get(&b.account_id).copied().unwrap_or(0);
                load_a
                    .cmp(&load_b)
                    .then_with(|| total_a.cmp(&total_b))
                    .then_with(|| a.account_id.cmp(&b.account_id))
            })
            .ok_or_else(|| DriverError::AccountPoolExhausted(provider.to_string()))?;

        // Record the lease and cumulative dispatch count
        leases
            .entry(chosen.account_id.clone())
            .or_default()
            .push(worker_id);
        *totals.entry(chosen.account_id.clone()).or_insert(0) += 1;

        // Build the environment patch according to provider conventions
        let mut env_patch = chosen.env_vars.clone();

        match &chosen.provider {
            CliProviderKind::Agy => {
                env_patch.insert("AGY_ACCOUNT".to_string(), chosen.account_id.clone());
                env_patch.insert("AGY_CLI_DISABLE_AUTO_UPDATE".to_string(), "true".to_string());
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("GEMINI_HOME".to_string(), dir.to_string_lossy().to_string());
                    if let Some(isolated_home) =
                        Self::resolve_agy_isolated_home(&chosen.account_id, dir)
                    {
                        let home_str = isolated_home.to_string_lossy().to_string();
                        env_patch.entry("USERPROFILE".to_string()).or_insert_with(|| home_str.clone());
                        env_patch.entry("HOME".to_string()).or_insert(home_str);
                        env_patch
                            .entry("APPDATA".to_string())
                            .or_insert_with(|| {
                                isolated_home
                                    .join("AppData")
                                    .join("Roaming")
                                    .to_string_lossy()
                                    .to_string()
                            });
                        env_patch
                            .entry("LOCALAPPDATA".to_string())
                            .or_insert_with(|| {
                                isolated_home
                                    .join("AppData")
                                    .join("Local")
                                    .to_string_lossy()
                                    .to_string()
                            });
                        env_patch
                            .entry("AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string())
                            .or_insert_with(|| "true".to_string());
                    }
                }
            }
            CliProviderKind::Claude | CliProviderKind::ClaudeTeams => {
                env_patch.insert("DISABLE_AUTOUPDATER".to_string(), "1".to_string());
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "CLAUDE_CONFIG_DIR".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Codex => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("CODEX_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Gemini => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "GEMINI_CONFIG_DIR".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Copilot => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("COPILOT_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Grok => {
                env_patch.insert("GROK_DISABLE_AUTOUPDATER".to_string(), "1".to_string());
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("GROK_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Devin => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("DEVIN_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Cursor => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "CURSOR_CONFIG_DIR".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Rovo => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("ROVO_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Muse => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("MUSE_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Hermes => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("HERMES_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::DeepSeek => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("DSH_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::OpenCode | CliProviderKind::OpenCode2 => {
                env_patch.insert("OPENCODE_DISABLE_AUTOUPDATE".to_string(), "true".to_string());
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "OPENCODE_CONFIG_DIR".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::OpenClaude => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "OPENCLAUDE_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::OpenClaw => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "OPENCLAW_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Aider => {
                env_patch.insert("AIDER_ANALYTICS".to_string(), "0".to_string());
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "AIDER_CONFIG_DIR".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Goose => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("GOOSE_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Amp => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("AMP_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Kilo => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("KILO_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Kiro => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("KIRO_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Crush => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("CRUSH_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Aug => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("AUG_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Cline => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("CLINE_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Codebuff => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "CODEBUFF_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Freebuff => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "FREEBUFF_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::CommandCode => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "COMMAND_CODE_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Continue => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "CONTINUE_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Droid => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("DROID_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Pi => {
                env_patch.insert("PI_SKIP_VERSION_CHECK".to_string(), "1".to_string());
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("PI_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Omp => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("OMP_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::PrimeAgent => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "PRIME_AGENT_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Autohand => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "AUTOHAND_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::CodeBuddy => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "CODEBUDDY_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::Trae => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("TRAE_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Ante => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("ANTE_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::MimoCode => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("MIMO_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Qoder => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("QODER_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::QoderCn => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert(
                        "QODER_CN_HOME".to_string(),
                        dir.to_string_lossy().to_string(),
                    );
                }
            }
            CliProviderKind::ZCode => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("ZCODE_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::JCode => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("JCODE_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Qwen => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("QWEN_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Kimi => {
                env_patch.insert("KIMI_CODE_NO_AUTO_UPDATE".to_string(), "1".to_string());
                env_patch.insert("KIMI_CLI_NO_AUTO_UPDATE".to_string(), "1".to_string());
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("KIMI_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Mistral => {
                if let Some(dir) = &chosen.config_dir {
                    env_patch.insert("MISTRAL_HOME".to_string(), dir.to_string_lossy().to_string());
                }
            }
            CliProviderKind::Ollama => {
                env_patch.insert("OLLAMA_HOST".to_string(), chosen.account_id.clone());
            }
            CliProviderKind::Custom(_) => {}
        }

        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(AccountLease {
            account_id: chosen.account_id.clone(),
            provider: chosen.provider.clone(),
            env_patch,
            worker_id,
            leased_at_epoch_sec: now_sec,
        })
    }

    /// Releases a previously granted account lease
    pub fn release_lease(&self, lease: &AccountLease) {
        let mut leases = self.active_leases.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(workers) = leases.get_mut(&lease.account_id) {
            if let Some(pos) = workers.iter().position(|&w| w == lease.worker_id) {
                workers.swap_remove(pos);
            }
            if workers.is_empty() {
                leases.remove(&lease.account_id);
            }
        }
    }

    /// Returns the number of active leases for a given account
    pub fn active_leases_for(&self, account_id: &str) -> usize {
        let leases = self.active_leases.lock().unwrap_or_else(|e| e.into_inner());
        leases.get(account_id).map(|v| v.len()).unwrap_or(0)
    }

    /// Returns true if the pool holds at least one account for `provider` backed by
    /// explicit environment credentials or verified on-disk OAuth markers.
    pub fn has_authenticated_account(&self, provider: &CliProviderKind) -> bool {
        let profiles = self.profiles.lock().unwrap_or_else(|e| e.into_inner());
        profiles.iter().any(|p| {
            if &p.provider != provider {
                return false;
            }
            if !p.env_vars.is_empty() {
                return true;
            }
            p.config_dir.as_ref().is_some_and(|dir| {
                crate::discovery::HostCredentialScanner::has_oauth_session(provider, dir)
            })
        })
    }

    /// Total count of configured accounts
    pub fn total_accounts(&self) -> usize {
        let profiles = self.profiles.lock().unwrap_or_else(|e| e.into_inner());
        profiles.len()
    }

    /// Snapshot of all registered accounts
    pub fn list_accounts(&self) -> Vec<AccountProfile> {
        let profiles = self.profiles.lock().unwrap_or_else(|e| e.into_inner());
        profiles.clone()
    }
}

/// Execution configuration for a CLI agent subprocess
#[derive(Debug, Clone)]
pub struct CliCommandConfig {
    pub executable: String,
    pub args: Vec<String>,
    pub prompt: String,
    pub cwd: PathBuf,
    pub env_overrides: HashMap<String, String>,
    pub scrub_ambient_keys: bool,
    pub timeout_ms: u64,
    pub role_level: Option<String>,
    pub role_contract: Option<String>,
    pub skills: Vec<String>,
    pub team: Option<String>,
    pub scope: Vec<String>,
    pub reports_to: Option<String>,
    pub evolution_info: Option<String>,
    pub task_spec: Option<String>,
}

impl CliCommandConfig {
    pub fn new<P: AsRef<Path>>(executable: &str, cwd: P) -> Self {
        Self {
            executable: executable.to_string(),
            args: Vec::new(),
            prompt: String::new(),
            cwd: cwd.as_ref().to_path_buf(),
            env_overrides: HashMap::new(),
            scrub_ambient_keys: false,
            timeout_ms: 60_000,
            role_level: None,
            role_contract: None,
            skills: Vec::new(),
            team: None,
            scope: Vec::new(),
            reports_to: None,
            evolution_info: None,
            task_spec: None,
        }
    }

    pub fn with_scrub_ambient_keys(mut self, scrub: bool) -> Self {
        self.scrub_ambient_keys = scrub;
        self
    }

    pub fn with_env_override(mut self, key: &str, value: &str) -> Self {
        self.env_overrides
            .insert(key.to_string(), value.to_string());
        self
    }

    pub fn with_arg(mut self, arg: &str) -> Self {
        self.args.push(arg.to_string());
        self
    }

    pub fn with_prompt(mut self, prompt: &str) -> Self {
        self.prompt = prompt.to_string();
        self
    }

    pub fn with_role(
        mut self,
        level: Option<&str>,
        contract: Option<&str>,
        skills: &[String],
    ) -> Self {
        self.role_level = level.map(|s| s.to_string());
        self.role_contract = contract.map(|s| s.to_string());
        self.skills = skills.to_vec();
        self
    }

    pub fn with_organization(
        mut self,
        team: Option<&str>,
        scope: &[String],
        reports_to: Option<&str>,
        evolution_info: Option<&str>,
    ) -> Self {
        self.team = team.map(|s| s.to_string());
        self.scope = scope.to_vec();
        self.reports_to = reports_to.map(|s| s.to_string());
        self.evolution_info = evolution_info.map(|s| s.to_string());
        self
    }

    pub fn with_task_spec(
        mut self,
        task_type: &str,
        category: &str,
        difficulty: &str,
        accuracy: &str,
        risk: &str,
        sla_sec: u64,
    ) -> Self {
        self.task_spec = Some(format!(
            "[STANDARDIZED TASK SPECIFICATION]\nTask Type: {}\nCategory: {}\nDifficulty Band: {}\nAccuracy Tolerance: {}\nRisk Tier: {}\nSLA Window: {}s\n",
            task_type, category, difficulty, accuracy, risk, sla_sec
        ));
        self
    }

    pub fn with_timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = ms;
        self
    }

    /// Formats the complete contextual prompt including injected role contract, organizational hierarchy, self-evolution targets, and standardized task specifications
    pub fn resolved_prompt(&self) -> String {
        let mut preamble = String::new();
        if self.role_level.is_some()
            || self.role_contract.is_some()
            || !self.skills.is_empty()
            || self.team.is_some()
            || !self.scope.is_empty()
            || self.reports_to.is_some()
            || self.evolution_info.is_some()
        {
            preamble.push_str("[AUTONOMOUS AGENT ROLE IDENTITY]\n");
            if let Some(ref lvl) = self.role_level {
                preamble.push_str(&format!("Level: {}\n", lvl));
            }
            if let Some(ref t) = self.team {
                preamble.push_str(&format!("Team / Department: {}\n", t));
            }
            if let Some(ref r) = self.reports_to {
                preamble.push_str(&format!("Reports To: *{}\n", r.trim_start_matches('*')));
            }
            if !self.scope.is_empty() {
                preamble.push_str(&format!("Scope / Blast Radius: {}\n", self.scope.join(", ")));
            }
            if let Some(ref c) = self.role_contract {
                preamble.push_str(&format!("Role Contract: {}\n", c));
            }
            if !self.skills.is_empty() {
                preamble.push_str(&format!("Specialized Skills: {}\n", self.skills.join(", ")));
            }
            if let Some(ref evo) = self.evolution_info {
                preamble.push_str(&format!("Self-Evolution Directive: {}\n", evo));
            }
            preamble.push_str("----------------------------------------\n\n");
        }

        if let Some(ref task_str) = self.task_spec {
            preamble.push_str(task_str);
            preamble.push_str("----------------------------------------\n\n");
        }

        format!("{}{}", preamble, self.prompt)
    }
}

/// Parsed token and cost telemetry extracted from JSON/NDJSON CLI output when provided.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliUsageMetrics {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub reported_cost_micros: Option<u64>,
}

fn usd_f64_to_micros(val: f64) -> Option<u64> {
    if val.is_finite() && val > 0.0 {
        Some((val * 1_000_000.0).round() as u64)
    } else {
        None
    }
}

fn extract_usage_from_json_value(v: &serde_json::Value) -> CliUsageMetrics {
    let mut metrics = CliUsageMetrics::default();

    // Standard OpenAI / Claude / Agy `usage` object
    if let Some(u) = v.get("usage").and_then(|x| x.as_object()) {
        let p = u
            .get("prompt_tokens")
            .or_else(|| u.get("input_tokens"))
            .or_else(|| u.get("input"))
            .and_then(|n| n.as_u64());
        let cache_create = u
            .get("cache_creation_input_tokens")
            .and_then(|n| n.as_u64())
            .unwrap_or(0);
        let cache_read = u
            .get("cache_read_input_tokens")
            .and_then(|n| n.as_u64())
            .unwrap_or(0);
        let c = u
            .get("completion_tokens")
            .or_else(|| u.get("output_tokens"))
            .or_else(|| u.get("output"))
            .and_then(|n| n.as_u64());
        let prompt_total = p.map(|base| base.saturating_add(cache_create).saturating_add(cache_read));
        let explicit_total = u.get("total_tokens").and_then(|n| n.as_u64());
        let derived_total = match (prompt_total, c) {
            (Some(pt), Some(ct)) => Some(pt.saturating_add(ct)),
            (Some(pt), None) => Some(pt),
            (None, Some(ct)) => Some(ct),
            (None, None) => None,
        };
        metrics.prompt_tokens = prompt_total;
        metrics.completion_tokens = c;
        metrics.total_tokens = explicit_total.or(derived_total);
    }

    // Gemini / Agy `usageMetadata` object
    if metrics.total_tokens.is_none() {
        if let Some(um) = v.get("usageMetadata").and_then(|x| x.as_object()) {
            let p = um.get("promptTokenCount").and_then(|n| n.as_u64());
            let c = um.get("candidatesTokenCount").and_then(|n| n.as_u64());
            let tot = um.get("totalTokenCount").and_then(|n| n.as_u64()).or_else(|| {
                match (p, c) {
                    (Some(pt), Some(ct)) => Some(pt.saturating_add(ct)),
                    _ => p.or(c),
                }
            });
            metrics.prompt_tokens = p;
            metrics.completion_tokens = c;
            metrics.total_tokens = tot;
        }
    }

    // Gemini/CLI `stats.models.<model>.tokens` aggregation fallback
    if metrics.total_tokens.is_none() {
        if let Some(models) = v
            .get("stats")
            .and_then(|s| s.get("models"))
            .and_then(|m| m.as_object())
        {
            let mut sum_p = 0u64;
            let mut sum_c = 0u64;
            let mut sum_t = 0u64;
            let mut saw_any = false;
            for entry in models.values() {
                if let Some(tok) = entry.get("tokens").and_then(|t| t.as_object()) {
                    let p = tok
                        .get("input")
                        .or_else(|| tok.get("prompt"))
                        .and_then(|n| n.as_u64())
                        .unwrap_or(0);
                    let c = tok
                        .get("candidates")
                        .or_else(|| tok.get("output"))
                        .and_then(|n| n.as_u64())
                        .unwrap_or(0);
                    let t = tok
                        .get("total")
                        .and_then(|n| n.as_u64())
                        .unwrap_or_else(|| p.saturating_add(c));
                    if p > 0 || c > 0 || t > 0 {
                        saw_any = true;
                        sum_p = sum_p.saturating_add(p);
                        sum_c = sum_c.saturating_add(c);
                        sum_t = sum_t.saturating_add(t);
                    }
                }
            }
            if saw_any {
                metrics.prompt_tokens = Some(sum_p);
                metrics.completion_tokens = Some(sum_c);
                metrics.total_tokens = Some(sum_t);
            }
        }
    }

    metrics.reported_cost_micros = v
        .get("total_cost_usd")
        .or_else(|| v.get("cost_usd"))
        .or_else(|| v.get("usage").and_then(|u| u.get("cost_usd")))
        .and_then(|c| c.as_f64())
        .and_then(usd_f64_to_micros);

    metrics
}

/// Extracts token and cost telemetry from CLI stdout (full JSON object or final/streaming NDJSON lines).
pub fn parse_cli_usage_metrics(stdout: &str) -> CliUsageMetrics {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return CliUsageMetrics::default();
    }

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let m = extract_usage_from_json_value(&val);
        if m.total_tokens.is_some() || m.reported_cost_micros.is_some() {
            return m;
        }
    }

    let mut best = CliUsageMetrics::default();
    let mut summed_turn_tokens = 0u64;
    let mut summed_turn_prompt = 0u64;
    let mut summed_turn_completion = 0u64;
    let mut saw_turn_usage = false;

    for line in trimmed.lines().map(str::trim).filter(|l| l.starts_with('{')) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            let m = extract_usage_from_json_value(&val);
            if val.get("type").and_then(|t| t.as_str()) == Some("result")
                && (m.total_tokens.is_some() || m.reported_cost_micros.is_some())
            {
                return m;
            }
            if val.get("type").and_then(|t| t.as_str()) == Some("turn.completed") {
                if let Some(t) = m.total_tokens {
                    saw_turn_usage = true;
                    summed_turn_tokens = summed_turn_tokens.saturating_add(t);
                    summed_turn_prompt =
                        summed_turn_prompt.saturating_add(m.prompt_tokens.unwrap_or(0));
                    summed_turn_completion =
                        summed_turn_completion.saturating_add(m.completion_tokens.unwrap_or(0));
                }
            }
            if m.total_tokens.is_some() || m.reported_cost_micros.is_some() {
                best = m;
            }
        }
    }

    if saw_turn_usage {
        best.prompt_tokens = Some(summed_turn_prompt);
        best.completion_tokens = Some(summed_turn_completion);
        best.total_tokens = Some(summed_turn_tokens);
    }

    best
}

/// Structured outcome of a CLI agent execution
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub output_hash: String,
    #[serde(default)]
    pub prompt_tokens: Option<u64>,
    #[serde(default)]
    pub completion_tokens: Option<u64>,
    #[serde(default)]
    pub total_tokens: Option<u64>,
    #[serde(default)]
    pub reported_cost_micros: Option<u64>,
}

/// Headless driver for executing CLI agent processes with leased credentials
#[derive(Debug, Clone, Default)]
pub struct CliAgentDriver;

impl CliAgentDriver {
    pub fn new() -> Self {
        Self
    }

    /// Resolves canonical executable name for all 46 agent providers
    pub fn resolve_command(provider: &CliProviderKind) -> String {
        match provider {
            CliProviderKind::Agy => "agy".to_string(),
            CliProviderKind::Claude => "claude".to_string(),
            CliProviderKind::ClaudeTeams => "claude".to_string(),
            CliProviderKind::Codex => "codex".to_string(),
            CliProviderKind::Gemini => "gemini".to_string(),
            CliProviderKind::Copilot => "copilot".to_string(),
            CliProviderKind::Grok => "grok".to_string(),
            CliProviderKind::Devin => "devin".to_string(),
            CliProviderKind::Cursor => "cursor-agent".to_string(),
            CliProviderKind::Rovo => "acli".to_string(),
            CliProviderKind::Muse => "muse".to_string(),
            CliProviderKind::Hermes => "hermes".to_string(),
            CliProviderKind::DeepSeek => "dsh-tui".to_string(),
            CliProviderKind::OpenCode => "opencode".to_string(),
            CliProviderKind::OpenCode2 => "opencode2".to_string(),
            CliProviderKind::OpenClaude => "openclaude".to_string(),
            CliProviderKind::OpenClaw => "openclaw".to_string(),
            CliProviderKind::Aider => "aider".to_string(),
            CliProviderKind::Goose => "goose".to_string(),
            CliProviderKind::Amp => "amp".to_string(),
            CliProviderKind::Kilo => "kilo".to_string(),
            CliProviderKind::Kiro => "kiro-cli".to_string(),
            CliProviderKind::Crush => "crush".to_string(),
            CliProviderKind::Aug => "auggie".to_string(),
            CliProviderKind::Cline => "cline".to_string(),
            CliProviderKind::Codebuff => "codebuff".to_string(),
            CliProviderKind::Freebuff => "freebuff".to_string(),
            CliProviderKind::CommandCode => "command-code".to_string(),
            CliProviderKind::Continue => "cn".to_string(),
            CliProviderKind::Droid => "droid".to_string(),
            CliProviderKind::Pi => "pi".to_string(),
            CliProviderKind::Omp => "omp".to_string(),
            CliProviderKind::PrimeAgent => "prime-agent".to_string(),
            CliProviderKind::Autohand => "autohand".to_string(),
            CliProviderKind::CodeBuddy => "codebuddy".to_string(),
            CliProviderKind::Trae => "traecli".to_string(),
            CliProviderKind::Ante => "ante".to_string(),
            CliProviderKind::MimoCode => "mimo".to_string(),
            CliProviderKind::Qoder => "qodercli".to_string(),
            CliProviderKind::QoderCn => "qoderclicn".to_string(),
            CliProviderKind::ZCode => "zcode".to_string(),
            CliProviderKind::JCode => "jcode".to_string(),
            CliProviderKind::Qwen => "qwen".to_string(),
            CliProviderKind::Kimi => "kimi".to_string(),
            CliProviderKind::Mistral => "vibe".to_string(),
            CliProviderKind::Ollama => "ollama".to_string(),
            CliProviderKind::Custom(cmd) => cmd.clone(),
        }
    }

    /// Scrubs ambient leaking API keys for pristine OAuth / leased CLI runs
    pub fn scrub_environment(provider: &CliProviderKind, env: &mut HashMap<String, String>) {
        match provider {
            CliProviderKind::Agy | CliProviderKind::Gemini => {
                env.remove("GEMINI_API_KEY");
                env.remove("GOOGLE_API_KEY");
                env.remove("gemini_api_key");
                env.remove("google_api_key");
            }
            CliProviderKind::Claude
            | CliProviderKind::ClaudeTeams
            | CliProviderKind::OpenClaude => {
                env.remove("ANTHROPIC_API_KEY");
                env.remove("anthropic_api_key");
            }
            CliProviderKind::Codex => {
                env.remove("OPENAI_API_KEY");
                env.remove("openai_api_key");
            }
            CliProviderKind::Hermes => {
                env.remove("HERMES_API_KEY");
            }
            CliProviderKind::DeepSeek => {
                env.remove("DEEPSEEK_API_KEY");
            }
            CliProviderKind::Grok => {
                env.remove("GROK_API_KEY");
                env.remove("XAI_API_KEY");
            }
            CliProviderKind::Devin => {
                env.remove("DEVIN_API_KEY");
            }
            CliProviderKind::Copilot => {
                env.remove("COPILOT_API_KEY");
                env.remove("GITHUB_TOKEN");
            }
            CliProviderKind::Kimi => {
                env.remove("KIMI_API_KEY");
                env.remove("MOONSHOT_API_KEY");
            }
            CliProviderKind::Qwen => {
                env.remove("QWEN_API_KEY");
                env.remove("DASHSCOPE_API_KEY");
            }
            CliProviderKind::Mistral => {
                env.remove("MISTRAL_API_KEY");
            }
            // Multi-model tools (aider, goose, cline, opencode, ...) bill whichever vendor key
            // they find, so strip all of them.
            _ => {
                for key in ALL_VENDOR_LLM_KEYS {
                    env.remove(*key);
                    env.remove(&key.to_ascii_lowercase());
                }
            }
        }
    }

    /// True for AutoL control-plane secrets that must never reach an agent CLI process: the
    /// agent is LLM-driven and can read and exfiltrate its environment.
    pub fn is_control_plane_secret(key: &str) -> bool {
        let k = key.to_ascii_uppercase();
        k.starts_with("EDSC_WEBHOOK_SECRET_")
            || matches!(k.as_str(), "EDSC_INTERNAL_MESH_KEY" | "EDSC_KMS_KEK_HEX" | "EDSC_FOUNDER_SIGNING_KEY")
            || (k.starts_with("EDSC_")
                && (k.ends_with("_API_KEY") || k.ends_with("_SECRET") || k.ends_with("_TOKEN")))
    }

    /// Prepares arguments and input according to the provider's prompt injection mode
    pub fn prepare_execution_invocation(
        provider: &CliProviderKind,
        config: &CliCommandConfig,
    ) -> (Vec<String>, Option<String>) {
        let mut final_args = provider.default_suppression_args();
        final_args.extend(config.args.clone());
        let prompt_payload = config.resolved_prompt();

        match provider.prompt_injection_mode() {
            PromptInjectionMode::Argv => {
                if !prompt_payload.is_empty() {
                    final_args.push(prompt_payload);
                }
                (final_args, None)
            }
            PromptInjectionMode::ArgvWithSeparator => {
                if !prompt_payload.is_empty() {
                    final_args.push("--".to_string());
                    final_args.push(prompt_payload);
                }
                (final_args, None)
            }
            PromptInjectionMode::FlagPrompt => {
                if !prompt_payload.is_empty() {
                    final_args.push("--prompt".to_string());
                    final_args.push(prompt_payload);
                }
                (final_args, None)
            }
            PromptInjectionMode::FlagInteractive => {
                if !prompt_payload.is_empty() {
                    final_args.push("-i".to_string());
                    final_args.push(prompt_payload);
                }
                (final_args, None)
            }
            PromptInjectionMode::StdinAfterStart | PromptInjectionMode::HermesQuery => {
                let stdin_data = if prompt_payload.is_empty() {
                    None
                } else {
                    Some(prompt_payload)
                };
        (final_args, stdin_data)
            }
        }
    }

    fn is_batch_wrapper(path: &std::path::Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    }

    /// Builds a command for a Windows `.cmd`/`.bat` wrapper without routing prompt text through
    /// `cmd /C` (which would let `&`, `|`, `%VAR%` execute, CVE-2024-24576 class):
    /// * npm `cmd-shim` wrappers are bypassed: the Node script they launch is run directly, so
    ///   multi-line prompts arrive intact.
    /// * Other batch files are spawned directly so std escapes their arguments. cmd.exe cannot
    ///   carry newlines inside arguments, so newlines are flattened to spaces.
    fn windows_batch_command(
        bin_path: &std::path::Path,
        args: Vec<String>,
    ) -> (std::process::Command, Vec<String>) {
        if let Some((program, script)) = std::fs::read_to_string(bin_path)
            .ok()
            .and_then(|src| Self::parse_npm_cmd_shim(bin_path, &src))
        {
            let mut cmd = std::process::Command::new(program);
            cmd.arg(script);
            return (cmd, args);
        }
        (std::process::Command::new(bin_path), Self::flatten_newlines(args))
    }

    /// Extracts `(node program, script path)` from an npm `cmd-shim` file, which launches
    /// `"%_prog%" "%dp0%\path\to\cli.js" %*`. Returns `None` for any other batch file.
    pub fn parse_npm_cmd_shim(
        shim_path: &std::path::Path,
        src: &str,
    ) -> Option<(PathBuf, PathBuf)> {
        if !src.contains("%_prog%") {
            return None;
        }
        let dir = shim_path.parent()?;
        // The shim also mentions "%dp0%\node.exe"; take the quoted %dp0% path that names a script.
        let marker = "\"%dp0%\\";
        let rel = src.match_indices(marker).find_map(|(i, _)| {
            let rest = &src[i + marker.len()..];
            let rel = &rest[..rest.find('"')?];
            let lower = rel.to_ascii_lowercase();
            [".js", ".cjs", ".mjs"]
                .iter()
                .any(|ext| lower.ends_with(ext))
                .then_some(rel)
        })?;
        let script = dir.join(rel.replace('\\', std::path::MAIN_SEPARATOR_STR));
        let local_node = dir.join("node.exe");
        let program = if local_node.is_file() { local_node } else { PathBuf::from("node") };
        Some((program, script))
    }

    /// Replaces CR/LF with spaces so arguments survive cmd.exe argument passing.
    pub fn flatten_newlines(args: Vec<String>) -> Vec<String> {
        args.into_iter()
            .map(|a| a.replace("\r\n", " ").replace(['\r', '\n'], " "))
            .collect()
    }

    /// Resolves an executable or batch wrapper (`.exe`, `.cmd`, `.bat` on Windows) along PATH.
    pub fn resolve_executable_path(executable: &str) -> Option<PathBuf> {
        let trimmed = executable.trim();
        if trimmed.is_empty() {
            return None;
        }
        let direct = PathBuf::from(trimmed);
        if direct.is_file() {
            return Some(direct);
        }
        if cfg!(windows) && direct.extension().is_none() {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = PathBuf::from(format!("{}.{}", trimmed, ext));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(trimmed);
                if candidate.is_file() {
                    return Some(candidate);
                }
                if cfg!(windows) && Path::new(trimmed).extension().is_none() {
                    for ext in ["exe", "cmd", "bat"] {
                        let wrapped = dir.join(format!("{}.{}", trimmed, ext));
                        if wrapped.is_file() {
                            return Some(wrapped);
                        }
                    }
                }
            }
        }
        Self::resolve_agy_fallback_path(trimmed)
    }

    fn resolve_agy_fallback_path(executable: &str) -> Option<PathBuf> {
        let lower = executable.trim().to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "agy" | "agy.exe" | "antigravity" | "antigravity.exe"
        ) {
            return None;
        }
        let bin_name = if cfg!(windows) { "agy.exe" } else { "agy" };
        let mut dirs = Vec::new();
        if let Some(home) = crate::discovery::HostCredentialScanner::resolve_home_dir() {
            dirs.push(home.join(".gemini").join("bin"));
            dirs.push(home.join(".local").join("bin"));
        }
        if cfg!(windows) {
            if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
                dirs.push(PathBuf::from(local_app_data).join("agy").join("bin"));
            }
        }
        for dir in dirs {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }

    /// Returns true if the target command or wrapper script is reachable on disk / PATH.
    pub fn is_command_available(executable: &str) -> bool {
        Self::resolve_executable_path(executable).is_some()
    }

    /// Executes the CLI command using standard process I/O with prompt injection
    pub fn execute(
        &self,
        config: &CliCommandConfig,
        lease: &AccountLease,
    ) -> Result<CliExecutionResult, DriverError> {
        let start = Instant::now();
        let (args, stdin_payload) =
            Self::prepare_execution_invocation(&lease.provider, config);

        let resolved_bin = Self::resolve_executable_path(&config.executable);
        let (mut cmd, args) = match resolved_bin {
            Some(ref bin_path) if cfg!(windows) && Self::is_batch_wrapper(bin_path) => {
                Self::windows_batch_command(bin_path, args)
            }
            Some(ref bin_path) if cfg!(windows) => (std::process::Command::new(bin_path), args),
            _ => (std::process::Command::new(&config.executable), args),
        };
        cmd.args(&args);
        cmd.current_dir(&config.cwd);

        // Scrub ambient leaking API keys when executing pristine OAuth CLI runs
        if config.scrub_ambient_keys {
            let mut snapshot: HashMap<String, String> = std::env::vars().collect();
            let original_keys: Vec<String> = snapshot.keys().cloned().collect();
            Self::scrub_environment(&lease.provider, &mut snapshot);
            for key in original_keys {
                if !snapshot.contains_key(&key) {
                    cmd.env_remove(&key);
                }
            }
        }

        // Never hand control-plane secrets (OIDC secret, mesh key, Stripe/Coolify tokens, ...) to
        // an agent process, whatever account it runs under.
        for (key, _) in std::env::vars() {
            if Self::is_control_plane_secret(&key) {
                cmd.env_remove(&key);
            }
        }

        // Apply leased account env variables
        for (k, v) in &lease.env_patch {
            cmd.env(k, v);
        }

        // Apply execution overrides
        for (k, v) in &config.env_overrides {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        if stdin_payload.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            DriverError::CliExecutionFailed(format!(
                "Failed to spawn CLI '{}': {}",
                config.executable, e
            ))
        })?;

        // Feed stdin and drain stdout/stderr on their own threads so a chatty or stalled child
        // can never deadlock the pipes while we watch the clock.
        if let (Some(payload), Some(mut stdin)) = (stdin_payload, child.stdin.take()) {
            std::thread::spawn(move || {
                let _ = stdin.write_all(payload.as_bytes());
            });
        }
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_reader = std::thread::spawn(move || {
            stdout_pipe
                .map(|p| drain_capped(p, MAX_CLI_OUTPUT_BYTES))
                .unwrap_or_default()
        });
        let stderr_reader = std::thread::spawn(move || {
            stderr_pipe
                .map(|p| drain_capped(p, MAX_CLI_OUTPUT_BYTES))
                .unwrap_or_default()
        });

        // Enforce the timeout: an agent stuck in an interactive UI or a permission prompt is
        // killed (along with its entire process group/tree) instead of hanging the worker forever.
        let deadline = (config.timeout_ms > 0)
            .then(|| start + std::time::Duration::from_millis(config.timeout_ms));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if deadline.is_some_and(|d| Instant::now() >= d) => {
                    kill_process_tree(&mut child);
                    return Err(DriverError::CliTimeout(config.timeout_ms));
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(25)),
                Err(e) => {
                    kill_process_tree(&mut child);
                    return Err(DriverError::CliExecutionFailed(format!(
                        "Failed to wait for CLI process: {}",
                        e
                    )));
                }
            }
        };

        let duration_ms = start.elapsed().as_millis() as u64;
        let stdout = String::from_utf8_lossy(&stdout_reader.join().unwrap_or_default()).to_string();
        let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap_or_default()).to_string();

        let mut hasher = Sha256::new();
        hasher.update(stdout.as_bytes());
        let output_hash = format!("{:x}", hasher.finalize());
        let usage = parse_cli_usage_metrics(&stdout);

        Ok(CliExecutionResult {
            exit_code: status.code().unwrap_or(-1),
            stdout,
            stderr,
            duration_ms,
            output_hash,
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            total_tokens: usage.total_tokens,
            reported_cost_micros: usage.reported_cost_micros,
        })
    }

    /// Deterministic execution for simulation or tests without spawning real processes
    pub fn execute_mock(
        &self,
        config: &CliCommandConfig,
        lease: &AccountLease,
        mock_stdout: &str,
        mock_exit_code: i32,
    ) -> Result<CliExecutionResult, DriverError> {
        let mut hasher = Sha256::new();
        hasher.update(config.prompt.as_bytes());
        hasher.update(mock_stdout.as_bytes());
        hasher.update(lease.account_id.as_bytes());
        let output_hash = format!("{:x}", hasher.finalize());
        let usage = parse_cli_usage_metrics(mock_stdout);

        Ok(CliExecutionResult {
            exit_code: mock_exit_code,
            stdout: mock_stdout.to_string(),
            stderr: String::new(),
            duration_ms: 42,
            output_hash,
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens,
            total_tokens: usage.total_tokens,
            reported_cost_micros: usage.reported_cost_micros,
        })
    }

    /// Emits a cryptographic SingleActorProof binding the actor, leased account, output hash, and workspace root
    pub fn generate_execution_proof(
        &self,
        actor: &str,
        lease: &AccountLease,
        result: &CliExecutionResult,
        workspace_hash: &str,
    ) -> SingleActorProof {
        SingleActorProof::CliExecutionProof {
            actor_name: actor.to_string(),
            driver_name: format!("{}:{}", lease.provider, lease.account_id),
            execution_digest: result.output_hash.clone(),
            workspace_merkle_root: workspace_hash.to_string(),
            duration_ms: result.duration_ms,
            exit_code: result.exit_code,
        }
    }
}

/// Maximum retained bytes per stdout/stderr stream from an agent CLI subprocess (16 MiB).
pub const MAX_CLI_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Reads a subprocess pipe to EOF while retaining at most `max_bytes`.
/// Continuing to drain past the cap prevents the child from blocking on a full pipe buffer
/// while protecting the supervisor from unbounded memory growth.
pub fn drain_capped<R: std::io::Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < max_bytes {
                    let take = n.min(max_bytes - kept.len());
                    kept.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    kept
}

/// Terminates a spawned subprocess and its descendants without unsafe code.
/// Modeled after `watchexec/process-wrap`.
fn kill_process_tree(child: &mut std::process::Child) {
    let pid = child.id();
    #[cfg(unix)]
    {
        let pgid = format!("-{}", pid);
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &pgid])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}
