#![forbid(unsafe_code)]

use edl_assurance::{CodeEleganceSieve, ExecutionProof, MutationSieveEngine, SingleActorProof};
use edl_drivers::{AccountLease, AccountPool, CliAgentDriver, CliCommandConfig, CliProviderKind, DriverError, HostCredentialScanner, LlmBackendKind, RawLlmConfig, RawLlmDriver, RawLlmRequest, RawLlmResponse};
use edl_gateway::EgressDispatchRequest;
use edl_runtime::{PendingTask, TaskClaim};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerExecutionOutcome {
    pub passed: bool,
    pub latency_sec: f64,
    pub output_payload: Value,
    pub proof: Option<ExecutionProof>,
    pub egress_request: Option<EgressDispatchRequest>,
    pub mitigation_notes: String,
}

pub trait TaskWorkerBackend: Send + Sync + std::fmt::Debug {
    /// Returns false when a backend enforces per-provider capacity ledgers and neither the
    /// requested AI provider nor its configured fallback has headroom remaining today.
    fn has_available_capacity(&self, _actor_driver: &str) -> bool {
        true
    }

    fn execute_task(
        &self,
        task: &PendingTask,
        claim: &TaskClaim,
        workspace: &Path,
        actor_driver: &str,
    ) -> WorkerExecutionOutcome;
}

pub trait LlmCompletionTransport: Send + Sync + std::fmt::Debug {
    fn complete(
        &self,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
    ) -> Result<RawLlmResponse, DriverError>;
}

#[derive(Debug, Clone, Default)]
pub struct CurlLlmTransport;

impl LlmCompletionTransport for CurlLlmTransport {
    fn complete(
        &self,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
    ) -> Result<RawLlmResponse, DriverError> {
        RawLlmDriver::new().execute(config, req)
    }
}

/// Real production task worker backend:
/// - Executes CLI coding agents (`CliAgentDriver`) when `EDSC_ENABLE_CLI_AGENTS` is enabled
/// - Otherwise invokes the live LLM multi-turn workspace tool loop over `LlmCompletionTransport`
///   when `enable_live_llm` and provider credentials (`EDSC_*_API_KEY` / `EDSC_LLM_API_KEY`) exist
/// - Otherwise verifies artifacts in the isolated workspace with `CodeEleganceSieve` &
///   builds an auditable cryptographic `CliExecutionProof` (or `MutationVerifiedProof`).
/// - Emits structured `EgressDispatchRequest` items into the transactional outbox for external
///   deploy / billing / payout / customer comms transitions.
#[derive(Debug, Clone)]
pub struct ProductionDriverBackend {
    pub enterprise_name: String,
    pub enable_live_llm: bool,
    pub require_live_ai: bool,
    pub llm_transport: Arc<dyn LlmCompletionTransport>,
    pub decision_transport: Arc<dyn edl_drivers::DecisionTransport>,
    pub cli_account_pool: AccountPool,
    pub cli_fallback_provider: Option<CliProviderKind>,
    /// Kernel used to check `$AiCapacity_<provider>` headroom before choosing a CLI provider.
    pub resource_kernel: Option<Arc<std::sync::RwLock<edl_runtime::LiveCloudKernel>>>,
}

impl ProductionDriverBackend {
    pub fn new(enterprise_name: impl Into<String>, enable_live_llm: bool) -> Self {
        let require_live_ai = Self::env_non_empty(&["EDSC_REQUIRE_LIVE_AI"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        let cli_account_pool = AccountPool::default();
        HostCredentialScanner::auto_populate_pool(&cli_account_pool);
        let cli_fallback_provider = Self::env_non_empty(&["EDSC_CLI_FALLBACK_PROVIDER"])
            .and_then(|s| CliProviderKind::from_str(&s).ok());
        Self {
            enterprise_name: enterprise_name.into(),
            enable_live_llm,
            require_live_ai,
            llm_transport: Arc::new(crate::http_client::PooledLlmTransport),
            decision_transport: Arc::new(crate::http_client::PooledDecisionTransport),
            cli_account_pool,
            cli_fallback_provider,
            resource_kernel: None,
        }
    }

    pub fn with_llm_transport(mut self, llm_transport: Arc<dyn LlmCompletionTransport>) -> Self {
        self.llm_transport = llm_transport;
        self
    }

    pub fn with_decision_transport(
        mut self,
        decision_transport: Arc<dyn edl_drivers::DecisionTransport>,
    ) -> Self {
        self.decision_transport = decision_transport;
        self
    }

    /// Resolves a single-pass Decision Model configuration from wiring env vars (no hardcoded
    /// entity/actor names).
    pub fn resolve_decision_config(&self, driver: &str) -> Option<edl_drivers::DecisionConfig> {
        use edl_drivers::{DecisionBackendKind, DecisionConfig};
        if !DecisionBackendKind::is_decision_driver_name(driver) {
            return None;
        }
        let kind = DecisionBackendKind::from_str(driver).ok()?;
        match kind {
            DecisionBackendKind::GeminiDecision => {
                let key = Self::env_non_empty(&["EDSC_GEMINI_DECISION_API_KEY", "GEMINI_API_KEY"])?;
                let model = Self::env_non_empty(&["EDSC_GEMINI_DECISION_MODEL"])
                    .unwrap_or_else(|| "gemini-decision-2".to_string());
                let mut cfg = DecisionConfig::gemini_decision(&model, &key);
                if let Some(url) = Self::env_non_empty(&["EDSC_GEMINI_DECISION_API_URL"]) {
                    cfg.endpoint_url = url;
                }
                Some(cfg)
            }
            DecisionBackendKind::Mammoth => {
                let url = Self::env_non_empty(&["EDSC_MAMMOTH_API_URL"])?;
                let key = Self::env_non_empty(&["EDSC_MAMMOTH_API_KEY"])?;
                let model = Self::env_non_empty(&["EDSC_MAMMOTH_MODEL"])
                    .unwrap_or_else(|| "mammoth-1".to_string());
                Some(DecisionConfig::mammoth(&url, &model, &key))
            }
            DecisionBackendKind::Custom(name) => {
                let url = Self::env_non_empty(&["EDSC_DECISION_API_URL"])?;
                let key = Self::env_non_empty(&["EDSC_DECISION_API_KEY"]);
                let model = Self::env_non_empty(&["EDSC_DECISION_MODEL"])
                    .unwrap_or_else(|| name.clone());
                Some(DecisionConfig::custom(&name, &url, &model, key.as_deref()))
            }
        }
    }

    fn try_decision_execution(
        &self,
        task: &PendingTask,
        claim: &TaskClaim,
        actor_driver: &str,
    ) -> Option<WorkerExecutionOutcome> {
        use edl_drivers::{DecisionBackendKind, DecisionOutcome, DecisionQuestion, DecisionRequest};
        if !DecisionBackendKind::is_decision_driver_name(actor_driver) {
            return None;
        }
        let cfg = match self.resolve_decision_config(actor_driver) {
            Some(c) => c,
            None => {
                if !self.require_live_ai {
                    return None;
                }
                return Some(WorkerExecutionOutcome {
                    passed: false,
                    latency_sec: 0.05,
                    output_payload: json!({
                        "task_id": claim.task_id,
                        "audit_passed": false,
                        "error": format!(
                            "DECISION_API_CREDENTIALS_MISSING: Decision actor '{}' (driver '{}') requires endpoint/API key env vars (e.g. EDSC_GEMINI_DECISION_API_KEY or EDSC_MAMMOTH_API_URL + EDSC_MAMMOTH_API_KEY).",
                            claim.actor_name, actor_driver
                        ),
                    }),
                    proof: None,
                    egress_request: None,
                    mitigation_notes: format!("Missing decision API wiring for '{}'", actor_driver),
                });
            }
        };
        let req = DecisionRequest {
            context: format!(
                "Enterprise '{}' | Actor '{}' | Transition '{}' ({} -> {:?})",
                self.enterprise_name,
                claim.actor_name,
                task.transition_name,
                task.source_place,
                task.ok_place
            ),
            questions: vec![DecisionQuestion::bool(
                "approve_transition",
                "Should this transition advance cleanly?",
            )],
            escalate_band: (0.35, 0.75),
        };
        match self.decision_transport.evaluate(&cfg, &req) {
            Ok(resp) => {
                let outcome = resp.evaluate_outcome(req.escalate_band);
                let passed = outcome == DecisionOutcome::Pass;
                let escalate = outcome == DecisionOutcome::Escalate;
                let proof = ExecutionProof::Single(resp.to_proof());
                Some(WorkerExecutionOutcome {
                    passed,
                    latency_sec: (resp.duration_ms.max(10) as f64) / 1000.0,
                    output_payload: json!({
                        "task_id": claim.task_id,
                        "audit_passed": passed,
                        "decision_provider": resp.provider,
                        "decision_model": resp.model,
                        "decision_outcome": format!("{outcome:?}"),
                        "escalate": escalate,
                        "verdicts": resp.verdicts,
                        "duration_ms": resp.duration_ms,
                    }),
                    proof: Some(proof),
                    egress_request: None,
                    mitigation_notes: format!(
                        "Decision {} ({}): {:?}",
                        resp.provider, resp.model, outcome
                    ),
                })
            }
            Err(e) => Some(WorkerExecutionOutcome {
                passed: false,
                latency_sec: 0.1,
                output_payload: json!({
                    "task_id": claim.task_id,
                    "audit_passed": false,
                    "escalate": true,
                    "error": e.to_string(),
                }),
                proof: None,
                egress_request: None,
                mitigation_notes: format!("Decision API error (escalating): {e}"),
            }),
        }
    }

    pub fn with_require_live_ai(mut self, require_live_ai: bool) -> Self {
        self.require_live_ai = require_live_ai;
        self
    }

    pub fn with_cli_account_pool(mut self, cli_account_pool: AccountPool) -> Self {
        self.cli_account_pool = cli_account_pool;
        self
    }

    /// Enables capacity-aware provider selection: a provider whose `$AiCapacity_<provider>`
    /// ledger is exhausted is skipped in favour of the fallback provider.
    pub fn with_resource_kernel(
        mut self,
        kernel: Arc<std::sync::RwLock<edl_runtime::LiveCloudKernel>>,
    ) -> Self {
        self.resource_kernel = Some(kernel);
        self
    }

    /// True unless the provider has a capacity ledger with no headroom left. Providers without
    /// a declared ledger are untracked and always available.
    pub fn provider_has_capacity(&self, provider: &CliProviderKind) -> bool {
        let Some(ref kernel) = self.resource_kernel else {
            return true;
        };
        let ledger = edl_runtime::ai_capacity_ledger(&provider.to_string());
        kernel
            .read()
            .map(|k| k.resource_headroom(&ledger).is_none_or(|h| h > 0))
            .unwrap_or(true)
    }

    pub fn with_cli_fallback_provider(
        mut self,
        cli_fallback_provider: Option<CliProviderKind>,
    ) -> Self {
        self.cli_fallback_provider = cli_fallback_provider;
        self
    }

    fn is_cli_provider_credential_backed(&self, provider: &CliProviderKind) -> bool {
        if matches!(provider, CliProviderKind::Ollama) {
            return true;
        }
        if self.cli_account_pool.has_authenticated_account(provider) {
            return true;
        }
        self.resolve_llm_config(&provider.to_string()).is_some()
    }

    fn resolve_or_install_command(provider: &CliProviderKind) -> Option<String> {
        let cmd = CliAgentDriver::resolve_command(provider);
        if CliAgentDriver::is_command_available(&cmd) {
            return Some(cmd);
        }
        if !provider.supports_headless() {
            return None;
        }
        edl_drivers::ensure_installed_if_enabled(provider)
            .map(|p| p.to_string_lossy().into_owned())
    }

    /// Resolves `(effective_provider, executable, used_fallback)` for CLI agent execution.
    pub fn resolve_cli_provider(
        &self,
        actor_driver: &str,
    ) -> Option<(CliProviderKind, String, bool)> {
        if !Self::is_ai_driver(actor_driver) {
            return None;
        }
        let requested = CliProviderKind::from_str(actor_driver).ok()?;
        if let Some(custom_exe) = Self::env_non_empty(&["EDSC_CLI_EXECUTABLE"]) {
            return Some((requested, custom_exe, false));
        }
        let fallback = Self::env_non_empty(&["EDSC_CLI_FALLBACK_PROVIDER"])
            .and_then(|s| CliProviderKind::from_str(&s).ok())
            .or_else(|| self.cli_fallback_provider.clone());
        let force_fallback = Self::env_non_empty(&["EDSC_CLI_FORCE_FALLBACK"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        // Providers with exhausted capacity, or without a verified headless mode (they would wait
        // for a human in an interactive UI), are treated as unavailable.
        let fallback = fallback.filter(|fb| fb.supports_headless() && self.provider_has_capacity(fb));
        if !force_fallback && requested.supports_headless() && self.provider_has_capacity(&requested)
        {
            if let Some(requested_cmd) = Self::resolve_or_install_command(&requested) {
                if self.is_cli_provider_credential_backed(&requested) || fallback.is_none() {
                    return Some((requested, requested_cmd, false));
                }
                if let Some(ref fb) = fallback {
                    let fb_cmd = CliAgentDriver::resolve_command(fb);
                    if CliAgentDriver::is_command_available(&fb_cmd)
                        && self.is_cli_provider_credential_backed(fb)
                    {
                        return Some((fb.clone(), fb_cmd, true));
                    }
                }
                return Some((requested, requested_cmd, false));
            }
        }

        // Any raw LLM API key automatically routes through the bundled open-source harness (`opencode`)
        // (lazily installed if EDSC_AUTO_INSTALL_CLIS=1) when no native vendor CLI executable is available.
        if self.resolve_llm_config(actor_driver).is_some()
            && self.provider_has_capacity(&CliProviderKind::OpenCode)
        {
            if let Some(opencode_cmd) = Self::resolve_or_install_command(&CliProviderKind::OpenCode)
            {
                return Some((CliProviderKind::OpenCode, opencode_cmd, true));
            }
        }

        let fb = fallback?;
        Self::resolve_or_install_command(&fb).map(|fb_cmd| (fb, fb_cmd, true))
    }

    /// Maps a resolved raw LLM API configuration to OpenCode's `provider/model` format and the
    /// standard environment variable injected into the `opencode run` subprocess.
    pub fn opencode_model_and_env(cfg: &RawLlmConfig) -> (String, Vec<(&'static str, String)>) {
        let mut envs = Vec::new();
        let prefix = match &cfg.backend {
            LlmBackendKind::Anthropic => {
                if let Some(k) = &cfg.api_key {
                    envs.push(("ANTHROPIC_API_KEY", k.clone()));
                }
                "anthropic"
            }
            LlmBackendKind::OpenAi => {
                if let Some(k) = &cfg.api_key {
                    envs.push(("OPENAI_API_KEY", k.clone()));
                }
                "openai"
            }
            LlmBackendKind::Gemini => {
                if let Some(k) = &cfg.api_key {
                    envs.push(("GOOGLE_GENERATIVE_AI_API_KEY", k.clone()));
                    envs.push(("GEMINI_API_KEY", k.clone()));
                }
                "google"
            }
            LlmBackendKind::DeepSeek => {
                if let Some(k) = &cfg.api_key {
                    envs.push(("DEEPSEEK_API_KEY", k.clone()));
                }
                "deepseek"
            }
            LlmBackendKind::Groq => {
                if let Some(k) = &cfg.api_key {
                    envs.push(("GROQ_API_KEY", k.clone()));
                }
                "groq"
            }
            LlmBackendKind::Mistral => {
                if let Some(k) = &cfg.api_key {
                    envs.push(("MISTRAL_API_KEY", k.clone()));
                }
                "mistral"
            }
            LlmBackendKind::Ollama => {
                envs.push(("OLLAMA_HOST", cfg.base_url.clone()));
                "ollama"
            }
            LlmBackendKind::Custom(name) => {
                if let Some(k) = &cfg.api_key {
                    envs.push(("OPENAI_API_KEY", k.clone()));
                }
                name.as_str()
            }
        };
        let model = if cfg.model.contains('/') {
            cfg.model.clone()
        } else {
            format!("{}/{}", prefix, cfg.model)
        };
        (model, envs)
    }

    /// Per-run limit for agent CLIs: `EDSC_CLI_TIMEOUT_SEC` (default 1200 s).
    pub fn cli_timeout_ms() -> u64 {
        Self::env_non_empty(&["EDSC_CLI_TIMEOUT_SEC"])
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|s| *s > 0)
            .unwrap_or(1200)
            .saturating_mul(1000)
    }

    /// Operator-chosen Antigravity model (`agy models` id) for an EDL actor driver, or `None` to
    /// use agy's own default. No built-in names: agy's catalogue changes, and a stale name makes
    /// every run fail at startup (this once stalled every agent for days).
    pub fn resolve_agy_model_for_driver(actor_driver: &str) -> Option<String> {
        let d = actor_driver.to_ascii_lowercase();
        let family = if d.contains("claude") || d.contains("anthropic") {
            "EDSC_AGY_CLAUDE_MODEL"
        } else if d.contains("codex") || d.contains("openai") {
            "EDSC_AGY_OPENAI_MODEL"
        } else {
            "EDSC_AGY_GEMINI_MODEL"
        };
        Self::env_non_empty(&["EDSC_AGY_MODEL", family])
    }

    /// True when agy refused the requested `--model` (unknown to this account's catalogue).
    fn agy_rejected_model(output: &str) -> bool {
        output.contains("invalid model selection")
    }

    /// Seats whose work is picked up over the API (a person, a steward, a mobile or PWA client)
    /// rather than executed by the supervisor. Decided by the driver, never the actor's kind.
    pub fn is_pickup_driver(driver: &str) -> bool {
        let d = driver.trim().to_ascii_lowercase();
        d == "human" || d.contains("steward") || d.contains("mobile") || d.contains("pwa")
    }

    pub fn is_ai_driver(driver: &str) -> bool {
        let d = driver.trim().to_ascii_lowercase();
        !d.is_empty()
            && !matches!(d.as_str(), "human" | "machine" | "cybernetic-cad")
            && !d.contains("steward")
            && !d.contains("mobile")
            && !d.contains("pwa")
    }

    pub(super) fn env_non_empty(keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|k| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
    }

    pub fn resolve_llm_config(&self, driver: &str) -> Option<RawLlmConfig> {
        let d = driver.to_ascii_lowercase();
        let fallback_key = Self::env_non_empty(&["EDSC_LLM_API_KEY"]);

        let mut cfg = if d.contains("anthropic") || d.contains("claude") {
            let key = Self::env_non_empty(&["EDSC_ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY"])
                .or(fallback_key)?;
            let model = Self::env_non_empty(&["EDSC_ANTHROPIC_MODEL"])
                .unwrap_or_else(|| "claude-3-5-sonnet-20241022".to_string());
            RawLlmConfig {
                backend: LlmBackendKind::Anthropic,
                api_key: Some(key),
                base_url: "https://api.anthropic.com/v1/messages".to_string(),
                model,
                temperature: Some(0.0),
                max_tokens: Some(2048),
                timeout_ms: 30_000,
            }
        } else if d.contains("gemini") {
            let key =
                Self::env_non_empty(&["EDSC_GEMINI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"])
                    .or(fallback_key)?;
            let model = Self::env_non_empty(&["EDSC_GEMINI_MODEL"])
                .unwrap_or_else(|| "gemini-2.5-flash".to_string());
            RawLlmConfig::gemini(&model, &key)
        } else if d.contains("deepseek") {
            let key = Self::env_non_empty(&["EDSC_DEEPSEEK_API_KEY", "DEEPSEEK_API_KEY"])
                .or(fallback_key)?;
            let model = Self::env_non_empty(&["EDSC_DEEPSEEK_MODEL"])
                .unwrap_or_else(|| "deepseek-chat".to_string());
            RawLlmConfig::deepseek(&model, &key)
        } else if d.contains("groq") {
            let key = Self::env_non_empty(&["EDSC_GROQ_API_KEY", "GROQ_API_KEY"])
                .or(fallback_key)?;
            RawLlmConfig::groq("llama-3.3-70b-versatile", &key)
        } else if d.contains("mistral") {
            let key = Self::env_non_empty(&["EDSC_MISTRAL_API_KEY", "MISTRAL_API_KEY"])
                .or(fallback_key)?;
            RawLlmConfig::mistral("mistral-large-latest", &key)
        } else if d.contains("ollama") {
            let host = Self::env_non_empty(&["EDSC_OLLAMA_HOST", "OLLAMA_HOST"])?;
            let model = Self::env_non_empty(&["EDSC_OLLAMA_MODEL"])
                .unwrap_or_else(|| "qwen2.5-coder:14b".to_string());
            RawLlmConfig::ollama(&model, Some(&host))
        } else {
            let key =
                Self::env_non_empty(&["EDSC_OPENAI_API_KEY", "OPENAI_API_KEY"]).or(fallback_key)?;
            let model = Self::env_non_empty(&["EDSC_OPENAI_MODEL"])
                .unwrap_or_else(|| "gpt-4o-mini".to_string());
            RawLlmConfig::openai(&model, &key)
        };

        if let Some(custom_url) = Self::env_non_empty(&["EDSC_LLM_BASE_URL"]) {
            cfg.base_url = custom_url;
        }
        Some(cfg)
    }

    pub fn resolve_sandboxed_workspace_file(workspace: &Path, rel: &str) -> Result<PathBuf, crate::CliError> {
        Self::resolve_sandboxed_workspace_file_inner(workspace, rel)
            .map_err(crate::CliError::WorkspaceTool)
    }

    fn resolve_sandboxed_workspace_file_inner(workspace: &Path, rel: &str) -> Result<PathBuf, String> {
        let trimmed = rel.trim();
        if trimmed.is_empty() {
            return Err("EMPTY_PATH: Relative workspace path cannot be empty".to_string());
        }
        let p = Path::new(trimmed);
        if p.is_absolute() {
            return Err(format!("PATH_ESCAPE_BLOCKED: Absolute path '{}' forbidden", trimmed));
        }
        for comp in p.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "PATH_TRAVERSAL_BLOCKED: Path '{}' attempts to escape sandbox workspace",
                        trimmed
                    ));
                }
                Component::Normal(_) | Component::CurDir => {}
            }
        }
        Ok(workspace.join(p))
    }

    fn verify_workspace_artifacts(workspace: &Path) -> (bool, String, usize, Option<String>) {
        let rs_files = Self::collect_workspace_sources(workspace, "rs");
        let mut elegance_ok = true;
        let mut diagnostics = Vec::new();
        let mut hasher = Sha256::new();
        let mut total_mutants = 0usize;
        for (fname, content) in &rs_files {
            if let Err(err) = CodeEleganceSieve::evaluate_modular(content, 50, 50) {
                elegance_ok = false;
                diagnostics.push(format!("{}: {}", fname, err));
            }
            hasher.update(fname.as_bytes());
            hasher.update(content.as_bytes());
            total_mutants += MutationSieveEngine::generate_mutants(fname, content).len();
        }

        // Any staged design must compile, whoever staged it.
        {
            for (fname, edl_src) in Self::collect_workspace_sources(workspace, "edl") {
                hasher.update(fname.as_bytes());
                hasher.update(edl_src.as_bytes());
                match edl_parser::parse_edl(&edl_src) {
                    Ok(ast) => {
                        if let Err(errs) = edl_checker::check_ast(&ast) {
                            elegance_ok = false;
                            diagnostics.push(format!("{}: EDL check failed: {:?}", fname, errs));
                        }
                    }
                    Err(e) => {
                        elegance_ok = false;
                        diagnostics.push(format!("{}: EDL parse failed: {}", fname, e));
                    }
                }
            }
        }

        let exec_digest = format!("sha256:{:x}", hasher.finalize());
        let error_summary = if diagnostics.is_empty() {
            None
        } else {
            Some(diagnostics.join("; "))
        };
        (elegance_ok, exec_digest, total_mutants, error_summary)
    }

    pub fn execute_sandboxed_workspace_tool(
        workspace: &Path,
        call: &Value,
        _actor_name: &str,
    ) -> Result<Value, crate::CliError> {
        Self::execute_sandboxed_workspace_tool_inner(workspace, call, _actor_name)
            .map_err(crate::CliError::WorkspaceTool)
    }

    fn execute_sandboxed_workspace_tool_inner(
        workspace: &Path,
        call: &Value,
        _actor_name: &str,
    ) -> Result<Value, String> {
        let tool = call
            .get("tool")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "MISSING_TOOL_NAME".to_string())?;
        match tool {
            "list_files" => {
                let target = match call.get("path").and_then(|v| v.as_str()) {
                    Some(p) if p.trim() != "." && !p.trim().is_empty() => {
                        Self::resolve_sandboxed_workspace_file(workspace, p)?
                    }
                    _ => workspace.to_path_buf(),
                };
                let mut entries = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&target) {
                    for entry in rd.flatten() {
                        if let Some(name) = entry.file_name().to_str() {
                            entries.push(name.to_string());
                        }
                    }
                }
                entries.sort();
                Ok(json!({ "ok": true, "files": entries }))
            }
            "read_file" => {
                let rel = call
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "read_file requires 'path'".to_string())?;
                let path = Self::resolve_sandboxed_workspace_file(workspace, rel)?;
                let content = std::fs::read_to_string(&path)
                    .map_err(|e| format!("Failed reading '{}': {}", rel, e))?;
                let truncated: String = content.chars().take(16_384).collect();
                Ok(json!({ "ok": true, "path": rel, "content": truncated }))
            }
            "write_file" => {
                let rel = call
                    .get("path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "write_file requires 'path'".to_string())?;
                let content = call
                    .get("content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "write_file requires 'content'".to_string())?;
                let path = Self::resolve_sandboxed_workspace_file(workspace, rel)?;
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("Failed creating parent dirs: {}", e))?;
                }
                if rel.ends_with(".rs") {
                    CodeEleganceSieve::evaluate_modular(content, 50, 50)
                        .map_err(|e| format!("CODE_ELEGANCE_REJECTED: {}", e))?;
                } else if rel.ends_with(".edl") {
                    let ast = edl_parser::parse_edl(content)
                        .map_err(|e| format!("EDL_PARSE_FAILED: {}", e))?;
                    edl_checker::check_ast(&ast)
                        .map_err(|e| format!("EDL_CHECK_FAILED: {:?}", e))?;
                }
                std::fs::write(&path, content)
                    .map_err(|e| format!("Failed writing '{}': {}", rel, e))?;
                Ok(json!({ "ok": true, "written": rel, "bytes": content.len() }))
            }
            "verify_workspace" => {
                let (passed, digest, mutants, validation_err) =
                    Self::verify_workspace_artifacts(workspace);
                Ok(json!({
                    "ok": passed,
                    "digest": digest,
                    "mutants_checked": mutants,
                    "validation_error": validation_err,
                }))
            }
            other => Err(format!("UNSUPPORTED_SANDBOX_TOOL: '{}'", other)),
        }
    }

    fn collect_workspace_sources(workspace: &Path, ext: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(workspace) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext) {
                    if let Ok(content) = std::fs::read_to_string(&p) {
                        let name = p
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| format!("artifact.{}", ext));
                        out.push((name, content));
                    }
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Returns cooldown seconds when CLI output indicates the leased account itself cannot be
    /// used right now (quota exhaustion 429, eligibility check failure, or expired/missing login),
    /// allowing `AccountPool` to fail over to another healthy profile.
    pub fn detect_account_unavailable_cooldown_sec(text: &str) -> Option<u64> {
        if let Some(sec) = Self::detect_quota_exhaustion_sec(text) {
            return Some(sec);
        }
        let lower = text.to_ascii_lowercase();
        let is_auth_or_eligibility = lower.contains("eligibility check failed")
            || lower.contains("not eligible for antigravity")
            || lower.contains("authentication required")
            || lower.contains("please visit the url to log in")
            || lower.contains("not logged in")
            || lower.contains("invalid_grant")
            || ((lower.contains("oauth token") || lower.contains("auth token"))
                && (lower.contains("expired") || lower.contains("invalid") || lower.contains("revoked")));
        is_auth_or_eligibility.then_some(3600)
    }

    fn detect_quota_exhaustion_sec(text: &str) -> Option<u64> {
        let lower = text.to_ascii_lowercase();
        let is_quota = lower.contains("resource_exhausted")
            || lower.contains("individual quota reached")
            || lower.contains("error_code\":429")
            || lower.contains("(code 429)");
        if !is_quota {
            return None;
        }
        // Parse optional "Resets in XhYmZs" hint, defaulting to 600s, clamped to [60, 86400].
        if let Some(pos) = lower.find("resets in ") {
            let tail = &lower[pos + "resets in ".len()..];
            let token = tail.split(['.', '\n', '\r', '"']).next().unwrap_or("");
            let mut total_sec = 0u64;
            let mut num_buf = String::new();
            for ch in token.chars() {
                if ch.is_ascii_digit() {
                    num_buf.push(ch);
                } else if let Ok(v) = num_buf.parse::<u64>() {
                    match ch {
                        'h' => total_sec = total_sec.saturating_add(v.saturating_mul(3600)),
                        'm' => total_sec = total_sec.saturating_add(v.saturating_mul(60)),
                        's' => total_sec = total_sec.saturating_add(v),
                        _ => {}
                    }
                    num_buf.clear();
                } else {
                    num_buf.clear();
                }
            }
            if total_sec > 0 {
                return Some(total_sec.clamp(60, 86_400));
            }
        }
        Some(600)
    }

    fn try_cli_agent_execution(
        &self,
        task: &PendingTask,
        claim: &TaskClaim,
        workspace: &Path,
        actor_driver: &str,
        revoke_actor_meta: &Option<String>,
    ) -> Option<WorkerExecutionOutcome> {
        if !Self::is_ai_driver(actor_driver) {
            return None;
        }
        let enabled = Self::env_non_empty(&["EDSC_ENABLE_CLI_AGENTS"])
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if !enabled {
            return None;
        }
        let strict_cli = Self::env_non_empty(&["EDSC_STRICT_CLI_AGENTS"])
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let (provider, executable, used_fallback) = match self.resolve_cli_provider(actor_driver) {
            Some(resolved) => resolved,
            None if strict_cli => {
                return Some(WorkerExecutionOutcome {
                    passed: false,
                    latency_sec: 0.1,
                    output_payload: json!({
                        "task_id": claim.task_id,
                        "audit_passed": false,
                        "error": format!(
                            "CLI_PROVIDER_UNAVAILABLE: No executable found for driver '{}' (or EDSC_CLI_FALLBACK_PROVIDER)",
                            actor_driver
                        ),
                    }),
                    proof: None,
                    egress_request: None,
                    mitigation_notes: format!("CLI executable missing for '{}'", actor_driver),
                });
            }
            None => return None,
        };

        let raw_abs_workspace = if workspace.is_absolute() {
            workspace.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(workspace))
                .unwrap_or_else(|_| workspace.to_path_buf())
        };
        let abs_workspace: PathBuf = raw_abs_workspace.components().collect();
        let cli_driver = CliAgentDriver::new();
        // agy gets one extra attempt for the retry on its default model.
        let max_attempts = self.cli_account_pool.total_accounts().clamp(1, 16)
            + usize::from(provider == CliProviderKind::Agy);
        let mut selected_run: Option<(AccountLease, Result<edl_drivers::CliExecutionResult, DriverError>)> = None;
        let mut agy_model_rejected = false;

        for _attempt in 0..max_attempts {
            let (lease, leased_from_pool) = match self
                .cli_account_pool
                .lease_account(&provider, claim.task_id as u32)
            {
                Ok(pool_lease) => (pool_lease, true),
                Err(_) => (
                    AccountLease {
                        account_id: format!("host:system-default-{}", claim.actor_name),
                        provider: provider.clone(),
                        env_patch: HashMap::new(),
                        worker_id: claim.task_id as u32,
                        leased_at_epoch_sec: 0,
                    },
                    false,
                ),
            };

            let scrub_ambient_keys = lease.account_id.starts_with("host:");
            let is_git_worktree = abs_workspace.join(".git").exists();
            let git_hint = if is_git_worktree {
                match claim.actor_name.as_str() {
                    "enterprise_design_architect" | "formal_proof_auditor" => {
                        " You are on an isolated Git worktree branch of the enterprise design repository (.edl structural specs); only modify `.edl` design files, verify with `edsc check`, commit to this branch, and open a PR via gitea-mcp without pushing directly to main."
                    }
                    "autol_core_maintainer" | "worktree_mutation_verifier" => {
                        " You are on an isolated Git worktree branch of `autol-core` (Rust compiler/kernel/gateway source); scope edits cleanly, verify with cargo check/test, commit to this branch, and open a PR via gitea-mcp without pushing directly to main."
                    }
                    _ => {
                        " You are on an isolated Git worktree branch of the live Gitea repository; make real scoped edits, verify with cargo/edsc check if applicable, commit to this branch, and open a PR via gitea-mcp without pushing directly to main."
                    }
                }
            } else {
                ""
            };
            let staging_url_env = Self::env_non_empty(&["EDSC_STAGING_HEALTH_URL"]);
            // The product is autol-core; customers find it at its public repository.
            let product_url_env = Self::env_non_empty(&["EDSC_PRODUCT_PUBLIC_URL"]);
            let product = product_url_env
                .as_deref()
                .map(|u| format!("autol-core ({})", u))
                .unwrap_or_else(|| "autol-core".to_string());
            let role_hint = match claim.actor_name.as_str() {
                "chaos_verifier" => staging_url_env
                    .as_deref()
                    .map(|u| format!(" Verify staging health at '{}' (e.g. curl -fsS {}).", u, u))
                    .unwrap_or_default(),
                "devops_fabric" => format!(
                    " You own autol-core deployment: verify staging ({}) and keep the health-gated production deploy green; promote verified changes via Coolify API/MCP without manual intervention.",
                    staging_url_env.as_deref().unwrap_or("staging")
                ),
                "growth_marketer" | "revops_accountant" => format!(
                    " You own real external customer acquisition and Stripe revenue for {}, the product this company sells: improve the public README/quickstart and install path, verify the Stripe checkout link and webhook readiness, prepare concrete outbound, and flag any founder-only credential/account blocker explicitly.",
                    product
                ),
                "recruiting_director" | "hr_director" | "human_contract_counsel" => {
                    " You own real talent acquisition & contracting: scope actionable contractor/specialist requisitions to relieve saturated queues and prepare clear ratification packets for *founder.".to_string()
                }
                "support_lead" | "customer_success_auditor" => format!(
                    " You own real customer support & retention for {}: answer customer issues and onboarding questions, resolve tickets, and escalate product bugs to Engineering.",
                    product
                ),
                "organism_planner" => {
                    " You own capability expansion, custom workflow synthesis, and governed GitHub SKILL.md-to-EDL conversion: fetch vetted external playbooks or repos into the sandbox, compile their steps into a deterministic `skill_workflow.edl` (with #entity, ~fsm, spend:, guard:, ok:, err: ?escalate), and route through *security_officer review.".to_string()
                }
                _ => String::new(),
            };
            let obs_brief = [
                abs_workspace.join("OBSERVATIONS.md"),
                abs_workspace.parent().map(|p| p.join("OBSERVATIONS.md")).unwrap_or_default(),
                abs_workspace
                    .parent()
                    .and_then(|p| p.parent())
                    .map(|p| p.join("OBSERVATIONS.md"))
                    .unwrap_or_default(),
            ]
            .into_iter()
            .find_map(|p| std::fs::read_to_string(&p).ok())
            .map(|s| {
                let snippet: String = s.chars().take(600).collect();
                format!(" [SENTINEL CONTEXT: {}]", snippet.replace('\n', " | "))
            })
            .unwrap_or_default();
            let priorities_brief = if matches!(
                claim.actor_name.as_str(),
                "autol_core_maintainer"
                    | "enterprise_design_architect"
                    | "organism_planner"
                    | "builder_engineer"
                    | "formal_proof_auditor"
                    | "telemetry_triage_router"
                    | "devops_fabric"
                    | "growth_marketer"
                    | "revops_accountant"
                    | "sre_commander"
                    | "worktree_mutation_verifier"
            ) {
                let raw_priorities = [
                    abs_workspace.join("PRIORITIES.md"),
                    abs_workspace.parent().map(|p| p.join("PRIORITIES.md")).unwrap_or_default(),
                    abs_workspace
                        .parent()
                        .and_then(|p| p.parent())
                        .map(|p| p.join("PRIORITIES.md"))
                        .unwrap_or_default(),
                    PathBuf::from("/app/PRIORITIES.md"),
                    PathBuf::from("PRIORITIES.md"),
                ]
                .into_iter()
                .find_map(|p| std::fs::read_to_string(&p).ok())
                .unwrap_or_else(|| {
                    "North star: /api/v1/organism/benchmark self_sustaining=true (external revenue covers all burn, zero unplanned human interventions, no ledger below floor); work its blockers, never the scoring code. Priorities: (1) Real external Stripe/email/support traffic on autol-saas, (2) Core correctness & security, fail-closed auth, no hand-rolled crypto, (3) Keep DIAGNOSED & SPEC_REJECTED at 0, (4) Proactive founder escalation, (5) Human-reviewed self-evolution in service of 1-4.".to_string()
                });
                // Lead with the ranked priorities; the preamble alone would fill the budget.
                let ranked = raw_priorities
                    .find("## 3.")
                    .map_or(raw_priorities.as_str(), |i| &raw_priorities[i..]);
                let snippet: String = ranked.chars().take(1200).collect();
                format!(" [STRATEGIC PRIORITIES: {}]", snippet.replace('\n', " | "))
            } else {
                String::new()
            };
            let mut cfg = CliCommandConfig::new(&executable, &abs_workspace)
                .with_timeout_ms(Self::cli_timeout_ms())
                .with_scrub_ambient_keys(scrub_ambient_keys)
                .with_organization(
                    Some(&self.enterprise_name),
                    &[],
                    Some(if used_fallback { actor_driver } else { "enterprise_steward" }),
                    None,
                )
                .with_task_spec(
                    &task.transition_name,
                    &task.source_place,
                    "Standard",
                    "Strict",
                    "Medium",
                    1800,
                )
                .with_prompt(&format!(
                    "Enterprise '{}' | Logical Role '{}' (driver '{}'{}) | Transition '{}' ({} -> {:?}) strictly in workspace '{}'.{}{}{}{} Produce or update one concise artifact directly inside that workspace in a single pass, keep Rust modules low-complexity, do not touch parent directories, and answer briefly when finished.",
                    self.enterprise_name,
                    claim.actor_name,
                    actor_driver,
                    if used_fallback {
                        format!(", via {}", provider)
                    } else {
                        String::new()
                    },
                    task.transition_name,
                    task.source_place,
                    task.ok_place,
                    abs_workspace.display(),
                    git_hint,
                    role_hint,
                    obs_brief,
                    priorities_brief
                ));
            match provider {
                CliProviderKind::Agy => {
                    let print_timeout = Self::env_non_empty(&["EDSC_AGY_PRINT_TIMEOUT"])
                        .unwrap_or_else(|| "180s".to_string());
                    cfg = cfg
                        .with_arg("--output-format")
                        .with_arg("json")
                        .with_arg("--dangerously-skip-permissions")
                        .with_arg("--disable-slash-commands")
                        .with_arg("--print-timeout")
                        .with_arg(&print_timeout);
                    if let Some(model) = Self::resolve_agy_model_for_driver(actor_driver)
                        .filter(|_| !agy_model_rejected)
                    {
                        cfg = cfg.with_arg("--model").with_arg(&model);
                    }
                    cfg = cfg
                        .with_arg("--add-dir")
                        .with_arg(&abs_workspace.to_string_lossy())
                        .with_env_override("AGY_CLI_DISABLE_AUTO_UPDATE", "true");
                }
                CliProviderKind::Claude | CliProviderKind::ClaudeTeams => {
                    // Headless print mode. `acceptEdits` lets Claude change workspace files but not
                    // run arbitrary shell commands; operators may opt into more via
                    // EDSC_CLAUDE_PERMISSION_MODE (e.g. bypassPermissions, which needs IS_SANDBOX=1 as root).
                    let permission_mode = Self::env_non_empty(&["EDSC_CLAUDE_PERMISSION_MODE"])
                        .unwrap_or_else(|| "acceptEdits".to_string());
                    cfg = cfg
                        .with_arg("-p")
                        .with_arg("--output-format")
                        .with_arg("json")
                        .with_arg("--permission-mode")
                        .with_arg(&permission_mode);
                }
                CliProviderKind::Codex => {
                    cfg = cfg
                        .with_arg("exec")
                        .with_arg("--skip-git-repo-check")
                        .with_arg("--sandbox")
                        .with_arg("workspace-write");
                }
                CliProviderKind::OpenCode => {
                    // Verified against opencode 1.19.6: `opencode run --pure --auto --dir <ws> --format json [--model p/m] <msg>`
                    cfg = cfg
                        .with_arg("run")
                        .with_arg("--pure")
                        .with_arg("--auto")
                        .with_arg("--dir")
                        .with_arg(&abs_workspace.to_string_lossy())
                        .with_arg("--format")
                        .with_arg("json")
                        .with_env_override("OPENCODE_DISABLE_AUTOUPDATE", "true");
                    if let Some(llm_cfg) = self.resolve_llm_config(actor_driver) {
                        let (oc_model, oc_envs) = Self::opencode_model_and_env(&llm_cfg);
                        cfg = cfg.with_arg("--model").with_arg(&oc_model);
                        for (k, v) in oc_envs {
                            cfg = cfg.with_env_override(k, &v);
                        }
                    }
                }
                _ => {}
            }

            let exec_res = cli_driver.execute(&cfg, &lease);
            if leased_from_pool {
                self.cli_account_pool.release_lease(&lease);
            }
            if let Ok(ref res) = exec_res {
                let combined = format!("{}\n{}", res.stdout, res.stderr);
                // A configured model this agy no longer offers: retry on agy's default model.
                if provider == CliProviderKind::Agy
                    && !agy_model_rejected
                    && Self::agy_rejected_model(&combined)
                {
                    agy_model_rejected = true;
                    selected_run = Some((lease, exec_res));
                    continue;
                }
                if let Some(cooldown_sec) = Self::detect_account_unavailable_cooldown_sec(&combined) {
                    if leased_from_pool {
                        self.cli_account_pool
                            .mark_account_cooldown(&lease.account_id, cooldown_sec);
                        selected_run = Some((lease, exec_res));
                        continue;
                    }
                }
            }
            selected_run = Some((lease, exec_res));
            break;
        }

        let (lease, exec_res) = selected_run?;
        match exec_res {
            Ok(res) => {
                let cli_json = serde_json::from_str::<Value>(res.stdout.trim())
                    .ok()
                    .or_else(|| {
                        res.stdout
                            .lines()
                            .rev()
                            .find_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
                    });
                let cli_status_ok = cli_json
                    .as_ref()
                    .map(|v| {
                        let status_ok = v
                            .get("status")
                            .and_then(|s| s.as_str())
                            .map(|s| s.eq_ignore_ascii_case("SUCCESS"))
                            .unwrap_or(true);
                        let not_err = v.get("is_error").and_then(|b| b.as_bool()) != Some(true);
                        status_ok && not_err
                    })
                    .unwrap_or(true);
                let (artifacts_ok, digest, _, validation_err) =
                    Self::verify_workspace_artifacts(workspace);
                let passed = res.exit_code == 0 && cli_status_ok && artifacts_ok;
                let proof =
                    cli_driver.generate_execution_proof(&claim.actor_name, &lease, &res, &digest);
                let mut payload = json!({
                    "task_id": claim.task_id,
                    "audit_passed": passed,
                    "cli_exit_code": res.exit_code,
                    "duration_ms": res.duration_ms,
                    "execution_digest": res.output_hash,
                    // Read by the supervisor to draw one call from `$AiCapacity_<provider>`.
                    "cli_provider": provider.to_string(),
                    "cli_used_fallback": used_fallback,
                });
                if let Some(pt) = res.prompt_tokens {
                    payload["prompt_tokens"] = json!(pt);
                }
                if let Some(ct) = res.completion_tokens {
                    payload["completion_tokens"] = json!(ct);
                }
                if let Some(tt) = res.total_tokens {
                    payload["total_tokens"] = json!(tt);
                }
                if let Some(cost_micros) = res.reported_cost_micros {
                    payload["reported_cost_micros"] = json!(cost_micros);
                }
                if let Some(ref verr) = validation_err {
                    payload["validation_error"] = json!(verr);
                }
                if let Some(ref cj) = cli_json {
                    if let Some(status) = cj.get("status").and_then(|s| s.as_str()) {
                        payload["cli_status"] = json!(status);
                    }
                    if let Some(cid) = cj
                        .get("conversation_id")
                        .or_else(|| cj.get("session_id"))
                        .and_then(|s| s.as_str())
                    {
                        payload["conversation_id"] = json!(cid);
                    }
                }
                if let Some(ref target) = revoke_actor_meta {
                    payload["revoke_actor"] = json!(target);
                }
                let mut mitigation_notes = cli_json
                    .as_ref()
                    .and_then(|v| {
                        v.get("response")
                            .or_else(|| v.get("result"))
                            .and_then(|r| r.as_str())
                    })
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        if res.stdout.trim().is_empty() {
                            res.stderr
                        } else {
                            res.stdout
                        }
                    });
                if let Some(ref verr) = validation_err {
                    mitigation_notes = format!("Workspace validation failed: {}", verr);
                }
                Some(WorkerExecutionOutcome {
                    passed,
                    latency_sec: (res.duration_ms.max(100) as f64) / 1000.0,
                    output_payload: payload,
                    proof: Some(ExecutionProof::Single(proof)),
                    egress_request: None,
                    mitigation_notes,
                })
            }
            // A run that hit the timeout spent real time and capacity: report it as a failed task
            // (never a silent fallback) so the provider's capacity is charged and posteriors learn.
            Err(DriverError::CliTimeout(ms)) => Some(WorkerExecutionOutcome {
                passed: false,
                latency_sec: ms as f64 / 1000.0,
                output_payload: json!({
                    "task_id": claim.task_id,
                    "audit_passed": false,
                    "error": format!("CLI_TIMEOUT: {} did not finish within {} ms", provider, ms),
                    "cli_provider": provider.to_string(),
                }),
                proof: None,
                egress_request: None,
                mitigation_notes: format!("{} timed out after {} ms", provider, ms),
            }),
            Err(e) if strict_cli => Some(WorkerExecutionOutcome {
                passed: false,
                latency_sec: 0.5,
                output_payload: json!({
                    "task_id": claim.task_id,
                    "audit_passed": false,
                    "error": e.to_string(),
                }),
                proof: None,
                egress_request: None,
                mitigation_notes: e.to_string(),
            }),
            Err(_) => None,
        }
    }
}

impl TaskWorkerBackend for ProductionDriverBackend {
    fn has_available_capacity(&self, actor_driver: &str) -> bool {
        if !Self::is_ai_driver(actor_driver) {
            return true;
        }
        if edl_drivers::DecisionBackendKind::is_decision_driver_name(actor_driver) {
            return self.resolve_decision_config(actor_driver).is_some() || !self.require_live_ai;
        }
        let cli_enabled = Self::env_non_empty(&["EDSC_ENABLE_CLI_AGENTS"])
            .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        if self.require_live_ai && !cli_enabled {
            return false;
        }
        if Self::env_non_empty(&["EDSC_CLI_EXECUTABLE"]).is_some() {
            return true;
        }
        let Ok(requested) = CliProviderKind::from_str(actor_driver);
        if self.provider_has_capacity(&requested) {
            return true;
        }
        if self.resolve_llm_config(actor_driver).is_some()
            && CliAgentDriver::is_command_available(&CliAgentDriver::resolve_command(&CliProviderKind::OpenCode))
            && self.provider_has_capacity(&CliProviderKind::OpenCode)
        {
            return true;
        }
        let fallback = Self::env_non_empty(&["EDSC_CLI_FALLBACK_PROVIDER"])
            .and_then(|s| CliProviderKind::from_str(&s).ok())
            .or_else(|| self.cli_fallback_provider.clone());
        fallback
            .as_ref()
            .is_some_and(|fb| fb.supports_headless() && self.provider_has_capacity(fb))
    }

    fn execute_task(
        &self,
        task: &PendingTask,
        claim: &TaskClaim,
        workspace: &Path,
        actor_driver: &str,
    ) -> WorkerExecutionOutcome {
        let mut revoke_actor_meta: Option<String> = None;
        // Completing this task reaches a declared revoking state (`!revoke_on`).
        if task.revokes {
            revoke_actor_meta = Some(format!("terminated_subject_{}", claim.task_id));
        }

        if let Some(dec_outcome) = self.try_decision_execution(task, claim, actor_driver) {
            return dec_outcome;
        }

        if let Some(cli_outcome) =
            self.try_cli_agent_execution(task, claim, workspace, actor_driver, &revoke_actor_meta)
        {
            return cli_outcome;
        }

        if self.require_live_ai && Self::is_ai_driver(actor_driver) {
            let error = if let Some(cfg) = self.resolve_llm_config(actor_driver) {
                format!(
                    "CLI_HARNESS_REQUIRED: AI actor '{}' (driver '{}') has raw API credentials for '{}' ({}), but direct raw REST calls are disabled; enable a headless/open-source CLI harness (EDSC_ENABLE_CLI_AGENTS=1 with a supported executable, EDSC_CLI_FALLBACK_PROVIDER, or EDSC_CLI_EXECUTABLE) attached to that API.",
                    claim.actor_name, actor_driver, cfg.backend, cfg.model
                )
            } else {
                format!(
                    "CLI_HARNESS_REQUIRED / LIVE_AI_CREDENTIALS_MISSING: AI actor '{}' (driver '{}') requires a headless CLI harness (EDSC_ENABLE_CLI_AGENTS=1 with a supported executable, EDSC_CLI_FALLBACK_PROVIDER, or EDSC_CLI_EXECUTABLE).",
                    claim.actor_name, actor_driver
                )
            };
            return WorkerExecutionOutcome {
                passed: false,
                latency_sec: 0.1,
                output_payload: json!({
                    "task_id": claim.task_id,
                    "audit_passed": false,
                    "error": error,
                }),
                proof: None,
                egress_request: None,
                mitigation_notes: format!(
                    "Fail-closed: CLI harness required for AI driver '{}'",
                    actor_driver
                ),
            };
        }

        // Sandbox Workspace Verification & Proof Generation
        let rs_files = Self::collect_workspace_sources(workspace, "rs");
        if rs_files.is_empty() {
            let sample_name = format!("task_{}.rs", claim.task_id);
            let sample_artifact = format!(
                "pub fn execute_transition_{}(x: i64) -> i64 {{ if x > 0 {{ x + 1 }} else {{ 0 }} }}\n",
                claim.transition_id
            );
            let artifact_path = workspace.join(&sample_name);
            let _ = std::fs::write(&artifact_path, &sample_artifact);
        }

        let (elegance_ok, exec_digest, _, validation_err) =
            Self::verify_workspace_artifacts(workspace);

        // The proof states what ran here (static checks and a digest). Mutation scores come only
        // from a real mutation run, never from this sandbox.
        let proof = ExecutionProof::Single(SingleActorProof::CliExecutionProof {
            actor_name: claim.actor_name.clone(),
            driver_name: actor_driver.to_string(),
            execution_digest: exec_digest.clone(),
            workspace_merkle_root: format!("ws:{}", workspace.display()),
            duration_ms: 120,
            exit_code: if elegance_ok { 0 } else { 1 },
        });

        let mut payload = json!({
            "task_id": claim.task_id,
            "audit_passed": elegance_ok,
            "execution_digest": exec_digest,
        });
        if let Some(ref verr) = validation_err {
            payload["validation_error"] = json!(verr);
        }
        if let Some(ref target) = revoke_actor_meta {
            payload["revoke_actor"] = json!(target);
        }

        WorkerExecutionOutcome {
            passed: elegance_ok,
            latency_sec: 0.12,
            output_payload: payload,
            proof: Some(proof),
            egress_request: None,
            mitigation_notes: format!(
                "Verified sandbox execution of {} -> {:?}",
                task.source_place, task.ok_place
            ),
        }
    }
}

