use crate::error::DriverError;
use edl_assurance::proof::SingleActorProof;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::Instant;

/// Supported raw LLM REST API backends
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LlmBackendKind {
    OpenAi,
    DeepSeek,
    Anthropic,
    Gemini,
    Groq,
    Ollama,
    Mistral,
    Custom(String),
}

impl fmt::Display for LlmBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LlmBackendKind::OpenAi => write!(f, "openai"),
            LlmBackendKind::DeepSeek => write!(f, "deepseek"),
            LlmBackendKind::Anthropic => write!(f, "anthropic"),
            LlmBackendKind::Gemini => write!(f, "gemini"),
            LlmBackendKind::Groq => write!(f, "groq"),
            LlmBackendKind::Ollama => write!(f, "ollama"),
            LlmBackendKind::Mistral => write!(f, "mistral"),
            LlmBackendKind::Custom(s) => write!(f, "{}", s),
        }
    }
}

impl FromStr for LlmBackendKind {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.to_lowercase();
        Ok(match lower.as_str() {
            "openai" | "chatgpt" => LlmBackendKind::OpenAi,
            "deepseek" | "deepseek-ai" => LlmBackendKind::DeepSeek,
            "anthropic" | "claude" => LlmBackendKind::Anthropic,
            "gemini" | "google" => LlmBackendKind::Gemini,
            "groq" => LlmBackendKind::Groq,
            "ollama" => LlmBackendKind::Ollama,
            "mistral" => LlmBackendKind::Mistral,
            _ => LlmBackendKind::Custom(s.to_string()),
        })
    }
}

/// A single chat message in a conversation request
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn new(role: &str, content: &str) -> Self {
        Self {
            role: role.to_string(),
            content: content.to_string(),
        }
    }

    pub fn user(content: &str) -> Self {
        Self::new("user", content)
    }

    pub fn system(content: &str) -> Self {
        Self::new("system", content)
    }

    pub fn assistant(content: &str) -> Self {
        Self::new("assistant", content)
    }
}

/// Request payload for LLM inference
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RawLlmRequest {
    pub messages: Vec<ChatMessage>,
    pub system_prompt: Option<String>,
}

impl RawLlmRequest {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn user(content: &str) -> Self {
        Self {
            messages: vec![ChatMessage::user(content)],
            system_prompt: None,
        }
    }

    pub fn with_system(mut self, system_prompt: &str) -> Self {
        self.system_prompt = Some(system_prompt.to_string());
        self
    }

    pub fn add_message(mut self, role: &str, content: &str) -> Self {
        self.messages.push(ChatMessage::new(role, content));
        self
    }

    pub fn digest(&self) -> String {
        let serialized = serde_json::to_vec(self).unwrap_or_default();
        let hash = Sha256::digest(&serialized);
        format!("{:x}", hash)
    }
}

/// Target configuration for a Raw LLM inference endpoint
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RawLlmConfig {
    pub backend: LlmBackendKind,
    pub api_key: Option<String>,
    pub base_url: String,
    pub model: String,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    pub timeout_ms: u64,
}

impl RawLlmConfig {
    pub fn openai(model: &str, api_key: &str) -> Self {
        Self {
            backend: LlmBackendKind::OpenAi,
            api_key: Some(api_key.to_string()),
            base_url: "https://api.openai.com/v1/chat/completions".to_string(),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            timeout_ms: 60_000,
        }
    }

    pub fn deepseek(model: &str, api_key: &str) -> Self {
        Self {
            backend: LlmBackendKind::DeepSeek,
            api_key: Some(api_key.to_string()),
            base_url: "https://api.deepseek.com/chat/completions".to_string(),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            timeout_ms: 60_000,
        }
    }

    pub fn anthropic(model: &str, api_key: &str) -> Self {
        Self {
            backend: LlmBackendKind::Anthropic,
            api_key: Some(api_key.to_string()),
            base_url: "https://api.anthropic.com/v1/messages".to_string(),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            timeout_ms: 60_000,
        }
    }

    pub fn gemini(model: &str, api_key: &str) -> Self {
        Self {
            backend: LlmBackendKind::Gemini,
            api_key: Some(api_key.to_string()),
            base_url: format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                model
            ),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            timeout_ms: 60_000,
        }
    }

    pub fn groq(model: &str, api_key: &str) -> Self {
        Self {
            backend: LlmBackendKind::Groq,
            api_key: Some(api_key.to_string()),
            base_url: "https://api.groq.com/openai/v1/chat/completions".to_string(),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            timeout_ms: 60_000,
        }
    }

    pub fn ollama(model: &str, host: Option<&str>) -> Self {
        let base_host = host.unwrap_or("http://127.0.0.1:11434");
        Self {
            backend: LlmBackendKind::Ollama,
            api_key: None,
            base_url: format!("{}/api/chat", base_host.trim_end_matches('/')),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: None,
            timeout_ms: 120_000,
        }
    }

    pub fn mistral(model: &str, api_key: &str) -> Self {
        Self {
            backend: LlmBackendKind::Mistral,
            api_key: Some(api_key.to_string()),
            base_url: "https://api.mistral.ai/v1/chat/completions".to_string(),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            timeout_ms: 60_000,
        }
    }

    pub fn custom(backend_name: &str, base_url: &str, model: &str, api_key: Option<&str>) -> Self {
        Self {
            backend: LlmBackendKind::Custom(backend_name.to_string()),
            api_key: api_key.map(|k| k.to_string()),
            base_url: base_url.to_string(),
            model: model.to_string(),
            temperature: Some(0.0),
            max_tokens: Some(4096),
            timeout_ms: 60_000,
        }
    }
}

/// Parsed response from an LLM inference call
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RawLlmResponse {
    pub content: String,
    pub role: String,
    pub model: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub duration_ms: u64,
    pub output_hash: String,
}

/// Direct Raw LLM REST API client driver
#[derive(Debug, Clone, Default)]
pub struct RawLlmDriver;

impl RawLlmDriver {
    pub fn new() -> Self {
        Self
    }

    /// Serializes standard JSON payload per vendor specification
    pub fn format_request_payload(
        &self,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
    ) -> Result<String, DriverError> {
        match &config.backend {
            LlmBackendKind::OpenAi
            | LlmBackendKind::DeepSeek
            | LlmBackendKind::Groq
            | LlmBackendKind::Mistral
            | LlmBackendKind::Custom(_) => {
                let mut messages = Vec::new();
                if let Some(sys) = &req.system_prompt {
                    messages.push(json!({
                        "role": "system",
                        "content": sys
                    }));
                }
                for msg in &req.messages {
                    messages.push(json!({
                        "role": &msg.role,
                        "content": &msg.content
                    }));
                }

                let mut body = json!({
                    "model": &config.model,
                    "messages": messages,
                });

                if let Some(temp) = config.temperature {
                    body["temperature"] = json!(temp);
                }
                if let Some(max_t) = config.max_tokens {
                    body["max_tokens"] = json!(max_t);
                }

                serde_json::to_string(&body)
                    .map_err(|e| DriverError::RawLlmError(format!("Failed to format JSON: {}", e)))
            }
            LlmBackendKind::Anthropic => {
                let mut messages = Vec::new();
                for msg in &req.messages {
                    messages.push(json!({
                        "role": &msg.role,
                        "content": &msg.content
                    }));
                }

                let mut body = json!({
                    "model": &config.model,
                    "messages": messages,
                    "max_tokens": config.max_tokens.unwrap_or(4096),
                });

                if let Some(sys) = &req.system_prompt {
                    body["system"] = json!(sys);
                }
                if let Some(temp) = config.temperature {
                    body["temperature"] = json!(temp);
                }

                serde_json::to_string(&body)
                    .map_err(|e| DriverError::RawLlmError(format!("Failed to format JSON: {}", e)))
            }
            LlmBackendKind::Gemini => {
                let mut contents = Vec::new();
                for msg in &req.messages {
                    let role = if msg.role == "assistant" {
                        "model"
                    } else {
                        "user"
                    };
                    contents.push(json!({
                        "role": role,
                        "parts": [{ "text": &msg.content }]
                    }));
                }

                let mut body = json!({
                    "contents": contents,
                });

                if let Some(sys) = &req.system_prompt {
                    body["systemInstruction"] = json!({
                        "parts": [{ "text": sys }]
                    });
                }

                if config.temperature.is_some() || config.max_tokens.is_some() {
                    let mut gen_cfg = json!({});
                    if let Some(temp) = config.temperature {
                        gen_cfg["temperature"] = json!(temp);
                    }
                    if let Some(max_t) = config.max_tokens {
                        gen_cfg["maxOutputTokens"] = json!(max_t);
                    }
                    body["generationConfig"] = gen_cfg;
                }

                serde_json::to_string(&body)
                    .map_err(|e| DriverError::RawLlmError(format!("Failed to format JSON: {}", e)))
            }
            LlmBackendKind::Ollama => {
                let mut messages = Vec::new();
                if let Some(sys) = &req.system_prompt {
                    messages.push(json!({
                        "role": "system",
                        "content": sys
                    }));
                }
                for msg in &req.messages {
                    messages.push(json!({
                        "role": &msg.role,
                        "content": &msg.content
                    }));
                }

                let body = json!({
                    "model": &config.model,
                    "messages": messages,
                    "stream": false
                });

                serde_json::to_string(&body)
                    .map_err(|e| DriverError::RawLlmError(format!("Failed to format JSON: {}", e)))
            }
        }
    }

    /// Deserializes standard JSON response per vendor specification
    pub fn parse_response_payload(
        &self,
        config: &RawLlmConfig,
        body: &str,
        duration_ms: u64,
    ) -> Result<RawLlmResponse, DriverError> {
        let val: Value = serde_json::from_str(body).map_err(|e| {
            DriverError::RawLlmError(format!("Failed to parse response JSON: {}. Body: {}", e, body))
        })?;

        // Check for common error envelopes
        if let Some(err) = val.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("Unknown upstream API error");
            return Err(DriverError::RawLlmError(format!("API returned error: {}", msg)));
        }

        let (content, role, p_tok, c_tok, t_tok) = match &config.backend {
            LlmBackendKind::OpenAi
            | LlmBackendKind::DeepSeek
            | LlmBackendKind::Groq
            | LlmBackendKind::Mistral
            | LlmBackendKind::Custom(_) => {
                let choice = val
                    .get("choices")
                    .and_then(|c| c.as_array())
                    .and_then(|a| a.first())
                    .ok_or_else(|| {
                        DriverError::RawLlmError("No choice found in OpenAI response".to_string())
                    })?;

                let message = choice.get("message").ok_or_else(|| {
                    DriverError::RawLlmError("No message object in choice".to_string())
                })?;

                let content = message
                    .get("content")
                    .and_then(|c| c.as_str())
                    .unwrap_or_default()
                    .to_string();

                let role = message
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("assistant")
                    .to_string();

                let p_tok = val["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
                let c_tok = val["usage"]["completion_tokens"].as_u64().unwrap_or(0);
                let t_tok = val["usage"]["total_tokens"].as_u64().unwrap_or(p_tok + c_tok);

                (content, role, p_tok, c_tok, t_tok)
            }
            LlmBackendKind::Anthropic => {
                let content_arr = val
                    .get("content")
                    .and_then(|c| c.as_array())
                    .ok_or_else(|| {
                        DriverError::RawLlmError("No content array in Anthropic response".to_string())
                    })?;

                let mut full_text = String::new();
                for item in content_arr {
                    if let Some(text) = item.get("text").and_then(|t| t.as_str()) {
                        full_text.push_str(text);
                    }
                }

                let role = val
                    .get("role")
                    .and_then(|r| r.as_str())
                    .unwrap_or("assistant")
                    .to_string();

                let p_tok = val["usage"]["input_tokens"].as_u64().unwrap_or(0);
                let c_tok = val["usage"]["output_tokens"].as_u64().unwrap_or(0);
                let t_tok = p_tok + c_tok;

                (full_text, role, p_tok, c_tok, t_tok)
            }
            LlmBackendKind::Gemini => {
                let candidate = val
                    .get("candidates")
                    .and_then(|c| c.as_array())
                    .and_then(|a| a.first())
                    .ok_or_else(|| {
                        DriverError::RawLlmError("No candidate in Gemini response".to_string())
                    })?;

                let parts = candidate["content"]["parts"]
                    .as_array()
                    .ok_or_else(|| DriverError::RawLlmError("No parts in candidate".to_string()))?;

                let mut full_text = String::new();
                for part in parts {
                    if let Some(text) = part.get("text").and_then(|t| t.as_str()) {
                        full_text.push_str(text);
                    }
                }

                let p_tok = val["usageMetadata"]["promptTokenCount"]
                    .as_u64()
                    .unwrap_or(0);
                let c_tok = val["usageMetadata"]["candidatesTokenCount"]
                    .as_u64()
                    .unwrap_or(0);
                let t_tok = val["usageMetadata"]["totalTokenCount"]
                    .as_u64()
                    .unwrap_or(p_tok + c_tok);

                (full_text, "model".to_string(), p_tok, c_tok, t_tok)
            }
            LlmBackendKind::Ollama => {
                let content = val["message"]["content"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let role = val["message"]["role"]
                    .as_str()
                    .unwrap_or("assistant")
                    .to_string();
                let p_tok = val["prompt_eval_count"].as_u64().unwrap_or(0);
                let c_tok = val["eval_count"].as_u64().unwrap_or(0);
                let t_tok = p_tok + c_tok;

                (content, role, p_tok, c_tok, t_tok)
            }
        };

        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let output_hash = format!("{:x}", hasher.finalize());

        Ok(RawLlmResponse {
            content,
            role,
            model: config.model.clone(),
            prompt_tokens: p_tok,
            completion_tokens: c_tok,
            total_tokens: t_tok,
            duration_ms,
            output_hash,
        })
    }

    /// Resolves the target URL (including Gemini API query parameter) and vendor auth headers.
    pub fn build_target_and_headers(&self, config: &RawLlmConfig) -> (String, Vec<(String, String)>) {
        let mut target_url = config.base_url.clone();
        let mut headers = Vec::new();
        match &config.backend {
            LlmBackendKind::Anthropic => {
                if let Some(key) = &config.api_key {
                    headers.push(("x-api-key".to_string(), key.clone()));
                }
                headers.push(("anthropic-version".to_string(), "2023-06-01".to_string()));
            }
            LlmBackendKind::Gemini => {
                if let Some(key) = &config.api_key {
                    if target_url.contains('?') {
                        target_url.push_str(&format!("&key={}", key));
                    } else {
                        target_url.push_str(&format!("?key={}", key));
                    }
                }
            }
            LlmBackendKind::Ollama => {}
            _ => {
                if let Some(key) = &config.api_key {
                    headers.push(("Authorization".to_string(), format!("Bearer {}", key)));
                }
            }
        }
        (target_url, headers)
    }

    /// Maximum accepted LLM HTTP response body size in bytes (16 MiB).
    pub const MAX_LLM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

    /// Resolves and validates the target URL and vendor auth headers against header/control injection
    /// and disallowed URI schemes.
    pub fn validate_target_and_headers(
        &self,
        config: &RawLlmConfig,
    ) -> Result<(String, Vec<(String, String)>), DriverError> {
        let (target_url, headers) = self.build_target_and_headers(config);
        let lower_url = target_url.to_ascii_lowercase();
        if !lower_url.starts_with("https://") && !lower_url.starts_with("http://") {
            return Err(DriverError::HttpExecutionFailed(
                "Disallowed LLM URL scheme (only http:// and https:// are permitted)".to_string(),
            ));
        }
        if target_url.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(DriverError::HttpExecutionFailed(
                "LLM target URL contains invalid control characters".to_string(),
            ));
        }
        for (name, val) in &headers {
            if name.is_empty()
                || name.bytes().any(|b| b <= 0x20 || b == b':' || b == 0x7f)
                || val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err(DriverError::HttpExecutionFailed(format!(
                    "LLM header '{}' contains invalid control or separator characters",
                    name
                )));
            }
        }
        Ok((target_url, headers))
    }

    /// Formats a `curl --config` file body so secrets never appear in process argv (`/proc/<pid>/cmdline`).
    pub fn format_curl_config(target_url: &str, headers: &[(String, String)]) -> String {
        fn esc(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    _ => out.push(ch),
                }
            }
            out
        }
        let mut cfg = String::new();
        cfg.push_str(&format!("url = \"{}\"\n", esc(target_url)));
        for (name, val) in headers {
            cfg.push_str(&format!("header = \"{}: {}\"\n", esc(name), esc(val)));
        }
        cfg
    }

    /// Executes direct HTTP request via curl with a transient `0600` config file so API keys
    /// never leak in process argv, `--max-redirs 0`, concurrent pipe draining, and bounded output.
    pub fn execute(
        &self,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
    ) -> Result<RawLlmResponse, DriverError> {
        let payload = self.format_request_payload(config, req)?;
        let (target_url, headers) = self.validate_target_and_headers(config)?;
        let start = Instant::now();
        let timeout_secs = (config.timeout_ms.max(1000) as f64 / 1000.0).ceil() as u64;

        struct TempConfigGuard(std::path::PathBuf);
        impl Drop for TempConfigGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        static CFG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = CFG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cfg_path = std::env::temp_dir().join(format!(
            "autol_llm_curl_{}_{}.cfg",
            std::process::id(),
            seq
        ));
        let cfg_body = Self::format_curl_config(&target_url, &headers);
        {
            use std::fs::OpenOptions;
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&cfg_path).map_err(|e| {
                DriverError::HttpExecutionFailed(format!(
                    "Failed to create curl config file: {}",
                    e
                ))
            })?;
            f.write_all(cfg_body.as_bytes()).map_err(|e| {
                let _ = std::fs::remove_file(&cfg_path);
                DriverError::HttpExecutionFailed(format!(
                    "Failed to write curl config file: {}",
                    e
                ))
            })?;
        }
        let _cfg_guard = TempConfigGuard(cfg_path.clone());

        let mut cmd = Command::new("curl");
        cmd.arg("-s")
            .arg("-S")
            .arg("--max-redirs")
            .arg("0")
            .arg("--proto")
            .arg("=http,https")
            .arg("--connect-timeout")
            .arg(timeout_secs.min(10).to_string())
            .arg("--max-time")
            .arg(timeout_secs.to_string())
            .arg("-X")
            .arg("POST")
            .arg("-H")
            .arg("Content-Type: application/json")
            .arg("-H")
            .arg("Expect:")
            .arg("--config")
            .arg(&cfg_path)
            .arg("--data-binary")
            .arg("@-");
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            DriverError::HttpExecutionFailed(format!("Failed to spawn curl command: {}", e))
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            std::thread::spawn(move || {
                let _ = stdin.write_all(payload.as_bytes());
            });
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_reader = std::thread::spawn(move || {
            stdout_pipe
                .map(|r| crate::cli::drain_capped(r, Self::MAX_LLM_RESPONSE_BYTES))
                .unwrap_or_default()
        });
        let stderr_reader = std::thread::spawn(move || {
            stderr_pipe
                .map(|r| crate::cli::drain_capped(r, 64 * 1024))
                .unwrap_or_default()
        });

        let status = child.wait().map_err(|e| {
            DriverError::HttpExecutionFailed(format!("Failed to wait on curl process: {}", e))
        })?;

        let duration_ms = start.elapsed().as_millis() as u64;
        let stdout_bytes = stdout_reader.join().unwrap_or_default();
        let stderr_bytes = stderr_reader.join().unwrap_or_default();

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            return Err(DriverError::HttpExecutionFailed(format!(
                "Curl exited with code {:?}: {}",
                status.code(),
                stderr
            )));
        }

        let stdout = String::from_utf8_lossy(&stdout_bytes);
        self.parse_response_payload(config, &stdout, duration_ms)
    }

    /// Deterministic execution for tests, simulations, and formal proofs without network calls
    pub fn execute_mock(
        &self,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
        mock_content: &str,
    ) -> Result<RawLlmResponse, DriverError> {
        let mut hasher = Sha256::new();
        hasher.update(req.digest().as_bytes());
        hasher.update(mock_content.as_bytes());
        let output_hash = format!("{:x}", hasher.finalize());

        Ok(RawLlmResponse {
            content: mock_content.to_string(),
            role: "assistant".to_string(),
            model: config.model.clone(),
            prompt_tokens: 120,
            completion_tokens: 45,
            total_tokens: 165,
            duration_ms: 18,
            output_hash,
        })
    }

    /// Generates formal SingleActorProof verifying the raw LLM execution
    pub fn generate_execution_proof(
        &self,
        actor: &str,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
        res: &RawLlmResponse,
    ) -> SingleActorProof {
        SingleActorProof::RawLlmExecutionProof {
            actor_name: actor.to_string(),
            backend_name: config.backend.to_string(),
            model_name: res.model.clone(),
            prompt_digest: req.digest(),
            response_digest: res.output_hash.clone(),
            token_usage: res.total_tokens,
            duration_ms: res.duration_ms,
        }
    }
}
