#![forbid(unsafe_code)]

use edl_drivers::{DriverError, RawLlmConfig, RawLlmDriver, RawLlmRequest, RawLlmResponse};
use edl_gateway::{DnsPinnedCurlTransport, EgressHttpTransport, OutboxHttpResponse};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Client, Method};
use std::future::Future;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::supervisor::LlmCompletionTransport;

static SHARED_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static POOLED_HTTP_CLIENT: OnceLock<Client> = OnceLock::new();

/// Returns the process-wide multi-thread Tokio runtime shared across HTTP,
/// gateway, telemetry, and non-blocking supervisor agent tasks.
pub fn shared_runtime() -> &'static tokio::runtime::Runtime {
    SHARED_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .thread_name("autol-async")
            .enable_all()
            .build()
            .expect("failed to build shared Tokio runtime")
    })
}

/// Executes an async future from either synchronous code or inside a multi-thread
/// Tokio worker thread without spawning ad-hoc runtimes.
pub fn block_on<F>(fut: F) -> F::Output
where
    F: Future + Send,
    F::Output: Send,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(fut))
            }
            _ => std::thread::scope(|s| s.spawn(|| shared_runtime().block_on(fut)).join())
                .expect("async helper thread panicked"),
        },
        Err(_) => shared_runtime().block_on(fut),
    }
}

/// Shared connection-pooled `reqwest` client with rustls TLS and bounded timeouts.
pub fn pooled_client() -> &'static Client {
    POOLED_HTTP_CLIENT.get_or_init(|| {
        Client::builder()
            .pool_max_idle_per_host(16)
            .tcp_keepalive(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(15))
            .redirect(Policy::limited(5))
            .build()
            .expect("failed to construct pooled reqwest Client")
    })
}

/// Performs a non-blocking HTTP GET using the shared connection-pooled client.
pub async fn get_text_async(
    url: &str,
    auth_header: Option<&str>,
    timeout: Duration,
) -> Option<String> {
    let mut req = pooled_client().get(url).timeout(timeout);
    if let Some(auth) = auth_header {
        if let Some((name, val)) = auth.split_once(':') {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.trim().as_bytes()),
                HeaderValue::from_str(val.trim()),
            ) {
                req = req.header(hn, hv);
            }
        } else if let Ok(hv) = HeaderValue::from_str(auth.trim()) {
            req = req.header(reqwest::header::AUTHORIZATION, hv);
        }
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.text().await.ok()
}

/// Synchronous wrapper over [`get_text_async`] backed by the shared Tokio pool.
pub fn get_text(url: &str, auth_header: Option<&str>) -> Option<String> {
    block_on(get_text_async(url, auth_header, Duration::from_secs(5)))
}

/// Performs an async HTTP request returning `(status_code, body_text)`.
pub async fn request_text_async(
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(u16, String), crate::CliError> {
    request_text_async_inner(method, url, headers, body, timeout)
        .await
        .map_err(crate::CliError::Http)
}

async fn request_text_async_inner(
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let mut header_map = HeaderMap::new();
    for (k, v) in headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            return Err("HEADER_INJECTION_BLOCKED: header contains newline".to_string());
        }
        let hn = HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|e| format!("INVALID_HEADER_NAME '{}': {}", k, e))?;
        let hv = HeaderValue::from_str(v.trim())
            .map_err(|e| format!("INVALID_HEADER_VALUE '{}': {}", k, e))?;
        header_map.append(hn, hv);
    }

    let no_redirect_client = || {
        static LLM_CLIENT: OnceLock<Client> = OnceLock::new();
        LLM_CLIENT.get_or_init(|| {
            Client::builder()
                .pool_max_idle_per_host(16)
                .tcp_keepalive(Duration::from_secs(60))
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(120))
                .redirect(Policy::none())
                .build()
                .expect("failed to construct no-redirect reqwest Client")
        })
    };
    let mut builder = no_redirect_client()
        .request(method, url)
        .timeout(timeout)
        .headers(header_map);
    if let Some(bytes) = body {
        builder = builder.body(bytes);
    }
    let mut resp = builder
        .send()
        .await
        .map_err(|e| format!("HTTP_REQUEST_FAILED: {}", e))?;
    let status = resp.status().as_u16();
    let mut buf = Vec::new();
    const MAX_RESP_BYTES: usize = 16 * 1024 * 1024;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("HTTP_READ_FAILED: {}", e))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_RESP_BYTES {
            return Err(format!(
                "HTTP_RESPONSE_TOO_LARGE: exceeded {} bytes",
                MAX_RESP_BYTES
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    Ok((status, text))
}

/// Synchronous wrapper over [`request_text_async`] backed by the shared Tokio pool.
pub fn request_text(
    method: Method,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(u16, String), crate::CliError> {
    block_on(request_text_async(method, url, headers, body, timeout))
}

/// Async connection-pooled LLM completion transport replacing per-call `curl` spawns.
#[derive(Debug, Clone, Default)]
pub struct PooledLlmTransport;

impl PooledLlmTransport {
    pub async fn complete_async(
        &self,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
    ) -> Result<RawLlmResponse, DriverError> {
        let driver = RawLlmDriver::new();
        let payload = driver.format_request_payload(config, req)?;
        let (target_url, mut headers) = driver.validate_target_and_headers(config)?;
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
        let timeout = Duration::from_millis(config.timeout_ms.max(1000));
        let start = Instant::now();
        let (status, body) =
            request_text_async(Method::POST, &target_url, &headers, Some(payload.into_bytes()), timeout)
                .await
                .map_err(|e| DriverError::HttpExecutionFailed(e.to_string()))?;
        let duration_ms = start.elapsed().as_millis() as u64;
        if status >= 400 {
            return Err(DriverError::HttpExecutionFailed(format!(
                "HTTP {}: {}",
                status, body
            )));
        }
        driver.parse_response_payload(config, &body, duration_ms)
    }
}

impl LlmCompletionTransport for PooledLlmTransport {
    fn complete(
        &self,
        config: &RawLlmConfig,
        req: &RawLlmRequest,
    ) -> Result<RawLlmResponse, DriverError> {
        block_on(self.complete_async(config, req))
    }
}

/// Connection-pooled async `reqwest` transport for single-pass Decision Model APIs.
#[derive(Debug, Clone, Default)]
pub struct PooledDecisionTransport;

impl PooledDecisionTransport {
    pub async fn evaluate_async(
        &self,
        cfg: &edl_drivers::DecisionConfig,
        req: &edl_drivers::DecisionRequest,
    ) -> Result<edl_drivers::DecisionResponse, DriverError> {
        let payload_bytes = serde_json::to_vec(&edl_drivers::format_decision_payload(cfg, req))
            .map_err(|e| DriverError::DecisionTransportError(e.to_string()))?;
        let mut headers = cfg.auth_headers();
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
        let timeout = Duration::from_millis(cfg.timeout_ms.max(1000));
        let start = Instant::now();
        let (status, body) = request_text_async(
            Method::POST,
            &cfg.endpoint_url,
            &headers,
            Some(payload_bytes),
            timeout,
        )
        .await
        .map_err(|e| DriverError::DecisionTransportError(e.to_string()))?;
        let duration_ms = start.elapsed().as_millis() as u64;
        if !(200..300).contains(&status) {
            return Err(DriverError::DecisionTransportError(format!(
                "Decision API HTTP {}: {}",
                status,
                body.chars().take(400).collect::<String>()
            )));
        }
        edl_drivers::parse_decision_response(cfg, req, &body, duration_ms)
    }
}

impl edl_drivers::DecisionTransport for PooledDecisionTransport {
    fn evaluate(
        &self,
        cfg: &edl_drivers::DecisionConfig,
        req: &edl_drivers::DecisionRequest,
    ) -> Result<edl_drivers::DecisionResponse, DriverError> {
        block_on(self.evaluate_async(cfg, req))
    }
}

/// SSRF-hardened, DNS-pinned `reqwest` outbox transport replacing `curl` subprocess spawns.
#[derive(Debug, Clone, Default)]
pub struct DnsPinnedReqwestTransport {
    pub validator: DnsPinnedCurlTransport,
}

impl DnsPinnedReqwestTransport {
    pub fn new(allow_internal_coolify_http: bool) -> Self {
        Self {
            validator: DnsPinnedCurlTransport::new(allow_internal_coolify_http),
        }
    }

    pub fn with_trusted_endpoints(mut self, endpoints: Vec<String>) -> Self {
        self.validator = self.validator.with_trusted_endpoints(endpoints);
        self
    }

    pub async fn execute_async(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, crate::CliError> {
        self.execute_async_inner(endpoint, method, headers, body, timeout_ms)
            .await
            .map_err(crate::CliError::Http)
    }

    async fn execute_async_inner(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        let (host, _port, pinned_addr) = self.validator.validate_and_resolve(endpoint)?;
        let mut header_map = HeaderMap::new();
        for (k, v) in headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err(
                    "HEADER_INJECTION_BLOCKED: Outbound header contains newline".to_string()
                );
            }
            let hn = HeaderName::from_bytes(k.trim().as_bytes())
                .map_err(|e| format!("INVALID_EGRESS_HEADER '{}': {}", k, e))?;
            let hv = HeaderValue::from_str(v.trim())
                .map_err(|e| format!("INVALID_EGRESS_HEADER_VAL '{}': {}", k, e))?;
            header_map.append(hn, hv);
        }

        let http_method = Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|e| format!("INVALID_HTTP_METHOD '{}': {}", method, e))?;
        let timeout = Duration::from_millis(timeout_ms.max(1000));
        let mut builder = Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(10)))
            .timeout(timeout)
            .redirect(Policy::none());
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&host, &[pinned_addr]);
        }
        let client = builder
            .build()
            .map_err(|e| format!("REQWEST_BUILD_FAILED: {}", e))?;

        let resp = client
            .request(http_method, endpoint)
            .headers(header_map)
            .body(body.to_vec())
            .send()
            .await
            .map_err(|e| format!("HTTP_EGRESS_FAILED: {}", e))?;

        let status_code = resp.status().as_u16();
        let resp_body = resp
            .text()
            .await
            .map_err(|e| format!("HTTP_EGRESS_READ_FAILED: {}", e))?;
        Ok(OutboxHttpResponse {
            status_code,
            body: resp_body,
            pinned_ip: pinned_addr.ip().to_string(),
        })
    }
}

impl EgressHttpTransport for DnsPinnedReqwestTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        block_on(self.execute_async(endpoint, method, headers, body, timeout_ms))
            .map_err(|e| e.to_string())
    }
}

/// Pooled `reqwest` adapter for HashiCorp Vault Transit KMS requests.
#[derive(Debug, Clone, Default)]
pub struct ReqwestVaultTransport;

impl ReqwestVaultTransport {
    pub fn new() -> Self {
        Self
    }
}

impl edl_kms::VaultHttpTransport for ReqwestVaultTransport {
    fn post_json(
        &self,
        url: &str,
        vault_token: &str,
        namespace: Option<&str>,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, edl_kms::KmsError> {
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Vault-Token".to_string(), vault_token.to_string()),
        ];
        if let Some(ns) = namespace {
            if !ns.trim().is_empty() {
                headers.push(("X-Vault-Namespace".to_string(), ns.trim().to_string()));
            }
        }
        let payload = serde_json::to_vec(body)
            .map_err(|e| edl_kms::KmsError::ProviderError(format!("Vault serialize error: {}", e)))?;
        let (status, text) = block_on(request_text_async(
            Method::POST,
            url,
            &headers,
            Some(payload),
            Duration::from_secs(10),
        ))
        .map_err(|e| edl_kms::KmsError::ProviderError(format!("Vault HTTP error: {}", e)))?;
        if !(200..300).contains(&status) {
            return Err(edl_kms::KmsError::ProviderError(format!(
                "Vault HTTP {} from {}: {}",
                status, url, text
            )));
        }
        serde_json::from_str(&text)
            .map_err(|e| edl_kms::KmsError::ProviderError(format!("Vault JSON error: {}", e)))
    }
}

/// Pooled `reqwest` adapter for AWS KMS (`TrentService.*`) signed via `edl_gateway::sign_aws_sigv4`.
pub struct ReqwestAwsKmsTransport {
    creds: edl_gateway::AwsCredentials,
}

impl std::fmt::Debug for ReqwestAwsKmsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestAwsKmsTransport")
            .field("region", &self.creds.region)
            .field("service", &self.creds.service)
            .field("has_key", &(!self.creds.access_key_id.is_empty()))
            .finish()
    }
}

impl ReqwestAwsKmsTransport {
    pub fn new(creds: edl_gateway::AwsCredentials) -> Self {
        Self { creds }
    }
}

impl edl_kms::AwsKmsTransport for ReqwestAwsKmsTransport {
    fn post_target(
        &self,
        url: &str,
        target: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, edl_kms::KmsError> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| edl_kms::KmsError::ProviderError(format!("AWS KMS serialize: {e}")))?;
        let epoch_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let extra = vec![
            (
                "Content-Type".to_string(),
                "application/x-amz-json-1.1".to_string(),
            ),
            ("X-Amz-Target".to_string(), target.to_string()),
        ];
        let mut headers = edl_gateway::sign_aws_sigv4(
            "POST",
            url,
            &extra,
            &payload,
            &self.creds,
            epoch_sec,
            true,
        )
        .map_err(|e| edl_kms::KmsError::ProviderError(format!("AWS KMS SigV4: {e}")))?;
        headers.extend(extra);
        let (status, text) = block_on(request_text_async(
            Method::POST,
            url,
            &headers,
            Some(payload),
            Duration::from_secs(10),
        ))
        .map_err(|e| edl_kms::KmsError::ProviderError(format!("AWS KMS HTTP: {e}")))?;
        if !(200..300).contains(&status) {
            return Err(edl_kms::KmsError::ProviderError(format!(
                "AWS KMS HTTP {status}: {text}"
            )));
        }
        serde_json::from_str(&text)
            .map_err(|e| edl_kms::KmsError::ProviderError(format!("AWS KMS JSON: {e}")))
    }
}

/// Pooled `reqwest` adapter for bearer-authenticated JSON KMS APIs (GCP Cloud KMS, Azure KV).
#[derive(Debug, Clone, Default)]
pub struct ReqwestBearerJsonTransport;

impl ReqwestBearerJsonTransport {
    pub fn new() -> Self {
        Self
    }
}

impl edl_kms::BearerJsonTransport for ReqwestBearerJsonTransport {
    fn post_bearer_json(
        &self,
        url: &str,
        bearer_token: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, edl_kms::KmsError> {
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                format!("Bearer {}", bearer_token.trim()),
            ),
        ];
        let payload = serde_json::to_vec(body)
            .map_err(|e| edl_kms::KmsError::ProviderError(format!("KMS serialize: {e}")))?;
        let (status, text) = block_on(request_text_async(
            Method::POST,
            url,
            &headers,
            Some(payload),
            Duration::from_secs(10),
        ))
        .map_err(|e| edl_kms::KmsError::ProviderError(format!("KMS HTTP: {e}")))?;
        if !(200..300).contains(&status) {
            return Err(edl_kms::KmsError::ProviderError(format!(
                "KMS HTTP {status}: {text}"
            )));
        }
        serde_json::from_str(&text)
            .map_err(|e| edl_kms::KmsError::ProviderError(format!("KMS JSON: {e}")))
    }
}

/// Pooled `reqwest` adapter for S3-compatible Object Lock WORM uploads.
#[derive(Debug, Clone, Default)]
pub struct ReqwestS3PutTransport;

impl ReqwestS3PutTransport {
    pub fn new() -> Self {
        Self
    }
}

impl crate::worm_mirror::S3PutTransport for ReqwestS3PutTransport {
    fn put_bytes(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<u16, crate::worm_mirror::WormMirrorError> {
        let (status, _text) = block_on(request_text_async(
            Method::PUT,
            url,
            headers,
            Some(body.to_vec()),
            Duration::from_secs(30),
        ))
        .map_err(|e| crate::worm_mirror::WormMirrorError::Upload(e.to_string()))?;
        Ok(status)
    }
}
