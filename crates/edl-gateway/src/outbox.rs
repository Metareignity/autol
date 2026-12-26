#![forbid(unsafe_code)]

use crate::egress::EgressDispatchResult;
use crate::membrane::hex_encode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxStatus {
    Pending,
    Dispatched,
    DeadLettered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxHttpResponse {
    pub status_code: u16,
    pub body: String,
    pub pinned_ip: String,
}

pub trait EgressHttpTransport: Send + Sync + std::fmt::Debug {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String>;

    /// Executes an HTTP request and optionally returns parsed response headers.
    /// Defaults to delegating to [`Self::execute`] with an empty header vector.
    fn execute_with_headers(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
    ) -> Result<(OutboxHttpResponse, Vec<(String, String)>), String> {
        self.execute(endpoint, method, headers, body, timeout_ms)
            .map(|resp| (resp, Vec::new()))
    }
}

pub(crate) fn connector_auth_header_pair(
    tool_id: &str,
    vault_opt: Option<&crate::vault::ConnectorVault>,
    def_opt: Option<&crate::connectors::ConnectorDef>,
    token: &str,
) -> (String, String) {
    let binding = vault_opt.and_then(|v| v.get(tool_id));
    let hdr = binding
        .as_ref()
        .and_then(|b| b.auth_header.clone())
        .or_else(|| def_opt.map(|d| d.auth_header.clone()))
        .unwrap_or_else(|| "Authorization".to_string());
    let pfx = binding
        .as_ref()
        .and_then(|b| b.auth_prefix.clone())
        .or_else(|| def_opt.map(|d| d.auth_prefix.clone()))
        .unwrap_or_else(|| "Bearer ".to_string());
    (hdr, format!("{}{}", pfx, token))
}

pub(crate) fn is_proxy_endpoint(endpoint: &str) -> bool {
    std::env::var("EDSC_CONNECTOR_PROXY_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .is_some_and(|proxy_base| endpoint.starts_with(&proxy_base))
}

/// Resolves outbound credential headers from `ConnectorVault`, environment variables, OAuth2,
/// or `EDSC_EGRESS_BEARER_TOKEN` — single shared implementation used by outbox, native
/// connector transport, and autonomous provisioner.
pub fn resolve_auth_headers_for(
    target_tool: &str,
    vault_opt: Option<&crate::vault::ConnectorVault>,
    catalog: &crate::connectors::ConnectorCatalog,
    oauth_transport: &dyn EgressHttpTransport,
) -> Vec<(String, String)> {
    let lookup = |key: &str| -> Option<String> {
        std::env::var(key)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && !v.contains('\r') && !v.contains('\n'))
    };

    let def = catalog.get(target_tool);
    if let Some(binding) = vault_opt.and_then(|v| v.get(target_tool)) {
        if let Some(ref tok) = binding.bearer_token {
            let clean = tok.trim();
            if !clean.is_empty() {
                return vec![connector_auth_header_pair(
                    target_tool,
                    vault_opt,
                    def.as_deref(),
                    clean,
                )];
            }
        }
    }

    let mut headers = Vec::new();
    let upper = target_tool.to_ascii_uppercase();
    if target_tool.eq_ignore_ascii_case("chatwoot") {
        if let Some(tok) = lookup("EDSC_CHATWOOT_API_TOKEN") {
            headers.push(("api_access_token".to_string(), tok));
        }
    } else if !upper.is_empty() {
        let token = [
            format!("EDSC_CONNECTOR_{}_TOKEN", upper),
            format!("EDSC_{}_API_TOKEN", upper),
            format!("EDSC_{}_API_KEY", upper),
            format!("EDSC_{}_BEARER_TOKEN", upper),
        ]
        .iter()
        .find_map(|k| lookup(k));
        if let Some(tok) = token {
            let custom_header = lookup(&format!("EDSC_CONNECTOR_{}_HEADER", upper));
            match custom_header {
                Some(hdr) if !hdr.eq_ignore_ascii_case("authorization") => {
                    headers.push((hdr, tok));
                }
                Some(_) => {
                    let pfx = def
                        .as_deref()
                        .map(|d| d.auth_prefix.as_str())
                        .unwrap_or("Bearer ");
                    headers.push(("Authorization".to_string(), format!("{}{}", pfx, tok)));
                }
                None => {
                    headers.push(connector_auth_header_pair(
                        target_tool,
                        None,
                        def.as_deref(),
                        &tok,
                    ));
                }
            }
        }
    }

    if headers.is_empty() && !target_tool.eq_ignore_ascii_case("chatwoot") && !upper.is_empty() {
        if let Some(tok) = crate::connectors::resolve_oauth2_access_token_with_vault(
            target_tool,
            catalog,
            vault_opt,
            oauth_transport,
            false,
        ) {
            headers.push(connector_auth_header_pair(
                target_tool,
                vault_opt,
                def.as_deref(),
                &tok,
            ));
        }
    }

    if headers.is_empty() {
        if let Some(tok) = lookup("EDSC_EGRESS_BEARER_TOKEN") {
            headers.push(("Authorization".to_string(), format!("Bearer {}", tok)));
        }
    }
    headers
}

/// Resolves outbound credential headers dynamically at drain time from process environment
/// variables and global vault/catalog so secret tokens are never persisted inside `outbox.wal`.
pub fn resolve_egress_auth_headers(target_tool: &str) -> Vec<(String, String)> {
    let vault = crate::vault::global_connector_vault();
    let oauth_transport = DnsPinnedCurlTransport::new(false);
    resolve_auth_headers_for(
        target_tool,
        vault.as_deref(),
        crate::connectors::ConnectorCatalog::global(),
        &oauth_transport,
    )
}

pub(crate) struct HttpDispatchCtx<'a> {
    pub tool_id: &'a str,
    pub is_proxy: bool,
    pub timeout_ms: u64,
    pub epoch_sec: u64,
    pub vault: Option<&'a crate::vault::ConnectorVault>,
    pub catalog: &'a crate::connectors::ConnectorCatalog,
    pub def: Option<&'a crate::connectors::ConnectorDef>,
}

/// Shared outbound HTTP execution path attaching `X-Connector-Id` (proxy mode), AWS SigV4 or
/// vault/env/OAuth2 auth headers, and performing a single `401` OAuth2 `force_refresh` retry.
pub(crate) fn execute_with_oauth_retry(
    transport: &dyn EgressHttpTransport,
    ctx: &HttpDispatchCtx<'_>,
    url: &str,
    method: &str,
    base_headers: &[(String, String)],
    body: &[u8],
) -> Result<OutboxHttpResponse, String> {
    let mut headers = base_headers.to_vec();
    if ctx.is_proxy {
        headers.push(("X-Connector-Id".to_string(), ctx.tool_id.to_string()));
    }
    let sigv4_hdrs = crate::sigv4::try_sign_aws_sigv4_for_tool(
        ctx.tool_id,
        ctx.vault,
        ctx.def,
        method,
        url,
        &headers,
        body,
        ctx.epoch_sec,
    )
    .map_err(|e| e.to_string())?;
    let used_sigv4 = sigv4_hdrs.is_some();
    if let Some(sh) = sigv4_hdrs {
        headers.extend(sh);
    } else {
        headers.extend(resolve_auth_headers_for(
            ctx.tool_id,
            ctx.vault,
            ctx.catalog,
            transport,
        ));
    }

    let mut exec_res = transport.execute(url, method, &headers, body, ctx.timeout_ms);
    if matches!(&exec_res, Ok(r) if r.status_code == 401) && !used_sigv4 {
        if let Some(refreshed) = crate::connectors::resolve_oauth2_access_token_with_vault(
            ctx.tool_id,
            ctx.catalog,
            ctx.vault,
            transport,
            true,
        ) {
            let mut retry_headers = base_headers.to_vec();
            if ctx.is_proxy {
                retry_headers.push(("X-Connector-Id".to_string(), ctx.tool_id.to_string()));
            }
            retry_headers.push(connector_auth_header_pair(
                ctx.tool_id,
                ctx.vault,
                ctx.def,
                &refreshed,
            ));
            exec_res = transport.execute(url, method, &retry_headers, body, ctx.timeout_ms);
        }
    }
    exec_res
}

/// Parses `scheme://host[:port]/...` into `(scheme, lowercase_host, port)` cleanly.
pub fn parse_endpoint_origin(endpoint: &str) -> Result<(&'static str, String, u16), String> {
    let trimmed = endpoint.trim();
    let lower = trimmed.to_ascii_lowercase();
    let (scheme, scheme_len, default_port) = if lower.starts_with("https://") {
        ("https", 8usize, 443u16)
    } else if lower.starts_with("http://") {
        ("http", 7usize, 80u16)
    } else {
        return Err(format!(
            "INSECURE_EGRESS_SCHEME: Endpoint '{}' must use https://",
            endpoint
        ));
    };

    let rest = &trimmed[scheme_len..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "INVALID_EGRESS_AUTHORITY: Malformed host authority in '{}'",
            endpoint
        ));
    }

    let (host, port) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| format!("MALFORMED_IPV6_HOST: '{}'", authority))?;
        let h = strip_ipv6_zone(&authority[1..end]);
        let port_part = &authority[end + 1..];
        let p = if let Some(ps) = port_part.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| format!("INVALID_PORT in '{}'", authority))?
        } else if port_part.is_empty() {
            default_port
        } else {
            return Err(format!("INVALID_PORT in '{}'", authority));
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| format!("INVALID_PORT in '{}'", authority))?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() {
        return Err(format!(
            "INVALID_EGRESS_AUTHORITY: Empty host in '{}'",
            endpoint
        ));
    }

    Ok((scheme, host, port))
}

const MAX_OUTBOX_RESPONSE_BYTES: usize = 20_000;
const MAX_RETRY_AFTER_SECS: u64 = 7 * 86_400;
const CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
const CIRCUIT_COOLDOWN_SEC: f64 = 60.0;

/// Strips an optional IPv6 zone/scope identifier (`%eth0` or `%25eth0`).
fn strip_ipv6_zone(host: &str) -> &str {
    host.split_once('%').map(|(h, _)| h).unwrap_or(host)
}

/// Returns `true` for HTTP statuses that represent transient conditions worth retrying.
/// Permanent `4xx` responses (400, 401, 403, 404, 422, ...) dead-letter immediately so broken
/// payloads never burn retry budget or hammer downstream APIs.
pub fn is_retryable_status(status_code: u16) -> bool {
    matches!(status_code, 408 | 425 | 429) || (500..600).contains(&status_code)
}

/// Parses a numeric `Retry-After` header (in seconds) matching Svix's clamping rules:
/// fractional seconds round up, negative/non-finite/garbage values return `None`, and huge
/// values clamp to 7 days (`604_800`s).
pub fn parse_retry_after_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val = trimmed.parse::<f64>().ok()?;
    if val.is_nan() || val < 0.0 {
        return None;
    }
    if val.is_infinite() || val >= MAX_RETRY_AFTER_SECS as f64 {
        return Some(MAX_RETRY_AFTER_SECS);
    }
    Some(val.ceil() as u64)
}

/// Computes exponential retry backoff with deterministic ±20% jitter derived from SHA-256 of
/// `(entry_id, attempt)` so retries avoid thundering herds while preserving replay determinism.
pub fn compute_retry_backoff_sec(entry_id: &str, attempt: u32) -> f64 {
    use sha2::{Digest, Sha256};
    let base = 2.0_f64.powi((attempt as i32).min(6)) * 5.0;
    let mut hasher = Sha256::new();
    hasher.update(entry_id.as_bytes());
    hasher.update(b":");
    hasher.update(attempt.to_le_bytes());
    let digest = hasher.finalize();
    let unit = (u16::from_le_bytes([digest[0], digest[1]]) as f64) / (u16::MAX as f64); // [0.0, 1.0]
    let jitter_factor = 0.8 + unit * 0.4; // [0.8, 1.2] (±20%)
    base * jitter_factor
}

/// Returns true for cloud metadata or unspecified addresses that must never be allowlisted.
pub fn is_cloud_metadata_or_unspecified_host(host: &str) -> bool {
    let h = strip_ipv6_zone(host.trim()).to_ascii_lowercase();
    if h == "metadata.google.internal"
        || h == "100.100.100.200"
        || h == "fd00:ec2::254"
        || h.starts_with("169.254.")
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_metadata_or_unspecified_ip(ip);
    }
    false
}

fn is_metadata_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || oct[0] == 0
                || (oct[0] == 100 && oct[1] == 100 && oct[2] == 100 && oct[3] == 200)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_metadata_or_unspecified_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 =
                seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_unspecified() || v6.is_multicast() || is_link_local || is_aws_imds_v6
        }
    }
}

fn normalize_url_path(endpoint: &str) -> &str {
    let lower = endpoint.trim().to_ascii_lowercase();
    let offset = if lower.starts_with("https://") {
        8
    } else if lower.starts_with("http://") {
        7
    } else {
        return "";
    };
    let rest = &endpoint.trim()[offset..];
    match rest.find('/') {
        Some(idx) => rest[idx..].split(['?', '#']).next().unwrap_or("/"),
        None => "",
    }
}

/// Matches `endpoint` against an explicit list of operator-trusted base origins/URLs
/// (never permitting cloud metadata or unspecified addresses).
pub fn matches_trusted_endpoint_list(endpoint: &str, trusted_entries: &[String]) -> bool {
    let Ok((scheme, host, port)) = parse_endpoint_origin(endpoint) else {
        return false;
    };
    if is_cloud_metadata_or_unspecified_host(&host) {
        return false;
    }
    let cand_path = normalize_url_path(endpoint);

    for raw in trusted_entries {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let Ok((e_scheme, e_host, e_port)) = parse_endpoint_origin(entry) else {
            continue;
        };
        if is_cloud_metadata_or_unspecified_host(&e_host) {
            continue;
        }
        if scheme == e_scheme && host == e_host && port == e_port {
            let entry_path = normalize_url_path(entry).trim_end_matches('/');
            if entry_path.is_empty() {
                return true;
            }
            if cand_path == entry_path
                || cand_path.starts_with(&format!("{}/", entry_path))
            {
                return true;
            }
        }
    }
    false
}

/// Checks `EDSC_TRUSTED_INTERNAL_ENDPOINTS` (comma- or semicolon-separated origins) for an
/// operator-pinned local/LAN self-hosted service endpoint.
pub fn is_env_trusted_internal_endpoint(endpoint: &str) -> bool {
    let Ok(raw) = std::env::var("EDSC_TRUSTED_INTERNAL_ENDPOINTS") else {
        return false;
    };
    let entries: Vec<String> = raw
        .split([',', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    matches_trusted_endpoint_list(endpoint, &entries)
}

/// Production HTTP transport that resolves DNS first, validates every resolved IP against
/// SSRF ranges (loopback, RFC 1918, CGNAT, link-local metadata, IPv6 ULA, IPv4-mapped IPv6),
/// and pins `--resolve host:port:ip` when invoking curl so DNS rebinding cannot bypass checks.
#[derive(Debug, Clone, Default)]
pub struct DnsPinnedCurlTransport {
    pub allow_internal_coolify_http: bool,
    pub trusted_endpoints: Vec<String>,
}

impl DnsPinnedCurlTransport {
    pub fn new(allow_internal_coolify_http: bool) -> Self {
        Self {
            allow_internal_coolify_http,
            trusted_endpoints: Vec::new(),
        }
    }

    pub fn with_trusted_endpoints(mut self, endpoints: Vec<String>) -> Self {
        self.trusted_endpoints = endpoints;
        self
    }

    pub fn is_forbidden_ip(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => Self::is_forbidden_ipv4(v4),
            IpAddr::V6(v6) => Self::is_forbidden_ipv6(v6),
        }
    }

    fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
        let oct = ip.octets();
        let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64; // 100.64.0.0/10
        let is_benchmark = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19); // 198.18.0.0/15
        let is_ietf_reserved = (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // 192.0.0.0/24
            || (oct[0] == 192 && oct[1] == 88 && oct[2] == 99); // 192.88.99.0/24
        let is_class_e = oct[0] >= 240; // 240.0.0.0/4
        ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_documentation()
            || oct[0] == 0
            || is_cgnat
            || is_benchmark
            || is_ietf_reserved
            || is_class_e
    }

    fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
        if let Some(mapped_v4) = ip.to_ipv4_mapped() {
            return Self::is_forbidden_ipv4(mapped_v4);
        }
        let seg = ip.segments();
        let is_ula = (seg[0] & 0xfe00) == 0xfc00; // fc00::/7
        let is_link_local = (seg[0] & 0xffc0) == 0xfe80; // fe80::/10
        let is_doc = (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32
            || (seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000); // 3fff::/20
        let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0; // 0100::/64
        let is_6to4 = seg[0] == 0x2002; // 2002::/16
        let is_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] <= 0x0001; // 64:ff9b::/96 + local /48
        let is_srv6 = seg[0] == 0x5f00; // 5f00::/16
        ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || is_ula
            || is_link_local
            || is_doc
            || is_discard
            || is_6to4
            || is_nat64
            || is_srv6
    }

    /// Parses scheme + authority host:port and verifies resolved socket addresses are non-SSRF
    /// (unless explicitly allowlisted by operator config and non-metadata).
    pub fn validate_and_resolve(
        &self,
        endpoint: &str,
    ) -> Result<(String, u16, SocketAddr), String> {
        let (scheme, host, port) = parse_endpoint_origin(endpoint)?;
        if is_cloud_metadata_or_unspecified_host(&host) {
            return Err(format!("SSRF_HOSTNAME_BLOCKED: Host '{}' is forbidden", host));
        }

        let is_trusted = matches_trusted_endpoint_list(endpoint, &self.trusted_endpoints)
            || is_env_trusted_internal_endpoint(endpoint);
        let is_internal_coolify =
            self.allow_internal_coolify_http && host.eq_ignore_ascii_case("coolify.internal");

        if scheme != "https" && !(scheme == "http" && (is_trusted || is_internal_coolify)) {
            return Err(format!(
                "INSECURE_EGRESS_SCHEME: Endpoint '{}' must use https://",
                endpoint
            ));
        }

        if !is_trusted && host.eq_ignore_ascii_case("localhost") {
            return Err(format!("SSRF_HOSTNAME_BLOCKED: Host '{}' is forbidden", host));
        }

        let validate_addr = |addr: &SocketAddr| -> Result<(), String> {
            if is_trusted {
                if is_metadata_or_unspecified_ip(addr.ip()) {
                    return Err(format!(
                        "SSRF_RESOLVED_IP_BLOCKED: Trusted endpoint address '{}' resolves to forbidden metadata/unspecified range",
                        addr.ip()
                    ));
                }
                Ok(())
            } else {
                Self::validate_socket_addr(addr)
            }
        };

        if let Ok(ip) = host.parse::<IpAddr>() {
            let sock = SocketAddr::new(ip, port);
            validate_addr(&sock)?;
            return Ok((host, port, sock));
        }

        let addrs: Vec<SocketAddr> = format!("{}:{}", host, port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS_RESOLUTION_FAILED for '{}': {}", host, e))?
            .collect();

        if addrs.is_empty() {
            return Err(format!("DNS_NO_ADDRESSES for '{}'", host));
        }

        for addr in &addrs {
            validate_addr(addr)?;
        }

        Ok((host, port, addrs[0]))
    }

    pub fn validate_socket_addr(addr: &SocketAddr) -> Result<(), String> {
        if Self::is_forbidden_ip(addr.ip()) {
            return Err(format!(
                "SSRF_RESOLVED_IP_BLOCKED: Address '{}' resolves to forbidden internal/metadata range",
                addr.ip()
            ));
        }
        Ok(())
    }
}

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn create_private(prefix: &str, contents: &[u8]) -> Result<Self, String> {
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "autol-{}-{}-{}-{}",
            prefix,
            std::process::id(),
            nanos,
            seq
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| format!("CURL_TEMP_FILE_CREATE_FAILED: {}", e))?;
        if !contents.is_empty() {
            file.write_all(contents)
                .map_err(|e| format!("CURL_TEMP_FILE_WRITE_FAILED: {}", e))?;
        }
        drop(file);
        Ok(Self { path })
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn parse_final_http_headers(raw: &str) -> Vec<(String, String)> {
    // Curl `--dump-header` separates response header blocks by blank lines (`\r\n\r\n` or `\n\n`).
    let normalized = raw.replace("\r\n", "\n");
    let last_block = normalized
        .rsplit("\n\n")
        .find(|blk| blk.trim_start().starts_with("HTTP/"))
        .unwrap_or(normalized.as_str());
    let mut out = Vec::new();
    for line in last_block.lines() {
        if line.starts_with("HTTP/") {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if !key.is_empty() {
                out.push((key.to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

impl DnsPinnedCurlTransport {
    fn execute_inner(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
        capture_headers: bool,
    ) -> Result<(OutboxHttpResponse, Vec<(String, String)>), String> {
        let (host, port, pinned_addr) = self.validate_and_resolve(endpoint)?;
        let timeout_secs = (timeout_ms.max(1000) as f64 / 1000.0).ceil() as u64;

        let mut header_lines = String::new();
        for (k, v) in headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("HEADER_INJECTION_BLOCKED: Outbound header contains newline".to_string());
            }
            header_lines.push_str(k);
            header_lines.push_str(": ");
            header_lines.push_str(v);
            header_lines.push('\n');
        }

        // Pass headers via a private 0o600 temp file (`-H @<path>`) so secrets stay out of argv / `/proc/<pid>/cmdline`.
        let header_file = if !header_lines.is_empty() {
            Some(TempFileGuard::create_private("hdr", header_lines.as_bytes())?)
        } else {
            None
        };
        let dump_file = if capture_headers {
            Some(TempFileGuard::create_private("resp-hdr", &[])?)
        } else {
            None
        };

        let mut cmd = Command::new("curl");
        cmd.arg("--silent")
            .arg("--show-error")
            .arg("--max-redirs")
            .arg("0")
            .arg("--max-time")
            .arg(timeout_secs.to_string())
            .arg("--connect-timeout")
            .arg(timeout_secs.min(10).to_string());
        if host.parse::<IpAddr>().is_err() {
            cmd.arg("--resolve")
                .arg(format!("{}:{}:{}", host, port, pinned_addr.ip()));
        }
        cmd.arg("-X")
            .arg(method)
            .arg("-w")
            .arg("\n%{http_code}");
        if let Some(ref hf) = header_file {
            cmd.arg("-H").arg(format!("@{}", hf.path.display()));
        }
        if let Some(ref df) = dump_file {
            cmd.arg("--dump-header").arg(&df.path);
        }

        if !body.is_empty() {
            cmd.arg("--data-binary").arg("@-");
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.arg("--url").arg(endpoint).stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("CURL_SPAWN_FAILED: {}", e))?;
        if !body.is_empty() {
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(body)
                    .map_err(|e| format!("CURL_STDIN_WRITE_FAILED: {}", e))?;
            }
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("CURL_WAIT_FAILED: {}", e))?;
        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            return Err(format!("OUTBOX_HTTP_TRANSPORT_ERROR: {}", err.trim()));
        }

        let resp_headers = if let Some(ref df) = dump_file {
            std::fs::read_to_string(&df.path)
                .map(|raw| parse_final_http_headers(&raw))
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let raw = String::from_utf8_lossy(&output.stdout);
        let (resp_body, code_str) = raw.rsplit_once('\n').unwrap_or(("", raw.trim()));
        let status_code = code_str
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("INVALID_HTTP_STATUS: '{}'", code_str))?;
        let capped_body = if resp_body.len() > MAX_OUTBOX_RESPONSE_BYTES {
            let mut end = MAX_OUTBOX_RESPONSE_BYTES;
            while end > 0 && !resp_body.is_char_boundary(end) {
                end -= 1;
            }
            resp_body[..end].to_string()
        } else {
            resp_body.to_string()
        };

        Ok((
            OutboxHttpResponse {
                status_code,
                body: capped_body,
                pinned_ip: pinned_addr.ip().to_string(),
            },
            resp_headers,
        ))
    }
}

impl EgressHttpTransport for DnsPinnedCurlTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        self.execute_inner(endpoint, method, headers, body, timeout_ms, false)
            .map(|(resp, _)| resp)
    }

    fn execute_with_headers(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        timeout_ms: u64,
    ) -> Result<(OutboxHttpResponse, Vec<(String, String)>), String> {
        self.execute_inner(endpoint, method, headers, body, timeout_ms, true)
    }
}

#[derive(Debug, Default)]
pub struct RecordingOutboxTransport {
    pub calls: Mutex<Vec<(String, String, Vec<u8>)>>,
    pub captured_headers: Mutex<Vec<Vec<(String, String)>>>,
    pub next_status_code: RwLock<u16>,
    pub force_error: RwLock<Option<String>>,
}

impl RecordingOutboxTransport {
    pub fn ok(status_code: u16) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            captured_headers: Mutex::new(Vec::new()),
            next_status_code: RwLock::new(status_code),
            force_error: RwLock::new(None),
        }
    }

    pub fn failing(err: &str) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            captured_headers: Mutex::new(Vec::new()),
            next_status_code: RwLock::new(503),
            force_error: RwLock::new(Some(err.to_string())),
        }
    }

    pub fn recorded_calls(&self) -> Vec<(String, String, Vec<u8>)> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn recorded_headers(&self) -> Vec<Vec<(String, String)>> {
        self.captured_headers
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default()
    }
}

impl EgressHttpTransport for RecordingOutboxTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        _timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push((endpoint.to_string(), method.to_string(), body.to_vec()));
        }
        if let Ok(mut hdrs) = self.captured_headers.lock() {
            hdrs.push(headers.to_vec());
        }
        if let Ok(guard) = self.force_error.read() {
            if let Some(ref e) = *guard {
                return Err(e.clone());
            }
        }
        let code = *self.next_status_code.read().unwrap_or_else(|e| e.into_inner());
        Ok(OutboxHttpResponse {
            status_code: code,
            body: format!(r#"{{"status":{}}}"#, code),
            pinned_ip: "93.184.216.34".to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub entry_id: String,
    pub transition_id: u32,
    pub target_tool: String,
    pub endpoint: String,
    pub method: String,
    pub body: Value,
    pub attempts: u32,
    pub max_attempts: u32,
    pub next_retry_at_sec: f64,
    pub status: OutboxStatus,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDrainReport {
    pub attempted: usize,
    pub succeeded: usize,
    pub rescheduled: usize,
    pub dead_lettered: usize,
    #[serde(default)]
    pub skipped_circuit_open: usize,
}

#[derive(Debug, Clone, Default)]
struct CircuitState {
    consecutive_failures: u32,
    open_until_sec: f64,
}

/// Crash-safe, WAL-backed transactional outbox for external SaaS side effects with per-tool
/// circuit breaking, deterministic jittered backoff, and permanent-4xx dead-lettering.
#[derive(Debug, Default)]
pub struct TransactionalOutbox {
    entries: RwLock<HashMap<String, OutboxEntry>>,
    order: RwLock<VecDeque<String>>,
    wal_path: RwLock<Option<PathBuf>>,
    wal_file: Mutex<Option<std::fs::File>>,
    circuits: RwLock<HashMap<String, CircuitState>>,
}

fn percent_encode_form(input: &str) -> String {
    crate::membrane::percent_encode_rfc3986(input, true, true)
}

fn format_outbox_entry_id(
    transition_id: u32,
    target_tool: &str,
    action: &str,
    scrubbed_payload: &str,
    nonce_bits: Option<u64>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(transition_id.to_le_bytes());
    hasher.update(b"|");
    hasher.update(target_tool.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    if let Some(bits) = nonce_bits {
        hasher.update(bits.to_le_bytes());
        hasher.update(b"|");
    }
    hasher.update(scrubbed_payload.as_bytes());
    format!(
        "outbox-{}-{}-{}-{}",
        transition_id,
        target_tool,
        action,
        &hex_encode(&hasher.finalize())[..16]
    )
}

fn prepare_outbox_wire_request(entry: &OutboxEntry) -> (&'static str, Vec<u8>) {
    let ep_lower = entry.endpoint.to_ascii_lowercase();
    if entry.target_tool.eq_ignore_ascii_case("stripe") && ep_lower.contains("api.stripe.com/v1/")
    {
        let mut pairs = Vec::new();
        let is_checkout = ep_lower.ends_with("/v1/checkout/sessions");
        if is_checkout {
            pairs.push("mode=payment".to_string());
            if let Some(currency) = entry.body.get("currency").and_then(|v| v.as_str()) {
                pairs.push(format!(
                    "line_items%5B0%5D%5Bprice_data%5D%5Bcurrency%5D={}",
                    percent_encode_form(currency)
                ));
            }
            if let Some(cents) = entry.body.get("amount_cents").and_then(|v| v.as_i64()) {
                pairs.push(format!(
                    "line_items%5B0%5D%5Bprice_data%5D%5Bunit_amount%5D={}",
                    cents
                ));
            }
            let product_name = entry
                .body
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("AutoL Subscription");
            pairs.push(format!(
                "line_items%5B0%5D%5Bprice_data%5D%5Bproduct_data%5D%5Bname%5D={}",
                percent_encode_form(product_name)
            ));
            pairs.push("line_items%5B0%5D%5Bquantity%5D=1".to_string());
            if let Some(cust) = entry.body.get("customer").and_then(|v| v.as_str()) {
                pairs.push(format!("customer={}", percent_encode_form(cust)));
            }
            if let Some(s_url) = entry.body.get("success_url").and_then(|v| v.as_str()) {
                pairs.push(format!("success_url={}", percent_encode_form(s_url)));
            }
            if let Some(c_url) = entry.body.get("cancel_url").and_then(|v| v.as_str()) {
                pairs.push(format!("cancel_url={}", percent_encode_form(c_url)));
            }
            if let Some(tid) = entry.body.get("transition_id").and_then(|v| v.as_u64()) {
                pairs.push(format!("metadata%5Btransition_id%5D={}", tid));
            }
            return (
                "application/x-www-form-urlencoded",
                pairs.join("&").into_bytes(),
            );
        }
        let is_invoices = ep_lower.ends_with("/v1/invoices");
        if !is_invoices {
            if let Some(cents) = entry.body.get("amount_cents").and_then(|v| v.as_i64()) {
                pairs.push(format!("amount={}", cents));
            }
        }
        if !ep_lower.ends_with("/v1/refunds") {
            if let Some(currency) = entry.body.get("currency").and_then(|v| v.as_str()) {
                pairs.push(format!("currency={}", percent_encode_form(currency)));
            }
        }
        if let Some(cust) = entry.body.get("customer").and_then(|v| v.as_str()) {
            pairs.push(format!("customer={}", percent_encode_form(cust)));
        }
        if let Some(desc) = entry.body.get("description").and_then(|v| v.as_str()) {
            pairs.push(format!("description={}", percent_encode_form(desc)));
        }
        if let Some(tid) = entry.body.get("transition_id").and_then(|v| v.as_u64()) {
            pairs.push(format!("metadata%5Btransition_id%5D={}", tid));
        }
        return (
            "application/x-www-form-urlencoded",
            pairs.join("&").into_bytes(),
        );
    }

    if entry.target_tool.eq_ignore_ascii_case("email") {
        let to = entry.body.get("to").and_then(|v| v.as_str()).unwrap_or("");
        let from = entry
            .body
            .get("from")
            .and_then(|v| v.as_str())
            .unwrap_or("autol@localhost");
        let text = entry
            .body
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let unsub = entry
            .body
            .get("unsubscribe_url")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let subject = format!("AutoL Notification (Transition #{})", entry.transition_id);

        if ep_lower.ends_with("/api/v1/send") {
            let mailpit_body = serde_json::json!({
                "From": { "Email": from },
                "To": [{ "Email": to }],
                "Subject": subject,
                "Text": text,
                "Headers": { "List-Unsubscribe": unsub }
            });
            return (
                "application/json",
                serde_json::to_vec(&mailpit_body).unwrap_or_default(),
            );
        }
        if ep_lower.contains("api.resend.com/emails") {
            let resend_body = serde_json::json!({
                "from": from,
                "to": [to],
                "subject": subject,
                "text": text,
                "headers": { "List-Unsubscribe": unsub }
            });
            return (
                "application/json",
                serde_json::to_vec(&resend_body).unwrap_or_default(),
            );
        }
    }

    let mut clean_body = entry.body.clone();
    if let Some(obj) = clean_body.as_object_mut() {
        obj.remove("endpoint");
        obj.remove("method");
    }
    let bytes = serde_json::to_vec(&clean_body).unwrap_or_default();
    ("application/json", bytes)
}

impl TransactionalOutbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_persistence<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let p = path.as_ref().to_path_buf();
        let mut map = HashMap::new();
        let mut ord = VecDeque::new();
        if p.exists() {
            let file = std::fs::File::open(&p)
                .map_err(|e| format!("Failed to open outbox WAL: {}", e))?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<OutboxEntry>(trimmed) {
                    if !map.contains_key(&entry.entry_id) {
                        ord.push_back(entry.entry_id.clone());
                    }
                    map.insert(entry.entry_id.clone(), entry);
                }
            }
        }
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let fh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
            .map_err(|e| format!("Failed to open outbox WAL for append: {}", e))?;
        Ok(Self {
            entries: RwLock::new(map),
            order: RwLock::new(ord),
            wal_path: RwLock::new(Some(p)),
            wal_file: Mutex::new(Some(fh)),
            circuits: RwLock::new(HashMap::new()),
        })
    }

    pub fn enqueue_dispatch(
        &self,
        res: &EgressDispatchResult,
        now_sec: f64,
        max_attempts: u32,
    ) -> Result<OutboxEntry, String> {
        let scrubbed_body_str = edl_compliance::redact_luhn_pans(&res.outbound_payload.to_string());
        let safe_body: Value = serde_json::from_str(&scrubbed_body_str)
            .unwrap_or_else(|_| res.outbound_payload.clone());
        let entry_id = format_outbox_entry_id(
            res.transition_id,
            &res.target_tool,
            &res.action,
            &scrubbed_body_str,
            None,
        );
        let mut map = self.entries.write().map_err(|e| e.to_string())?;
        if let Some(existing) = map.get(&entry_id) {
            return Ok(existing.clone());
        }

        let endpoint = res
            .outbound_payload
            .get("endpoint")
            .and_then(|v| v.as_str())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .unwrap_or("https://api.enterprise.internal/v1/dispatch")
            .to_string();
        let method = res
            .outbound_payload
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("POST")
            .to_string();

        let entry = OutboxEntry {
            entry_id: entry_id.clone(),
            transition_id: res.transition_id,
            target_tool: res.target_tool.clone(),
            endpoint,
            method,
            body: safe_body,
            attempts: 0,
            max_attempts: max_attempts.max(1),
            next_retry_at_sec: now_sec,
            status: OutboxStatus::Pending,
            last_error: None,
        };

        self.append_wal(&entry)?;
        map.insert(entry_id.clone(), entry.clone());
        if let Ok(mut ord) = self.order.write() {
            ord.push_back(entry_id);
        }
        Ok(entry)
    }

    /// Records an append-only WAL receipt for synchronous non-HTTP egress executions
    /// (`McpMultiplexer` tools, container, CLI, Kubernetes, package runner) so every outbound
    /// action stays visible and durable in `outbox.wal`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_execution_receipt(
        &self,
        transition_id: u32,
        target_tool: &str,
        action: &str,
        protocol: &str,
        payload: &Value,
        now_sec: f64,
        error: Option<&str>,
    ) -> Result<OutboxEntry, String> {
        let scrubbed_str = edl_compliance::redact_luhn_pans(&payload.to_string());
        let safe_body: Value = serde_json::from_str(&scrubbed_str).unwrap_or_else(|_| payload.clone());
        let entry_id = format_outbox_entry_id(
            transition_id,
            target_tool,
            action,
            &scrubbed_str,
            Some(now_sec.to_bits()),
        );
        let entry = OutboxEntry {
            entry_id: entry_id.clone(),
            transition_id,
            target_tool: target_tool.to_string(),
            endpoint: format!("{}://{}", protocol, target_tool),
            method: action.to_string(),
            body: safe_body,
            attempts: 1,
            max_attempts: 1,
            next_retry_at_sec: now_sec,
            status: if error.is_some() {
                OutboxStatus::DeadLettered
            } else {
                OutboxStatus::Dispatched
            },
            last_error: error.map(str::to_string),
        };
        self.append_wal(&entry)?;
        let mut map = self.entries.write().map_err(|e| e.to_string())?;
        if !map.contains_key(&entry_id) {
            if let Ok(mut ord) = self.order.write() {
                ord.push_back(entry_id.clone());
            }
        }
        map.insert(entry_id, entry.clone());
        Ok(entry)
    }

    pub fn drain_ready(
        &self,
        transport: &dyn EgressHttpTransport,
        now_sec: f64,
    ) -> Result<OutboxDrainReport, String> {
        let ready_ids: Vec<String> = {
            let map = self.entries.read().map_err(|e| e.to_string())?;
            let ord = self.order.read().map_err(|e| e.to_string())?;
            ord.iter()
                .filter(|id| {
                    map.get(*id)
                        .map(|e| e.status == OutboxStatus::Pending && now_sec >= e.next_retry_at_sec)
                        .unwrap_or(false)
                })
                .cloned()
                .collect()
        };

        let mut report = OutboxDrainReport::default();
        for id in ready_ids {
            let mut entry = {
                let map = self.entries.read().map_err(|e| e.to_string())?;
                match map.get(&id) {
                    Some(e) => e.clone(),
                    None => continue,
                }
            };
            // Per-endpoint circuit breaker (deterministic clock): skip while open.
            let tool_key = entry.target_tool.to_ascii_lowercase();
            let circuit_open = self
                .circuits
                .read()
                .ok()
                .and_then(|c| c.get(&tool_key).map(|s| now_sec < s.open_until_sec))
                .unwrap_or(false);
            if circuit_open {
                report.skipped_circuit_open += 1;
                continue;
            }
            report.attempted += 1;
            if entry.endpoint == "https://api.enterprise.internal/v1/dispatch" {
                entry.attempts += 1;
                entry.status = OutboxStatus::DeadLettered;
                entry.last_error = Some("MISSING_EGRESS_ENDPOINT".to_string());
                report.dead_lettered += 1;
                self.append_wal(&entry)?;
                if let Ok(mut map) = self.entries.write() {
                    map.insert(entry.entry_id.clone(), entry);
                }
                continue;
            }
            let (content_type, body_bytes) = prepare_outbox_wire_request(&entry);
            let base_headers = vec![
                ("Content-Type".to_string(), content_type.to_string()),
                ("Idempotency-Key".to_string(), entry.entry_id.clone()),
            ];
            let sig_epoch = if now_sec >= 1_000_000_000.0 {
                now_sec as u64
            } else {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            };
            let vault_arc = crate::vault::global_connector_vault();
            let catalog = crate::connectors::ConnectorCatalog::global();
            let catalog_def = catalog.get(&entry.target_tool);
            let ctx = HttpDispatchCtx {
                tool_id: &entry.target_tool,
                is_proxy: is_proxy_endpoint(&entry.endpoint),
                timeout_ms: 5_000,
                epoch_sec: sig_epoch,
                vault: vault_arc.as_deref(),
                catalog,
                def: catalog_def.as_deref(),
            };
            let exec_res = execute_with_oauth_retry(
                transport,
                &ctx,
                &entry.endpoint,
                &entry.method,
                &base_headers,
                &body_bytes,
            );

            match exec_res {
                Ok(resp) if (200..300).contains(&resp.status_code) => {
                    entry.attempts += 1;
                    entry.status = OutboxStatus::Dispatched;
                    entry.last_error = None;
                    report.succeeded += 1;
                    if let Ok(mut circuits) = self.circuits.write() {
                        circuits.remove(&tool_key);
                    }
                }
                Ok(resp) => {
                    entry.attempts += 1;
                    entry.last_error = Some(format!("HTTP_{}", resp.status_code));
                    if !is_retryable_status(resp.status_code) || entry.attempts >= entry.max_attempts
                    {
                        entry.status = OutboxStatus::DeadLettered;
                        report.dead_lettered += 1;
                    } else {
                        let backoff = compute_retry_backoff_sec(&entry.entry_id, entry.attempts);
                        entry.next_retry_at_sec = now_sec + backoff;
                        report.rescheduled += 1;
                    }
                    if is_retryable_status(resp.status_code) {
                        if let Ok(mut circuits) = self.circuits.write() {
                            let state = circuits.entry(tool_key.clone()).or_default();
                            state.consecutive_failures += 1;
                            if state.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD {
                                state.open_until_sec = now_sec + CIRCUIT_COOLDOWN_SEC;
                            }
                        }
                    }
                }
                Err(e) => {
                    entry.attempts += 1;
                    entry.last_error = Some(e);
                    if entry.attempts >= entry.max_attempts {
                        entry.status = OutboxStatus::DeadLettered;
                        report.dead_lettered += 1;
                    } else {
                        let backoff = compute_retry_backoff_sec(&entry.entry_id, entry.attempts);
                        entry.next_retry_at_sec = now_sec + backoff;
                        report.rescheduled += 1;
                    }
                    if let Ok(mut circuits) = self.circuits.write() {
                        let state = circuits.entry(tool_key.clone()).or_default();
                        state.consecutive_failures += 1;
                        if state.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD {
                            state.open_until_sec = now_sec + CIRCUIT_COOLDOWN_SEC;
                        }
                    }
                }
            }

            self.append_wal(&entry)?;
            if let Ok(mut map) = self.entries.write() {
                map.insert(entry.entry_id.clone(), entry);
            }
        }

        Ok(report)
    }

    pub fn list_entries(&self) -> Vec<OutboxEntry> {
        self.entries
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn wal_path(&self) -> Option<PathBuf> {
        self.wal_path.read().ok().and_then(|g| g.clone())
    }

    /// Idempotently applies a replicated outbox WAL line received from Raft consensus.
    pub fn apply_replicated_line(&self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Ok(entry) = serde_json::from_str::<OutboxEntry>(trimmed) else {
            return false;
        };
        if let Ok(mut map) = self.entries.write() {
            if !map.contains_key(&entry.entry_id) {
                if let Ok(mut ord) = self.order.write() {
                    ord.push_back(entry.entry_id.clone());
                }
            }
            map.insert(entry.entry_id.clone(), entry.clone());
        }
        let _ = self.append_wal(&entry);
        true
    }

    fn append_wal(&self, entry: &OutboxEntry) -> Result<(), String> {
        let mut fh_guard = self
            .wal_file
            .lock()
            .map_err(|e| format!("OUTBOX_WAL_LOCK_FAILED: {}", e))?;
        if fh_guard.is_none() {
            if let Ok(path_guard) = self.wal_path.read() {
                if let Some(ref p) = *path_guard {
                    if let Some(parent) = p.parent() {
                        if !parent.as_os_str().is_empty() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                    }
                    let file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                        .map_err(|e| format!("OUTBOX_WAL_WRITE_FAILED: {}", e))?;
                    *fh_guard = Some(file);
                }
            }
        }
        if let Some(ref mut file) = *fh_guard {
            let line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
            writeln!(file, "{}", line).map_err(|e| e.to_string())?;
            file.sync_data()
                .map_err(|e| format!("OUTBOX_WAL_FSYNC_FAILED: {}", e))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod svix_hardening_tests {
    use super::*;
    use crate::membrane::verify_webhook_timestamp_window;

    #[test]
    fn blocks_svix_ipv4_and_ipv6_ssrf_ranges_and_zone_ids() {
        let forbidden_ips = [
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "192.0.0.1",
            "192.88.99.1",
            "240.0.0.1",
            "2002:a00:1::1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "100::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
            "fd00:ec2::254",
        ];
        for raw in forbidden_ips {
            let ip: IpAddr = raw.parse().expect("valid IP");
            assert!(
                DnsPinnedCurlTransport::is_forbidden_ip(ip),
                "expected SSRF IP {raw} to be blocked"
            );
        }
        assert!(is_cloud_metadata_or_unspecified_host("fd00:ec2::254"));
        assert!(is_cloud_metadata_or_unspecified_host("fe80::1%eth0"));
        assert!(is_cloud_metadata_or_unspecified_host("fe80::1%25eth0"));

        let transport = DnsPinnedCurlTransport::new(false);
        assert!(transport.validate_and_resolve("https://[fe80::1%25eth0]/hook").is_err());
        assert!(transport.validate_and_resolve("https://[64:ff9b::169.254.169.254]/hook").is_err());
        assert!(transport.validate_and_resolve("https://[fd00:ec2::254]/latest/meta-data").is_err());
        assert!(transport.validate_and_resolve("https://192.0.2.1/hook").is_err());
    }

    #[test]
    fn retry_after_parsing_and_jitter_match_svix_invariants() {
        assert_eq!(parse_retry_after_secs("120"), Some(120));
        assert_eq!(parse_retry_after_secs("120.1"), Some(121));
        assert_eq!(parse_retry_after_secs("120.0"), Some(120));
        assert_eq!(parse_retry_after_secs("-120.0"), None);
        assert_eq!(parse_retry_after_secs("invalid"), None);
        assert_eq!(parse_retry_after_secs("9223372036854776"), Some(MAX_RETRY_AFTER_SECS));
        assert_eq!(parse_retry_after_secs("1e999"), Some(MAX_RETRY_AFTER_SECS));

        let b1 = compute_retry_backoff_sec("outbox-1-stripe-charge", 1);
        let b2 = compute_retry_backoff_sec("outbox-1-stripe-charge", 1);
        assert_eq!(b1, b2, "jitter must be deterministic for replay");
        assert!((8.0..=12.0).contains(&b1), "attempt 1 base=10s ±20%: got {b1}");

        assert!(verify_webhook_timestamp_window(i64::MIN, 0, 300).is_err());
        assert!(verify_webhook_timestamp_window(1000, 1200, 300).is_ok());
    }

    #[test]
    fn permanent_4xx_dead_letters_immediately_and_5xx_trips_circuit_breaker() {
        let outbox = TransactionalOutbox::new();
        let make_dispatch = |tid: u32, tool: &str| EgressDispatchResult {
            transition_id: tid,
            target_tool: tool.to_string(),
            action: "send".to_string(),
            outbound_payload: serde_json::json!({
                "endpoint": "https://example.com/webhook",
                "method": "POST",
                "tid": tid,
            }),
            status: "QUEUED".to_string(),
        };

        // 400 dead-letters immediately on attempt 1 without tripping circuit breaker.
        outbox.enqueue_dispatch(&make_dispatch(1, "stripe"), 0.0, 5).unwrap();
        let t400 = RecordingOutboxTransport::ok(400);
        let r = outbox.drain_ready(&t400, 0.0).unwrap();
        assert_eq!(r.dead_lettered, 1);
        assert_eq!(r.rescheduled, 0);

        // 429 is retryable.
        outbox.enqueue_dispatch(&make_dispatch(2, "stripe"), 0.0, 5).unwrap();
        let t429 = RecordingOutboxTransport::ok(429);
        let r = outbox.drain_ready(&t429, 0.0).unwrap();
        assert_eq!(r.rescheduled, 1);
        assert_eq!(r.dead_lettered, 0);

        // 5 consecutive 503 failures open the circuit breaker for `slack` (fresh outbox).
        let slack_outbox = TransactionalOutbox::new();
        let t503 = RecordingOutboxTransport::ok(503);
        for tid in 10..15u32 {
            slack_outbox.enqueue_dispatch(&make_dispatch(tid, "slack"), 100.0, 5).unwrap();
        }
        let r_open = slack_outbox.drain_ready(&t503, 100.0).unwrap();
        assert_eq!(r_open.attempted, 5);
        assert_eq!(r_open.rescheduled, 5);

        // All 6 ready entries while open are skipped cleanly.
        slack_outbox.enqueue_dispatch(&make_dispatch(15, "slack"), 100.0, 5).unwrap();
        let r_skip = slack_outbox.drain_ready(&t503, 120.0).unwrap();
        assert_eq!(r_skip.attempted, 0);
        assert_eq!(r_skip.skipped_circuit_open, 6);

        // After 60s cooldown, half-open probe succeeds, closes the circuit, and drains all 6 items.
        let t200 = RecordingOutboxTransport::ok(200);
        let r_probe = slack_outbox.drain_ready(&t200, 170.0).unwrap();
        assert_eq!(r_probe.succeeded, 6);
        assert_eq!(r_probe.skipped_circuit_open, 0);
    }
}
