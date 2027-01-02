#![forbid(unsafe_code)]

use super::transport::{parse_endpoint_origin, EgressHttpTransport, OutboxHttpResponse};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_OUTBOX_RESPONSE_BYTES: usize = 20_000;
pub(super) const MAX_RETRY_AFTER_SECS: u64 = 7 * 86_400;
pub(super) const CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
pub(super) const CIRCUIT_COOLDOWN_SEC: f64 = 60.0;

/// Strips an optional IPv6 zone/scope identifier (`%eth0` or `%25eth0`).
pub(super) fn strip_ipv6_zone(host: &str) -> &str {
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
    ) -> Result<(String, u16, SocketAddr), crate::GatewayError> {
        self.validate_and_resolve_inner(endpoint).map_err(crate::GatewayError::Domain)
    }

    fn validate_and_resolve_inner(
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
                Self::validate_socket_addr_inner(addr)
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

    pub fn validate_socket_addr(addr: &SocketAddr) -> Result<(), crate::GatewayError> {
        Self::validate_socket_addr_inner(addr).map_err(crate::GatewayError::Domain)
    }

    fn validate_socket_addr_inner(addr: &SocketAddr) -> Result<(), String> {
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

