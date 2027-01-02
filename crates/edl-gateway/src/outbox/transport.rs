#![forbid(unsafe_code)]

use super::dns_curl::{strip_ipv6_zone, DnsPinnedCurlTransport};
use serde::{Deserialize, Serialize};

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
pub fn parse_endpoint_origin(endpoint: &str) -> Result<(&'static str, String, u16), crate::GatewayError> {
    parse_endpoint_origin_inner(endpoint).map_err(crate::GatewayError::Domain)
}

fn parse_endpoint_origin_inner(endpoint: &str) -> Result<(&'static str, String, u16), String> {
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

