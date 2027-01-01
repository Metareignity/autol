#![forbid(unsafe_code)]

use super::catalog::ConnectorCatalog;
use crate::outbox::EgressHttpTransport;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct CachedOAuthToken {
    access_token: String,
    expires_at: Instant,
}

static OAUTH2_TOKEN_CACHE: OnceLock<Mutex<HashMap<String, CachedOAuthToken>>> = OnceLock::new();

pub(super) fn env_trimmed(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
}

pub(super) fn url_encode_component(raw: &str) -> String {
    crate::membrane::percent_encode_rfc3986(raw, true, false)
}

/// Resolves a connector's operator-configured base URL override from standard env vars
/// (`EDSC_CONNECTOR_<TOOL>_URL`, `EDSC_<TOOL>_API_URL`, `EDSC_<TOOL>_WEBHOOK_URL`) or `ConnectorVault`.
pub fn resolve_connector_base_url_override(
    tool_id: &str,
    vault_opt: Option<&crate::vault::ConnectorVault>,
) -> Option<String> {
    let upper = tool_id.to_ascii_uppercase();
    [
        format!("EDSC_CONNECTOR_{}_URL", upper),
        format!("EDSC_{}_API_URL", upper),
        format!("EDSC_{}_WEBHOOK_URL", upper),
    ]
    .iter()
    .find_map(|k| env_trimmed(k))
    .or_else(|| vault_opt.and_then(|v| v.get(tool_id)).and_then(|b| b.base_url))
}

/// Resolves an OAuth2 bearer token using `ConnectorVault` (preferred) or
/// `EDSC_CONNECTOR_<TOOL>_CLIENT_ID` (+ `_CLIENT_SECRET` / `_REFRESH_TOKEN`) against `token_url`,
/// caching access tokens in memory until near expiry and persisting rotated refresh tokens.
pub fn resolve_oauth2_access_token_in_catalog(
    target_tool: &str,
    catalog: &ConnectorCatalog,
    transport: &dyn EgressHttpTransport,
) -> Option<String> {
    resolve_oauth2_access_token_with_vault(
        target_tool,
        catalog,
        crate::vault::global_connector_vault().as_deref(),
        transport,
        false,
    )
}

pub(crate) fn resolve_oauth2_access_token_with_vault(
    target_tool: &str,
    catalog: &ConnectorCatalog,
    vault_opt: Option<&crate::vault::ConnectorVault>,
    transport: &dyn EgressHttpTransport,
    force_refresh: bool,
) -> Option<String> {
    let upper = target_tool.to_ascii_uppercase();
    if upper.is_empty() {
        return None;
    }
    let vault_binding = vault_opt.and_then(|v| v.get(target_tool));
    let broker_app = vault_opt.and_then(|v| v.resolve_oauth_broker(target_tool));
    let client_id = vault_binding
        .as_ref()
        .and_then(|b| b.client_id.clone())
        .or_else(|| broker_app.as_ref().map(|a| a.client_id.clone()))
        .or_else(|| env_trimmed(&format!("EDSC_CONNECTOR_{}_CLIENT_ID", upper)))
        .or_else(|| env_trimmed(&format!("EDSC_{}_CLIENT_ID", upper)))?;
    let client_secret = vault_binding
        .as_ref()
        .and_then(|b| b.client_secret.clone())
        .or_else(|| broker_app.as_ref().and_then(|a| a.client_secret.clone()))
        .or_else(|| env_trimmed(&format!("EDSC_CONNECTOR_{}_CLIENT_SECRET", upper)))
        .or_else(|| env_trimmed(&format!("EDSC_{}_CLIENT_SECRET", upper)))
        .unwrap_or_default();
    let refresh_token = vault_binding
        .as_ref()
        .and_then(|b| b.refresh_token.clone())
        .or_else(|| env_trimmed(&format!("EDSC_CONNECTOR_{}_REFRESH_TOKEN", upper)))
        .or_else(|| env_trimmed(&format!("EDSC_{}_REFRESH_TOKEN", upper)));
    if client_secret.is_empty() && refresh_token.is_none() {
        return None;
    }

    let def = catalog.get(target_tool);
    let token_url = vault_binding
        .as_ref()
        .and_then(|b| b.token_url.clone())
        .or_else(|| broker_app.as_ref().and_then(|a| a.token_url.clone()))
        .or_else(|| env_trimmed(&format!("EDSC_CONNECTOR_{}_TOKEN_URL", upper)))
        .or_else(|| env_trimmed(&format!("EDSC_{}_TOKEN_URL", upper)))
        .or_else(|| def.as_deref().and_then(|d| d.resolve_token_url()))?;

    let scope = vault_binding
        .as_ref()
        .filter(|b| !b.scopes.is_empty())
        .map(|b| b.scopes.join(" "))
        .or_else(|| {
            broker_app
                .as_ref()
                .filter(|a| !a.scopes.is_empty())
                .map(|a| a.scopes.join(" "))
        })
        .or_else(|| env_trimmed(&format!("EDSC_CONNECTOR_{}_SCOPES", upper)))
        .or_else(|| {
            def.as_deref()
                .and_then(|d| d.auth_spec.as_deref())
                .filter(|s| !s.scopes.is_empty())
                .map(|s| s.scopes.join(" "))
        });

    let cache_key = format!(
        "{}|{}|{}|{}",
        upper,
        token_url,
        client_id,
        refresh_token.as_deref().unwrap_or("")
    );
    let cache = OAUTH2_TOKEN_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if !force_refresh {
        if let Ok(guard) = cache.lock() {
            if let Some(hit) = guard.get(&cache_key) {
                if Instant::now() < hit.expires_at {
                    return Some(hit.access_token.clone());
                }
            }
        }
    }

    let mut form_parts = vec![
        format!(
            "grant_type={}",
            if refresh_token.is_some() {
                "refresh_token"
            } else {
                "client_credentials"
            }
        ),
        format!("client_id={}", url_encode_component(&client_id)),
    ];
    if !client_secret.is_empty() {
        form_parts.push(format!(
            "client_secret={}",
            url_encode_component(&client_secret)
        ));
    }
    if let Some(ref rt) = refresh_token {
        form_parts.push(format!("refresh_token={}", url_encode_component(rt)));
    }
    if let Some(ref sc) = scope {
        if !sc.is_empty() {
            form_parts.push(format!("scope={}", url_encode_component(sc)));
        }
    }
    let body = form_parts.join("&").into_bytes();
    let headers = vec![
        (
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    let resp = transport
        .execute(&token_url, "POST", &headers, &body, 10_000)
        .ok()?;
    if !(200..300).contains(&resp.status_code) {
        return None;
    }
    let json_body: Value = serde_json::from_str(&resp.body).ok()?;
    let access_token = json_body
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))?
        .to_string();
    let rotated_refresh = json_body
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
        .map(str::to_string);
    if let (Some(vault), Some(new_rt)) = (vault_opt, rotated_refresh.as_ref()) {
        let _ = vault.upsert_merge(crate::vault::ConnectorBinding {
            tool_id: target_tool.to_string(),
            bearer_token: Some(access_token.clone()),
            refresh_token: Some(new_rt.clone()),
            ..Default::default()
        });
    } else if force_refresh {
        if let Some(vault) = vault_opt {
            let _ = vault.upsert_merge(crate::vault::ConnectorBinding {
                tool_id: target_tool.to_string(),
                bearer_token: Some(access_token.clone()),
                ..Default::default()
            });
        }
    }
    let ttl_secs = json_body
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600)
        .saturating_sub(30)
        .max(15);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(
            cache_key,
            CachedOAuthToken {
                access_token: access_token.clone(),
                expires_at: Instant::now() + Duration::from_secs(ttl_secs),
            },
        );
    }
    Some(access_token)
}

/// Resolves an OAuth2 bearer token using the global [`ConnectorCatalog`].
pub fn resolve_oauth2_access_token_with_transport(
    target_tool: &str,
    transport: &dyn EgressHttpTransport,
) -> Option<String> {
    resolve_oauth2_access_token_in_catalog(target_tool, ConnectorCatalog::global(), transport)
}

/// Clears the in-memory OAuth2 access token cache (primarily for deterministic tests).
pub fn clear_oauth2_token_cache() {
    if let Some(cache) = OAUTH2_TOKEN_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
}

