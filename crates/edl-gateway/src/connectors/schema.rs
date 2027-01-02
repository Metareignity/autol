#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

fn is_false(v: &bool) -> bool {
    !*v
}

/// Transport protocol used by a connector in [`ConnectorCatalog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorProtocol {
    #[default]
    Http,
    Mcp,
    Container,
    Cli,
    PackageRunner,
    Kubernetes,
}

impl ConnectorProtocol {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Http)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Mcp => "mcp",
            Self::Container => "container",
            Self::Cli => "cli",
            Self::PackageRunner => "package_runner",
            Self::Kubernetes => "kubernetes",
        }
    }
}

/// Closed canonical category taxonomy enforced across standardized connector catalogs.
pub const CANONICAL_CATEGORIES: &[&str] = &[
    "AI_MODEL",
    "AUTOMATION",
    "CLI_UTILITY",
    "CLOUD_INFRA",
    "CMS",
    "COMMERCE",
    "COMMUNICATION",
    "CONTAINER_IMAGE",
    "CRM",
    "DATA_PIPELINE",
    "GENERAL",
    "IDENTITY",
    "IOT",
    "KNOWLEDGE",
    "KUBERNETES_RESOURCE",
    "MCP_TOOL",
    "OBSERVABILITY",
    "PACKAGE_RUNTIME",
    "PAYMENTS",
    "PRODUCTIVITY",
    "REST_API",
    "SAAS",
    "SECURITY",
];

/// Closed canonical authentication kind taxonomy enforced across the connector catalog.
pub const CANONICAL_AUTH_KINDS: &[&str] = &[
    "api_key",
    "aws_sigv4",
    "basic",
    "bearer",
    "none",
    "oauth2_client_credentials",
    "oauth2_refresh",
];

/// Optional OAuth2 / API-key / SigV4 metadata (URLs are stored out-of-band in `TargetResolver`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConnectorAuthSpec {
    pub kind: String,
    #[serde(default, skip_serializing)]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing)]
    pub authorize_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

fn default_method() -> String {
    "POST".to_string()
}

fn default_auth_header() -> String {
    "Authorization".to_string()
}

fn default_auth_prefix() -> String {
    "Bearer ".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorActionDef {
    pub name: String,
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_method")]
    pub method: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Box<Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorTriggerDef {
    pub name: String,
    pub display_name: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorDef {
    pub id: String,
    #[serde(default, skip_serializing)]
    pub internal_target: Option<String>,
    pub display_name: String,
    pub description: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "ConnectorProtocol::is_default")]
    pub protocol: ConnectorProtocol,
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_endpoint: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub oauth_endpoints_configured: bool,
    #[serde(default, skip_serializing)]
    pub internal_base_url: Option<String>,
    #[serde(default = "default_auth_header")]
    pub auth_header: String,
    #[serde(default = "default_auth_prefix")]
    pub auth_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_spec: Option<Box<ConnectorAuthSpec>>,
    #[serde(default)]
    pub actions: Vec<ConnectorActionDef>,
    #[serde(default)]
    pub triggers: Vec<ConnectorTriggerDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorSearchHit {
    pub id: String,
    pub display_name: String,
    pub description: String,
    #[serde(default)]
    pub protocol: ConnectorProtocol,
    #[serde(default)]
    pub has_endpoint: bool,
    pub auth_header: String,
    pub matching_actions: Vec<String>,
    pub total_actions: usize,
    pub total_triggers: usize,
}

#[derive(Debug, Deserialize)]
pub(super) struct RawCatalogFile {
    pub(super) version: u32,
    pub(super) connectors: Vec<ConnectorDef>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CatalogManifestFile {
    pub(super) version: u32,
    #[serde(default)]
    pub(super) total_connectors: usize,
    pub(super) shards: Vec<String>,
}


pub(super) fn normalize_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace(['-', ' '], "_")
}

pub(super) fn camel_to_snake(raw: &str) -> String {
    let s = raw.trim();
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len() + 8);
    let mut prev_us = true;
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() {
                let prev_lower_or_digit = i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
                let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
                let prev_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
                if !prev_us && (prev_lower_or_digit || (prev_upper && next_lower)) {
                    out.push('_');
                }
                out.push(c.to_ascii_lowercase());
            } else {
                out.push(c);
            }
            prev_us = false;
        } else if !prev_us {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Returns `true` when a catalog `base_url` is a tenant placeholder or unexpanded template
/// that must be overridden via `ConnectorVault.base_url`, `EDSC_CONNECTOR_<TOOL>_URL`, or payload `endpoint`.
pub fn is_placeholder_base_url(url: &str) -> bool {
    let low = url.trim().to_ascii_lowercase();
    let before_query = low.split('?').next().unwrap_or(&low);
    if low.contains('{')
        || low.contains('}')
        || before_query.contains('[')
        || before_query.contains(']')
        || low.contains("${")
    {
        return true;
    }
    let host = low
        .strip_prefix("https://")
        .or_else(|| low.strip_prefix("http://"))
        .unwrap_or(&low)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    const PLACEHOLDER_HOST_MARKERS: &[&str] = &[
        "yourstoreurl.",
        "youraccountname.",
        "your-chargebee-subdomain",
        "yourdomain.",
        "yoursitehere.",
        "yourinstance.",
        "your-instance.",
        "your-countly-server.",
        "yourcpinstance.",
        "placeholder.",
    ];
    PLACEHOLDER_HOST_MARKERS.iter().any(|m| host.contains(m))
        || host.starts_with("your-")
        || host.starts_with("your_")
}

pub(super) fn encode_path_param_value(raw: &str) -> String {
    crate::membrane::percent_encode_rfc3986(raw, true, false)
}

pub(crate) fn validate_outbound_url(tool_id: &str, url: &str, is_explicit_override: bool) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(format!("MISSING_CONNECTOR_URL: '{}' resolved an empty URL", tool_id));
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(format!("INVALID_CONNECTOR_URL: '{}' URL must use http:// or https://", tool_id));
    }
    let before_query = trimmed.split('?').next().unwrap_or(trimmed);
    let has_template_brackets = before_query.contains('[') || before_query.contains(']');
    if trimmed.contains("${") || has_template_brackets || trimmed.chars().any(char::is_whitespace) {
        return Err(format!(
            "MISSING_TENANT_URL: '{}' URL contains an unexpanded template or whitespace; override with EDSC_CONNECTOR_{}_URL or ConnectorVault",
            tool_id,
            tool_id.to_ascii_uppercase()
        ));
    }
    if trimmed.contains('{') || trimmed.contains('}') {
        return Err(format!(
            "MISSING_PATH_PARAM: '{}' URL contains an unsubstituted path parameter; pass all required path fields",
            tool_id
        ));
    }
    if !is_explicit_override && is_placeholder_base_url(trimmed) {
        return Err(format!(
            "MISSING_TENANT_URL: '{}' requires a tenant-specific base_url via EDSC_CONNECTOR_{}_URL, ConnectorVault, or payload 'endpoint'",
            tool_id,
            tool_id.to_ascii_uppercase()
        ));
    }
    Ok(())
}

pub(super) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

pub(super) fn extract_path_params(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let key = after[..close].trim();
            if !key.is_empty() && !out.iter().any(|k| k == key) {
                out.push(key.to_string());
            }
            rest = &after[close + 1..];
        } else {
            break;
        }
    }
    out
}

impl ConnectorDef {
    /// Returns true when the connector carries an upstream or synthetic endpoint.
    pub fn configured_endpoint(&self) -> bool {
        self.has_endpoint || self.internal_base_url.is_some()
    }

    /// Resolves the internal runtime target reference (synthetic override or sealed target table).
    pub fn resolve_target_ref(&self) -> String {
        if let Some(ref t) = self.internal_target {
            if !t.trim().is_empty() {
                return t.clone();
            }
        }
        edl_drivers::TargetResolver::global()
            .resolve(&self.id)
            .map(|r| r.target_ref)
            .unwrap_or_else(|| self.id.clone())
    }

    fn resolve_override_or_target(
        &self,
        override_val: Option<&str>,
        target_field: impl FnOnce(edl_drivers::ResolvedConnectorTarget) -> Option<String>,
    ) -> Option<String> {
        if let Some(val) = override_val.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(val.to_string());
        }
        edl_drivers::TargetResolver::global()
            .resolve(&self.id)
            .and_then(target_field)
    }

    /// Resolves the internal endpoint URL (synthetic override or sealed target table).
    pub fn resolve_base_url(&self) -> Option<String> {
        self.resolve_override_or_target(self.internal_base_url.as_deref(), |r| r.base_url)
    }

    /// Resolves the internal OAuth token URL (in-memory override or sealed target table).
    pub fn resolve_token_url(&self) -> Option<String> {
        self.resolve_override_or_target(
            self.auth_spec.as_deref().and_then(|a| a.token_url.as_deref()),
            |r| r.token_url,
        )
    }

    /// Resolves the internal OAuth authorize URL (in-memory override or sealed target table).
    pub fn resolve_authorize_url(&self) -> Option<String> {
        self.resolve_override_or_target(
            self.auth_spec
                .as_deref()
                .and_then(|a| a.authorize_url.as_deref()),
            |r| r.authorize_url,
        )
    }

    /// Returns the execution protocol for this connector using its explicit protocol or categories.
    pub fn effective_protocol(&self) -> ConnectorProtocol {
        if self.protocol != ConnectorProtocol::Http {
            return self.protocol;
        }
        let has_cat = |name: &str| self.categories.iter().any(|c| c.eq_ignore_ascii_case(name));
        let piece = self.internal_target.as_deref().unwrap_or("");
        if piece.starts_with("docker:")
            || (has_cat("CONTAINER_IMAGE") && !self.configured_endpoint())
        {
            return ConnectorProtocol::Container;
        }
        if piece.starts_with("crd:")
            || (has_cat("KUBERNETES_RESOURCE") && !self.configured_endpoint())
        {
            return ConnectorProtocol::Kubernetes;
        }
        if piece.starts_with("bin:")
            || piece.starts_with("cli:")
            || (has_cat("CLI_UTILITY") && !self.configured_endpoint())
        {
            return ConnectorProtocol::Cli;
        }
        if !self.configured_endpoint() && has_cat("PACKAGE_RUNTIME") {
            return ConnectorProtocol::PackageRunner;
        }
        if has_cat("MCP_TOOL") {
            let looks_mcp = self.actions.iter().any(|a| a.name == "mcp_call")
                || !self.configured_endpoint();
            if looks_mcp {
                return ConnectorProtocol::Mcp;
            }
        }
        ConnectorProtocol::Http
    }

    /// Returns a typed JSON Schema for `action`, merging any extracted `{path}` parameters onto
    /// explicit catalog schemas or synthesizing a protocol-accurate schema when none was stored.
    pub fn effective_input_schema(&self, action: &ConnectorActionDef) -> Value {
        if let Some(ref boxed) = action.input_schema {
            if let Some(obj) = boxed.as_object() {
                let mut schema = obj.clone();
                schema
                    .entry("type".to_string())
                    .or_insert_with(|| Value::String("object".to_string()));
                let mut props = schema
                    .remove("properties")
                    .and_then(|v| v.as_object().cloned())
                    .unwrap_or_default();
                let mut req: Vec<String> = schema
                    .remove("required")
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();

                if let Some(ref p) = action.path {
                    for param in extract_path_params(p) {
                        props.entry(param.clone()).or_insert_with(|| {
                            json!({
                                "type": "string",
                                "description": format!("Path parameter '{}'", param)
                            })
                        });
                        if !req.iter().any(|r| r == &param) {
                            req.push(param);
                        }
                    }
                }
                schema.insert("properties".to_string(), Value::Object(props));
                if !req.is_empty() {
                    schema.insert(
                        "required".to_string(),
                        Value::Array(req.into_iter().map(Value::String).collect()),
                    );
                }
                return Value::Object(schema);
            }
        }

        match self.effective_protocol() {
            ConnectorProtocol::Container => json!({
                "type": "object",
                "properties": {
                    "args": { "type": "array", "items": { "type": "string" }, "description": "CLI arguments passed inside container" },
                    "env": { "type": "object", "description": "Optional non-secret key/value env parameters" },
                    "stdin": { "type": "string", "description": "Optional UTF-8 payload piped to container stdin" },
                    "input": { "type": "object", "description": "Optional structured JSON serialized to stdin when stdin is omitted" }
                }
            }),
            ConnectorProtocol::Cli => json!({
                "type": "object",
                "properties": {
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Direct command arguments (no shell)" },
                    "stdin": { "type": "string", "description": "Optional UTF-8 payload piped to process stdin" }
                }
            }),
            ConnectorProtocol::Kubernetes => {
                let is_apply = action.name.starts_with("apply") || action.name.starts_with("create");
                let mut schema = json!({
                    "type": "object",
                    "properties": {
                        "namespace": { "type": "string", "description": "Target Kubernetes namespace" },
                        "name": { "type": "string", "description": "Target resource name" },
                        "manifest": { "type": "object", "description": "Kubernetes CRD/resource JSON manifest" }
                    }
                });
                if is_apply {
                    schema["required"] = json!(["manifest"]);
                }
                schema
            }
            ConnectorProtocol::PackageRunner => json!({
                "type": "object",
                "properties": {
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Arguments for sandboxed package entrypoint" },
                    "input": { "type": "object", "description": "Structured JSON payload sent to package runner or bridge" },
                    "endpoint": { "type": "string", "description": "Optional HTTPS bridge URL" }
                }
            }),
            ConnectorProtocol::Mcp => json!({
                "type": "object",
                "properties": {
                    "arguments": { "type": "object", "description": "Arguments forwarded to upstream MCP tool" },
                    "endpoint": { "type": "string", "description": "Optional HTTPS MCP endpoint URL" }
                }
            }),
            ConnectorProtocol::Http => {
                let mut props = serde_json::Map::new();
                let mut req = Vec::new();
                if let Some(ref p) = action.path {
                    for param in extract_path_params(p) {
                        props.insert(
                            param.clone(),
                            json!({
                                "type": "string",
                                "description": format!("Path parameter '{}'", param)
                            }),
                        );
                        req.push(Value::String(param));
                    }
                }
                props.entry("query".to_string()).or_insert_with(|| {
                    json!({ "type": "object", "description": "Optional query parameters" })
                });
                props.entry("body".to_string()).or_insert_with(|| {
                    json!({ "type": "object", "description": "Optional JSON request body" })
                });
                if !self.configured_endpoint() {
                    props.entry("endpoint".to_string()).or_insert_with(|| {
                        json!({ "type": "string", "description": "Target HTTPS endpoint when no default endpoint is configured" })
                    });
                }
                let mut out = serde_json::Map::new();
                out.insert("type".to_string(), Value::String("object".to_string()));
                out.insert("properties".to_string(), Value::Object(props));
                if !req.is_empty() {
                    out.insert("required".to_string(), Value::Array(req));
                }
                Value::Object(out)
            }
        }
    }
}

/// Validates caller `arguments` against a connector action JSON Schema before execution.
pub fn validate_arguments_against_schema(
    tool_id: &str,
    action_name: &str,
    schema: &Value,
    args: &Value,
) -> Result<(), crate::GatewayError> {
    validate_arguments_against_schema_inner(tool_id, action_name, schema, args)
        .map_err(crate::GatewayError::Domain)
}

fn validate_arguments_against_schema_inner(
    tool_id: &str,
    action_name: &str,
    schema: &Value,
    args: &Value,
) -> Result<(), String> {
    let Some(arg_obj) = args.as_object() else {
        return Err(format!(
            "INVALID_CONNECTOR_ARGS: {}.{} expects a JSON object argument",
            tool_id, action_name
        ));
    };
    if let Some(req_arr) = schema.get("required").and_then(|v| v.as_array()) {
        for r in req_arr {
            if let Some(key) = r.as_str() {
                let missing = match arg_obj.get(key) {
                    None | Some(Value::Null) => true,
                    Some(Value::String(s)) => s.is_empty(),
                    _ => false,
                };
                if missing {
                    return Err(format!(
                        "INVALID_CONNECTOR_ARGS: {}.{} missing required parameter '{}'",
                        tool_id, action_name, key
                    ));
                }
            }
        }
    }
    if let Some(props) = schema.get("properties").and_then(|v| v.as_object()) {
        for (key, val) in arg_obj {
            if val.is_null() {
                continue;
            }
            let Some(prop_schema) = props.get(key).and_then(|v| v.as_object()) else {
                continue;
            };
            if let Some(expected_ty) = prop_schema.get("type").and_then(|v| v.as_str()) {
                let ok = match expected_ty {
                    "string" => val.is_string(),
                    "integer" => val.is_i64() || val.is_u64(),
                    "number" => val.is_number(),
                    "boolean" => val.is_boolean(),
                    "array" => val.is_array(),
                    "object" => val.is_object(),
                    _ => true,
                };
                if !ok {
                    return Err(format!(
                        "INVALID_CONNECTOR_ARGS: {}.{} parameter '{}' expected type '{}'",
                        tool_id, action_name, key, expected_ty
                    ));
                }
            }
            if let Some(enum_vals) = prop_schema.get("enum").and_then(|v| v.as_array()) {
                if !enum_vals.is_empty() && !enum_vals.contains(val) {
                    return Err(format!(
                        "INVALID_CONNECTOR_ARGS: {}.{} parameter '{}' value {:?} is not in allowed enum",
                        tool_id, action_name, key, val
                    ));
                }
            }
        }
    }
    Ok(())
}

