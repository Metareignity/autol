#![forbid(unsafe_code)]

use super::index::{compute_rank_score, tokenize_query, DiskShardIndex};
use super::oauth::env_trimmed;
use super::schema::{
    camel_to_snake, contains_ascii_ci, encode_path_param_value, normalize_name,
    CatalogManifestFile, ConnectorActionDef, ConnectorDef, ConnectorSearchHit, RawCatalogFile,
};
use super::transport::BuiltinConnectorTransport;
use super::{CATALOG_ENV_VAR, PROXY_ENV_VAR};
use crate::multiplexer::{
    AlwaysExpose, LazyCatalogProvider, LazyResolvedTool, McpMultiplexer, McpUpstreamConfig,
    ToolDefinition, UpstreamTransport,
};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug)]
enum CatalogStorage {
    InMemory {
        connectors: Vec<ConnectorDef>,
        by_id: HashMap<String, usize>,
        total_actions: usize,
        total_triggers: usize,
        enriched_schema_count: usize,
        oauth_token_url_count: usize,
    },
    IndexedShards(Box<DiskShardIndex>),
}

/// Embedded declarative union catalog of SaaS, MCP, CLI, container, package, and Kubernetes connectors.
#[derive(Debug)]
pub struct ConnectorCatalog {
    pub version: u32,
    storage: CatalogStorage,
}

static GLOBAL_CATALOG: OnceLock<Arc<ConnectorCatalog>> = OnceLock::new();


impl ConnectorCatalog {
    fn resolve_catalog_path() -> Option<PathBuf> {
        if let Some(raw) = std::env::var_os(CATALOG_ENV_VAR) {
            if !raw.is_empty() {
                let p = PathBuf::from(raw);
                if p.exists() {
                    return Some(p);
                }
            }
        }

        let mut candidates = Vec::new();
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("catalog/manifest.json"));
            candidates.push(cwd.join("data/catalog/manifest.json"));
            candidates.push(cwd.join("crates/edl-gateway/data/catalog/manifest.json"));
            candidates.push(cwd.join("connectors_catalog.json"));
            candidates.push(cwd.join("data/connectors_catalog.json"));
            candidates.push(cwd.join("crates/edl-gateway/data/connectors_catalog.json"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("catalog/manifest.json"));
                candidates.push(dir.join("data/catalog/manifest.json"));
                candidates.push(dir.join("../../crates/edl-gateway/data/catalog/manifest.json"));
                candidates.push(dir.join("../../../crates/edl-gateway/data/catalog/manifest.json"));
                candidates.push(dir.join("connectors_catalog.json"));
                candidates.push(dir.join("data/connectors_catalog.json"));
                candidates.push(dir.join("../../crates/edl-gateway/data/connectors_catalog.json"));
                candidates.push(dir.join("../../../crates/edl-gateway/data/connectors_catalog.json"));
            }
        }
        candidates.push(PathBuf::from("/app/catalog/manifest.json"));
        candidates.push(PathBuf::from("/app/data/catalog/manifest.json"));
        candidates.push(PathBuf::from("/app/connectors_catalog.json"));
        candidates.push(PathBuf::from("/app/data/connectors_catalog.json"));
        candidates.push(PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/data/catalog/manifest.json"
        )));
        candidates.push(PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/data/connectors_catalog.json"
        )));

        candidates.into_iter().find(|p| p.is_file())
    }

    pub fn global() -> &'static Self {
        Self::global_arc().as_ref()
    }

    pub fn global_arc() -> &'static Arc<Self> {
        GLOBAL_CATALOG.get_or_init(|| {
            Arc::new(
                Self::resolve_catalog_path()
                    .and_then(|p| Self::from_file(&p).ok())
                    .unwrap_or_else(|| Self {
                        version: 1,
                        storage: CatalogStorage::InMemory {
                            connectors: Vec::new(),
                            by_id: HashMap::new(),
                            total_actions: 0,
                            total_triggers: 0,
                            enriched_schema_count: 0,
                            oauth_token_url_count: 0,
                        },
                    }),
            )
        })
    }

    fn from_raw(parsed: RawCatalogFile) -> Self {
        let mut by_id = HashMap::with_capacity(parsed.connectors.len() * 2);
        let mut total_actions = 0usize;
        let mut total_triggers = 0usize;
        let mut enriched_schema_count = 0usize;
        let mut oauth_token_url_count = 0usize;
        for (idx, c) in parsed.connectors.iter().enumerate() {
            by_id.insert(c.id.to_ascii_lowercase(), idx);
            if let Some(ref tgt) = c.internal_target {
                by_id.insert(tgt.to_ascii_lowercase(), idx);
            }
            total_actions += c.actions.len();
            total_triggers += c.triggers.len();
            if c.actions.iter().any(|a| a.input_schema.is_some()) {
                enriched_schema_count += 1;
            }
            if c.oauth_endpoints_configured
                || c.auth_spec.as_deref().is_some_and(|a| a.token_url.is_some())
            {
                oauth_token_url_count += 1;
            }
        }
        Self {
            version: parsed.version,
            storage: CatalogStorage::InMemory {
                connectors: parsed.connectors,
                by_id,
                total_actions,
                total_triggers,
                enriched_schema_count,
                oauth_token_url_count,
            },
        }
    }

    pub fn from_manifest_file(manifest_path: &Path) -> Result<Self, serde_json::Error> {
        let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
        let mf_file = File::open(manifest_path).map_err(serde_json::Error::io)?;
        let mf: CatalogManifestFile = serde_json::from_reader(BufReader::new(mf_file))?;
        let fingerprint = DiskShardIndex::compute_fingerprint(base_dir, &mf);
        let index = match DiskShardIndex::open_if_fresh(base_dir, &mf, fingerprint) {
            Some(idx) => idx,
            None => DiskShardIndex::build_and_open(base_dir, &mf, fingerprint)?,
        };
        Ok(Self {
            version: mf.version,
            storage: CatalogStorage::IndexedShards(Box::new(index)),
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, serde_json::Error> {
        if path.is_dir() {
            return Self::from_manifest_file(&path.join("manifest.json"));
        }
        if path.file_name().and_then(|n| n.to_str()) == Some("manifest.json") {
            return Self::from_manifest_file(path);
        }
        let file = File::open(path).map_err(serde_json::Error::io)?;
        let parsed: RawCatalogFile = serde_json::from_reader(BufReader::new(file))?;
        Ok(Self::from_raw(parsed))
    }

    pub fn from_json_str(raw: &str) -> Result<Self, serde_json::Error> {
        let parsed: RawCatalogFile = serde_json::from_str(raw)?;
        Ok(Self::from_raw(parsed))
    }

    /// Constructs an in-memory catalog directly from `ConnectorDef` items without JSON round-trip.
    pub fn from_defs(connectors: Vec<ConnectorDef>) -> Self {
        Self::from_raw(RawCatalogFile {
            version: 1,
            connectors,
        })
    }

    /// Returns slice of connectors when loaded in memory (`None` when backed by lazy disk shards).
    pub fn in_memory_connectors(&self) -> Option<&[ConnectorDef]> {
        match &self.storage {
            CatalogStorage::InMemory { connectors, .. } => Some(connectors.as_slice()),
            CatalogStorage::IndexedShards(_) => None,
        }
    }

    /// Returns shard file paths when backed by lazy on-disk shards.
    pub fn shard_paths(&self) -> Option<Vec<PathBuf>> {
        match &self.storage {
            CatalogStorage::IndexedShards(idx) => {
                Some(idx.shard_names.iter().map(|rel| idx.base_dir.join(rel)).collect())
            }
            CatalogStorage::InMemory { .. } => None,
        }
    }

    /// Streams every connector sequentially across shards (or in-memory slice) with O(1) memory.
    pub fn for_each_connector<E, F>(&self, mut f: F) -> Result<(), E>
    where
        F: FnMut(&ConnectorDef) -> Result<(), E>,
        E: From<std::io::Error> + From<serde_json::Error>,
    {
        match &self.storage {
            CatalogStorage::InMemory { connectors, .. } => {
                for c in connectors {
                    f(c)?;
                }
            }
            CatalogStorage::IndexedShards(idx) => {
                for rel in &idx.shard_names {
                    let sf = File::open(idx.base_dir.join(rel))?;
                    let reader = BufReader::new(sf);
                    for line_res in reader.lines() {
                        let line = line_res?;
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let def: ConnectorDef = serde_json::from_str(trimmed)?;
                        f(&def)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        match &self.storage {
            CatalogStorage::InMemory { connectors, .. } => connectors.len(),
            CatalogStorage::IndexedShards(idx) => idx.header.connector_count,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn total_actions_count(&self) -> usize {
        match &self.storage {
            CatalogStorage::InMemory { total_actions, .. } => *total_actions,
            CatalogStorage::IndexedShards(idx) => idx.header.total_actions,
        }
    }

    pub fn total_triggers_count(&self) -> usize {
        match &self.storage {
            CatalogStorage::InMemory { total_triggers, .. } => *total_triggers,
            CatalogStorage::IndexedShards(idx) => idx.header.total_triggers,
        }
    }

    pub fn enriched_schema_connectors_count(&self) -> usize {
        match &self.storage {
            CatalogStorage::InMemory { enriched_schema_count, .. } => *enriched_schema_count,
            CatalogStorage::IndexedShards(idx) => idx.header.enriched_schema_count,
        }
    }

    pub fn oauth_token_url_connectors_count(&self) -> usize {
        match &self.storage {
            CatalogStorage::InMemory { oauth_token_url_count, .. } => *oauth_token_url_count,
            CatalogStorage::IndexedShards(idx) => idx.header.oauth_token_url_count,
        }
    }

    pub fn get(&self, tool_id: &str) -> Option<Arc<ConnectorDef>> {
        let exact = tool_id.trim().to_ascii_lowercase();
        let norm = normalize_name(tool_id);
        match &self.storage {
            CatalogStorage::InMemory { connectors, by_id, .. } => by_id
                .get(&exact)
                .or_else(|| by_id.get(&norm))
                .and_then(|&idx| connectors.get(idx))
                .map(|c| Arc::new(c.clone())),
            CatalogStorage::IndexedShards(idx) => idx
                .lookup_idx(&exact, &norm)
                .and_then(|ridx| idx.read_record(ridx)),
        }
    }

    pub fn find_action(&self, tool_id: &str, action_name: &str) -> Option<ConnectorActionDef> {
        let conn = self.get(tool_id)?;
        let exact = action_name.trim();
        let norm = normalize_name(action_name);
        let snake = camel_to_snake(action_name);
        conn.actions
            .iter()
            .find(|a| a.name == exact || normalize_name(&a.name) == norm || a.name == snake)
            .cloned()
    }

    fn build_search_hit(&self, c: &ConnectorDef, tokens: &[String]) -> Option<ConnectorSearchHit> {
        let matching_actions: Vec<String> = if tokens.is_empty() {
            c.actions.iter().take(5).map(|a| a.name.clone()).collect()
        } else {
            c.actions
                .iter()
                .filter(|a| {
                    tokens.iter().any(|t| {
                        contains_ascii_ci(&a.name, t)
                            || contains_ascii_ci(&a.display_name, t)
                            || contains_ascii_ci(&a.description, t)
                    })
                })
                .take(8)
                .map(|a| a.name.clone())
                .collect()
        };

        let connector_match = tokens.is_empty()
            || tokens.iter().all(|t| {
                contains_ascii_ci(&c.id, t)
                    || contains_ascii_ci(&c.display_name, t)
                    || contains_ascii_ci(&c.description, t)
                    || c.categories.iter().any(|cat| contains_ascii_ci(cat, t))
            });
        if connector_match || !matching_actions.is_empty() {
            Some(ConnectorSearchHit {
                id: c.id.clone(),
                display_name: c.display_name.clone(),
                description: c.description.clone(),
                protocol: c.effective_protocol(),
                has_endpoint: c.configured_endpoint(),
                auth_header: c.auth_header.clone(),
                matching_actions,
                total_actions: c.actions.len(),
                total_triggers: c.triggers.len(),
            })
        } else {
            None
        }
    }

    pub fn search(&self, query: &str, limit: usize) -> Vec<ConnectorSearchHit> {
        let tokens: Vec<String> = query
            .to_ascii_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let max = limit.clamp(1, 50);
        match &self.storage {
            CatalogStorage::InMemory { connectors, .. } => {
                let mut scored: Vec<(u16, ConnectorSearchHit)> = Vec::new();
                for c in connectors {
                    if let Some(hit) = self.build_search_hit(c, &tokens) {
                        let mut score = compute_rank_score(c);
                        if !tokens.is_empty() && tokens.iter().any(|t| c.id.eq_ignore_ascii_case(t)) {
                            score = score.saturating_add(4_000);
                        }
                        scored.push((score, hit));
                    }
                }
                scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
                scored.into_iter().take(max).map(|(_, h)| h).collect()
            }
            CatalogStorage::IndexedShards(idx) => {
                let candidate_cap = (max * 4).max(40);
                let cand_indices = idx.top_candidate_indices(query, candidate_cap);
                let mut out = Vec::with_capacity(max);
                for ridx in cand_indices {
                    if let Some(c) = idx.read_record(ridx) {
                        if let Some(hit) = self.build_search_hit(&c, &tokens) {
                            out.push(hit);
                            if out.len() >= max {
                                break;
                            }
                        }
                    }
                }
                if out.is_empty() && !tokens.is_empty() && tokenize_query(query).is_empty() {
                    // Fallback only for 1-character queries that produce no indexed tokens
                    for rel in &idx.shard_names {
                        if let Ok(sf) = File::open(idx.base_dir.join(rel)) {
                            for line in BufReader::new(sf).lines().map_while(Result::ok) {
                                if let Ok(def) = serde_json::from_str::<ConnectorDef>(line.trim()) {
                                    if let Some(hit) = self.build_search_hit(&def, &tokens) {
                                        out.push(hit);
                                        if out.len() >= max {
                                            return out;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                out
            }
        }
    }

    /// Resolves `(resolved_url, http_method)` for a native connector action by combining
    /// explicit env/payload base URL overrides, the imported piece `base_url`, and `{param}`
    /// substitution from `payload`.
    pub fn resolve_request_target(
        &self,
        tool_id: &str,
        action_name: &str,
        payload: &Value,
        env_base_override: Option<&str>,
    ) -> Option<(String, String)> {
        let conn = self.get(tool_id)?;
        let action_opt = self.find_action(tool_id, action_name);
        let method = payload
            .get("method")
            .and_then(|v| v.as_str())
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"))
            .unwrap_or_else(|| {
                action_opt
                    .as_ref()
                    .map(|a| a.method.clone())
                    .unwrap_or_else(|| "POST".to_string())
            });

        let proxy_base = env_trimmed(PROXY_ENV_VAR).map(|base| {
            format!("{}/{}", base.trim_end_matches('/'), tool_id.trim())
        });
        let resolved_url = if env_base_override.is_some()
            || payload.get("base_url").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
        {
            None
        } else {
            proxy_base.or_else(|| conn.resolve_base_url())
        };

        let raw_base = env_base_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                payload
                    .get("base_url")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .or(resolved_url.as_deref())?;

        let raw_path = payload
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| action_opt.as_ref().and_then(|a| a.path.as_deref()));

        let final_url = match raw_path {
            Some(p) if p.starts_with("https://") || p.starts_with("http://") => {
                substitute_path_params(p, payload)
            }
            Some(p) => {
                let clean_base = raw_base.trim_end_matches('/');
                let sub = substitute_path_params(p, payload);
                if sub.starts_with('/') {
                    format!("{}{}", clean_base, sub)
                } else {
                    format!("{}/{}", clean_base, sub)
                }
            }
            None => raw_base.to_string(),
        };

        Some((final_url, method))
    }
}

fn substitute_path_params(template: &str, payload: &Value) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let key = after[..close].trim();
            if let Some(val) = payload.get(key).and_then(|v| {
                v.as_str()
                    .map(encode_path_param_value)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
                    .or_else(|| v.as_f64().map(|n| n.to_string()))
                    .or_else(|| v.as_bool().map(|b| b.to_string()))
                    .or_else(|| {
                        v.as_array().and_then(|arr| {
                            if arr.is_empty() {
                                return None;
                            }
                            let mut parts = Vec::with_capacity(arr.len());
                            for item in arr {
                                let s = item
                                    .as_str()
                                    .map(encode_path_param_value)
                                    .or_else(|| item.as_i64().map(|n| n.to_string()))
                                    .or_else(|| item.as_u64().map(|n| n.to_string()))
                                    .or_else(|| item.as_f64().map(|n| n.to_string()))
                                    .or_else(|| item.as_bool().map(|b| b.to_string()))?;
                                parts.push(s);
                            }
                            Some(parts.join(","))
                        })
                    })
            }) {
                out.push_str(&val);
            } else {
                out.push('{');
                out.push_str(key);
                out.push('}');
            }
            rest = &after[close + 1..];
        } else {
            out.push_str(&rest[open..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug)]
struct CatalogLazyProvider {
    catalog: Arc<ConnectorCatalog>,
    transport_cache: Mutex<HashMap<String, Arc<dyn UpstreamTransport>>>,
}

impl CatalogLazyProvider {
    fn transport_for(&self, connector_id: &str) -> Arc<dyn UpstreamTransport> {
        if let Ok(mut cache) = self.transport_cache.lock() {
            if let Some(existing) = cache.get(connector_id) {
                return Arc::clone(existing);
            }
            if cache.len() >= 2048 {
                cache.clear();
            }
            let created: Arc<dyn UpstreamTransport> = Arc::new(
                BuiltinConnectorTransport::new(connector_id.to_string())
                    .with_catalog(Arc::clone(&self.catalog)),
            );
            cache.insert(connector_id.to_string(), Arc::clone(&created));
            return created;
        }
        Arc::new(
            BuiltinConnectorTransport::new(connector_id.to_string())
                .with_catalog(Arc::clone(&self.catalog)),
        )
    }

    fn make_resolved(&self, conn: &ConnectorDef, action: &ConnectorActionDef) -> LazyResolvedTool {
        let proto = conn.effective_protocol();
        let cfg = McpUpstreamConfig {
            name: conn.id.clone(),
            command: None,
            args: None,
            env: None,
            url: None,
            headers: None,
            always_expose: AlwaysExpose::Bool(false),
            cost_ledger: None,
            cost_per_call: None,
        };
        let transport = self.transport_for(&conn.id);
        LazyResolvedTool {
            upstream_name: conn.id.clone(),
            original_tool_name: action.name.clone(),
            config: cfg,
            transport,
            definition: ToolDefinition {
                name: action.name.clone(),
                description: format!(
                    "[{}] {} ({} {})",
                    proto.as_str(),
                    action.description,
                    action.method,
                    action.path.as_deref().unwrap_or("/")
                ),
                input_schema: conn.effective_input_schema(action),
            },
        }
    }
}

impl LazyCatalogProvider for CatalogLazyProvider {
    fn total_tools_count(&self) -> usize {
        self.catalog.total_actions_count()
    }

    fn search_tools(&self, query: &str, limit: usize) -> Vec<LazyResolvedTool> {
        let hits = self.catalog.search(query, limit.clamp(1, 50));
        let mut out = Vec::with_capacity(limit);
        for hit in hits {
            if out.len() >= limit {
                break;
            }
            let Some(conn) = self.catalog.get(&hit.id) else {
                continue;
            };
            let preferred_names: Vec<&str> = hit.matching_actions.iter().map(String::as_str).collect();
            for aname in preferred_names {
                if let Some(act) = conn.actions.iter().find(|a| a.name == aname) {
                    out.push(self.make_resolved(&conn, act));
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
            for act in &conn.actions {
                if !hit.matching_actions.iter().any(|m| m == &act.name) {
                    out.push(self.make_resolved(&conn, act));
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
        out
    }

    fn resolve_tool(&self, upstream_name: &str, original_tool_name: &str) -> Option<LazyResolvedTool> {
        let conn = self.catalog.get(upstream_name)?;
        let norm = normalize_name(original_tool_name);
        let snake = camel_to_snake(original_tool_name);
        let act = conn
            .actions
            .iter()
            .find(|a| a.name == original_tool_name || normalize_name(&a.name) == norm || a.name == snake)?;
        Some(self.make_resolved(&conn, act))
    }
}

/// Attaches the on-disk [`ConnectorCatalog`] lazily to `multiplexer` in O(1) time without
/// allocating tool definitions in RAM, returning the total indexed action count.
pub fn register_builtin_connectors_lazily(multiplexer: &McpMultiplexer) -> usize {
    let provider: Arc<dyn LazyCatalogProvider> = Arc::new(CatalogLazyProvider {
        catalog: Arc::clone(ConnectorCatalog::global_arc()),
        transport_cache: Mutex::new(HashMap::new()),
    });
    multiplexer.set_lazy_catalog(provider)
}
