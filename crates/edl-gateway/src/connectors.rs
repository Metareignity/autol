#![forbid(unsafe_code)]

use crate::multiplexer::{
    parse_mcp_jsonrpc_http_body, AlwaysExpose, LazyCatalogProvider, LazyResolvedTool,
    McpMultiplexer, McpUpstreamConfig, ToolDefinition, UpstreamTransport,
};
use crate::outbox::{
    execute_with_oauth_retry, resolve_auth_headers_for, DnsPinnedCurlTransport,
    EgressHttpTransport, HttpDispatchCtx,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const CATALOG_ENV_VAR: &str = "EDSC_CONNECTORS_CATALOG";
const PROXY_ENV_VAR: &str = "EDSC_CONNECTOR_PROXY_URL";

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
struct RawCatalogFile {
    version: u32,
    connectors: Vec<ConnectorDef>,
}

#[derive(Debug, Deserialize)]
struct CatalogManifestFile {
    version: u32,
    #[serde(default)]
    total_connectors: usize,
    shards: Vec<String>,
}

const INDEX_MAGIC: &[u8; 8] = b"AUTOLIDX";
const INDEX_VERSION: u32 = 3;
const HEADER_SIZE: usize = 80;
const RECORD_STRIDE: usize = 24;
const LOOKUP_STRIDE: usize = 12;
const VOCAB_STRIDE: usize = 18;
const LRU_CACHE_CAP: usize = 512;

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn read_u16_le(slice: &[u8], off: usize) -> u16 {
    let arr: [u8; 2] = slice[off..off + 2].try_into().unwrap_or([0; 2]);
    u16::from_le_bytes(arr)
}

fn read_u32_le(slice: &[u8], off: usize) -> u32 {
    let arr: [u8; 4] = slice[off..off + 4].try_into().unwrap_or([0; 4]);
    u32::from_le_bytes(arr)
}

fn read_u64_le(slice: &[u8], off: usize) -> u64 {
    let arr: [u8; 8] = slice[off..off + 8].try_into().unwrap_or([0; 8]);
    u64::from_le_bytes(arr)
}

fn protocol_code(p: ConnectorProtocol) -> u16 {
    match p {
        ConnectorProtocol::Http => 0,
        ConnectorProtocol::Mcp => 1,
        ConnectorProtocol::Container => 2,
        ConnectorProtocol::Cli => 3,
        ConnectorProtocol::PackageRunner => 4,
        ConnectorProtocol::Kubernetes => 5,
    }
}

fn compute_rank_score(def: &ConnectorDef) -> u16 {
    let mut score: u32 = 0;
    if def.configured_endpoint() {
        score += 200;
    }
    let has_schema = def.actions.iter().any(|a| a.input_schema.is_some());
    if has_schema {
        score += 150;
    }
    if def.auth_spec.is_some() {
        score += 100;
    }
    if matches!(def.effective_protocol(), ConnectorProtocol::Http | ConnectorProtocol::Mcp) {
        score += 60;
    }
    score += (def.actions.len().min(20) as u32) * 5;
    if !def.triggers.is_empty() {
        score += 20;
    }
    if def.id.len() <= 16 && !def.id.contains('_') {
        score += 80;
    }
    score.min(u16::MAX as u32) as u16
}

fn push_ascii_tokens(raw: &str, split_camel: bool, max_words: usize, out: &mut HashSet<String>) {
    let mut cur = String::new();
    let mut emitted = 0usize;
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            if split_camel
                && !cur.is_empty()
                && b.is_ascii_uppercase()
                && bytes.get(i.wrapping_sub(1)).is_some_and(|p| p.is_ascii_lowercase())
            {
                if cur.len() >= 2 {
                    out.insert(cur.clone());
                    emitted += 1;
                    if emitted >= max_words {
                        return;
                    }
                }
                cur.clear();
            }
            cur.push(b.to_ascii_lowercase() as char);
        } else if !cur.is_empty() {
            if cur.len() >= 2 {
                out.insert(cur.clone());
                emitted += 1;
                if emitted >= max_words {
                    return;
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 && emitted < max_words {
        out.insert(cur);
    }
}

fn tokenize_connector_for_index(def: &ConnectorDef) -> Vec<String> {
    let mut toks = HashSet::new();
    push_ascii_tokens(&def.id, false, 12, &mut toks);
    push_ascii_tokens(&def.display_name, true, 12, &mut toks);
    for cat in &def.categories {
        push_ascii_tokens(cat, false, 4, &mut toks);
    }
    for act in def.actions.iter().take(12) {
        push_ascii_tokens(&act.name, true, 6, &mut toks);
        push_ascii_tokens(&act.name, false, 2, &mut toks);
        if toks.len() >= 38 {
            break;
        }
    }
    push_ascii_tokens(&def.description, false, 10, &mut toks);
    toks.into_iter().take(42).collect()
}

fn tokenize_query(query: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in query.as_bytes() {
        if b.is_ascii_alphanumeric() {
            cur.push(b.to_ascii_lowercase() as char);
        } else if !cur.is_empty() {
            if cur.len() >= 2 && seen.insert(cur.clone()) {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 && seen.insert(cur.clone()) {
        out.push(cur);
    }
    out
}

#[derive(Debug)]
struct IndexHeader {
    connector_count: usize,
    manifest_fingerprint: u64,
    shard_count: usize,
    enriched_schema_count: usize,
    oauth_token_url_count: usize,
    vocab_count: usize,
    total_actions: usize,
    total_triggers: usize,
    top_ranked_count: usize,
    postings_offset: u64,
    pool_len: usize,
}

impl IndexHeader {
    fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEADER_SIZE || &buf[0..8] != INDEX_MAGIC {
            return None;
        }
        let version = read_u32_le(buf, 8);
        if version != INDEX_VERSION {
            return None;
        }
        Some(Self {
            connector_count: read_u32_le(buf, 12) as usize,
            manifest_fingerprint: read_u64_le(buf, 16),
            shard_count: read_u32_le(buf, 24) as usize,
            enriched_schema_count: read_u32_le(buf, 28) as usize,
            oauth_token_url_count: read_u32_le(buf, 32) as usize,
            vocab_count: read_u32_le(buf, 36) as usize,
            total_actions: read_u64_le(buf, 40) as usize,
            total_triggers: read_u64_le(buf, 48) as usize,
            top_ranked_count: read_u32_le(buf, 56) as usize,
            postings_offset: read_u64_le(buf, 64),
            pool_len: read_u64_le(buf, 72) as usize,
        })
    }

    fn records_offset(&self) -> usize {
        HEADER_SIZE
    }
    fn id_lookup_offset(&self) -> usize {
        self.records_offset() + self.connector_count * RECORD_STRIDE
    }
    fn top_ranked_offset(&self) -> usize {
        self.id_lookup_offset() + self.connector_count * LOOKUP_STRIDE
    }
    fn vocab_offset(&self) -> usize {
        self.top_ranked_offset() + self.top_ranked_count * 4
    }
    fn pool_offset(&self) -> usize {
        self.vocab_offset() + self.vocab_count * VOCAB_STRIDE
    }
    fn expected_table_bytes(&self) -> usize {
        self.pool_offset() + self.pool_len
    }
}

#[derive(Debug, Default)]
struct LruCache {
    map: HashMap<usize, Arc<ConnectorDef>>,
    order: VecDeque<usize>,
}

impl LruCache {
    fn get(&self, idx: usize) -> Option<Arc<ConnectorDef>> {
        self.map.get(&idx).cloned()
    }

    fn insert(&mut self, idx: usize, val: Arc<ConnectorDef>) {
        if self.map.contains_key(&idx) {
            return;
        }
        if self.order.len() >= LRU_CACHE_CAP {
            if let Some(evict) = self.order.pop_front() {
                self.map.remove(&evict);
            }
        }
        self.order.push_back(idx);
        self.map.insert(idx, val);
    }
}

#[derive(Debug)]
struct IndexHandles {
    index_file: Option<File>,
    shard_files: HashMap<u16, File>,
    postings_mem: Option<Vec<u8>>,
}

#[derive(Debug)]
struct DiskShardIndex {
    base_dir: PathBuf,
    shard_names: Vec<String>,
    header: IndexHeader,
    tables: Vec<u8>,
    handles: Mutex<IndexHandles>,
    lru: Mutex<LruCache>,
}

impl DiskShardIndex {
    fn compute_fingerprint(base_dir: &Path, mf: &CatalogManifestFile) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        };
        mix(&(mf.total_connectors as u64).to_le_bytes());
        mix(&(mf.shards.len() as u64).to_le_bytes());
        for rel in &mf.shards {
            mix(rel.as_bytes());
            let sz = std::fs::metadata(base_dir.join(rel))
                .map(|m| m.len())
                .unwrap_or(0);
            mix(&sz.to_le_bytes());
        }
        h
    }

    fn open_if_fresh(
        base_dir: &Path,
        mf: &CatalogManifestFile,
        fingerprint: u64,
    ) -> Option<Self> {
        let idx_path = base_dir.join("catalog.idx");
        let mut f = File::open(&idx_path).ok()?;
        let mut hdr_buf = [0u8; HEADER_SIZE];
        f.read_exact(&mut hdr_buf).ok()?;
        let header = IndexHeader::parse(&hdr_buf)?;
        if header.manifest_fingerprint != fingerprint || header.shard_count != mf.shards.len() {
            return None;
        }
        let table_len = header.expected_table_bytes();
        if table_len < HEADER_SIZE || (table_len as u64) > header.postings_offset {
            return None;
        }
        let mut tables = vec![0u8; table_len];
        tables[..HEADER_SIZE].copy_from_slice(&hdr_buf);
        f.read_exact(&mut tables[HEADER_SIZE..]).ok()?;
        Some(Self {
            base_dir: base_dir.to_path_buf(),
            shard_names: mf.shards.clone(),
            header,
            tables,
            handles: Mutex::new(IndexHandles {
                index_file: Some(f),
                shard_files: HashMap::new(),
                postings_mem: None,
            }),
            lru: Mutex::new(LruCache::default()),
        })
    }

    fn build_and_open(
        base_dir: &Path,
        mf: &CatalogManifestFile,
        fingerprint: u64,
    ) -> Result<Self, serde_json::Error> {
        let cap = mf.total_connectors.max(64);
        let mut records = Vec::with_capacity(cap * RECORD_STRIDE);
        let mut id_lookup: Vec<(u64, u32)> = Vec::with_capacity(cap);
        let mut pool: Vec<u8> = Vec::with_capacity(cap * 28);
        let mut vocab_map: HashMap<String, Vec<u32>> = HashMap::new();
        let mut rank_list: Vec<(u16, u16, u32)> = Vec::with_capacity(cap);

        let mut total_actions: u64 = 0;
        let mut total_triggers: u64 = 0;
        let mut enriched_schema_count: u32 = 0;
        let mut oauth_token_url_count: u32 = 0;
        let mut rec_idx: u32 = 0;

        for (shard_idx_usize, rel) in mf.shards.iter().enumerate() {
            let shard_idx = shard_idx_usize as u16;
            let sf = File::open(base_dir.join(rel)).map_err(serde_json::Error::io)?;
            let mut reader = BufReader::new(sf);
            let mut offset: u64 = 0;
            let mut line_buf = Vec::with_capacity(2048);
            loop {
                line_buf.clear();
                let n = reader.read_until(b'\n', &mut line_buf).map_err(serde_json::Error::io)?;
                if n == 0 {
                    break;
                }
                let mut slice = line_buf.as_slice();
                if slice.ends_with(b"\n") {
                    slice = &slice[..slice.len() - 1];
                }
                if slice.ends_with(b"\r") {
                    slice = &slice[..slice.len() - 1];
                }
                if slice.is_empty() {
                    offset += n as u64;
                    continue;
                }
                let def: ConnectorDef = serde_json::from_slice(slice)?;

                total_actions += def.actions.len() as u64;
                total_triggers += def.triggers.len() as u64;
                let has_schema = def.actions.iter().any(|a| a.input_schema.is_some());
                if has_schema {
                    enriched_schema_count += 1;
                }
                let has_oauth_url = def.oauth_endpoints_configured
                    || def.auth_spec.as_deref().is_some_and(|a| a.token_url.is_some());
                if has_oauth_url {
                    oauth_token_url_count += 1;
                }
                let proto = def.effective_protocol();
                let rank_score = compute_rank_score(&def);
                let mut flags = protocol_code(proto) & 0x07;
                if def.configured_endpoint() {
                    flags |= 1 << 3;
                }
                if has_schema {
                    flags |= 1 << 4;
                }
                if def.auth_spec.is_some() {
                    flags |= 1 << 5;
                }
                if has_oauth_url {
                    flags |= 1 << 6;
                }

                let id_low = def.id.to_ascii_lowercase();
                let id_off = pool.len() as u32;
                let id_len = id_low.len().min(u16::MAX as usize) as u16;
                pool.extend_from_slice(&id_low.as_bytes()[..id_len as usize]);

                records.extend_from_slice(&shard_idx.to_le_bytes());
                records.extend_from_slice(&offset.to_le_bytes());
                records.extend_from_slice(&(slice.len() as u32).to_le_bytes());
                records.extend_from_slice(&rank_score.to_le_bytes());
                records.extend_from_slice(&flags.to_le_bytes());
                records.extend_from_slice(&id_off.to_le_bytes());
                records.extend_from_slice(&id_len.to_le_bytes());

                id_lookup.push((fnv1a_64(id_low.as_bytes()), rec_idx));
                rank_list.push((rank_score, id_len, rec_idx));

                for tok in tokenize_connector_for_index(&def) {
                    vocab_map.entry(tok).or_default().push(rec_idx);
                }

                rec_idx += 1;
                offset += n as u64;
            }
        }

        id_lookup.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        rank_list.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
        let top_ranked_count = rank_list.len().min(200);
        let mut top_ranked_bytes = Vec::with_capacity(top_ranked_count * 4);
        for &(_, _, idx) in rank_list.iter().take(top_ranked_count) {
            top_ranked_bytes.extend_from_slice(&idx.to_le_bytes());
        }

        let mut vocab_keys: Vec<String> = vocab_map.keys().cloned().collect();
        vocab_keys.sort_unstable();
        let mut vocab_bytes = Vec::with_capacity(vocab_keys.len() * VOCAB_STRIDE);
        let mut postings_bytes = Vec::new();
        for tok in &vocab_keys {
            let mut list = vocab_map.remove(tok).unwrap_or_default();
            list.sort_unstable_by(|&a, &b| {
                let ra = read_u16_le(&records, (a as usize) * RECORD_STRIDE + 14);
                let rb = read_u16_le(&records, (b as usize) * RECORD_STRIDE + 14);
                rb.cmp(&ra).then_with(|| a.cmp(&b))
            });
            let tok_off = pool.len() as u32;
            let tok_len = tok.len().min(u16::MAX as usize) as u16;
            pool.extend_from_slice(&tok.as_bytes()[..tok_len as usize]);
            let postings_rel_off = postings_bytes.len() as u64;
            let count = list.len() as u32;
            for idx in list {
                postings_bytes.extend_from_slice(&idx.to_le_bytes());
            }
            vocab_bytes.extend_from_slice(&tok_off.to_le_bytes());
            vocab_bytes.extend_from_slice(&tok_len.to_le_bytes());
            vocab_bytes.extend_from_slice(&count.to_le_bytes());
            vocab_bytes.extend_from_slice(&postings_rel_off.to_le_bytes());
        }

        let connector_count = rec_idx as usize;
        let vocab_count = vocab_keys.len();
        let pool_len = pool.len();
        let postings_offset = (HEADER_SIZE
            + records.len()
            + id_lookup.len() * LOOKUP_STRIDE
            + top_ranked_bytes.len()
            + vocab_bytes.len()
            + pool_len) as u64;

        let mut hdr = [0u8; HEADER_SIZE];
        hdr[0..8].copy_from_slice(INDEX_MAGIC);
        hdr[8..12].copy_from_slice(&INDEX_VERSION.to_le_bytes());
        hdr[12..16].copy_from_slice(&(connector_count as u32).to_le_bytes());
        hdr[16..24].copy_from_slice(&fingerprint.to_le_bytes());
        hdr[24..28].copy_from_slice(&(mf.shards.len() as u32).to_le_bytes());
        hdr[28..32].copy_from_slice(&enriched_schema_count.to_le_bytes());
        hdr[32..36].copy_from_slice(&oauth_token_url_count.to_le_bytes());
        hdr[36..40].copy_from_slice(&(vocab_count as u32).to_le_bytes());
        hdr[40..48].copy_from_slice(&total_actions.to_le_bytes());
        hdr[48..56].copy_from_slice(&total_triggers.to_le_bytes());
        hdr[56..60].copy_from_slice(&(top_ranked_count as u32).to_le_bytes());
        hdr[64..72].copy_from_slice(&postings_offset.to_le_bytes());
        hdr[72..80].copy_from_slice(&(pool_len as u64).to_le_bytes());

        let mut tables = Vec::with_capacity(postings_offset as usize);
        tables.extend_from_slice(&hdr);
        tables.extend_from_slice(&records);
        for (h, idx) in &id_lookup {
            tables.extend_from_slice(&h.to_le_bytes());
            tables.extend_from_slice(&idx.to_le_bytes());
        }
        tables.extend_from_slice(&top_ranked_bytes);
        tables.extend_from_slice(&vocab_bytes);
        tables.extend_from_slice(&pool);

        let header = IndexHeader::parse(&hdr).expect("valid constructed index header");
        let final_path = base_dir.join("catalog.idx");
        let mut combined = Vec::with_capacity(tables.len() + postings_bytes.len());
        combined.extend_from_slice(&tables);
        combined.extend_from_slice(&postings_bytes);
        let persisted_file = edl_storage::write_atomic(&final_path, &combined)
            .ok()
            .and_then(|()| File::open(&final_path).ok());
        let postings_mem = if persisted_file.is_none() {
            Some(postings_bytes)
        } else {
            None
        };

        Ok(Self {
            base_dir: base_dir.to_path_buf(),
            shard_names: mf.shards.clone(),
            header,
            tables,
            handles: Mutex::new(IndexHandles {
                index_file: persisted_file,
                shard_files: HashMap::new(),
                postings_mem,
            }),
            lru: Mutex::new(LruCache::default()),
        })
    }

    fn record_slice(&self, idx: usize) -> &[u8] {
        let base = self.header.records_offset() + idx * RECORD_STRIDE;
        &self.tables[base..base + RECORD_STRIDE]
    }

    fn record_id_bytes(&self, idx: usize) -> &[u8] {
        let r = self.record_slice(idx);
        let off = read_u32_le(r, 18) as usize;
        let len = read_u16_le(r, 22) as usize;
        let start = self.header.pool_offset() + off;
        &self.tables[start..start + len]
    }

    fn record_rank_score(&self, idx: usize) -> u16 {
        read_u16_le(self.record_slice(idx), 14)
    }

    fn lookup_hash_table(&self, table_offset: usize, needle: &[u8]) -> Option<usize> {
        let count = self.header.connector_count;
        if count == 0 {
            return None;
        }
        let target_h = fnv1a_64(needle);
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let h = read_u64_le(&self.tables, table_offset + mid * LOOKUP_STRIDE);
            if h < target_h {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut pos = lo;
        while pos < count {
            let entry_off = table_offset + pos * LOOKUP_STRIDE;
            let h = read_u64_le(&self.tables, entry_off);
            if h != target_h {
                break;
            }
            let ridx = read_u32_le(&self.tables, entry_off + 8) as usize;
            if self.record_id_bytes(ridx) == needle {
                return Some(ridx);
            }
            pos += 1;
        }
        None
    }

    fn lookup_idx(&self, exact_low: &str, norm: &str) -> Option<usize> {
        let off = self.header.id_lookup_offset();
        self.lookup_hash_table(off, exact_low.as_bytes())
            .or_else(|| self.lookup_hash_table(off, norm.as_bytes()))
    }

    fn read_record(&self, idx: usize) -> Option<Arc<ConnectorDef>> {
        if idx >= self.header.connector_count {
            return None;
        }
        if let Ok(cache) = self.lru.lock() {
            if let Some(hit) = cache.get(idx) {
                return Some(hit);
            }
        }
        let r = self.record_slice(idx);
        let shard_idx = read_u16_le(r, 0);
        let byte_offset = read_u64_le(r, 2);
        let byte_len = read_u32_le(r, 10) as usize;
        let shard_rel = self.shard_names.get(shard_idx as usize)?.as_str();

        let mut line_buf = vec![0u8; byte_len];
        {
            let mut guard = self.handles.lock().ok()?;
            let sf = match guard.shard_files.entry(shard_idx) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    let sf = File::open(self.base_dir.join(shard_rel)).ok()?;
                    v.insert(sf)
                }
            };
            sf.seek(SeekFrom::Start(byte_offset)).ok()?;
            sf.read_exact(&mut line_buf).ok()?;
        }
        let def: ConnectorDef = serde_json::from_slice(&line_buf).ok()?;
        let arc = Arc::new(def);
        if let Ok(mut cache) = self.lru.lock() {
            cache.insert(idx, Arc::clone(&arc));
        }
        Some(arc)
    }

    fn vocab_token_bytes(&self, vidx: usize) -> &[u8] {
        let base = self.header.vocab_offset() + vidx * VOCAB_STRIDE;
        let off = read_u32_le(&self.tables, base) as usize;
        let len = read_u16_le(&self.tables, base + 4) as usize;
        let start = self.header.pool_offset() + off;
        &self.tables[start..start + len]
    }

    fn vocab_posting_meta(&self, vidx: usize) -> (u32, u64) {
        let base = self.header.vocab_offset() + vidx * VOCAB_STRIDE;
        let count = read_u32_le(&self.tables, base + 6);
        let rel_off = read_u64_le(&self.tables, base + 10);
        (count, rel_off)
    }

    fn read_postings_slice(&self, rel_off: u64, take_count: usize) -> Vec<u32> {
        let byte_len = take_count * 4;
        let mut raw = vec![0u8; byte_len];
        if let Ok(mut guard) = self.handles.lock() {
            if let Some(ref mem) = guard.postings_mem {
                let s = rel_off as usize;
                let e = (s + byte_len).min(mem.len());
                if s < e {
                    let actual = (e - s) / 4;
                    return (0..actual).map(|i| read_u32_le(mem, s + i * 4)).collect();
                }
                return Vec::new();
            }
            if let Some(ref mut f) = guard.index_file {
                if f.seek(SeekFrom::Start(self.header.postings_offset + rel_off)).is_ok()
                    && f.read_exact(&mut raw).is_ok()
                {
                    return (0..take_count).map(|i| read_u32_le(&raw, i * 4)).collect();
                }
            }
        }
        Vec::new()
    }

    fn find_vocab_matches(&self, qtok: &str, max_prefix_terms: usize) -> Vec<(bool, u32, u64)> {
        let count = self.header.vocab_count;
        if count == 0 {
            return Vec::new();
        }
        let target = qtok.as_bytes();
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.vocab_token_bytes(mid) < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut out = Vec::new();
        let mut pos = lo;
        while pos < count && out.len() < max_prefix_terms {
            let tbytes = self.vocab_token_bytes(pos);
            if !tbytes.starts_with(target) {
                break;
            }
            let (cnt, rel) = self.vocab_posting_meta(pos);
            out.push((tbytes == target, cnt, rel));
            pos += 1;
        }
        out
    }

    fn top_candidate_indices(&self, query: &str, max_candidates: usize) -> Vec<usize> {
        let qtoks = tokenize_query(query);
        if qtoks.is_empty() {
            let base = self.header.top_ranked_offset();
            let take = self.header.top_ranked_count.min(max_candidates);
            return (0..take)
                .map(|i| read_u32_le(&self.tables, base + i * 4) as usize)
                .collect();
        }

        // Accumulate (hit_mask, total_score) per candidate record index
        let mut scores: HashMap<usize, (u32, u32)> = HashMap::new();
        let max_q = qtoks.len().min(16);
        for (ti, qtok) in qtoks.iter().take(max_q).enumerate() {
            let bit = 1u32 << ti;
            let matches = self.find_vocab_matches(qtok, 12);
            let mut per_term_budget = if matches.iter().any(|m| m.0) { 3000 } else { 2000 };
            // Sort exact token match first before prefix extensions
            let mut ordered = matches;
            ordered.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            for (is_exact, cnt, rel) in ordered {
                if per_term_budget == 0 {
                    break;
                }
                let take = (cnt as usize).min(per_term_budget);
                per_term_budget -= take;
                let exact_bonus = if is_exact { 500u32 } else { 0 };
                for ridx_u32 in self.read_postings_slice(rel, take) {
                    let ridx = ridx_u32 as usize;
                    let entry = scores.entry(ridx).or_insert((0, 0));
                    if (entry.0 & bit) == 0 {
                        entry.0 |= bit;
                        entry.1 = entry.1.saturating_add(5_000 + exact_bonus);
                    }
                }
            }
        }

        let all_bits = if max_q >= 32 { u32::MAX } else { (1u32 << max_q) - 1 };
        let mut ranked: Vec<(u32, usize)> = scores
            .into_iter()
            .map(|(ridx, (mask, base_s))| {
                let mut total = base_s + self.record_rank_score(ridx) as u32;
                if mask == all_bits {
                    total = total.saturating_add(50_000);
                }
                let id_str = std::str::from_utf8(self.record_id_bytes(ridx)).unwrap_or("");
                if qtoks.iter().any(|qt| id_str == qt) {
                    total = total.saturating_add(4_000);
                } else if qtoks.iter().any(|qt| id_str.starts_with(qt)) {
                    total = total.saturating_add(1_500);
                }
                (total, ridx)
            })
            .collect();
        ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        ranked.into_iter().take(max_candidates).map(|(_, i)| i).collect()
    }
}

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

fn normalize_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace(['-', ' '], "_")
}

fn camel_to_snake(raw: &str) -> String {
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

fn encode_path_param_value(raw: &str) -> String {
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

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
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

fn extract_path_params(path: &str) -> Vec<String> {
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

#[derive(Debug, Clone)]
struct CachedOAuthToken {
    access_token: String,
    expires_at: Instant,
}

static OAUTH2_TOKEN_CACHE: OnceLock<Mutex<HashMap<String, CachedOAuthToken>>> = OnceLock::new();

fn env_trimmed(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
}

fn url_encode_component(raw: &str) -> String {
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

/// Request passed to a [`ConnectorProcessRunner`] without shell interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRunnerRequest {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Vec<u8>,
    pub timeout_ms: u64,
}

/// Output captured from a [`ConnectorProcessRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRunnerOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Abstraction over sandboxed subprocess execution for CLI, container, Kubernetes, and package
/// connectors, mirroring [`EgressHttpTransport`].
pub trait ConnectorProcessRunner: Send + Sync + std::fmt::Debug {
    fn run(&self, req: &ProcessRunnerRequest) -> Result<ProcessRunnerOutput, String>;
}

const FORBIDDEN_SHELL_BINS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
];

fn validate_program_identifier(program: &str) -> Result<(), String> {
    let trimmed = program.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("RUNNER_INVALID_PROGRAM: empty or control characters in program".to_string());
    }
    let file_name = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if FORBIDDEN_SHELL_BINS.contains(&file_name.as_str()) {
        return Err(format!(
            "RUNNER_SHELL_FORBIDDEN: direct binary execution only (shell '{}' blocked)",
            file_name
        ));
    }
    Ok(())
}

pub(crate) fn is_secret_env_key(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    up.starts_with("WEBHOOK_")
        || up.starts_with("GITEA_ACCESS_TOKEN")
        || up.ends_with("_SECRET")
        || up.ends_with("_API_KEY")
        || up.ends_with("_TOKEN")
        || up.ends_with("_PRIVATE_KEY")
        || up.contains("KMS_KEK")
        || up.contains("MESH_KEY")
        || up.contains("CLIENT_SECRET")
        || up.contains("REFRESH_TOKEN")
}

/// Production direct-exec subprocess runner: zero shell invocation, strips control-plane secrets
/// from the child environment, and enforces bounded execution timeouts.
#[derive(Debug, Default)]
pub struct SandboxedProcessRunner;

impl ConnectorProcessRunner for SandboxedProcessRunner {
    fn run(&self, req: &ProcessRunnerRequest) -> Result<ProcessRunnerOutput, String> {
        validate_program_identifier(&req.program)?;
        for arg in &req.args {
            if arg.contains('\0') {
                return Err("RUNNER_INVALID_ARG: NUL byte in process argument".to_string());
            }
        }
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args);
        for (k, _) in std::env::vars() {
            if is_secret_env_key(&k) {
                cmd.env_remove(&k);
            }
        }
        cmd.stdin(if req.stdin.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        });
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("RUNNER_SPAWN_FAILED ({}): {}", req.program, e))?;
        if !req.stdin.is_empty() {
            if let Some(mut stdin_pipe) = child.stdin.take() {
                stdin_pipe
                    .write_all(&req.stdin)
                    .map_err(|e| format!("RUNNER_STDIN_ERROR: {}", e))?;
            }
        }
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        let timeout = Duration::from_millis(req.timeout_ms.clamp(100, 120_000));
        let out = rx
            .recv_timeout(timeout)
            .map_err(|_| format!("RUNNER_TIMEOUT: '{}' exceeded {}ms", req.program, timeout.as_millis()))?
            .map_err(|e| format!("RUNNER_WAIT_FAILED: {}", e))?;
        Ok(ProcessRunnerOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Deterministic test recorder for [`ConnectorProcessRunner`].
#[derive(Debug, Default)]
pub struct RecordingProcessRunner {
    calls: Mutex<Vec<ProcessRunnerRequest>>,
    canned_stdout: String,
    exit_code: i32,
}

impl RecordingProcessRunner {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            canned_stdout: stdout.into(),
            exit_code: 0,
        }
    }

    pub fn failing(exit_code: i32, stderr_msg: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            canned_stdout: stderr_msg.into(),
            exit_code,
        }
    }

    pub fn recorded_calls(&self) -> Vec<ProcessRunnerRequest> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ConnectorProcessRunner for RecordingProcessRunner {
    fn run(&self, req: &ProcessRunnerRequest) -> Result<ProcessRunnerOutput, String> {
        validate_program_identifier(&req.program)?;
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(req.clone());
        }
        if self.exit_code == 0 {
            Ok(ProcessRunnerOutput {
                exit_code: 0,
                stdout: self.canned_stdout.clone(),
                stderr: String::new(),
            })
        } else {
            Ok(ProcessRunnerOutput {
                exit_code: self.exit_code,
                stdout: String::new(),
                stderr: self.canned_stdout.clone(),
            })
        }
    }
}

static SHARED_HTTP_TRANSPORT: OnceLock<Arc<dyn EgressHttpTransport>> = OnceLock::new();
static SHARED_PROCESS_RUNNER: OnceLock<Arc<dyn ConnectorProcessRunner>> = OnceLock::new();

fn default_http_transport() -> Arc<dyn EgressHttpTransport> {
    Arc::clone(SHARED_HTTP_TRANSPORT.get_or_init(|| Arc::new(DnsPinnedCurlTransport::new(false))))
}

fn default_process_runner() -> Arc<dyn ConnectorProcessRunner> {
    Arc::clone(SHARED_PROCESS_RUNNER.get_or_init(|| Arc::new(SandboxedProcessRunner)))
}

fn env_flag_enabled(var: &str) -> bool {
    env_trimmed(var).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn is_safe_identifier_token(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains("..")
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@')
        })
}

fn extract_string_args(arguments: &Value) -> Result<Vec<String>, String> {
    let Some(arr) = arguments.get("args").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err("INVALID_CONNECTOR_ARGS: 'args' elements must be strings".to_string());
        };
        if s.contains('\0') {
            return Err("INVALID_CONNECTOR_ARGS: NUL byte in 'args'".to_string());
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn extract_stdin_bytes(arguments: &Value) -> Vec<u8> {
    if let Some(s) = arguments.get("stdin").and_then(|v| v.as_str()) {
        return s.as_bytes().to_vec();
    }
    if let Some(inp) = arguments.get("input") {
        if !inp.is_null() {
            return serde_json::to_vec(inp).unwrap_or_default();
        }
    }
    Vec::new()
}

/// Native Rust transport bridging `McpMultiplexer` (`always_expose: false`, `mcp_tool_search`)
/// to any connector + action in [`ConnectorCatalog`] across HTTP, MCP JSON-RPC, sandboxed
/// container, CLI, Kubernetes CRD, and package-runner protocols.
#[derive(Debug)]
pub struct BuiltinConnectorTransport {
    pub connector_id: String,
    catalog: Option<Arc<ConnectorCatalog>>,
    vault: Option<Arc<crate::vault::ConnectorVault>>,
    transport: Arc<dyn EgressHttpTransport>,
    runner: Arc<dyn ConnectorProcessRunner>,
    local_runners_override: Option<bool>,
    epoch_override_sec: Option<u64>,
}

impl BuiltinConnectorTransport {
    pub fn new(connector_id: impl Into<String>) -> Self {
        Self {
            connector_id: connector_id.into(),
            catalog: None,
            vault: None,
            transport: default_http_transport(),
            runner: default_process_runner(),
            local_runners_override: None,
            epoch_override_sec: None,
        }
    }

    pub fn with_catalog(mut self, catalog: Arc<ConnectorCatalog>) -> Self {
        self.catalog = Some(catalog);
        self
    }

    pub fn with_vault(mut self, vault: Arc<crate::vault::ConnectorVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    pub fn with_http_transport(mut self, transport: Arc<dyn EgressHttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_process_runner(mut self, runner: Arc<dyn ConnectorProcessRunner>) -> Self {
        self.runner = runner;
        self
    }

    pub fn with_local_runners_enabled(mut self, enabled: bool) -> Self {
        self.local_runners_override = Some(enabled);
        self
    }

    pub fn with_epoch_sec(mut self, epoch_sec: u64) -> Self {
        self.epoch_override_sec = Some(epoch_sec);
        self
    }

    fn catalog_ref(&self) -> &ConnectorCatalog {
        self.catalog
            .as_deref()
            .unwrap_or_else(|| ConnectorCatalog::global())
    }

    fn vault_ref(&self) -> Option<Arc<crate::vault::ConnectorVault>> {
        self.vault.clone().or_else(crate::vault::global_connector_vault)
    }

    fn current_epoch_sec(&self) -> u64 {
        self.epoch_override_sec.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        })
    }

    fn resolve_auth_headers(&self, _def: &ConnectorDef) -> Vec<(String, String)> {
        let vault_arc = self.vault_ref();
        resolve_auth_headers_for(
            &self.connector_id,
            vault_arc.as_deref(),
            self.catalog_ref(),
            &*self.transport,
        )
    }

    fn local_runner_enabled(&self, env_var: &str) -> bool {
        self.local_runners_override
            .unwrap_or_else(|| env_flag_enabled(env_var) || env_flag_enabled("EDSC_ENABLE_LOCAL_RUNNERS"))
    }

    fn execute_http_target(
        &self,
        def: &ConnectorDef,
        url: &str,
        method: &str,
        arguments: &Value,
    ) -> Result<Value, String> {
        let base_headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let body = if method == "GET" {
            Vec::new()
        } else if let Some(b) = arguments.get("body") {
            serde_json::to_vec(b).map_err(|e| e.to_string())?
        } else {
            serde_json::to_vec(arguments).map_err(|e| e.to_string())?
        };
        let vault_arc = self.vault_ref();
        let explicit_url = env_trimmed(&format!("EDSC_CONNECTOR_{}_URL", self.connector_id.to_ascii_uppercase())).is_some()
            || arguments.get("endpoint").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
            || arguments.get("base_url").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
            || vault_arc.as_ref().and_then(|v| v.get(&self.connector_id)).and_then(|b| b.base_url).is_some();
        validate_outbound_url(&self.connector_id, url, explicit_url)?;
        let is_proxy = env_trimmed(PROXY_ENV_VAR).is_some() && !explicit_url;
        let ctx = HttpDispatchCtx {
            tool_id: &self.connector_id,
            is_proxy,
            timeout_ms: 15_000,
            epoch_sec: self.current_epoch_sec(),
            vault: vault_arc.as_deref(),
            catalog: self.catalog_ref(),
            def: Some(def),
        };
        let resp = execute_with_oauth_retry(
            &*self.transport,
            &ctx,
            url,
            method,
            &base_headers,
            &body,
        )?;
        if !(200..300).contains(&resp.status_code) {
            if is_proxy {
                return Err(format!(
                    "CONNECTOR_HTTP_ERROR: '{}' -> HTTP {}",
                    self.connector_id, resp.status_code
                ));
            }
            return Err(format!(
                "CONNECTOR_HTTP_ERROR: {} {} -> HTTP {}: {}",
                method,
                url,
                resp.status_code,
                resp.body.chars().take(200).collect::<String>()
            ));
        }
        let parsed = serde_json::from_str::<Value>(&resp.body)
            .unwrap_or_else(|_| json!({ "raw_body": resp.body }));
        if is_proxy {
            return Ok(json!({
                "protocol": "http",
                "status_code": resp.status_code,
                "connector_id": self.connector_id,
                "method": method,
                "response": parsed,
            }));
        }
        Ok(json!({
            "protocol": "http",
            "status_code": resp.status_code,
            "endpoint": url,
            "method": method,
            "response": parsed,
        }))
    }

    fn execute_process(&self, protocol: &str, req: ProcessRunnerRequest) -> Result<Value, String> {
        let out = self.runner.run(&req)?;
        if out.exit_code != 0 {
            return Err(format!(
                "CONNECTOR_PROCESS_ERROR ({}): '{}' exited {}: {}",
                protocol,
                req.program,
                out.exit_code,
                out.stderr.chars().take(240).collect::<String>()
            ));
        }
        let parsed = serde_json::from_str::<Value>(&out.stdout)
            .unwrap_or_else(|_| json!({ "stdout": out.stdout }));
        Ok(json!({
            "protocol": protocol,
            "program": req.program,
            "args": req.args,
            "exit_code": out.exit_code,
            "response": parsed,
        }))
    }
}

impl UpstreamTransport for BuiltinConnectorTransport {
    fn list_tools(&self) -> Result<Vec<ToolDefinition>, String> {
        let Some(conn) = self.catalog_ref().get(&self.connector_id) else {
            return Ok(Vec::new());
        };
        let proto = conn.effective_protocol();
        Ok(conn
            .actions
            .iter()
            .map(|a| ToolDefinition {
                name: a.name.clone(),
                description: format!(
                    "[{}] {} ({} {})",
                    proto.as_str(),
                    a.description,
                    a.method,
                    a.path.as_deref().unwrap_or("/")
                ),
                input_schema: conn.effective_input_schema(a),
            })
            .collect())
    }

    fn call_tool(&self, original_tool_name: &str, arguments: &Value) -> Result<Value, String> {
        let cat = self.catalog_ref();
        let Some(conn) = cat.get(&self.connector_id) else {
            return Err(format!(
                "UNKNOWN_CONNECTOR: '{}' not found in ConnectorCatalog",
                self.connector_id
            ));
        };
        if let Some(action) = cat.find_action(&self.connector_id, original_tool_name) {
            let schema = conn.effective_input_schema(&action);
            validate_arguments_against_schema(&self.connector_id, original_tool_name, &schema, arguments)?;
        } else if !arguments.is_object() {
            return Err(format!(
                "INVALID_CONNECTOR_ARGS: {}.{} expects a JSON object argument",
                self.connector_id, original_tool_name
            ));
        }

        let upper = self.connector_id.to_ascii_uppercase();
        let vault_arc = self.vault_ref();
        let env_url = resolve_connector_base_url_override(&self.connector_id, vault_arc.as_deref());

        let proto = conn.effective_protocol();
        match proto {
            ConnectorProtocol::Http => {
                let (url, method) = cat
                    .resolve_request_target(
                        &self.connector_id,
                        original_tool_name,
                        arguments,
                        env_url.as_deref(),
                    )
                    .ok_or_else(|| {
                        format!(
                            "MISSING_CONNECTOR_URL: '{}' requires payload 'endpoint'/'base_url' or EDSC_CONNECTOR_{}_URL",
                            self.connector_id, upper
                        )
                    })?;
                self.execute_http_target(&conn, &url, &method, arguments)
            }
            ConnectorProtocol::Mcp => {
                if let Some((url, _)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    let explicit_mcp_url = env_url.is_some()
                        || arguments.get("endpoint").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
                        || arguments.get("base_url").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty());
                    validate_outbound_url(&self.connector_id, &url, explicit_mcp_url)?;
                    let rpc_args = arguments.get("arguments").unwrap_or(arguments);
                    let rpc = json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": original_tool_name,
                            "arguments": rpc_args,
                        }
                    });
                    let mut headers = vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("Accept".to_string(), "application/json, text/event-stream".to_string()),
                    ];
                    headers.extend(self.resolve_auth_headers(&conn));
                    let body = serde_json::to_vec(&rpc).map_err(|e| e.to_string())?;
                    let resp = self.transport.execute(&url, "POST", &headers, &body, 15_000)?;
                    if !(200..300).contains(&resp.status_code) {
                        if env_trimmed(PROXY_ENV_VAR).is_some() {
                            return Err(format!(
                                "MCP_HTTP_ERROR: '{}' -> HTTP {}",
                                self.connector_id, resp.status_code
                            ));
                        }
                        return Err(format!(
                            "MCP_HTTP_ERROR: {} -> HTTP {}: {}",
                            url,
                            resp.status_code,
                            resp.body.chars().take(200).collect::<String>()
                        ));
                    }
                    let parsed = parse_mcp_jsonrpc_http_body(&resp.body).unwrap_or_else(|_| {
                        serde_json::from_str::<Value>(&resp.body)
                            .unwrap_or_else(|_| json!({ "raw_body": resp.body }))
                    });
                    Ok(json!({
                        "protocol": "mcp",
                        "endpoint": url,
                        "response": parsed,
                    }))
                } else {
                    let cmd_prog = env_trimmed(&format!("EDSC_CONNECTOR_{}_CMD", upper)).ok_or_else(|| {
                        format!(
                            "MISSING_MCP_TARGET: '{}' requires EDSC_CONNECTOR_{}_URL, payload 'endpoint', or EDSC_CONNECTOR_{}_CMD",
                            self.connector_id, upper, upper
                        )
                    })?;
                    if !self.local_runner_enabled("EDSC_ENABLE_CLI_RUNNER") {
                        return Err(format!(
                            "RUNNER_DISABLED: local stdio MCP '{}' requires EDSC_ENABLE_CLI_RUNNER=1",
                            self.connector_id
                        ));
                    }
                    let args = extract_string_args(arguments)?;
                    let stdin = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": original_tool_name,
                            "arguments": arguments.get("arguments").unwrap_or(arguments),
                        }
                    }))
                    .unwrap_or_default();
                    self.execute_process(
                        "mcp_stdio",
                        ProcessRunnerRequest {
                            program: cmd_prog,
                            args,
                            stdin,
                            timeout_ms: 15_000,
                        },
                    )
                }
            }
            ConnectorProtocol::Container => {
                if let Some((url, method)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    return self.execute_http_target(&conn, &url, &method, arguments);
                }
                if !self.local_runner_enabled("EDSC_ENABLE_CONTAINER_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: container connector '{}' requires EDSC_ENABLE_CONTAINER_RUNNER=1 (or HTTP bridge EDSC_CONNECTOR_{}_URL)",
                        self.connector_id, upper
                    ));
                }
                let target_ref = conn.resolve_target_ref();
                let image = env_trimmed(&format!("EDSC_CONNECTOR_{}_IMAGE", upper))
                    .or_else(|| {
                        target_ref
                            .strip_prefix("docker:")
                            .map(str::trim)
                            .map(str::to_string)
                    })
                    .filter(|img| is_safe_identifier_token(img))
                    .ok_or_else(|| {
                        format!("INVALID_CONTAINER_IMAGE: '{}'", self.connector_id)
                    })?;
                let mut args = vec![
                    "run".to_string(),
                    "--rm".to_string(),
                    "-i".to_string(),
                    "--read-only".to_string(),
                    "--cap-drop=ALL".to_string(),
                    "--security-opt=no-new-privileges".to_string(),
                ];
                let network = env_trimmed("EDSC_DOCKER_NETWORK").unwrap_or_else(|| "none".to_string());
                args.push("--network".to_string());
                args.push(network);
                if let Some(env_map) = arguments.get("env").and_then(|v| v.as_object()) {
                    for (k, v) in env_map {
                        if is_safe_identifier_token(k) && !is_secret_env_key(k) {
                            if let Some(s) = v.as_str() {
                                args.push("-e".to_string());
                                args.push(format!("{}={}", k, s));
                            }
                        }
                    }
                }
                args.push(image);
                args.extend(extract_string_args(arguments)?);
                self.execute_process(
                    "container",
                    ProcessRunnerRequest {
                        program: "docker".to_string(),
                        args,
                        stdin: extract_stdin_bytes(arguments),
                        timeout_ms: 30_000,
                    },
                )
            }
            ConnectorProtocol::Cli => {
                let explicit_http_bridge = env_url.is_some()
                    || arguments.get("endpoint").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
                    || arguments.get("base_url").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty());
                if explicit_http_bridge {
                    if let Some((url, method)) = cat.resolve_request_target(
                        &self.connector_id,
                        original_tool_name,
                        arguments,
                        env_url.as_deref(),
                    ) {
                        return self.execute_http_target(&conn, &url, &method, arguments);
                    }
                }
                if !self.local_runner_enabled("EDSC_ENABLE_CLI_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: CLI connector '{}' requires EDSC_ENABLE_CLI_RUNNER=1",
                        self.connector_id
                    ));
                }
                let target_ref = conn.resolve_target_ref();
                let binary = env_trimmed(&format!("EDSC_CONNECTOR_{}_CMD", upper))
                    .or_else(|| {
                        target_ref
                            .strip_prefix("bin:")
                            .or_else(|| target_ref.strip_prefix("cli:"))
                            .map(str::trim)
                            .map(str::to_string)
                    })
                    .filter(|b| is_safe_identifier_token(b) && !b.contains('/') && !b.contains('\\'))
                    .ok_or_else(|| {
                        format!(
                            "INVALID_CLI_BINARY: '{}' requires safe binary basename or EDSC_CONNECTOR_{}_CMD",
                            self.connector_id, upper
                        )
                    })?;
                if let Some(allow_csv) = env_trimmed("EDSC_CLI_RUNNER_ALLOWLIST") {
                    let allowed = allow_csv
                        .split(',')
                        .map(str::trim)
                        .any(|entry| entry == binary || entry == self.connector_id);
                    if !allowed {
                        return Err(format!(
                            "RUNNER_ALLOWLIST_DENIED: CLI '{}' is not listed in EDSC_CLI_RUNNER_ALLOWLIST",
                            binary
                        ));
                    }
                }
                let args = extract_string_args(arguments)?;
                self.execute_process(
                    "cli",
                    ProcessRunnerRequest {
                        program: binary,
                        args,
                        stdin: extract_stdin_bytes(arguments),
                        timeout_ms: 20_000,
                    },
                )
            }
            ConnectorProtocol::Kubernetes => {
                if let Some((url, method)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    return self.execute_http_target(&conn, &url, &method, arguments);
                }
                if !self.local_runner_enabled("EDSC_ENABLE_K8S_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: Kubernetes connector '{}' requires EDSC_ENABLE_K8S_RUNNER=1 (or API bridge EDSC_CONNECTOR_{}_URL)",
                        self.connector_id, upper
                    ));
                }
                let mut args = Vec::new();
                let action_low = original_tool_name.to_ascii_lowercase();
                let mut stdin = Vec::new();
                if action_low.starts_with("apply")
                    || action_low.starts_with("create")
                    || (action_low == "execute" && arguments.get("manifest").is_some())
                {
                    let manifest = arguments.get("manifest").ok_or_else(|| {
                        format!(
                            "INVALID_CONNECTOR_ARGS: {}.{} requires 'manifest' JSON object",
                            self.connector_id, original_tool_name
                        )
                    })?;
                    args.extend(["apply".to_string(), "-f".to_string(), "-".to_string()]);
                    stdin = serde_json::to_vec(manifest).unwrap_or_default();
                } else if action_low.starts_with("delete") {
                    args.push("delete".to_string());
                } else {
                    args.push("get".to_string());
                }
                let target_ref = conn.resolve_target_ref();
                let kind_part = target_ref
                    .strip_prefix("crd:")
                    .and_then(|s| s.split('/').nth(1))
                    .unwrap_or(&target_ref);
                if stdin.is_empty() && is_safe_identifier_token(kind_part) {
                    args.push(kind_part.to_string());
                    if let Some(name) = arguments.get("name").and_then(|v| v.as_str()) {
                        if is_safe_identifier_token(name) {
                            args.push(name.to_string());
                        }
                    }
                }
                if let Some(ns) = arguments.get("namespace").and_then(|v| v.as_str()) {
                    if is_safe_identifier_token(ns) {
                        args.push("-n".to_string());
                        args.push(ns.to_string());
                    }
                }
                args.extend(["-o".to_string(), "json".to_string()]);
                self.execute_process(
                    "kubernetes",
                    ProcessRunnerRequest {
                        program: "kubectl".to_string(),
                        args,
                        stdin,
                        timeout_ms: 20_000,
                    },
                )
            }
            ConnectorProtocol::PackageRunner => {
                if let Some((url, method)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    return self.execute_http_target(&conn, &url, &method, arguments);
                }
                if !self.local_runner_enabled("EDSC_ENABLE_PACKAGE_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: package connector '{}' requires EDSC_ENABLE_PACKAGE_RUNNER=1 (or HTTP bridge EDSC_CONNECTOR_{}_URL)",
                        self.connector_id, upper
                    ));
                }
                let piece_owned = conn.resolve_target_ref();
                let piece = piece_owned.as_str();
                let (program, mut args) = if let Some(pkg) = piece.strip_prefix("python:") {
                    ("uvx".to_string(), vec![pkg.to_string()])
                } else if let Some(pkg) = piece.strip_prefix("rust:") {
                    ("cargo".to_string(), vec![pkg.to_string()])
                } else if let Some(pkg) = piece.strip_prefix("dotnet:") {
                    ("dotnet".to_string(), vec![pkg.to_string()])
                } else if let Some(pkg) = piece.strip_prefix("php:") {
                    ("composer".to_string(), vec!["show".to_string(), "--format=json".to_string(), pkg.to_string()])
                } else {
                    let pkg = piece.strip_prefix("node:").unwrap_or(piece);
                    ("npx".to_string(), vec!["--yes".to_string(), "--".to_string(), pkg.to_string()])
                };
                if let Some(last) = args.last() {
                    if !is_safe_identifier_token(last) {
                        return Err(format!("INVALID_PACKAGE_NAME: '{}'", last));
                    }
                }
                args.extend(extract_string_args(arguments)?);
                self.execute_process(
                    "package_runner",
                    ProcessRunnerRequest {
                        program,
                        args,
                        stdin: extract_stdin_bytes(arguments),
                        timeout_ms: 30_000,
                    },
                )
            }
        }
    }
}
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
