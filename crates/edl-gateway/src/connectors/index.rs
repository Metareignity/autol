#![forbid(unsafe_code)]

use super::schema::{CatalogManifestFile, ConnectorDef, ConnectorProtocol};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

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
    let arr: [u8; 2] = slice
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 2]);
    u16::from_le_bytes(arr)
}

fn read_u32_le(slice: &[u8], off: usize) -> u32 {
    let arr: [u8; 4] = slice
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 4]);
    u32::from_le_bytes(arr)
}

fn read_u64_le(slice: &[u8], off: usize) -> u64 {
    let arr: [u8; 8] = slice
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 8]);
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

pub(super) fn compute_rank_score(def: &ConnectorDef) -> u16 {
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

pub(super) fn tokenize_query(query: &str) -> Vec<String> {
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
pub(super) struct IndexHeader {
    pub(super) connector_count: usize,
    manifest_fingerprint: u64,
    shard_count: usize,
    pub(super) enriched_schema_count: usize,
    pub(super) oauth_token_url_count: usize,
    vocab_count: usize,
    pub(super) total_actions: usize,
    pub(super) total_triggers: usize,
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
pub(super) struct DiskShardIndex {
    pub(super) base_dir: PathBuf,
    pub(super) shard_names: Vec<String>,
    pub(super) header: IndexHeader,
    tables: Vec<u8>,
    handles: Mutex<IndexHandles>,
    lru: Mutex<LruCache>,
}

impl DiskShardIndex {
    pub(super) fn compute_fingerprint(base_dir: &Path, mf: &CatalogManifestFile) -> u64 {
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

    pub(super) fn open_if_fresh(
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

    pub(super) fn build_and_open(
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

    pub(super) fn lookup_idx(&self, exact_low: &str, norm: &str) -> Option<usize> {
        let off = self.header.id_lookup_offset();
        self.lookup_hash_table(off, exact_low.as_bytes())
            .or_else(|| self.lookup_hash_table(off, norm.as_bytes()))
    }

    pub(super) fn read_record(&self, idx: usize) -> Option<Arc<ConnectorDef>> {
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

    pub(super) fn top_candidate_indices(&self, query: &str, max_candidates: usize) -> Vec<usize> {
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

