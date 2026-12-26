use crate::error::DriverError;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const ENV_RESOLVER_DIR: &str = "EDSC_CONNECTOR_RESOLVER_DIR";
const IDX_MAGIC: &[u8; 8] = b"AUTOLTRG";
const DAT_MAGIC: &[u8; 8] = b"AUTOLTDT";
const FORMAT_VERSION: u32 = 2;
const IDX_HEADER_SIZE: usize = 32;
const IDX_RECORD_STRIDE: usize = 14;
const DAT_HEADER_SIZE: usize = 22;
const TAG_SAME_AS_ID: u8 = 0xFE;
const TAG_NONE: u8 = 0xFE;
const TAG_RAW: u8 = 0xFF;
const CACHE_CAP: usize = 1024;

/// Internal runtime target and OAuth endpoint metadata resolved out-of-band for a connector.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedConnectorTarget {
    pub target_ref: String,
    pub base_url: Option<String>,
    pub token_url: Option<String>,
    pub authorize_url: Option<String>,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn derive_pad(mut seed: u64) -> [u8; 64] {
    let mut pad = [0u8; 64];
    for chunk in pad.as_chunks_mut::<8>().0 {
        seed = seed.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^= z >> 31;
        *chunk = z.to_le_bytes();
    }
    pad
}

fn apply_pad(buf: &mut [u8], file_offset: usize, pad: &[u8; 64]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= pad[(file_offset + i) & 63];
    }
}

fn read_u16_le(slice: &[u8], off: usize) -> Result<u16, DriverError> {
    let arr: [u8; 2] = slice
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DriverError::General("TRUNCATED_RESOLVER_U16".to_string()))?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(slice: &[u8], off: usize) -> Result<u32, DriverError> {
    let arr: [u8; 4] = slice
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DriverError::General("TRUNCATED_RESOLVER_U32".to_string()))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64_le(slice: &[u8], off: usize) -> Result<u64, DriverError> {
    let arr: [u8; 8] = slice
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DriverError::General("TRUNCATED_RESOLVER_U64".to_string()))?;
    Ok(u64::from_le_bytes(arr))
}

#[derive(Debug, Default)]
struct TargetCache {
    order: VecDeque<String>,
    map: HashMap<String, Option<ResolvedConnectorTarget>>,
}

impl TargetCache {
    fn get(&self, key: &str) -> Option<&Option<ResolvedConnectorTarget>> {
        self.map.get(key)
    }

    fn insert(&mut self, key: String, val: Option<ResolvedConnectorTarget>) {
        if self.map.contains_key(&key) {
            return;
        }
        if self.order.len() >= CACHE_CAP {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, val);
    }
}

#[derive(Debug)]
enum ResolverBackend {
    Empty,
    InMemory(HashMap<String, ResolvedConnectorTarget>),
    Indexed {
        count: usize,
        pad: [u8; 64],
        prefixes: Vec<String>,
        files: Mutex<(File, File)>,
        cache: Mutex<TargetCache>,
    },
}

/// Out-of-band indexed binary resolver mapping connector IDs to internal runtime targets
/// and OAuth endpoints.
///
/// The on-disk format uses reversible XOR masking for compact private deployment mounts
/// (`EDSC_CONNECTOR_RESOLVER_DIR`) rather than cryptographic encryption; keep target tables
/// outside public repositories or behind `EDSC_CONNECTOR_PROXY_URL`.
#[derive(Debug)]
pub struct TargetResolver {
    backend: ResolverBackend,
}

static GLOBAL_RESOLVER: OnceLock<TargetResolver> = OnceLock::new();

impl TargetResolver {
    /// Returns the process-wide cached target resolver.
    pub fn global() -> &'static Self {
        GLOBAL_RESOLVER.get_or_init(|| {
            Self::resolve_data_dir()
                .and_then(|d| Self::open_dir(&d).ok())
                .unwrap_or_else(Self::empty)
        })
    }

    /// Creates an empty resolver returning `None` for all IDs.
    pub fn empty() -> Self {
        Self {
            backend: ResolverBackend::Empty,
        }
    }

    /// Creates an in-memory resolver from explicit `(id, target)` mappings.
    pub fn from_map(entries: HashMap<String, ResolvedConnectorTarget>) -> Self {
        let normalized = entries
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .collect();
        Self {
            backend: ResolverBackend::InMemory(normalized),
        }
    }

    /// Discovers the directory containing `connector_targets.idx` and `connector_targets.dat`.
    pub fn resolve_data_dir() -> Option<PathBuf> {
        if let Some(raw) = std::env::var_os(ENV_RESOLVER_DIR) {
            if !raw.is_empty() {
                let dir = PathBuf::from(raw);
                if dir.join("connector_targets.idx").is_file()
                    && dir.join("connector_targets.dat").is_file()
                {
                    return Some(dir);
                }
            }
        }
        let mut candidates = Vec::new();
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("resolver"));
            candidates.push(cwd.join("data/resolver"));
            candidates.push(cwd.join("crates/edl-drivers/data"));
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("resolver"));
                candidates.push(dir.join("data/resolver"));
                candidates.push(dir.join("../../crates/edl-drivers/data"));
                candidates.push(dir.join("../../../crates/edl-drivers/data"));
            }
        }
        candidates.push(PathBuf::from("/app/resolver"));
        candidates.push(PathBuf::from("/app/data/resolver"));
        candidates.push(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/data")));
        candidates.into_iter().find(|d| {
            d.join("connector_targets.idx").is_file() && d.join("connector_targets.dat").is_file()
        })
    }

    /// Opens an indexed resolver directory containing `connector_targets.idx` and `.dat`.
    pub fn open_dir(dir: &Path) -> Result<Self, DriverError> {
        let mut idx_file = File::open(dir.join("connector_targets.idx"))
            .map_err(|e| DriverError::General(format!("OPEN_RESOLVER_IDX: {}", e)))?;
        let mut dat_file = File::open(dir.join("connector_targets.dat"))
            .map_err(|e| DriverError::General(format!("OPEN_RESOLVER_DAT: {}", e)))?;

        let mut ihdr = [0u8; IDX_HEADER_SIZE];
        idx_file
            .read_exact(&mut ihdr)
            .map_err(|e| DriverError::General(format!("READ_RESOLVER_IDX_HDR: {}", e)))?;
        if &ihdr[0..8] != IDX_MAGIC || read_u32_le(&ihdr, 8)? != FORMAT_VERSION {
            return Err(DriverError::General("INVALID_RESOLVER_IDX_HEADER".to_string()));
        }
        let count = read_u32_le(&ihdr, 12)? as usize;

        let mut dhdr = [0u8; DAT_HEADER_SIZE];
        dat_file
            .read_exact(&mut dhdr)
            .map_err(|e| DriverError::General(format!("READ_RESOLVER_DAT_HDR: {}", e)))?;
        if &dhdr[0..8] != DAT_MAGIC || read_u32_le(&dhdr, 8)? != FORMAT_VERSION {
            return Err(DriverError::General("INVALID_RESOLVER_DAT_HEADER".to_string()));
        }
        let seed = read_u64_le(&dhdr, 12)?;
        let prefix_count = read_u16_le(&dhdr, 20)? as usize;
        let pad = derive_pad(seed);

        let mut pos = DAT_HEADER_SIZE;
        let mut prefixes = Vec::with_capacity(prefix_count);
        for _ in 0..prefix_count {
            let mut len_buf = [0u8; 2];
            dat_file
                .read_exact(&mut len_buf)
                .map_err(|e| DriverError::General(format!("READ_RESOLVER_PFX_LEN: {}", e)))?;
            apply_pad(&mut len_buf, pos, &pad);
            pos += 2;
            let plen = u16::from_le_bytes(len_buf) as usize;
            let mut pbuf = vec![0u8; plen];
            dat_file
                .read_exact(&mut pbuf)
                .map_err(|e| DriverError::General(format!("READ_RESOLVER_PFX: {}", e)))?;
            apply_pad(&mut pbuf, pos, &pad);
            pos += plen;
            let pfx = String::from_utf8(pbuf)
                .map_err(|e| DriverError::General(format!("INVALID_RESOLVER_PFX_UTF8: {}", e)))?;
            prefixes.push(pfx);
        }

        Ok(Self {
            backend: ResolverBackend::Indexed {
                count,
                pad,
                prefixes,
                files: Mutex::new((idx_file, dat_file)),
                cache: Mutex::new(TargetCache::default()),
            },
        })
    }

    /// Writes v2 `connector_targets.idx` and `connector_targets.dat` from a map of entries.
    pub fn write_dir(
        dir: &Path,
        entries: &HashMap<String, ResolvedConnectorTarget>,
        prefixes: &[String],
        mask_seed: u64,
    ) -> Result<(), DriverError> {
        if prefixes.len() > 250 {
            return Err(DriverError::General(
                "RESOLVER_TOO_MANY_PREFIXES".to_string(),
            ));
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| DriverError::General(format!("CREATE_RESOLVER_DIR: {}", e)))?;

        let pad = derive_pad(mask_seed);
        let mut dat_bytes = Vec::new();
        dat_bytes.extend_from_slice(DAT_MAGIC);
        dat_bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        dat_bytes.extend_from_slice(&mask_seed.to_le_bytes());
        dat_bytes.extend_from_slice(&(prefixes.len() as u16).to_le_bytes());

        for pfx in prefixes {
            let pb = pfx.as_bytes();
            let start = dat_bytes.len();
            dat_bytes.extend_from_slice(&(pb.len() as u16).to_le_bytes());
            dat_bytes.extend_from_slice(pb);
            apply_pad(&mut dat_bytes[start..], start, &pad);
        }

        let encode_str = |raw: &str, same_tag_if_eq: Option<&str>| -> (u8, Vec<u8>) {
            if let Some(eq_id) = same_tag_if_eq {
                if raw == eq_id {
                    return (TAG_SAME_AS_ID, Vec::new());
                }
            }
            for (idx, pfx) in prefixes.iter().enumerate() {
                if let Some(rest) = raw.strip_prefix(pfx.as_str()) {
                    if rest.len() <= u16::MAX as usize {
                        return (idx as u8, rest.as_bytes().to_vec());
                    }
                }
            }
            (TAG_RAW, raw.as_bytes().to_vec())
        };

        let push_opt = |dst: &mut Vec<u8>, opt: Option<&str>| {
            let (tag, rest) = match opt {
                Some(v) if !v.is_empty() => encode_str(v, None),
                _ => (TAG_NONE, Vec::new()),
            };
            dst.push(tag);
            dst.extend_from_slice(&(rest.len() as u16).to_le_bytes());
            dst.extend_from_slice(&rest);
        };

        let mut sorted: Vec<(&str, &ResolvedConnectorTarget)> = entries
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut idx_records: Vec<(u64, u32, u16)> = Vec::with_capacity(sorted.len());
        for (raw_id, target) in sorted {
            let id_low = raw_id.trim().to_ascii_lowercase();
            let id_b = id_low.as_bytes();
            let (t_tag, t_rest) = encode_str(&target.target_ref, Some(&id_low));

            let start = dat_bytes.len();
            dat_bytes.extend_from_slice(&(id_b.len() as u16).to_le_bytes());
            dat_bytes.extend_from_slice(id_b);
            dat_bytes.push(t_tag);
            dat_bytes.extend_from_slice(&(t_rest.len() as u16).to_le_bytes());
            dat_bytes.extend_from_slice(&t_rest);
            push_opt(&mut dat_bytes, target.base_url.as_deref());
            push_opt(&mut dat_bytes, target.token_url.as_deref());
            push_opt(&mut dat_bytes, target.authorize_url.as_deref());
            let elen = dat_bytes.len() - start;
            apply_pad(&mut dat_bytes[start..], start, &pad);

            idx_records.push((fnv1a_64(id_b), start as u32, elen as u16));
        }

        idx_records.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let dat_file = File::create(dir.join("connector_targets.dat"))
            .map_err(|e| DriverError::General(format!("WRITE_RESOLVER_DAT: {}", e)))?;
        let mut dat_bw = BufWriter::new(dat_file);
        dat_bw
            .write_all(&dat_bytes)
            .and_then(|_| dat_bw.flush())
            .map_err(|e| DriverError::General(format!("FLUSH_RESOLVER_DAT: {}", e)))?;

        let idx_file = File::create(dir.join("connector_targets.idx"))
            .map_err(|e| DriverError::General(format!("WRITE_RESOLVER_IDX: {}", e)))?;
        let mut idx_bw = BufWriter::new(idx_file);
        let mut ihdr = [0u8; IDX_HEADER_SIZE];
        ihdr[0..8].copy_from_slice(IDX_MAGIC);
        ihdr[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        ihdr[12..16].copy_from_slice(&(idx_records.len() as u32).to_le_bytes());
        idx_bw
            .write_all(&ihdr)
            .map_err(|e| DriverError::General(format!("WRITE_RESOLVER_IDX_HDR: {}", e)))?;
        for (h, off, len) in idx_records {
            idx_bw
                .write_all(&h.to_le_bytes())
                .and_then(|_| idx_bw.write_all(&off.to_le_bytes()))
                .and_then(|_| idx_bw.write_all(&len.to_le_bytes()))
                .map_err(|e| DriverError::General(format!("WRITE_RESOLVER_IDX_REC: {}", e)))?;
        }
        idx_bw
            .flush()
            .map_err(|e| DriverError::General(format!("FLUSH_RESOLVER_IDX: {}", e)))?;
        Ok(())
    }

    /// Resolves `(target_ref, base_url, token_url, authorize_url)` for a connector ID.
    pub fn resolve(&self, connector_id: &str) -> Option<ResolvedConnectorTarget> {
        let id_low = connector_id.trim().to_ascii_lowercase();
        if id_low.is_empty() {
            return None;
        }
        match &self.backend {
            ResolverBackend::Empty => None,
            ResolverBackend::InMemory(map) => map.get(&id_low).cloned(),
            ResolverBackend::Indexed {
                count,
                pad,
                prefixes,
                files,
                cache,
            } => {
                if let Ok(guard) = cache.lock() {
                    if let Some(cached) = guard.get(&id_low) {
                        return cached.clone();
                    }
                }
                let result = if *count == 0 {
                    None
                } else {
                    Self::lookup_indexed(&id_low, *count, pad, prefixes, files).ok().flatten()
                };
                if let Ok(mut guard) = cache.lock() {
                    guard.insert(id_low, result.clone());
                }
                result
            }
        }
    }

    fn lookup_indexed(
        id_low: &str,
        count: usize,
        pad: &[u8; 64],
        prefixes: &[String],
        files: &Mutex<(File, File)>,
    ) -> Result<Option<ResolvedConnectorTarget>, DriverError> {
        let target_hash = fnv1a_64(id_low.as_bytes());
        let mut guard = files
            .lock()
            .map_err(|_| DriverError::General("RESOLVER_LOCK_POISONED".to_string()))?;
        let (ref mut idx_file, ref mut dat_file) = *guard;

        let mut lo = 0usize;
        let mut hi = count;
        let mut rec = [0u8; IDX_RECORD_STRIDE];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let pos = (IDX_HEADER_SIZE + mid * IDX_RECORD_STRIDE) as u64;
            idx_file
                .seek(SeekFrom::Start(pos))
                .and_then(|_| idx_file.read_exact(&mut rec))
                .map_err(|e| DriverError::General(format!("SEEK_IDX: {}", e)))?;
            let h = read_u64_le(&rec, 0)?;
            if h < target_hash {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }

        let mut pos_idx = lo;
        while pos_idx < count {
            let pos = (IDX_HEADER_SIZE + pos_idx * IDX_RECORD_STRIDE) as u64;
            idx_file
                .seek(SeekFrom::Start(pos))
                .and_then(|_| idx_file.read_exact(&mut rec))
                .map_err(|e| DriverError::General(format!("READ_IDX: {}", e)))?;
            let h = read_u64_le(&rec, 0)?;
            if h != target_hash {
                break;
            }
            let entry_off = read_u32_le(&rec, 8)? as usize;
            let entry_len = read_u16_le(&rec, 12)? as usize;
            let mut raw = vec![0u8; entry_len];
            dat_file
                .seek(SeekFrom::Start(entry_off as u64))
                .and_then(|_| dat_file.read_exact(&mut raw))
                .map_err(|e| DriverError::General(format!("READ_DAT: {}", e)))?;
            apply_pad(&mut raw, entry_off, pad);

            if let Some((entry_id, resolved)) = Self::decode_entry(&raw, prefixes)? {
                if entry_id == id_low {
                    return Ok(Some(resolved));
                }
            }
            pos_idx += 1;
        }
        Ok(None)
    }

    fn decode_entry(
        raw: &[u8],
        prefixes: &[String],
    ) -> Result<Option<(String, ResolvedConnectorTarget)>, DriverError> {
        let mut cur = 0usize;
        let id_len = read_u16_le(raw, cur)? as usize;
        cur += 2;
        let id_bytes = raw
            .get(cur..cur + id_len)
            .ok_or_else(|| DriverError::General("TRUNCATED_ENTRY_ID".to_string()))?;
        cur += id_len;
        let entry_id = std::str::from_utf8(id_bytes)
            .map_err(|_| DriverError::General("INVALID_ENTRY_ID_UTF8".to_string()))?
            .to_string();

        let decode_part = |c: &mut usize, same_val: Option<&str>| -> Result<Option<String>, DriverError> {
            let tag = *raw
                .get(*c)
                .ok_or_else(|| DriverError::General("TRUNCATED_ENTRY_TAG".to_string()))?;
            *c += 1;
            let rlen = read_u16_le(raw, *c)? as usize;
            *c += 2;
            let rest = raw
                .get(*c..*c + rlen)
                .ok_or_else(|| DriverError::General("TRUNCATED_ENTRY_REST".to_string()))?;
            *c += rlen;
            if tag == TAG_SAME_AS_ID {
                return Ok(same_val.map(str::to_string));
            }
            let rest_str = std::str::from_utf8(rest)
                .map_err(|_| DriverError::General("INVALID_ENTRY_REST_UTF8".to_string()))?;
            if tag == TAG_RAW {
                return Ok(Some(rest_str.to_string()));
            }
            let pfx = prefixes
                .get(tag as usize)
                .ok_or_else(|| DriverError::General("INVALID_PREFIX_TAG".to_string()))?;
            Ok(Some(format!("{}{}", pfx, rest_str)))
        };

        let target_ref = decode_part(&mut cur, Some(&entry_id))?.unwrap_or_else(|| entry_id.clone());
        let base_url = decode_part(&mut cur, None)?;
        let token_url = decode_part(&mut cur, None)?;
        let authorize_url = decode_part(&mut cur, None)?;
        Ok(Some((
            entry_id,
            ResolvedConnectorTarget {
                target_ref,
                base_url,
                token_url,
                authorize_url,
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_roundtrip_writes_masked_data_and_looks_up_with_oauth_endpoints() {
        let dir = std::env::temp_dir().join(format!("autol-target-res-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut entries = HashMap::new();
        entries.insert(
            "example_oauth".to_string(),
            ResolvedConnectorTarget {
                target_ref: "svc:example-oauth".to_string(),
                base_url: Some("https://api.example.com/v1".to_string()),
                token_url: Some("https://auth.example.com/oauth/token".to_string()),
                authorize_url: Some("https://auth.example.com/oauth/authorize".to_string()),
            },
        );
        entries.insert(
            "example_pkg".to_string(),
            ResolvedConnectorTarget {
                target_ref: "pkg:example-connector".to_string(),
                base_url: None,
                token_url: None,
                authorize_url: None,
            },
        );
        entries.insert(
            "shopify".to_string(),
            ResolvedConnectorTarget {
                target_ref: "shopify".to_string(),
                base_url: Some("https://api.shopify.example".to_string()),
                token_url: None,
                authorize_url: None,
            },
        );

        let prefixes = vec![
            "https://api.example.com/".to_string(),
            "https://auth.example.com/".to_string(),
            "pkg:".to_string(),
        ];
        TargetResolver::write_dir(&dir, &entries, &prefixes, 0x5A17_C0DE_1234_ABCD).unwrap();

        let dat_raw = std::fs::read(dir.join("connector_targets.dat")).unwrap();
        assert!(
            !dat_raw
                .windows(b"example-connector".len())
                .any(|w| w == b"example-connector"),
            "masked binary resolver must not store plaintext target strings"
        );

        let res = TargetResolver::open_dir(&dir).unwrap();
        assert_eq!(
            res.resolve("EXAMPLE_OAUTH"),
            Some(ResolvedConnectorTarget {
                target_ref: "svc:example-oauth".to_string(),
                base_url: Some("https://api.example.com/v1".to_string()),
                token_url: Some("https://auth.example.com/oauth/token".to_string()),
                authorize_url: Some("https://auth.example.com/oauth/authorize".to_string()),
            })
        );
        assert_eq!(
            res.resolve("example_pkg"),
            Some(ResolvedConnectorTarget {
                target_ref: "pkg:example-connector".to_string(),
                base_url: None,
                token_url: None,
                authorize_url: None,
            })
        );
        assert_eq!(res.resolve("nonexistent"), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundled_resolver_opens_and_resolves_curated_connectors() {
        let Some(dir) = TargetResolver::resolve_data_dir() else {
            eprintln!("skipping external resolver check: EDSC_CONNECTOR_RESOLVER_DIR not mounted");
            return;
        };
        let res = TargetResolver::open_dir(&dir).expect("open external target resolver data");

        let discord = res.resolve("discord").expect("discord target resolves");
        assert!(discord.base_url.as_deref().is_some_and(|u| u.contains("discord.com")));
        assert!(discord.token_url.as_deref().is_some_and(|u| u.starts_with("https://")));
        assert!(discord.authorize_url.as_deref().is_some_and(|u| u.starts_with("https://")));

        let shopify = res.resolve("shopify").expect("shopify target resolves");
        assert!(shopify.base_url.is_some());
        assert!(
            shopify.token_url.is_none(),
            "templated shopify token_url must be cleared until tenant shop domain is provided"
        );

        assert!(res.resolve("aws_s3").is_some());
        assert!(res.resolve("k8s_aadpodidentity_k8s_io_azureassignedidentity").is_some());
    }
}
