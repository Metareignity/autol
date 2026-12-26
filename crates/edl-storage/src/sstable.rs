use crate::bloom::BloomFilter;
use crate::error::StorageError;
use crate::manifest::write_atomic;
use crate::StorageEntry;
use edl_kms::{EncryptedEnvelopeFooter, EnvelopeEngine, KmsError};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const SST_MAGIC: u64 = 0x45445343_53535431; // "EDSC_SST1"
pub const SST_ENCRYPTED_MAGIC: u64 = 0x45445343_53535445; // "EDSC_SSTE"
const BLOCK_SIZE_LIMIT: usize = 4096; // 4KB per block

#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub last_key: Vec<u8>,
    pub offset: u64,
    pub length: u64,
}

/// Writer that serializes sorted key-value pairs into an immutable SSTable file.
#[derive(Debug)]
pub struct SSTableWriter {
    path: PathBuf,
    envelope_engine: Option<Arc<EnvelopeEngine>>,
}

impl SSTableWriter {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            envelope_engine: None,
        }
    }

    pub fn new_encrypted(path: impl AsRef<Path>, envelope_engine: Arc<EnvelopeEngine>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            envelope_engine: Some(envelope_engine),
        }
    }

    /// Writes all entries from a sorted iterator into the SSTable.
    pub fn write_entries<'a, I>(self, entries: I) -> Result<SSTableReader, StorageError>
    where
        I: IntoIterator<Item = (&'a Vec<u8>, &'a Option<Vec<u8>>)>,
    {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let collected: Vec<(&'a Vec<u8>, &'a Option<Vec<u8>>)> = entries.into_iter().collect();
        let mut bloom = BloomFilter::new(collected.len(), 0.01);

        let mut data_buf = Vec::new();
        let mut index_entries = Vec::new();

        let mut current_block = Vec::new();
        let mut block_offset = 0u64;
        let mut last_key_in_block = Vec::new();

        for (k, v) in &collected {
            bloom.insert(k);

            let k_bytes = k.as_slice();
            let (v_bytes, is_tombstone) = match v {
                Some(bytes) => (bytes.as_slice(), 0u8),
                None => (&[][..], 1u8),
            };

            current_block.extend_from_slice(&(k_bytes.len() as u32).to_le_bytes());
            current_block.extend_from_slice(&(v_bytes.len() as u32).to_le_bytes());
            current_block.push(is_tombstone);
            current_block.extend_from_slice(k_bytes);
            current_block.extend_from_slice(v_bytes);

            last_key_in_block = (*k).clone();

            if current_block.len() >= BLOCK_SIZE_LIMIT {
                data_buf.extend_from_slice(&current_block);
                index_entries.push(IndexEntry {
                    last_key: last_key_in_block.clone(),
                    offset: block_offset,
                    length: current_block.len() as u64,
                });
                block_offset += current_block.len() as u64;
                current_block.clear();
            }
        }

        if !current_block.is_empty() {
            data_buf.extend_from_slice(&current_block);
            index_entries.push(IndexEntry {
                last_key: last_key_in_block,
                offset: block_offset,
                length: current_block.len() as u64,
            });
            block_offset += current_block.len() as u64;
        }

        // Serialize Index Block
        let index_offset = block_offset;
        let mut index_buf = Vec::new();
        index_buf.extend_from_slice(&(index_entries.len() as u32).to_le_bytes());
        for entry in &index_entries {
            index_buf.extend_from_slice(&(entry.last_key.len() as u32).to_le_bytes());
            index_buf.extend_from_slice(&entry.last_key);
            index_buf.extend_from_slice(&entry.offset.to_le_bytes());
            index_buf.extend_from_slice(&entry.length.to_le_bytes());
        }
        let index_len = index_buf.len() as u64;

        // Serialize Bloom Filter
        let bloom_offset = index_offset + index_len;
        let bloom_bytes = bloom.as_bytes();
        let bloom_len = bloom_bytes.len() as u64;
        let bloom_hashes = bloom.num_hashes() as u32;

        // Assemble plaintext SSTable bytes
        let mut plaintext_sst = Vec::new();
        plaintext_sst.extend_from_slice(&data_buf);
        plaintext_sst.extend_from_slice(&index_buf);
        plaintext_sst.extend_from_slice(bloom_bytes);

        // Append 44-byte standard SSTable footer
        plaintext_sst.extend_from_slice(&SST_MAGIC.to_le_bytes());
        plaintext_sst.extend_from_slice(&index_offset.to_le_bytes());
        plaintext_sst.extend_from_slice(&index_len.to_le_bytes());
        plaintext_sst.extend_from_slice(&bloom_offset.to_le_bytes());
        plaintext_sst.extend_from_slice(&bloom_len.to_le_bytes());
        plaintext_sst.extend_from_slice(&bloom_hashes.to_le_bytes());

        if let Some(ref engine) = self.envelope_engine {
            // Envelope encrypt the entire SSTable payload and write atomically.
            let aad = self.path.file_name().unwrap_or_default().to_string_lossy();
            let (ciphertext, envelope_footer) =
                engine.encrypt_payload(&plaintext_sst, aad.as_bytes())?;

            let footer_bytes = envelope_footer.encode();
            let mut framed = Vec::with_capacity(ciphertext.len() + footer_bytes.len() + 12);
            framed.extend_from_slice(&ciphertext);
            framed.extend_from_slice(&footer_bytes);
            framed.extend_from_slice(&(footer_bytes.len() as u32).to_le_bytes());
            framed.extend_from_slice(&SST_ENCRYPTED_MAGIC.to_le_bytes());
            write_atomic(&self.path, &framed)?;

            SSTableReader::open_with_kms(self.path, Some(engine.clone()))
        } else {
            write_atomic(&self.path, &plaintext_sst)?;

            SSTableReader::open(self.path)
        }
    }
}

/// Immutable SSTable Reader with in-memory Bloom filter and block index.
/// Opens its backing file on demand during block reads so opening thousands of
/// SSTables never exhausts process file descriptor limits (`EMFILE`).
#[derive(Debug)]
pub struct SSTableReader {
    path: PathBuf,
    in_memory_data: Option<Vec<u8>>,
    index: Vec<IndexEntry>,
    bloom: BloomFilter,
    is_encrypted: bool,
}

impl SSTableReader {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_kms(path, None)
    }

    pub fn open_with_kms(
        path: impl AsRef<Path>,
        envelope_engine: Option<Arc<EnvelopeEngine>>,
    ) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)?;
        let file_len = file.metadata()?.len();

        if file_len < 12 {
            return Err(StorageError::CorruptedSSTable("File too small for SSTable".into()));
        }

        // Check the trailing 8 bytes for SST_ENCRYPTED_MAGIC or standard SST footer
        file.seek(SeekFrom::End(-8))?;
        let mut magic_bytes = [0u8; 8];
        file.read_exact(&mut magic_bytes)?;
        let magic = u64::from_le_bytes(magic_bytes);

        if magic == SST_ENCRYPTED_MAGIC {
            let engine = envelope_engine.ok_or(StorageError::Kms(KmsError::DecryptionFailed))?;

            // Read footer_len (4 bytes before magic)
            file.seek(SeekFrom::End(-12))?;
            let mut footer_len_bytes = [0u8; 4];
            file.read_exact(&mut footer_len_bytes)?;
            let footer_len = u32::from_le_bytes(footer_len_bytes) as usize;

            let total_trailer = 12 + footer_len;
            if (file_len as usize) < total_trailer {
                return Err(StorageError::CorruptedSSTable("Corrupted encrypted SSTable trailer".into()));
            }

            let ciphertext_len = file_len as usize - total_trailer;
            file.seek(SeekFrom::Start(ciphertext_len as u64))?;
            let mut footer_bytes = vec![0u8; footer_len];
            file.read_exact(&mut footer_bytes)?;

            let footer = EncryptedEnvelopeFooter::decode(&footer_bytes)?;

            file.seek(SeekFrom::Start(0))?;
            let mut ciphertext = vec![0u8; ciphertext_len];
            file.read_exact(&mut ciphertext)?;

            let aad = path.file_name().unwrap_or_default().to_string_lossy();
            let decrypted_sst = engine.decrypt_payload(&ciphertext, &footer, aad.as_bytes())?;

            Self::parse_from_bytes(path, decrypted_sst, true)
        } else {
            // Standard unencrypted SSTable
            if file_len < 44 {
                return Err(StorageError::CorruptedSSTable("File too small for footer".into()));
            }

            file.seek(SeekFrom::End(-44))?;
            let mut footer = [0u8; 44];
            file.read_exact(&mut footer)?;

            let (index_offset, index_len, bloom_offset, bloom_len, bloom_hashes) =
                parse_footer(&footer, "Invalid magic number")?;

            // Load Index Block
            file.seek(SeekFrom::Start(index_offset))?;
            let mut index_bytes = vec![0u8; index_len as usize];
            file.read_exact(&mut index_bytes)?;
            let index = parse_index_block(&index_bytes)?;

            // Load Bloom Filter
            file.seek(SeekFrom::Start(bloom_offset))?;
            let mut bloom_raw = vec![0u8; bloom_len as usize];
            file.read_exact(&mut bloom_raw)?;
            let bloom = BloomFilter::from_raw(bloom_raw, bloom_hashes);

            drop(file);
            Ok(Self {
                path,
                in_memory_data: None,
                index,
                bloom,
                is_encrypted: false,
            })
        }
    }

    fn parse_from_bytes(path: PathBuf, bytes: Vec<u8>, is_encrypted: bool) -> Result<Self, StorageError> {
        let file_len = bytes.len();
        if file_len < 44 {
            return Err(StorageError::CorruptedSSTable("Decrypted data too small for footer".into()));
        }

        let footer = &bytes[file_len - 44..];
        let (index_offset, index_len, bloom_offset, bloom_len, bloom_hashes) =
            parse_footer(footer, "Invalid magic number in decrypted SSTable")?;
        let (index_offset, index_len, bloom_offset, bloom_len) = (
            index_offset as usize,
            index_len as usize,
            bloom_offset as usize,
            bloom_len as usize,
        );

        let index_bytes = bytes
            .get(index_offset..index_offset + index_len)
            .ok_or_else(|| StorageError::CorruptedSSTable("Index block out of bounds".into()))?;
        let index = parse_index_block(index_bytes)?;

        let bloom_raw = bytes
            .get(bloom_offset..bloom_offset + bloom_len)
            .ok_or_else(|| StorageError::CorruptedSSTable("Bloom block out of bounds".into()))?
            .to_vec();
        let bloom = BloomFilter::from_raw(bloom_raw, bloom_hashes);

        Ok(Self {
            path,
            in_memory_data: Some(bytes),
            index,
            bloom,
            is_encrypted,
        })
    }

    /// Point lookup for a key.
    pub fn get(&mut self, key: &[u8]) -> Result<Option<Option<Vec<u8>>>, StorageError> {
        if !self.bloom.may_contain(key) {
            return Ok(None);
        }

        let target_block = match self.index.binary_search_by(|entry| entry.last_key.as_slice().cmp(key)) {
            Ok(idx) => &self.index[idx],
            Err(idx) if idx < self.index.len() => &self.index[idx],
            _ => return Ok(None),
        };

        let block = self.read_block_bytes(target_block.offset, target_block.length)?;

        let mut cur = 0;
        while cur < block.len() {
            let (entry_key, entry_val, next_cur) = parse_block_entry(&block, cur)?;
            cur = next_cur;

            if entry_key == key {
                return Ok(Some(entry_val.map(|v| v.to_vec())));
            }
        }

        Ok(None)
    }

    /// Iterates over all key-value entries in the SSTable.
    pub fn read_all_entries(&mut self) -> Result<Vec<StorageEntry>, StorageError> {
        let mut results = Vec::new();
        let blocks: Vec<(u64, u64)> = self.index.iter().map(|e| (e.offset, e.length)).collect();
        for (offset, length) in blocks {
            let block = self.read_block_bytes(offset, length)?;

            let mut cur = 0;
            while cur < block.len() {
                let (entry_key, entry_val, next_cur) = parse_block_entry(&block, cur)?;
                cur = next_cur;
                results.push((entry_key.to_vec(), entry_val.map(|v| v.to_vec())));
            }
        }
        Ok(results)
    }

    fn read_block_bytes(&mut self, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        if let Some(ref mem) = self.in_memory_data {
            let start = offset as usize;
            let end = start + length as usize;
            if end > mem.len() {
                return Err(StorageError::CorruptedSSTable("Block bounds exceed memory buffer".into()));
            }
            Ok(mem[start..end].to_vec())
        } else {
            let mut f = File::open(&self.path)?;
            f.seek(SeekFrom::Start(offset))?;
            let mut block = vec![0u8; length as usize];
            f.read_exact(&mut block)?;
            Ok(block)
        }
    }

    pub fn is_encrypted(&self) -> bool {
        self.is_encrypted
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32, StorageError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| StorageError::CorruptedSSTable("Unexpected EOF reading u32".into()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| StorageError::CorruptedSSTable("Invalid u32 slice".into()))?;
    Ok(u32::from_le_bytes(arr))
}

fn read_le_u64(bytes: &[u8], offset: usize) -> Result<u64, StorageError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| StorageError::CorruptedSSTable("Unexpected EOF reading u64".into()))?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| StorageError::CorruptedSSTable("Invalid u64 slice".into()))?;
    Ok(u64::from_le_bytes(arr))
}

fn parse_footer(footer: &[u8], bad_magic_msg: &str) -> Result<(u64, u64, u64, u64, usize), StorageError> {
    if footer.len() < 44 {
        return Err(StorageError::CorruptedSSTable("Footer shorter than 44 bytes".into()));
    }
    let magic = read_le_u64(footer, 0)?;
    if magic != SST_MAGIC {
        return Err(StorageError::CorruptedSSTable(bad_magic_msg.into()));
    }
    let index_offset = read_le_u64(footer, 8)?;
    let index_len = read_le_u64(footer, 16)?;
    let bloom_offset = read_le_u64(footer, 24)?;
    let bloom_len = read_le_u64(footer, 32)?;
    let bloom_hashes = read_le_u32(footer, 40)? as usize;
    Ok((index_offset, index_len, bloom_offset, bloom_len, bloom_hashes))
}

fn parse_index_block(index_bytes: &[u8]) -> Result<Vec<IndexEntry>, StorageError> {
    let num_index_entries = read_le_u32(index_bytes, 0)? as usize;
    let mut index = Vec::with_capacity(num_index_entries);
    let mut cur = 4;
    for _ in 0..num_index_entries {
        let key_len = read_le_u32(index_bytes, cur)? as usize;
        cur += 4;
        let last_key = index_bytes
            .get(cur..cur + key_len)
            .ok_or_else(|| StorageError::CorruptedSSTable("Truncated index key".into()))?
            .to_vec();
        cur += key_len;
        let offset = read_le_u64(index_bytes, cur)?;
        cur += 8;
        let length = read_le_u64(index_bytes, cur)?;
        cur += 8;
        index.push(IndexEntry {
            last_key,
            offset,
            length,
        });
    }
    Ok(index)
}

type BlockEntry<'a> = (&'a [u8], Option<&'a [u8]>, usize);

fn parse_block_entry(block: &[u8], cur: usize) -> Result<BlockEntry<'_>, StorageError> {
    let k_len = read_le_u32(block, cur)? as usize;
    let v_len = read_le_u32(block, cur + 4)? as usize;
    let tombstone_byte = *block
        .get(cur + 8)
        .ok_or_else(|| StorageError::CorruptedSSTable("Truncated block entry header".into()))?;
    let is_tombstone = tombstone_byte == 1;
    let key_start = cur + 9;
    let val_start = key_start + k_len;
    let next_cur = val_start + v_len;
    let entry_key = block
        .get(key_start..val_start)
        .ok_or_else(|| StorageError::CorruptedSSTable("Truncated block entry key".into()))?;
    let entry_val = block
        .get(val_start..next_cur)
        .ok_or_else(|| StorageError::CorruptedSSTable("Truncated block entry value".into()))?;
    Ok((entry_key, if is_tombstone { None } else { Some(entry_val) }, next_cur))
}
