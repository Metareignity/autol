use crate::error::StorageError;
use crate::StorageEntry;
use edl_kms::{EncryptedEnvelopeFooter, EnvelopeEngine, KmsError};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const OP_PUT: u8 = 0x01;
const OP_DELETE: u8 = 0x02;
const OP_ENCRYPTED: u8 = 0x03;
const MAX_WAL_RECORD_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB cap prevents OOM on corrupt lengths

/// Append-Only Write-Ahead Log with explicit SHA256 checksum verification and fdatasync durability.
/// Optionally supports KMS envelope encryption for zero-plaintext at rest.
#[derive(Debug)]
pub struct DurableWal {
    path: PathBuf,
    writer: BufWriter<File>,
    current_offset: u64,
    envelope_engine: Option<Arc<EnvelopeEngine>>,
}

impl DurableWal {
    /// Opens or creates a durable WAL at the specified path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_internal(path, None)
    }

    /// Opens or creates a KMS envelope-encrypted durable WAL at the specified path.
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        envelope_engine: Arc<EnvelopeEngine>,
    ) -> Result<Self, StorageError> {
        Self::open_internal(path, Some(envelope_engine))
    }

    fn open_internal(
        path: impl AsRef<Path>,
        envelope_engine: Option<Arc<EnvelopeEngine>>,
    ) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)?;

        let current_offset = file.metadata()?.len();
        let writer = BufWriter::new(file);

        Ok(Self {
            path,
            writer,
            current_offset,
            envelope_engine,
        })
    }

    /// Returns path to the WAL file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends a PUT record to the WAL with checksum.
    pub fn append_put(&mut self, key: &[u8], val: &[u8]) -> Result<u64, StorageError> {
        self.write_entry(OP_PUT, key, Some(val))
    }

    /// Appends a DELETE tombstone record to the WAL with checksum.
    pub fn append_delete(&mut self, key: &[u8]) -> Result<u64, StorageError> {
        self.write_entry(OP_DELETE, key, None)
    }

    fn write_entry(&mut self, op: u8, key: &[u8], val: Option<&[u8]>) -> Result<u64, StorageError> {
        let val_bytes = val.unwrap_or(&[]);
        let val_len = val_bytes.len() as u32;
        let key_len = key.len() as u32;

        let record_bytes = if let Some(ref engine) = self.envelope_engine {
            // Pack entry payload
            let mut raw_entry = Vec::with_capacity(1 + 4 + key.len() + 4 + val_bytes.len());
            raw_entry.push(op);
            raw_entry.extend_from_slice(&key_len.to_le_bytes());
            raw_entry.extend_from_slice(key);
            raw_entry.extend_from_slice(&val_len.to_le_bytes());
            raw_entry.extend_from_slice(val_bytes);

            // Encrypt using envelope engine
            let (ciphertext, footer) = engine.encrypt_payload(&raw_entry, b"wal-entry")?;
            let footer_bytes = footer.encode();

            let mut enc_record = Vec::new();
            enc_record.push(OP_ENCRYPTED);
            enc_record.extend_from_slice(&(footer_bytes.len() as u16).to_le_bytes());
            enc_record.extend_from_slice(&footer_bytes);
            enc_record.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
            enc_record.extend_from_slice(&ciphertext);
            enc_record
        } else {
            let mut plain_record = Vec::with_capacity(1 + 4 + key.len() + 4 + val_bytes.len());
            plain_record.push(op);
            plain_record.extend_from_slice(&key_len.to_le_bytes());
            plain_record.extend_from_slice(key);
            plain_record.extend_from_slice(&val_len.to_le_bytes());
            plain_record.extend_from_slice(val_bytes);
            plain_record
        };

        let mut hasher = Sha256::new();
        hasher.update(&record_bytes);
        let checksum = hasher.finalize();

        let offset = self.current_offset;
        self.writer.write_all(&(record_bytes.len() as u32).to_le_bytes())?;
        self.writer.write_all(&record_bytes)?;
        self.writer.write_all(&checksum)?;

        let record_size = 4 + record_bytes.len() + 32;
        self.current_offset += record_size as u64;

        Ok(offset)
    }

    /// Flushes user-space buffers and issues explicit disk sync (`fdatasync`).
    pub fn sync(&mut self) -> Result<(), StorageError> {
        self.writer.flush()?;
        self.writer.get_ref().sync_data()?;
        Ok(())
    }

    /// Recovers all valid committed entries from a WAL file, validating checksums.
    pub fn recover(path: impl AsRef<Path>) -> Result<Vec<StorageEntry>, StorageError> {
        Self::recover_with_kms(path, None)
    }

    /// Recovers entries from a WAL file with optional KMS decryption.
    ///
    /// - A truncated tail record (power loss mid-write) is safely truncated back to the last
    ///   valid checksummed offset.
    /// - A checksum mismatch on a complete record fails closed with [`StorageError::CorruptedWal`].
    /// - Record lengths are bounded against remaining file size and [`MAX_WAL_RECORD_BYTES`].
    pub fn recover_with_kms(
        path: impl AsRef<Path>,
        envelope_engine: Option<Arc<EnvelopeEngine>>,
    ) -> Result<Vec<StorageEntry>, StorageError> {
        let path = path.as_ref();
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StorageError::Io(e)),
        };

        let file_len = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let mut entries = Vec::new();
        let mut offset = 0u64;
        let mut truncated_tail = false;

        loop {
            if offset >= file_len {
                break;
            }
            let remaining = file_len - offset;
            if remaining < 4 {
                truncated_tail = true;
                break;
            }

            let mut len_bytes = [0u8; 4];
            reader.read_exact(&mut len_bytes)?;
            let record_len = u32::from_le_bytes(len_bytes) as u64;
            let framed_len = 4u64
                .checked_add(record_len)
                .and_then(|n| n.checked_add(32))
                .ok_or(StorageError::CorruptedWal(offset))?;
            if record_len == 0 || record_len > MAX_WAL_RECORD_BYTES {
                return Err(StorageError::CorruptedWal(offset));
            }
            if framed_len > remaining {
                // Partial record at EOF caused by crash mid-write: drop the incomplete tail.
                truncated_tail = true;
                break;
            }

            let mut record_bytes = vec![0u8; record_len as usize];
            reader.read_exact(&mut record_bytes)?;

            let mut expected_checksum = [0u8; 32];
            reader.read_exact(&mut expected_checksum)?;

            let mut hasher = Sha256::new();
            hasher.update(&record_bytes);
            let computed_checksum = hasher.finalize();

            if computed_checksum.as_slice() != expected_checksum {
                return Err(StorageError::CorruptedWal(offset));
            }

            offset += framed_len;

            let op = record_bytes[0];
            if op == OP_ENCRYPTED {
                let engine = envelope_engine
                    .as_ref()
                    .ok_or(StorageError::Kms(KmsError::DecryptionFailed))?;

                if record_bytes.len() < 7 {
                    return Err(StorageError::Serialization(
                        "Truncated encrypted WAL header".into(),
                    ));
                }
                let footer_len = u16::from_le_bytes([record_bytes[1], record_bytes[2]]) as usize;
                let footer_end = 3usize
                    .checked_add(footer_len)
                    .ok_or_else(|| StorageError::Serialization("WAL footer length overflow".into()))?;
                let ciphertext_offset = footer_end
                    .checked_add(4)
                    .ok_or_else(|| StorageError::Serialization("WAL ciphertext offset overflow".into()))?;
                if record_bytes.len() < ciphertext_offset {
                    return Err(StorageError::Serialization(
                        "Truncated encrypted WAL footer".into(),
                    ));
                }
                let footer_bytes = &record_bytes[3..footer_end];
                let footer = EncryptedEnvelopeFooter::decode(footer_bytes)?;
                let ciphertext = &record_bytes[ciphertext_offset..];

                let decrypted = engine.decrypt_payload(ciphertext, &footer, b"wal-entry")?;
                entries.push(parse_wal_entry(&decrypted)?);
            } else {
                entries.push(parse_wal_entry(&record_bytes)?);
            }
        }

        drop(reader);
        if truncated_tail {
            let f = OpenOptions::new().write(true).open(path)?;
            f.set_len(offset)?;
            f.sync_all()?;
        }

        Ok(entries)
    }
}

fn parse_wal_entry(bytes: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), StorageError> {
    if bytes.len() < 9 {
        return Err(StorageError::Serialization("Truncated WAL entry header".into()));
    }
    let op = bytes[0];
    let key_len = u32::from_le_bytes(
        bytes[1..5]
            .try_into()
            .map_err(|_| StorageError::Serialization("Invalid WAL key length".into()))?,
    ) as usize;
    let val_len_end = 9usize
        .checked_add(key_len)
        .ok_or_else(|| StorageError::Serialization("WAL key length overflow".into()))?;
    if bytes.len() < val_len_end {
        return Err(StorageError::Serialization("Truncated WAL key".into()));
    }
    let key = bytes[5..5 + key_len].to_vec();
    let val_len = u32::from_le_bytes(
        bytes[5 + key_len..val_len_end]
            .try_into()
            .map_err(|_| StorageError::Serialization("Invalid WAL value length".into()))?,
    ) as usize;
    let val_end = val_len_end
        .checked_add(val_len)
        .ok_or_else(|| StorageError::Serialization("WAL value length overflow".into()))?;
    if bytes.len() < val_end {
        return Err(StorageError::Serialization("Truncated WAL value".into()));
    }
    let val = if op == OP_PUT {
        Some(bytes[val_len_end..val_end].to_vec())
    } else {
        None
    };
    Ok((key, val))
}
