use thiserror::Error;

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Corrupted record: CRC/checksum mismatch in WAL entry at offset {0}")]
    CorruptedWal(u64),

    #[error("Corrupted SSTable: {0}")]
    CorruptedSSTable(String),

    #[error("Corrupted manifest: {0}")]
    CorruptedManifest(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("KMS envelope encryption error: {0}")]
    Kms(#[from] edl_kms::KmsError),

    #[error("Lock poisoning error: {0}")]
    LockPoisoned(String),
}
