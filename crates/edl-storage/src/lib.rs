#![forbid(unsafe_code)]

pub mod bloom;
pub mod compactor;
pub mod engine;
pub mod error;
pub mod manifest;
pub mod memtable;
pub mod sealer;
pub mod sstable;
pub mod wal;

pub use bloom::BloomFilter;
pub use compactor::Compactor;
pub use engine::StorageEngine;
pub use error::StorageError;
pub use manifest::{write_atomic, Manifest};
pub use memtable::MemTable;
pub use sealer::EnvelopeSealer;
pub use sstable::{SSTableReader, SSTableWriter};
pub use wal::DurableWal;

pub type StorageEntry = (Vec<u8>, Option<Vec<u8>>);
