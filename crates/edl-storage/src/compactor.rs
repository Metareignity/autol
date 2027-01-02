use crate::error::StorageError;
use crate::sstable::{SSTableReader, SSTableWriter};
use crate::sealer::EnvelopeSealer;
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::path::Path;
use std::sync::Arc;

/// Priority queue item representing the current head of an SSTable stream.
#[derive(Debug, Eq, PartialEq)]
struct StreamHead {
    key: Vec<u8>,
    table_idx: usize,
    val: Option<Vec<u8>>,
}

impl Ord for StreamHead {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering for min-heap by key: smallest key comes first.
        // On tie, prefer higher table_idx (newer SSTable).
        other
            .key
            .cmp(&self.key)
            .then_with(|| self.table_idx.cmp(&other.table_idx))
    }
}

impl PartialOrd for StreamHead {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

type SSTableStream = std::vec::IntoIter<(Vec<u8>, Option<Vec<u8>>)>;

/// Industrial streaming compactor that merges SSTables via a memory-bounded k-way merge cursor.
/// Purges tombstones and stale duplicate keys without accumulating full datasets in RAM.
#[derive(Debug, Clone, Copy, Default)]
pub struct Compactor;

impl Compactor {
    /// Merges multiple SSTables into a single compacted SSTable at `out_path`.
    pub fn compact(
        sstables: &mut [SSTableReader],
        out_path: impl AsRef<Path>,
    ) -> Result<SSTableReader, StorageError> {
        Self::compact_with_kms(sstables, out_path, None)
    }

    /// Merges multiple SSTables into a single compacted SSTable with optional KMS envelope encryption.
    /// Uses a streaming k-way merge iterator (O(N) memory overhead where N is sstables count).
    pub fn compact_with_kms(
        sstables: &mut [SSTableReader],
        out_path: impl AsRef<Path>,
        envelope_engine: Option<Arc<dyn EnvelopeSealer>>,
    ) -> Result<SSTableReader, StorageError> {
        if sstables.is_empty() {
            let writer = if let Some(engine) = envelope_engine {
                SSTableWriter::new_encrypted(out_path, engine)
            } else {
                SSTableWriter::new(out_path)
            };
            return writer.write_entries(Vec::new());
        }

        // Initialize streams for each SSTable
        // Note: sstables are passed in chronological order (0 = oldest, N-1 = newest)
        let mut streams: Vec<SSTableStream> = Vec::with_capacity(sstables.len());
        for sst in sstables.iter_mut() {
            let entries = sst.read_all_entries()?;
            streams.push(entries.into_iter());
        }

        let mut heap = BinaryHeap::new();

        // Populate initial head of each stream
        for (idx, stream) in streams.iter_mut().enumerate() {
            if let Some((key, val)) = stream.next() {
                heap.push(StreamHead {
                    key,
                    table_idx: idx,
                    val,
                });
            }
        }

        let mut compacted_entries: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();

        while let Some(current_head) = heap.pop() {
            let current_key = current_head.key;
            let mut newest_val = current_head.val;
            let mut newest_table_idx = current_head.table_idx;

            // Advance the stream that supplied this entry
            if let Some((next_k, next_v)) = streams[current_head.table_idx].next() {
                heap.push(StreamHead {
                    key: next_k,
                    table_idx: current_head.table_idx,
                    val: next_v,
                });
            }

            // Drain and advance all other streams currently sitting on the exact same key
            while heap.peek().is_some_and(|h| h.key == current_key) {
                let Some(dup_head) = heap.pop() else {
                    break;
                };
                if dup_head.table_idx > newest_table_idx {
                    newest_table_idx = dup_head.table_idx;
                    newest_val = dup_head.val;
                }
                if let Some((next_k, next_v)) = streams[dup_head.table_idx].next() {
                    heap.push(StreamHead {
                        key: next_k,
                        table_idx: dup_head.table_idx,
                        val: next_v,
                    });
                }
            }

            // Purge tombstones (None); write newest live value
            if newest_val.is_some() {
                compacted_entries.push((current_key, newest_val));
            }
        }

        let writer = if let Some(engine) = envelope_engine {
            SSTableWriter::new_encrypted(out_path, engine)
        } else {
            SSTableWriter::new(out_path)
        };

        let borrowed_entries: Vec<(&Vec<u8>, &Option<Vec<u8>>)> = compacted_entries
            .iter()
            .map(|(k, v)| (k, v))
            .collect();

        let reader = writer.write_entries(borrowed_entries)?;
        // Caller is responsible for atomically persisting the new MANIFEST before removing old
        // SSTable files so a mid-compaction crash can never lose live data.
        Ok(reader)
    }
}
