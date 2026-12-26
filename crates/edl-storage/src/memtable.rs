use std::collections::BTreeMap;

/// Thread-safe in-memory MemTable for high-throughput buffering.
/// A `None` value signifies a tombstone (deletion).
#[derive(Debug, Clone, Default)]
pub struct MemTable {
    entries: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    estimated_size: usize,
}

impl MemTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or updates a key-value entry.
    pub fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        let added_bytes = key.len() + value.len() + 16;
        if let Some(Some(old_val)) = self.entries.insert(key, Some(value)) {
            self.estimated_size = self.estimated_size.saturating_sub(old_val.len());
        }
        self.estimated_size += added_bytes;
    }

    /// Records a tombstone deletion.
    pub fn delete(&mut self, key: Vec<u8>) {
        let added_bytes = key.len() + 16;
        if let Some(Some(old_val)) = self.entries.insert(key, None) {
            self.estimated_size = self.estimated_size.saturating_sub(old_val.len());
        }
        self.estimated_size += added_bytes;
    }

    /// Retrieves an entry from the MemTable.
    /// Returns:
    /// - `None` if the key is not in the MemTable.
    /// - `Some(None)` if the key was deleted (tombstone).
    /// - `Some(Some(v))` if the key is present.
    pub fn get(&self, key: &[u8]) -> Option<Option<Vec<u8>>> {
        self.entries.get(key).cloned()
    }

    pub fn estimated_size_bytes(&self) -> usize {
        self.estimated_size
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &Option<Vec<u8>>)> {
        self.entries.iter()
    }
}
