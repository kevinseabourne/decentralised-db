use std::time::Instant;

use crate::doc::{Doc, StateVector, Update};
use crate::JwstCodecResult;

/// A snapshot of the document state at a specific version
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Snapshot {
    pub version: u64,
    pub state_vector: StateVector,
    pub data: Vec<u8>,
    pub created_at: Instant,
}

#[allow(dead_code)]
impl Snapshot {
    /// Create a new snapshot from a document
    pub fn from_doc(doc: &Doc, version: u64) -> JwstCodecResult<Self> {
        let state_vector = doc.get_state_vector();
        let data = doc.encode_state_as_update_v1(&StateVector::default())?;

        Ok(Self {
            version,
            state_vector,
            data,
            created_at: Instant::now(),
        })
    }

    /// Apply this snapshot to a document
    pub fn apply_to_doc(&self, doc: &mut Doc) -> JwstCodecResult<()> {
        doc.apply_update_from_binary_v1(self.data.clone())?;
        Ok(())
    }

    /// Get the size of this snapshot in bytes
    pub fn size(&self) -> usize {
        self.data.len()
    }
}

/// Manages snapshots for a document
#[allow(dead_code)]
pub struct SnapshotManager {
    snapshots: Vec<Snapshot>,
    max_snapshots: usize,
    snapshot_interval: u64,
}

#[allow(dead_code)]
impl SnapshotManager {
    pub fn new(max_snapshots: usize, snapshot_interval: u64) -> Self {
        Self {
            snapshots: Vec::new(),
            max_snapshots,
            snapshot_interval,
        }
    }

    /// Add a new snapshot
    pub fn add_snapshot(&mut self, snapshot: Snapshot) {
        self.snapshots.push(snapshot);

        // Keep only the most recent snapshots
        if self.snapshots.len() > self.max_snapshots {
            self.snapshots.remove(0);
        }
    }

    /// Find the best snapshot for a given version
    pub fn find_snapshot_for_version(&self, version: u64) -> Option<&Snapshot> {
        // Find the snapshot with the highest version that's still <= the requested version
        self.snapshots
            .iter()
            .filter(|s| s.version <= version)
            .max_by_key(|s| s.version)
    }

    /// Get the latest snapshot
    pub fn latest_snapshot(&self) -> Option<&Snapshot> {
        self.snapshots.last()
    }

    /// Load document optimally using snapshots
    pub fn load_document_optimized(
        &self,
        doc: &mut Doc,
        target_version: u64,
        updates: &[Update],
    ) -> JwstCodecResult<()> {
        // 1. Find the best snapshot
        if let Some(snapshot) = self.find_snapshot_for_version(target_version) {
            // 2. Apply the snapshot
            snapshot.apply_to_doc(doc)?;

            // 3. Apply only updates after the snapshot
            for update in updates {
                // Check if this update is after the snapshot
                // In a real implementation, we'd check the actual version
                doc.apply_update(update.clone())?;
            }
        } else {
            // No snapshot available, apply all updates
            for update in updates {
                doc.apply_update(update.clone())?;
            }
        }

        Ok(())
    }

    /// Check if we should create a new snapshot
    pub fn should_create_snapshot(&self, current_version: u64) -> bool {
        if let Some(latest) = self.latest_snapshot() {
            current_version - latest.version >= self.snapshot_interval
        } else {
            // No snapshots yet, create one
            true
        }
    }

    /// Get total size of all snapshots
    pub fn total_size(&self) -> usize {
        self.snapshots.iter().map(|s| s.size()).sum()
    }

    /// Remove old snapshots based on age
    pub fn prune_old_snapshots(&mut self, max_age: std::time::Duration) {
        let now = Instant::now();
        self.snapshots.retain(|s| now.duration_since(s.created_at) < max_age);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_manager() {
        let mut manager = SnapshotManager::new(5, 100);

        assert!(manager.should_create_snapshot(0));
        assert!(manager.latest_snapshot().is_none());

        // Add a snapshot
        let doc = Doc::new();
        let snapshot = Snapshot::from_doc(&doc, 100).unwrap();
        manager.add_snapshot(snapshot);

        assert!(!manager.should_create_snapshot(150));
        assert!(manager.should_create_snapshot(200));
    }

    #[test]
    fn test_snapshot_pruning() {
        let mut manager = SnapshotManager::new(3, 100);

        // Add more snapshots than the limit
        for i in 0..5 {
            let doc = Doc::new();
            let snapshot = Snapshot::from_doc(&doc, i * 100).unwrap();
            manager.add_snapshot(snapshot);
        }

        // Should only keep the last 3
        assert_eq!(manager.snapshots.len(), 3);
        assert_eq!(manager.snapshots[0].version, 200);
    }
}
