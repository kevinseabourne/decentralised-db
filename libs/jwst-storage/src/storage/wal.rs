//! Write-Ahead Log (WAL) for dual-write consistency
//!
//! Ensures eventual consistency between D1 and ScyllaDB when one write fails

use jwst_logger::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Write-Ahead Log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalEntry {
    /// Unique entry ID
    pub id: String,

    /// Document ID
    pub document_id: String,

    /// Document data (serialized)
    pub data: Vec<u8>,

    /// Target storage backends
    pub targets: WriteTargets,

    /// Current status
    pub status: WalStatus,

    /// Retry count
    pub retry_count: u32,

    /// Timestamp
    pub created_at: chrono::DateTime<chrono::Utc>,

    /// Last attempt timestamp
    pub last_attempt: Option<chrono::DateTime<chrono::Utc>>,

    /// Error message (if failed)
    pub error: Option<String>,
}

/// Write targets for dual-write
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteTargets {
    pub d1: bool,
    pub scylla: bool,
}

/// WAL entry status
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WalStatus {
    /// Pending write to both backends
    Pending,

    /// D1 write succeeded, ScyllaDB pending
    D1Success,

    /// ScyllaDB write succeeded, D1 pending
    ScyllaSuccess,

    /// Both writes succeeded
    Committed,

    /// Failed (will retry)
    Failed,

    /// Permanently failed (max retries exceeded)
    FailedPermanent,
}

impl WalEntry {
    /// Create a new WAL entry
    pub fn new(document_id: String, data: Vec<u8>, targets: WriteTargets) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            document_id,
            data,
            targets,
            status: WalStatus::Pending,
            retry_count: 0,
            created_at: chrono::Utc::now(),
            last_attempt: None,
            error: None,
        }
    }

    /// Mark D1 write as successful
    pub fn mark_d1_success(&mut self) {
        self.status = if self.targets.scylla && self.status != WalStatus::ScyllaSuccess {
            WalStatus::D1Success
        } else {
            WalStatus::Committed
        };
        self.last_attempt = Some(chrono::Utc::now());
    }

    /// Mark ScyllaDB write as successful
    pub fn mark_scylla_success(&mut self) {
        self.status = if self.targets.d1 && self.status != WalStatus::D1Success {
            WalStatus::ScyllaSuccess
        } else {
            WalStatus::Committed
        };
        self.last_attempt = Some(chrono::Utc::now());
    }

    /// Mark as failed
    pub fn mark_failed(&mut self, error: String, max_retries: u32) {
        self.retry_count += 1;
        self.error = Some(error);
        self.last_attempt = Some(chrono::Utc::now());

        if self.retry_count >= max_retries {
            self.status = WalStatus::FailedPermanent;
        } else {
            self.status = WalStatus::Failed;
        }
    }

    /// Check if entry needs retry
    pub fn needs_retry(&self) -> bool {
        matches!(
            self.status,
            WalStatus::Pending | WalStatus::D1Success | WalStatus::ScyllaSuccess | WalStatus::Failed
        )
    }

    /// Check if entry is complete
    pub fn is_complete(&self) -> bool {
        matches!(self.status, WalStatus::Committed | WalStatus::FailedPermanent)
    }
}

/// Write-Ahead Log manager
#[derive(Clone)]
pub struct WriteAheadLog {
    /// Pending entries
    entries: Arc<Mutex<VecDeque<WalEntry>>>,

    /// Maximum retries before giving up
    max_retries: u32,

    /// Maximum entries to keep in memory
    max_entries: usize,
}

impl WriteAheadLog {
    /// Create a new WAL
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(VecDeque::new())),
            max_retries: 3,
            max_entries: 1000,
        }
    }

    /// Configure maximum retries
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Configure maximum entries
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Append entry to WAL
    pub async fn append(&self, entry: WalEntry) -> crate::JwstStorageResult<String> {
        let mut entries = self.entries.lock().await;

        // Enforce max entries limit
        if entries.len() >= self.max_entries {
            warn!(
                "WAL at capacity ({}), removing oldest completed entry",
                self.max_entries
            );
            // Remove oldest completed entry
            if let Some(pos) = entries.iter().position(|e| e.is_complete()) {
                entries.remove(pos);
            } else {
                // If no completed entries, fail the append
                return Err(crate::JwstStorageError::Crud(
                    "WAL at capacity with no completed entries to remove".to_string(),
                ));
            }
        }

        let id = entry.id.clone();
        entries.push_back(entry);

        debug!("WAL entry appended: {}", id);
        Ok(id)
    }

    /// Mark entry as having successful D1 write
    pub async fn mark_d1_success(&self, entry_id: &str) -> crate::JwstStorageResult<()> {
        let mut entries = self.entries.lock().await;

        if let Some(entry) = entries.iter_mut().find(|e| e.id == entry_id) {
            entry.mark_d1_success();
            debug!("WAL entry {} marked D1 success", entry_id);
            Ok(())
        } else {
            Err(crate::JwstStorageError::Crud(format!(
                "WAL entry not found: {}",
                entry_id
            )))
        }
    }

    /// Mark entry as having successful ScyllaDB write
    pub async fn mark_scylla_success(&self, entry_id: &str) -> crate::JwstStorageResult<()> {
        let mut entries = self.entries.lock().await;

        if let Some(entry) = entries.iter_mut().find(|e| e.id == entry_id) {
            entry.mark_scylla_success();
            debug!("WAL entry {} marked ScyllaDB success", entry_id);
            Ok(())
        } else {
            Err(crate::JwstStorageError::Crud(format!(
                "WAL entry not found: {}",
                entry_id
            )))
        }
    }

    /// Mark entry as committed (both writes succeeded)
    pub async fn mark_committed(&self, entry_id: &str) -> crate::JwstStorageResult<()> {
        let mut entries = self.entries.lock().await;

        if let Some(entry) = entries.iter_mut().find(|e| e.id == entry_id) {
            entry.status = WalStatus::Committed;
            info!("WAL entry {} committed", entry_id);
            Ok(())
        } else {
            Err(crate::JwstStorageError::Crud(format!(
                "WAL entry not found: {}",
                entry_id
            )))
        }
    }

    /// Mark entry as failed
    pub async fn mark_failed(&self, entry_id: &str, error: String) -> crate::JwstStorageResult<()> {
        let mut entries = self.entries.lock().await;

        if let Some(entry) = entries.iter_mut().find(|e| e.id == entry_id) {
            entry.mark_failed(error, self.max_retries);
            warn!(
                "WAL entry {} failed (retry {}/{})",
                entry_id, entry.retry_count, self.max_retries
            );
            Ok(())
        } else {
            Err(crate::JwstStorageError::Crud(format!(
                "WAL entry not found: {}",
                entry_id
            )))
        }
    }

    /// Get entries that need retry
    pub async fn get_retry_needed(&self) -> Vec<WalEntry> {
        let entries = self.entries.lock().await;
        entries.iter().filter(|e| e.needs_retry()).cloned().collect()
    }

    /// Get all pending entries
    pub async fn get_pending(&self) -> Vec<WalEntry> {
        let entries = self.entries.lock().await;
        entries.iter().filter(|e| !e.is_complete()).cloned().collect()
    }

    /// Remove completed entries older than specified duration
    pub async fn cleanup_old_entries(&self, older_than: chrono::Duration) -> usize {
        let mut entries = self.entries.lock().await;
        let cutoff = chrono::Utc::now() - older_than;

        let initial_len = entries.len();
        entries.retain(|e| !e.is_complete() || e.created_at > cutoff);

        let removed = initial_len - entries.len();
        if removed > 0 {
            info!("Cleaned up {} old WAL entries", removed);
        }
        removed
    }

    /// Get WAL statistics
    pub async fn stats(&self) -> WalStats {
        let entries = self.entries.lock().await;

        let mut stats = WalStats {
            total_entries: entries.len(),
            ..Default::default()
        };

        for entry in entries.iter() {
            match entry.status {
                WalStatus::Pending => stats.pending += 1,
                WalStatus::D1Success => stats.partial += 1,
                WalStatus::ScyllaSuccess => stats.partial += 1,
                WalStatus::Committed => stats.committed += 1,
                WalStatus::Failed => stats.failed += 1,
                WalStatus::FailedPermanent => stats.failed_permanent += 1,
            }
        }

        stats
    }
}

impl Default for WriteAheadLog {
    fn default() -> Self {
        Self::new()
    }
}

/// WAL statistics
#[derive(Debug, Default, Clone)]
pub struct WalStats {
    pub total_entries: usize,
    pub pending: usize,
    pub partial: usize,
    pub committed: usize,
    pub failed: usize,
    pub failed_permanent: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wal_entry_lifecycle() {
        let mut entry = WalEntry::new(
            "doc_123".to_string(),
            vec![1, 2, 3],
            WriteTargets { d1: true, scylla: true },
        );

        assert_eq!(entry.status, WalStatus::Pending);
        assert!(entry.needs_retry());
        assert!(!entry.is_complete());

        // Mark D1 success
        entry.mark_d1_success();
        assert_eq!(entry.status, WalStatus::D1Success);
        assert!(entry.needs_retry());

        // Mark ScyllaDB success
        entry.mark_scylla_success();
        assert_eq!(entry.status, WalStatus::Committed);
        assert!(!entry.needs_retry());
        assert!(entry.is_complete());
    }

    #[test]
    fn test_wal_entry_retry_logic() {
        let mut entry = WalEntry::new(
            "doc_123".to_string(),
            vec![1, 2, 3],
            WriteTargets {
                d1: true,
                scylla: false,
            },
        );

        // First failure
        entry.mark_failed("Error 1".to_string(), 3);
        assert_eq!(entry.status, WalStatus::Failed);
        assert_eq!(entry.retry_count, 1);
        assert!(entry.needs_retry());

        // Second failure
        entry.mark_failed("Error 2".to_string(), 3);
        assert_eq!(entry.status, WalStatus::Failed);
        assert_eq!(entry.retry_count, 2);

        // Third failure - permanent
        entry.mark_failed("Error 3".to_string(), 3);
        assert_eq!(entry.status, WalStatus::FailedPermanent);
        assert_eq!(entry.retry_count, 3);
        assert!(!entry.needs_retry());
        assert!(entry.is_complete());
    }

    #[tokio::test]
    async fn test_wal_append_and_mark() {
        let wal = WriteAheadLog::new();

        let entry = WalEntry::new(
            "doc_123".to_string(),
            vec![1, 2, 3],
            WriteTargets { d1: true, scylla: true },
        );

        let entry_id = wal.append(entry).await.unwrap();

        // Mark D1 success
        wal.mark_d1_success(&entry_id).await.unwrap();

        // Mark ScyllaDB success
        wal.mark_scylla_success(&entry_id).await.unwrap();

        // Check stats
        let stats = wal.stats().await;
        assert_eq!(stats.committed, 1);
        assert_eq!(stats.pending, 0);
    }

    #[tokio::test]
    async fn test_wal_retry_needed() {
        let wal = WriteAheadLog::new();

        let entry1 = WalEntry::new("doc_1".to_string(), vec![1], WriteTargets { d1: true, scylla: true });
        let id1 = wal.append(entry1).await.unwrap();

        let entry2 = WalEntry::new("doc_2".to_string(), vec![2], WriteTargets { d1: true, scylla: true });
        let id2 = wal.append(entry2).await.unwrap();

        // Mark one as partial success
        wal.mark_d1_success(&id1).await.unwrap();

        // Mark other as failed
        wal.mark_failed(&id2, "Test error".to_string()).await.unwrap();

        // Get retry needed
        let retry_entries = wal.get_retry_needed().await;
        assert_eq!(retry_entries.len(), 2);
    }
}
