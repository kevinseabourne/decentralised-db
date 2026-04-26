use jwst_core::{DataClassification, PrivacyMode};
use serde::{Deserialize, Serialize};

/// Type of migration operation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OperationType {
    /// Move document from cloud to P2P storage
    MigrateToLocal { document_id: String },

    /// Move document from P2P to cloud storage
    MigrateToCloud { document_id: String },

    /// Delete document from cloud (after confirmed local copy)
    DeleteFromCloud { document_id: String },

    /// Delete document from P2P (after confirmed cloud copy)
    DeleteFromLocal { document_id: String },

    /// Update document classification
    ReclassifyDocument {
        document_id: String,
        new_classification: DataClassification,
    },

    /// Delete cloud authentication vault
    DeleteCloudAuth,

    /// Update workspace privacy mode
    UpdatePrivacyMode { new_mode: PrivacyMode },

    /// Verify data integrity
    VerifyIntegrity { document_id: String },
}

/// A single migration operation with metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationOperation {
    /// Unique operation ID
    pub id: String,

    /// Type of operation
    pub operation: OperationType,

    /// Current status
    pub status: OperationStatus,

    /// Retry count (for failed operations)
    pub retry_count: u32,

    /// Maximum retries before giving up
    pub max_retries: u32,

    /// Timestamp when operation was created
    pub created_at: chrono::DateTime<chrono::Utc>,

    /// Timestamp of last update
    pub updated_at: chrono::DateTime<chrono::Utc>,

    /// Error message if failed
    pub error: Option<String>,
}

/// Status of a migration operation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OperationStatus {
    /// Operation is pending execution
    Pending,

    /// Operation is currently being executed
    InProgress,

    /// Operation completed successfully
    Completed,

    /// Operation failed (will retry)
    Failed,

    /// Operation failed permanently (max retries exceeded)
    FailedPermanently,

    /// Operation was rolled back
    RolledBack,

    /// Operation was skipped (e.g., already migrated)
    Skipped,
}

impl MigrationOperation {
    /// Create a new migration operation
    pub fn new(operation: OperationType) -> Self {
        let now = chrono::Utc::now();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            operation,
            status: OperationStatus::Pending,
            retry_count: 0,
            max_retries: 3,
            created_at: now,
            updated_at: now,
            error: None,
        }
    }

    /// Mark operation as in progress
    pub fn mark_in_progress(&mut self) {
        self.status = OperationStatus::InProgress;
        self.updated_at = chrono::Utc::now();
    }

    /// Mark operation as completed
    pub fn mark_completed(&mut self) {
        self.status = OperationStatus::Completed;
        self.updated_at = chrono::Utc::now();
        self.error = None;
    }

    /// Mark operation as failed
    pub fn mark_failed(&mut self, error: String) {
        self.retry_count += 1;

        if self.retry_count >= self.max_retries {
            self.status = OperationStatus::FailedPermanently;
        } else {
            self.status = OperationStatus::Failed;
        }

        self.error = Some(error);
        self.updated_at = chrono::Utc::now();
    }

    /// Mark operation as rolled back
    pub fn mark_rolled_back(&mut self) {
        self.status = OperationStatus::RolledBack;
        self.updated_at = chrono::Utc::now();
    }

    /// Mark operation as skipped
    pub fn mark_skipped(&mut self, reason: String) {
        self.status = OperationStatus::Skipped;
        self.error = Some(reason);
        self.updated_at = chrono::Utc::now();
    }

    /// Check if operation can be retried
    pub fn can_retry(&self) -> bool {
        matches!(self.status, OperationStatus::Failed) && self.retry_count < self.max_retries
    }

    /// Check if operation is terminal (completed or permanently failed)
    pub fn is_terminal(&self) -> bool {
        matches!(
            self.status,
            OperationStatus::Completed
                | OperationStatus::FailedPermanently
                | OperationStatus::RolledBack
                | OperationStatus::Skipped
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_operation_lifecycle() {
        let mut op = MigrationOperation::new(OperationType::DeleteCloudAuth);

        assert_eq!(op.status, OperationStatus::Pending);
        assert_eq!(op.retry_count, 0);

        op.mark_in_progress();
        assert_eq!(op.status, OperationStatus::InProgress);

        op.mark_completed();
        assert_eq!(op.status, OperationStatus::Completed);
        assert!(op.is_terminal());
    }

    #[test]
    fn test_operation_retry_logic() {
        let mut op = MigrationOperation::new(OperationType::DeleteCloudAuth);
        op.max_retries = 2;

        // First failure
        op.mark_failed("Error 1".to_string());
        assert_eq!(op.status, OperationStatus::Failed);
        assert_eq!(op.retry_count, 1);
        assert!(op.can_retry());

        // Second failure
        op.mark_failed("Error 2".to_string());
        assert_eq!(op.status, OperationStatus::FailedPermanently);
        assert_eq!(op.retry_count, 2);
        assert!(!op.can_retry());
        assert!(op.is_terminal());
    }
}
