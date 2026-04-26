use crate::operations::MigrationOperation;
use crate::{MigrationError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Migration checkpoint for recovery
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Unique checkpoint ID
    pub id: String,

    /// Migration ID this checkpoint belongs to
    pub migration_id: String,

    /// Phase when checkpoint was created
    pub phase: MigrationPhase,

    /// Completed operations at this checkpoint
    pub completed_operations: Vec<String>,

    /// Pending operations at this checkpoint
    pub pending_operations: Vec<MigrationOperation>,

    /// Checkpoint metadata (e.g., data sizes, document counts)
    pub metadata: HashMap<String, String>,

    /// Timestamp when checkpoint was created
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Migration phase
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MigrationPhase {
    /// Preparing: Analyzing data, creating plan
    Preparing,

    /// Backing up: Creating local backups
    BackingUp,

    /// Migrating: Moving data between storages
    Migrating,

    /// Verifying: Checking data integrity
    Verifying,

    /// Finalizing: Deleting old data, updating configs
    Finalizing,

    /// Completed: Migration finished successfully
    Completed,

    /// RollingBack: Reverting changes due to error
    RollingBack,

    /// Failed: Migration failed permanently
    Failed,
}

impl Checkpoint {
    /// Create a new checkpoint
    pub fn new(migration_id: String, phase: MigrationPhase) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            migration_id,
            phase,
            completed_operations: Vec::new(),
            pending_operations: Vec::new(),
            metadata: HashMap::new(),
            created_at: chrono::Utc::now(),
        }
    }

    /// Add completed operation to checkpoint
    pub fn add_completed(&mut self, operation_id: String) {
        self.completed_operations.push(operation_id);
    }

    /// Add metadata entry
    pub fn add_metadata(&mut self, key: String, value: String) {
        self.metadata.insert(key, value);
    }

    /// Save checkpoint to storage (in production, would persist to disk/DB)
    pub async fn save(&self) -> Result<()> {
        // In production, serialize and save to persistent storage
        jwst_logger::debug!("Checkpoint saved: {} (phase: {:?})", self.id, self.phase);
        Ok(())
    }

    /// Load checkpoint from storage
    pub async fn load(checkpoint_id: &str) -> Result<Self> {
        // In production, load from persistent storage
        jwst_logger::debug!("Loading checkpoint: {}", checkpoint_id);
        Err(MigrationError::CheckpointError(
            "Checkpoint loading not yet implemented".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checkpoint_creation() {
        let checkpoint = Checkpoint::new("migration_123".to_string(), MigrationPhase::Preparing);

        assert_eq!(checkpoint.migration_id, "migration_123");
        assert_eq!(checkpoint.phase, MigrationPhase::Preparing);
        assert!(checkpoint.completed_operations.is_empty());
    }

    #[test]
    fn test_checkpoint_metadata() {
        let mut checkpoint = Checkpoint::new("migration_123".to_string(), MigrationPhase::Migrating);

        checkpoint.add_metadata("documents_migrated".to_string(), "42".to_string());
        checkpoint.add_metadata("total_size".to_string(), "1024MB".to_string());

        assert_eq!(checkpoint.metadata.get("documents_migrated"), Some(&"42".to_string()));
        assert_eq!(checkpoint.metadata.get("total_size"), Some(&"1024MB".to_string()));
    }
}
