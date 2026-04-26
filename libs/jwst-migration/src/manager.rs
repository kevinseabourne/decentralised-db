use crate::checkpoint::{Checkpoint, MigrationPhase};
use crate::operations::{MigrationOperation, OperationType};
use crate::{MigrationReport, MigrationStrategy, PendingMigration, Result};
use jwst_core::PrivacyMode;
use jwst_logger::{debug, info, warn};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Migration manager for privacy mode transitions
#[derive(Clone)]
pub struct MigrationManager {
    /// Current migration ID (if any)
    current_migration_id: Arc<Mutex<Option<String>>>,

    /// Pending migrations queue
    pending_migrations: Arc<Mutex<VecDeque<PendingMigration>>>,

    /// Checkpoints for recovery
    checkpoints: Arc<Mutex<Vec<Checkpoint>>>,
}

impl MigrationManager {
    /// Create a new migration manager
    pub fn new() -> Self {
        Self {
            current_migration_id: Arc::new(Mutex::new(None)),
            pending_migrations: Arc::new(Mutex::new(VecDeque::new())),
            checkpoints: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Start a privacy mode migration
    pub async fn migrate(
        &self,
        from_mode: PrivacyMode,
        to_mode: PrivacyMode,
        strategy: MigrationStrategy,
    ) -> Result<MigrationReport> {
        // Check if migration already in progress
        let mut current_id = self.current_migration_id.lock().await;
        if current_id.is_some() {
            return Err(crate::MigrationError::MigrationInProgress(
                "A migration is already in progress".to_string(),
            ));
        }

        let migration_id = uuid::Uuid::new_v4().to_string();
        *current_id = Some(migration_id.clone());
        drop(current_id);

        info!("Starting migration: {:?} → {:?}", from_mode, to_mode);

        let start_time = std::time::Instant::now();
        let mut report = MigrationReport::default();

        // Phase 1: Preparing
        let mut checkpoint = self
            .create_checkpoint(migration_id.clone(), MigrationPhase::Preparing)
            .await?;
        let operations = self.plan_migration(from_mode, to_mode, &strategy).await?;
        checkpoint.add_metadata("total_operations".to_string(), operations.len().to_string());
        checkpoint.save().await?;

        // Phase 2: Backing up (if needed)
        if strategy.migrate_private_data {
            checkpoint = self
                .create_checkpoint(migration_id.clone(), MigrationPhase::BackingUp)
                .await?;
            info!("Creating backups...");
            // In production: create backups
            checkpoint.save().await?;
        }

        // Phase 3: Migrating
        checkpoint = self
            .create_checkpoint(migration_id.clone(), MigrationPhase::Migrating)
            .await?;
        for operation in operations {
            let operation_id = operation.id.clone();
            match self.execute_operation(operation, &mut report).await {
                Ok(_) => {
                    checkpoint.add_completed(operation_id);
                }
                Err(e) => {
                    warn!("Operation failed: {:?}", e);
                    report.failed_operations += 1;
                }
            }
        }
        checkpoint.save().await?;

        // Phase 4: Verifying
        if strategy.verify_integrity {
            checkpoint = self
                .create_checkpoint(migration_id.clone(), MigrationPhase::Verifying)
                .await?;
            info!("Verifying data integrity...");
            // In production: verify data integrity
            checkpoint.save().await?;
        }

        // Phase 5: Finalizing
        checkpoint = self
            .create_checkpoint(migration_id.clone(), MigrationPhase::Finalizing)
            .await?;
        if strategy.delete_cloud_auth {
            info!("Deleting cloud auth vault...");
            report.auth_vault_deleted = true;
        }
        checkpoint.save().await?;

        // Phase 6: Completed
        let _final_checkpoint = self
            .create_checkpoint(migration_id.clone(), MigrationPhase::Completed)
            .await?;

        report.duration_seconds = start_time.elapsed().as_secs();

        // Clear current migration
        let mut current_id = self.current_migration_id.lock().await;
        *current_id = None;

        info!("Migration completed: {} documents migrated", report.migrated_documents);
        Ok(report)
    }

    /// Plan migration operations
    async fn plan_migration(
        &self,
        from_mode: PrivacyMode,
        to_mode: PrivacyMode,
        strategy: &MigrationStrategy,
    ) -> Result<Vec<MigrationOperation>> {
        let mut operations = Vec::new();

        // Example: Cloud → PrivacyFirst
        if matches!(from_mode, PrivacyMode::Cloud) && matches!(to_mode, PrivacyMode::PrivacyFirst) {
            if strategy.migrate_private_data {
                // In production: analyze workspace documents and create operations
                debug!("Planning private data migration...");
            }

            if strategy.delete_cloud_auth {
                operations.push(MigrationOperation::new(OperationType::DeleteCloudAuth));
            }

            operations.push(MigrationOperation::new(OperationType::UpdatePrivacyMode {
                new_mode: to_mode,
            }));
        }

        Ok(operations)
    }

    /// Execute a single operation
    async fn execute_operation(&self, mut operation: MigrationOperation, report: &mut MigrationReport) -> Result<()> {
        operation.mark_in_progress();

        debug!("Executing operation: {:?}", operation.operation);

        // In production: execute actual operation
        match &operation.operation {
            OperationType::MigrateToLocal { .. } => {
                report.migrated_documents += 1;
            }
            OperationType::DeleteFromCloud { .. } => {
                report.deleted_documents += 1;
            }
            OperationType::ReclassifyDocument { .. } => {
                report.reclassified_documents += 1;
            }
            OperationType::DeleteCloudAuth => {
                report.auth_vault_deleted = true;
            }
            _ => {}
        }

        operation.mark_completed();
        Ok(())
    }

    /// Create a checkpoint
    async fn create_checkpoint(&self, migration_id: String, phase: MigrationPhase) -> Result<Checkpoint> {
        let checkpoint = Checkpoint::new(migration_id, phase);

        let mut checkpoints = self.checkpoints.lock().await;
        checkpoints.push(checkpoint.clone());

        Ok(checkpoint)
    }

    /// Queue migration for later (offline scenario)
    pub async fn queue_migration(&self, from_mode: PrivacyMode, to_mode: PrivacyMode) -> Result<String> {
        let pending = PendingMigration::new(from_mode, to_mode);
        let id = pending.id.clone();

        let mut queue = self.pending_migrations.lock().await;
        queue.push_back(pending);

        info!("Migration queued for offline execution: {}", id);
        Ok(id)
    }

    /// Resume pending migrations
    pub async fn resume_pending(&self) -> Result<Vec<MigrationReport>> {
        let mut queue = self.pending_migrations.lock().await;
        let mut reports = Vec::new();

        while let Some(pending) = queue.pop_front() {
            info!("Resuming pending migration: {}", pending.id);

            let strategy = MigrationStrategy::for_transition(pending.from_mode, pending.to_mode);

            match self.migrate(pending.from_mode, pending.to_mode, strategy).await {
                Ok(report) => reports.push(report),
                Err(e) => {
                    warn!("Failed to resume migration {}: {:?}", pending.id, e);
                }
            }
        }

        Ok(reports)
    }
}

impl Default for MigrationManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_migration_manager_creation() {
        let manager = MigrationManager::new();
        let current_id = manager.current_migration_id.lock().await;
        assert!(current_id.is_none());
    }

    #[tokio::test]
    async fn test_queue_migration() {
        let manager = MigrationManager::new();

        let id = manager
            .queue_migration(PrivacyMode::Cloud, PrivacyMode::PrivacyFirst)
            .await
            .unwrap();

        assert!(!id.is_empty());

        let queue = manager.pending_migrations.lock().await;
        assert_eq!(queue.len(), 1);
    }

    #[tokio::test]
    async fn test_concurrent_migration_rejected() {
        let manager = MigrationManager::new();

        // Manually set migration in progress
        {
            let mut current_id = manager.current_migration_id.lock().await;
            *current_id = Some("test_migration_123".to_string());
        }

        // Try to start migration while one is in progress
        let result = manager
            .migrate(PrivacyMode::Cloud, PrivacyMode::Hybrid, MigrationStrategy::default())
            .await;

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            crate::MigrationError::MigrationInProgress(_)
        ));
    }

    #[tokio::test]
    async fn test_migration_phases() {
        let manager = MigrationManager::new();
        let strategy = MigrationStrategy::cloud_to_privacy_first();

        let result = manager
            .migrate(PrivacyMode::Cloud, PrivacyMode::PrivacyFirst, strategy)
            .await;

        assert!(result.is_ok());

        let report = result.unwrap();
        assert!(report.auth_vault_deleted); // Strategy has delete_cloud_auth = true
    }
}
