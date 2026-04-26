use serde::{Deserialize, Serialize};

/// Migration report with statistics
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationReport {
    pub migrated_documents: u64,
    pub deleted_documents: u64,
    pub reclassified_documents: u64,
    pub cloud_only_documents: u64,
    pub failed_operations: u64,
    pub total_size_migrated: u64,
    pub duration_seconds: u64,
    pub auth_vault_deleted: bool,
}
