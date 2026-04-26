use crate::operations::MigrationOperation;
use jwst_core::PrivacyMode;
use serde::{Deserialize, Serialize};

/// Pending migration (queued when offline)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingMigration {
    pub id: String,
    pub from_mode: PrivacyMode,
    pub to_mode: PrivacyMode,
    pub operations: Vec<MigrationOperation>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub retry_count: u32,
}

impl PendingMigration {
    pub fn new(from_mode: PrivacyMode, to_mode: PrivacyMode) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            from_mode,
            to_mode,
            operations: Vec::new(),
            created_at: chrono::Utc::now(),
            retry_count: 0,
        }
    }
}
