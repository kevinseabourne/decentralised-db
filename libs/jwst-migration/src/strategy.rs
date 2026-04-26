use jwst_core::PrivacyMode;
use serde::{Deserialize, Serialize};

/// Migration strategy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationStrategy {
    /// Delete cloud auth vault after migration
    pub delete_cloud_auth: bool,

    /// Migrate private data to local
    pub migrate_private_data: bool,

    /// Keep hybrid data encrypted in cloud
    pub keep_hybrid_data: bool,

    /// Warn user about public data
    pub warn_on_public_data: bool,

    /// Maximum operations to run in parallel
    pub max_parallel_operations: usize,

    /// Verify data integrity after migration
    pub verify_integrity: bool,
}

impl MigrationStrategy {
    /// Strategy for Cloud → PrivacyFirst migration
    pub fn cloud_to_privacy_first() -> Self {
        Self {
            delete_cloud_auth: true,
            migrate_private_data: true,
            keep_hybrid_data: true,
            warn_on_public_data: true,
            max_parallel_operations: 5,
            verify_integrity: true,
        }
    }

    /// Strategy for PrivacyFirst → Cloud migration
    pub fn privacy_first_to_cloud() -> Self {
        Self {
            delete_cloud_auth: false,
            migrate_private_data: false,
            keep_hybrid_data: true,
            warn_on_public_data: false,
            max_parallel_operations: 10,
            verify_integrity: true,
        }
    }

    /// Get appropriate strategy for mode transition
    pub fn for_transition(from: PrivacyMode, to: PrivacyMode) -> Self {
        match (from, to) {
            (PrivacyMode::Cloud, PrivacyMode::PrivacyFirst) => Self::cloud_to_privacy_first(),
            (PrivacyMode::PrivacyFirst, PrivacyMode::Cloud) => Self::privacy_first_to_cloud(),
            _ => Self::default(),
        }
    }
}

impl Default for MigrationStrategy {
    fn default() -> Self {
        Self {
            delete_cloud_auth: false,
            migrate_private_data: true,
            keep_hybrid_data: true,
            warn_on_public_data: true,
            max_parallel_operations: 5,
            verify_integrity: true,
        }
    }
}
