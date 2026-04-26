//! DataStax Cloud Integration for DecentralisedDB
//!
//! This library provides seamless integration with DataStax Astra DB for
//! storing public/social data while keeping private data local.

// pub mod astra;  // New DataStax Astra REST API client (TODO: implement)
// pub mod backup_recovery;  // Privacy-preserving backup & disaster recovery - TODO: depends on key_vault
// pub mod client;  // Legacy client (to be replaced) - TODO: depends on astra
pub mod config;
// pub mod document_storage;  // TODO: depends on astra
// pub mod document_storage_zk;  // Zero-knowledge document storage - TODO: depends on astra
pub mod encryption;
pub mod error;
pub mod error_handling; // Enterprise-grade error handling
                        // pub mod gdpr_compliance;  // GDPR & privacy compliance (privacy-first) - TODO: depends on backup_recovery, zero_knowledge
                        // pub mod key_vault;  // Zero-knowledge key management - TODO: depends on astra
pub mod models;
pub mod monitoring; // Privacy-preserving monitoring (system health only)
pub mod privacy;
pub mod provisioning;
pub mod secure_config; // Secure configuration management
pub mod secure_query; // Secure query builder to prevent SQL injection
                      // pub mod storage;  // TODO: depends on astra
                      // pub mod storage_encrypted;  // TODO: implement after astra module
pub mod sync;
// pub mod sync_engine;  // New sync engine for SQLite <-> Astra - TODO: depends on astra
// pub mod sync_p2p_encryption;  // Sync & P2P encryption - TODO: depends on storage_encrypted
// pub mod zero_knowledge;  // Zero-knowledge encryption system - TODO: depends on key_vault

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub mod tests;

// #[allow(deprecated)]
// pub use client::DataStaxClient;  // TODO: depends on astra
pub use config::CloudConfig;
pub use error::{CloudError, CloudResult};
pub use privacy::PrivacyController;

use jwst_auth::IdentityId;
/// Initialize the cloud integration
// #[allow(deprecated)]
// pub async fn init(config: CloudConfig) -> CloudResult<DataStaxClient> {
//     DataStaxClient::new(config).await
// }
/// Cloud data operations trait
#[async_trait::async_trait]
pub trait CloudOperations {
    /// Publish content to the cloud
    async fn publish(&self, user_id: &IdentityId, content: models::PublicContent) -> CloudResult<String>;

    /// Delete all cloud data for a user
    async fn delete_all_user_data(&self, user_id: &IdentityId) -> CloudResult<()>;

    /// Export all cloud data for a user
    async fn export_user_data(&self, user_id: &IdentityId) -> CloudResult<models::DataExport>;

    /// Get user's privacy settings
    async fn get_privacy_settings(&self, user_id: &IdentityId) -> CloudResult<models::PrivacySettings>;

    /// Update user's privacy settings
    async fn update_privacy_settings(&self, user_id: &IdentityId, settings: models::PrivacySettings)
        -> CloudResult<()>;
}
