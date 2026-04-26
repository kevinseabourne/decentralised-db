use jwst_core::{DataClassification, PrivacyMode, PrivacyTier};
use jwst_logger::{debug, warn};
use std::sync::Arc;

use crate::{JwstStorageError, JwstStorageResult};

/// Storage backend selection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageBackend {
    /// Cloudflare D1 (lightweight metadata, edge queries)
    CloudflareD1,

    /// ScyllaDB (heavy data, high throughput)
    ScyllaDB,

    /// Both (dual-write for consistency)
    Both,

    /// P2P only (privacy-first mode)
    P2POnly,
}

/// Document metadata for routing decisions
#[derive(Debug, Clone)]
pub struct DocumentMetadata {
    /// Document ID
    pub id: String,

    /// Document size in bytes
    pub size: usize,

    /// Data classification
    pub classification: DataClassification,

    /// Whether this is hot data (frequently accessed)
    pub is_hot: bool,
}

impl DocumentMetadata {
    /// Create new document metadata
    pub fn new(id: String, size: usize, classification: DataClassification) -> Self {
        Self {
            id,
            size,
            classification,
            is_hot: false,
        }
    }

    /// Mark as hot data
    pub fn with_hot(mut self, is_hot: bool) -> Self {
        self.is_hot = is_hot;
        self
    }
}

/// Cloud storage router
/// Routes documents to appropriate storage backend based on privacy tier and characteristics
pub struct CloudStorageRouter {
    /// Current privacy mode
    privacy_mode: PrivacyMode,

    /// D1 size threshold (default: 100KB)
    d1_size_threshold: usize,
}

impl CloudStorageRouter {
    /// Create new router with default settings
    pub fn new(privacy_mode: PrivacyMode) -> Self {
        Self {
            privacy_mode,
            d1_size_threshold: 100 * 1024, // 100KB
        }
    }

    /// Create router with custom D1 size threshold
    pub fn with_d1_threshold(mut self, threshold: usize) -> Self {
        self.d1_size_threshold = threshold;
        self
    }

    /// Route document to appropriate storage backend
    pub fn route_document(&self, doc: &DocumentMetadata) -> JwstStorageResult<StorageBackend> {
        debug!(
            "Routing document: id={}, size={}, tier={:?}, privacy_mode={:?}",
            doc.id, doc.size, doc.classification.privacy_tier, self.privacy_mode
        );

        match self.privacy_mode {
            PrivacyMode::PrivacyFirst => {
                // In privacy-first mode, only private and hybrid data allowed
                match doc.classification.privacy_tier {
                    PrivacyTier::Private => Ok(StorageBackend::P2POnly),
                    PrivacyTier::Hybrid => {
                        // Hybrid data can be cached locally but kept encrypted in cloud
                        if doc.classification.storage_strategy.cloud {
                            Ok(StorageBackend::Both)
                        } else {
                            Ok(StorageBackend::P2POnly)
                        }
                    }
                    PrivacyTier::Public => {
                        warn!("Public data cannot be stored in privacy-first mode: {}", doc.id);
                        Err(JwstStorageError::Crud(
                            "Public data not allowed in privacy-first mode".to_string(),
                        ))
                    }
                }
            }

            PrivacyMode::Hybrid => {
                // Hybrid mode respects data classification
                self.route_by_classification(doc)
            }

            PrivacyMode::Cloud => {
                // Cloud mode routes all data to cloud
                self.route_by_characteristics(doc)
            }
        }
    }

    /// Route based on data classification
    fn route_by_classification(&self, doc: &DocumentMetadata) -> JwstStorageResult<StorageBackend> {
        match doc.classification.privacy_tier {
            PrivacyTier::Private => {
                if doc.classification.storage_strategy.cloud {
                    // Allow cloud storage if explicitly configured
                    Ok(self.route_by_characteristics(doc)?)
                } else {
                    // Otherwise P2P only
                    Ok(StorageBackend::P2POnly)
                }
            }

            PrivacyTier::Hybrid => {
                // Always dual-write for hybrid data
                Ok(StorageBackend::Both)
            }

            PrivacyTier::Public => {
                // Public data goes to cloud
                Ok(self.route_by_characteristics(doc)?)
            }
        }
    }

    /// Route based on document characteristics
    fn route_by_characteristics(&self, doc: &DocumentMetadata) -> JwstStorageResult<StorageBackend> {
        if doc.size < self.d1_size_threshold && doc.is_hot {
            // Small hot data: D1 for fast edge queries
            debug!("Routing to D1: small hot data ({}B)", doc.size);
            Ok(StorageBackend::CloudflareD1)
        } else if doc.classification.privacy_tier == PrivacyTier::Hybrid {
            // Hybrid data: dual-write for consistency
            debug!("Routing to Both: hybrid data");
            Ok(StorageBackend::Both)
        } else {
            // Large or cold data: ScyllaDB for scalability
            debug!("Routing to ScyllaDB: large/cold data ({}B)", doc.size);
            Ok(StorageBackend::ScyllaDB)
        }
    }

    /// Check if document should be encrypted
    pub fn should_encrypt(&self, doc: &DocumentMetadata) -> bool {
        match self.privacy_mode {
            PrivacyMode::PrivacyFirst => {
                // Always encrypt in privacy-first mode
                true
            }
            PrivacyMode::Hybrid | PrivacyMode::Cloud => {
                // Encrypt based on classification
                doc.classification.storage_strategy.encrypted
            }
        }
    }

    /// Check if document can be deleted during migration
    pub fn can_delete_in_migration(&self, doc: &DocumentMetadata) -> bool {
        doc.classification.storage_strategy.deletable
    }

    /// Update privacy mode
    pub fn set_privacy_mode(&mut self, mode: PrivacyMode) {
        debug!("Changing privacy mode: {:?} -> {:?}", self.privacy_mode, mode);
        self.privacy_mode = mode;
    }
}

/// Dual-write coordinator for D1 + ScyllaDB consistency
pub struct DualWriteCoordinator {
    router: Arc<CloudStorageRouter>,
}

impl DualWriteCoordinator {
    /// Create new coordinator
    pub fn new(router: Arc<CloudStorageRouter>) -> Self {
        Self { router }
    }

    /// Determine write strategy for document
    pub fn get_write_strategy(&self, doc: &DocumentMetadata) -> JwstStorageResult<WriteStrategy> {
        let backend = self.router.route_document(doc)?;
        let should_encrypt = self.router.should_encrypt(doc);

        Ok(WriteStrategy {
            backend,
            encrypt: should_encrypt,
            verify_consistency: backend == StorageBackend::Both,
        })
    }
}

/// Write strategy for a document
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteStrategy {
    /// Target storage backend
    pub backend: StorageBackend,

    /// Whether to encrypt data
    pub encrypt: bool,

    /// Whether to verify consistency after write
    pub verify_consistency: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_router_privacy_first_mode() {
        let router = CloudStorageRouter::new(PrivacyMode::PrivacyFirst);

        // Private data should go to P2P only
        let private_doc = DocumentMetadata::new("doc1".to_string(), 1024, DataClassification::private());
        assert_eq!(router.route_document(&private_doc).unwrap(), StorageBackend::P2POnly);

        // Hybrid data should go to both
        let hybrid_doc = DocumentMetadata::new("doc2".to_string(), 1024, DataClassification::hybrid());
        assert_eq!(router.route_document(&hybrid_doc).unwrap(), StorageBackend::Both);

        // Public data should fail
        let public_doc = DocumentMetadata::new("doc3".to_string(), 1024, DataClassification::public());
        assert!(router.route_document(&public_doc).is_err());
    }

    #[test]
    fn test_router_cloud_mode() {
        let router = CloudStorageRouter::new(PrivacyMode::Cloud);

        // Small hot data should go to D1
        let small_hot = DocumentMetadata::new(
            "doc1".to_string(),
            50 * 1024, // 50KB
            DataClassification::public(),
        )
        .with_hot(true);

        assert_eq!(router.route_document(&small_hot).unwrap(), StorageBackend::CloudflareD1);

        // Large data should go to ScyllaDB
        let large_doc = DocumentMetadata::new(
            "doc2".to_string(),
            500 * 1024, // 500KB
            DataClassification::public(),
        );

        assert_eq!(router.route_document(&large_doc).unwrap(), StorageBackend::ScyllaDB);

        // Hybrid data should go to both
        let hybrid_doc = DocumentMetadata::new("doc3".to_string(), 50 * 1024, DataClassification::hybrid());

        assert_eq!(router.route_document(&hybrid_doc).unwrap(), StorageBackend::Both);
    }

    #[test]
    fn test_encryption_requirements() {
        let router = CloudStorageRouter::new(PrivacyMode::Cloud);

        // Private data should always encrypt
        let private_doc = DocumentMetadata::new("doc1".to_string(), 1024, DataClassification::private());
        assert!(router.should_encrypt(&private_doc));

        // Public data should not encrypt
        let public_doc = DocumentMetadata::new("doc2".to_string(), 1024, DataClassification::public());
        assert!(!router.should_encrypt(&public_doc));

        // Privacy-first mode should encrypt everything
        let router_pf = CloudStorageRouter::new(PrivacyMode::PrivacyFirst);
        assert!(router_pf.should_encrypt(&public_doc));
    }

    #[test]
    fn test_dual_write_coordinator() {
        let router = Arc::new(CloudStorageRouter::new(PrivacyMode::Cloud));
        let coordinator = DualWriteCoordinator::new(router);

        // Hybrid data should require consistency verification
        let hybrid_doc = DocumentMetadata::new("doc1".to_string(), 1024, DataClassification::hybrid());

        let strategy = coordinator.get_write_strategy(&hybrid_doc).unwrap();
        assert_eq!(strategy.backend, StorageBackend::Both);
        assert!(strategy.verify_consistency);
    }

    #[test]
    fn test_privacy_mode_change() {
        let mut router = CloudStorageRouter::new(PrivacyMode::Cloud);

        let doc = DocumentMetadata::new("doc1".to_string(), 1024, DataClassification::public());

        // In cloud mode, public data should route to ScyllaDB
        assert_eq!(router.route_document(&doc).unwrap(), StorageBackend::ScyllaDB);

        // Switch to privacy-first mode
        router.set_privacy_mode(PrivacyMode::PrivacyFirst);

        // Now public data should error
        assert!(router.route_document(&doc).is_err());
    }

    #[test]
    fn test_edge_case_exactly_threshold() {
        let router = CloudStorageRouter::new(PrivacyMode::Cloud);

        // Exactly 100KB (threshold)
        let doc_at_threshold =
            DocumentMetadata::new("doc1".to_string(), 100 * 1024, DataClassification::public()).with_hot(true);

        // Should NOT go to D1 (not less than threshold)
        assert_ne!(
            router.route_document(&doc_at_threshold).unwrap(),
            StorageBackend::CloudflareD1
        );

        // Just under threshold
        let doc_under_threshold =
            DocumentMetadata::new("doc2".to_string(), 100 * 1024 - 1, DataClassification::public()).with_hot(true);

        // Should go to D1
        assert_eq!(
            router.route_document(&doc_under_threshold).unwrap(),
            StorageBackend::CloudflareD1
        );
    }

    #[test]
    fn test_deletable_flag_correctness() {
        let router = CloudStorageRouter::new(PrivacyMode::Cloud);

        // Private data should NOT be deletable
        let private_doc = DocumentMetadata::new("doc1".to_string(), 1024, DataClassification::private());
        assert!(!router.can_delete_in_migration(&private_doc));

        // Hybrid and public data should be deletable
        let hybrid_doc = DocumentMetadata::new("doc2".to_string(), 1024, DataClassification::hybrid());
        assert!(router.can_delete_in_migration(&hybrid_doc));

        let public_doc = DocumentMetadata::new("doc3".to_string(), 1024, DataClassification::public());
        assert!(router.can_delete_in_migration(&public_doc));
    }

    #[test]
    fn test_hybrid_mode_routing() {
        let router = CloudStorageRouter::new(PrivacyMode::Hybrid);

        // Private data with cloud=false should go P2P only
        let private_doc = DocumentMetadata::new("doc1".to_string(), 1024, DataClassification::private());
        assert_eq!(router.route_document(&private_doc).unwrap(), StorageBackend::P2POnly);

        // Hybrid data should always dual-write
        let hybrid_doc = DocumentMetadata::new("doc2".to_string(), 1024, DataClassification::hybrid());
        assert_eq!(router.route_document(&hybrid_doc).unwrap(), StorageBackend::Both);

        // Public data should route by characteristics
        let public_doc = DocumentMetadata::new("doc3".to_string(), 200 * 1024, DataClassification::public());
        assert_eq!(router.route_document(&public_doc).unwrap(), StorageBackend::ScyllaDB);
    }
}
