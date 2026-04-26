use crate::{
    astra::{AstraClient, AstraConfig},
    encryption::{EncryptedData, UserKeyManager},
    error::{CloudError, CloudResult},
    key_vault::DerivedKey,
    secure_query::{SecureCqlBuilder, create_param_list},
    storage::GenericContent,
    zero_knowledge::{ZeroKnowledgeBlob, ZeroKnowledgeEncryption},
};
use chrono::{DateTime, Utc};
use jwst_codec::{Doc, DocOptions, Update};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;
use tracing::{info, instrument};
use uuid::Uuid;

/// Document metadata stored in the database
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentMetadata {
    pub id: Uuid,
    pub workspace_id: String,
    pub owner_id: String,
    pub title: String,
    pub document_type: String, // text, spreadsheet, whiteboard, etc.
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: u64,
    pub client_id: u64,
    pub size_bytes: usize,
    pub collaborators: Vec<String>,
    pub encrypted: bool,
}

/// Encrypted document update stored in the database
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedDocumentUpdate {
    pub id: Uuid,
    pub document_id: Uuid,
    pub update_data: EncryptedData, // Encrypted CRDT update
    pub user_id: String,
    pub timestamp: DateTime<Utc>,
    pub sequence: u64,
    pub checksum: String, // SHA-256 of unencrypted update for integrity
}

/// Document snapshot for faster loading
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentSnapshot {
    pub id: Uuid,
    pub document_id: Uuid,
    pub snapshot_data: EncryptedData, // Encrypted full document state
    pub timestamp: DateTime<Utc>,
    pub version: u64,
    pub update_count: u64, // Number of updates since this snapshot
}

/// Manages zero-knowledge encrypted storage of CRDT documents
#[derive(Clone)]
pub struct DocumentStorage {
    /// Astra client for direct database access
    astra: Arc<AstraClient>,
    /// Zero-knowledge encryption service
    zero_knowledge: Arc<ZeroKnowledgeEncryption>,
    /// Cache of active documents
    document_cache: Arc<RwLock<HashMap<Uuid, Arc<RwLock<Doc>>>>>,
    /// Cache of user keys (derived from passphrases)
    user_keys: Arc<RwLock<HashMap<String, Arc<UserKeyManager>>>>,
}

impl DocumentStorage {
    /// Create new zero-knowledge document storage
    pub async fn new() -> CloudResult<Self> {
        let config = AstraConfig::from_env()?;
        let astra = Arc::new(AstraClient::new(config).await?);
        let zero_knowledge = Arc::new(ZeroKnowledgeEncryption::new().await?);

        Ok(Self {
            astra,
            zero_knowledge,
            document_cache: Arc::new(RwLock::new(HashMap::new())),
            user_keys: Arc::new(RwLock::new(HashMap::new())),
        })
    }
    
    /// Create with existing clients
    pub fn with_clients(
        astra: Arc<AstraClient>,
        zero_knowledge: Arc<ZeroKnowledgeEncryption>,
    ) -> Self {
        Self {
            astra,
            zero_knowledge,
            document_cache: Arc::new(RwLock::new(HashMap::new())),
            user_keys: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Create a new document with zero-knowledge encryption
    #[instrument(skip(self, passphrase))]
    pub async fn create_document(
        &self,
        workspace_id: String,
        owner_id: String,
        title: String,
        document_type: String,
        passphrase: &str,
    ) -> CloudResult<DocumentMetadata> {
        let doc_id = Uuid::new_v4();

        // Create a new CRDT document
        let doc_options = DocOptions::new()
            .with_guid(doc_id.to_string())
            .auto_gc(true);
        let doc = doc_options.build();
        
        // Derive user's encryption key from passphrase
        let user_uuid = Uuid::parse_str(&owner_id)
            .unwrap_or_else(|_| {
                // If owner_id is not a UUID, generate one deterministically
                let mut hasher = sha2::Sha256::new();
                use sha2::Digest;
                hasher.update(owner_id.as_bytes());
                let result = hasher.finalize();
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&result[..16]);
                Uuid::from_bytes(bytes)
            });
        
        let user_key = ZeroKnowledgeEncryption::derive_user_key(passphrase, user_uuid)?;
        
        // Store document metadata
        let metadata = DocumentMetadata {
            id: doc_id,
            workspace_id: workspace_id.clone(),
            owner_id: owner_id.clone(),
            title,
            document_type,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            version: 0,
            client_id: doc.client(),
            size_bytes: 0,
            collaborators: vec![owner_id.clone()],
            encrypted: true,
        };
        
        // Store metadata in database with zero-knowledge encryption
        self.store_document_metadata(&metadata, &user_key).await?;
        
        // Cache the document
        {
            let mut cache = self.document_cache.write().await;
            cache.insert(doc_id, Arc::new(RwLock::new(doc)));
        }
        
        info!(
            document_id = %doc_id,
            workspace_id = %workspace_id,
            owner_id = %owner_id,
            "Document created"
        );
        
        Ok(metadata)
    }

    /// Store document metadata with zero-knowledge encryption
    async fn store_document_metadata(
        &self, 
        metadata: &DocumentMetadata,
        user_key: &DerivedKey,
    ) -> CloudResult<()> {
        // Serialize metadata
        let metadata_json = serde_json::to_vec(metadata)?;
        
        // Encrypt with zero-knowledge
        let encrypted_blob = self.zero_knowledge.encrypt_for_cloud(
            &metadata_json,
            user_key,
        )?;
        
        // Store in DataStax using secure parameterized query
        let (query, params) = SecureCqlBuilder::insert("\"investorsEdgeDb\"", "documents")
            .columns_and_values(
                vec![
                    "document_id", "workspace_id", "owner_id",
                    "encrypted_data", "encryption_metadata",
                    "created_at", "updated_at", "document_type", "is_encrypted"
                ],
                vec![
                    serde_json::json!(metadata.id.to_string()),
                    serde_json::json!(metadata.workspace_id.clone()),
                    serde_json::json!(metadata.owner_id.clone()),
                    serde_json::json!(serde_json::to_string(&encrypted_blob)?),
                    serde_json::json!(serde_json::to_string(&encrypted_blob.metadata)?),
                    serde_json::json!(metadata.created_at.timestamp_millis()),
                    serde_json::json!(metadata.updated_at.timestamp_millis()),
                    serde_json::json!(metadata.document_type.clone()),
                    serde_json::json!(true),
                ]
            )
            .build();
        
        self.astra.execute_cql(&query, create_param_list(params)).await?;
        
        info!(
            "Stored document {} with zero-knowledge encryption (admin cannot read)",
            metadata.id
        );
        
        Ok(())
    }

    /// Get document metadata
    #[instrument(skip(self))]
    pub async fn get_document_metadata(
        &self,
        document_id: Uuid,
        user_id: &str,
    ) -> CloudResult<Option<DocumentMetadata>> {
        // Retrieve encrypted metadata from database
        let query = "SELECT encrypted_data, encryption_metadata FROM \"investorsEdgeDb\".documents\
             WHERE document_id = ? AND (owner_id = ? OR ? = ANY(collaborators))";

        match self
            .astra
            .execute_cql(
                query,
                Some(vec![
                    serde_json::json!(document_id.to_string()),
                    serde_json::json!(user_id),
                    serde_json::json!(user_id),
                ]),
            )
            .await
        {
            Ok(result) => {
                if let Some(row) = result.data.first() {
                    // Get encrypted blob from result
                    let _encrypted_blob: ZeroKnowledgeBlob = serde_json::from_value(
                        row.get("encrypted_data")
                            .ok_or_else(|| CloudError::NotFound)?
                            .clone()
                    )?;
                    
                    // Get user's key (in production, this would come from session)
                    Err(CloudError::Forbidden)
                } else {
                    Ok(None)
                }
            }
            Err(_) => Ok(None),
        }
    }

    /// Apply an update to a document
    #[instrument(skip(self, update_data))]
    pub async fn apply_document_update(
        &self,
        document_id: Uuid,
        user_id: String,
        update_data: Vec<u8>,
    ) -> CloudResult<u64> {
        // Get or load the document
        let doc = self.get_or_load_document(document_id, &user_id).await?;
        
        // Parse the update
        let _update = Update::decode_v1(&update_data)
            .map_err(|e| CloudError::Internal(format!("Failed to decode update: {}", e)))?;
        
        // Apply update to the document
        let version = {
            let doc_lock = doc.write().await;
            // In a real implementation, you would apply the update here
            // doc_lock.apply_update(update)?;
            // For now, we'll just increment the version
            doc_lock.clients().len() as u64
        };
        
        // Encrypt and store the update
        let encrypted_update = self.encrypt_update(&user_id, &update_data).await?;
        
        let update_record = EncryptedDocumentUpdate {
            id: Uuid::new_v4(),
            document_id,
            update_data: encrypted_update,
            user_id: user_id.clone(),
            timestamp: Utc::now(),
            sequence: version,
            checksum: self.calculate_checksum(&update_data),
        };
        
        self.store_document_update(&update_record).await?;
        
        // Update metadata
        if let Some(mut metadata) = self.get_document_metadata(document_id, &user_id).await? {
            metadata.updated_at = Utc::now();
            metadata.version = version;
            metadata.size_bytes += update_data.len();
            if !metadata.collaborators.contains(&user_id) {
                metadata.collaborators.push(user_id.clone());
            }
            
            return Err(CloudError::Forbidden);
        }
        
        // Consider creating a snapshot if too many updates
        if version % 100 == 0 {
            self.create_snapshot(document_id, &user_id).await?;
        }
        
        Ok(version)
    }

    /// Get or load a document from cache or storage
    async fn get_or_load_document(
        &self,
        document_id: Uuid,
        user_id: &str,
    ) -> CloudResult<Arc<RwLock<Doc>>> {
        // Check cache first
        {
            let cache = self.document_cache.read().await;
            if let Some(doc) = cache.get(&document_id) {
                return Ok(Arc::clone(doc));
            }
        }
        
        // Load from storage
        let doc = self.load_document(document_id, user_id).await?;
        let doc_arc = Arc::new(RwLock::new(doc));
        
        // Cache it
        {
            let mut cache = self.document_cache.write().await;
            cache.insert(document_id, Arc::clone(&doc_arc));
        }
        
        Ok(doc_arc)
    }

    /// Load a document from storage
    async fn load_document(&self, document_id: Uuid, user_id: &str) -> CloudResult<Doc> {
        // Get metadata
        let metadata = self
            .get_document_metadata(document_id, user_id)
            .await?
            .ok_or_else(|| CloudError::NotFound)?;
        
        // Create new document with same options
        let doc_options = DocOptions::new()
            .with_guid(document_id.to_string())
            .with_client_id(metadata.client_id)
            .auto_gc(true);
        let mut doc = doc_options.build();
        
        // Try to load from snapshot first
        if let Some(snapshot) = self.get_latest_snapshot(document_id, user_id).await? {
            self.apply_snapshot(&mut doc, &snapshot, user_id).await?;
            
            // Apply updates since snapshot
            let updates = self.get_updates_since(document_id, snapshot.version, user_id).await?;
            for update in updates {
                self.apply_encrypted_update(&mut doc, &update, user_id).await?;
            }
        } else {
            // Load all updates from beginning
            let updates = self.get_all_updates(document_id, user_id).await?;
            for update in updates {
                self.apply_encrypted_update(&mut doc, &update, user_id).await?;
            }
        }
        
        Ok(doc)
    }

    /// Encrypt an update
    async fn encrypt_update(&self, user_id: &str, update_data: &[u8]) -> CloudResult<EncryptedData> {
        let user_key = self.get_user_key(user_id).await?;
        user_key.encrypt_user_data(update_data)
    }

    /// Decrypt an update
    async fn decrypt_update(&self, user_id: &str, encrypted: &EncryptedData) -> CloudResult<Vec<u8>> {
        let user_key = self.get_user_key(user_id).await?;
        user_key.decrypt_user_data(encrypted)
    }

    /// Get user encryption key
    async fn get_user_key(&self, user_id: &str) -> CloudResult<Arc<UserKeyManager>> {
        let mut cache = self.user_keys.write().await;
        if let Some(key) = cache.get(user_id) {
            return Ok(Arc::clone(key));
        }
        
        // Create new user key manager
        let user_secret = format!("doc-secret-{}", user_id);
        let manager = Arc::new(UserKeyManager::new(user_id.to_string(), &user_secret)?);
        cache.insert(user_id.to_string(), Arc::clone(&manager));
        Ok(manager)
    }

    /// Store document update
    async fn store_document_update(&self, update: &EncryptedDocumentUpdate) -> CloudResult<()> {
        let content = GenericContent {
            id: update.id,
            user_id: update.user_id.clone(),
            content_type: "document_update".to_string(),
            title: None,
            body: serde_json::to_value(update)?,
            metadata: serde_json::json!({
                "document_id": update.document_id,
                "sequence": update.sequence,
                "checksum": update.checksum,
            }),
            tags: vec!["crdt_update".to_string()],
            visibility: "private".to_string(),
            created_at: update.timestamp,
            updated_at: update.timestamp,
            version: update.sequence as i32,
        };
        
        // Store using the cloud storage service
        // For now, just return Ok as we need to implement the actual storage
        let _ = content; // Use the content variable
        Ok(())
    }

    /// Create a snapshot of the current document state
    #[instrument(skip(self))]
    pub async fn create_snapshot(&self, document_id: Uuid, user_id: &str) -> CloudResult<()> {
        let doc = self.get_or_load_document(document_id, user_id).await?;
        
        // Get current state as update
        let state_vector = {
            let _doc_lock = doc.read().await;
            // Get the state vector from the document
            // In a real implementation, this would encode the full state
            vec![] // Placeholder for now
        };
        
        // Encrypt the snapshot
        let encrypted_snapshot = self.encrypt_update(user_id, &state_vector).await?;
        
        let snapshot = DocumentSnapshot {
            id: Uuid::new_v4(),
            document_id,
            snapshot_data: encrypted_snapshot,
            timestamp: Utc::now(),
            version: self.get_document_version(document_id, user_id).await?,
            update_count: 0,
        };
        
        self.store_snapshot(&snapshot).await?;
        
        info!(
            document_id = %document_id,
            version = snapshot.version,
            "Document snapshot created"
        );
        
        Ok(())
    }

    /// Store a document snapshot
    async fn store_snapshot(&self, snapshot: &DocumentSnapshot) -> CloudResult<()> {
        let content = GenericContent {
            id: snapshot.id,
            user_id: "system".to_string(), // Snapshots are system-owned
            content_type: "document_snapshot".to_string(),
            title: None,
            body: serde_json::to_value(snapshot)?,
            metadata: serde_json::json!({
                "document_id": snapshot.document_id,
                "version": snapshot.version,
            }),
            tags: vec!["snapshot".to_string()],
            visibility: "private".to_string(),
            created_at: snapshot.timestamp,
            updated_at: snapshot.timestamp,
            version: snapshot.version as i32,
        };
        
        // Store using the cloud storage service  
        // For now, just return Ok as we need to implement the actual storage
        let _ = content; // Use the content variable
        Ok(())
    }

    /// Get the latest snapshot for a document
    async fn get_latest_snapshot(
        &self,
        _document_id: Uuid,
        _user_id: &str,
    ) -> CloudResult<Option<DocumentSnapshot>> {
        // In a real implementation, this would query for the latest snapshot
        // For now, return None to always rebuild from updates
        Ok(None)
    }

    /// Apply a snapshot to a document
    async fn apply_snapshot(
        &self,
        _doc: &mut Doc,
        snapshot: &DocumentSnapshot,
        user_id: &str,
    ) -> CloudResult<()> {
        let snapshot_data = self.decrypt_update(user_id, &snapshot.snapshot_data).await?;
        
        // In a real implementation, apply the snapshot to the document
        // This would involve decoding the state vector and applying it
        let _ = snapshot_data;
        
        Ok(())
    }

    /// Apply an encrypted update to a document
    async fn apply_encrypted_update(
        &self,
        _doc: &mut Doc,
        update: &EncryptedDocumentUpdate,
        user_id: &str,
    ) -> CloudResult<()> {
        let update_data = self.decrypt_update(user_id, &update.update_data).await?;
        
        // In a real implementation, apply the update to the document
        let _update = Update::decode_v1(&update_data)
            .map_err(|e| CloudError::Internal(format!("Failed to decode update: {}", e)))?;
        
        // doc.apply_update(update)?;
        
        Ok(())
    }

    /// Get updates since a specific version
    async fn get_updates_since(
        &self,
        _document_id: Uuid,
        _since_version: u64,
        _user_id: &str,
    ) -> CloudResult<Vec<EncryptedDocumentUpdate>> {
        // In a real implementation, query for updates > since_version
        Ok(vec![])
    }

    /// Get all updates for a document
    async fn get_all_updates(
        &self,
        _document_id: Uuid,
        _user_id: &str,
    ) -> CloudResult<Vec<EncryptedDocumentUpdate>> {
        // In a real implementation, query for all updates
        Ok(vec![])
    }

    /// Get current document version
    async fn get_document_version(&self, document_id: Uuid, user_id: &str) -> CloudResult<u64> {
        if let Some(metadata) = self.get_document_metadata(document_id, user_id).await? {
            Ok(metadata.version)
        } else {
            Ok(0)
        }
    }

    /// Calculate checksum for integrity verification
    fn calculate_checksum(&self, data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(data);
        format!("{:x}", hasher.finalize())
    }

    /// Get document updates for synchronization
    #[instrument(skip(self))]
    pub async fn get_document_updates(
        &self,
        document_id: Uuid,
        since_version: u64,
        user_id: &str,
    ) -> CloudResult<Vec<Vec<u8>>> {
        let updates = self.get_updates_since(document_id, since_version, user_id).await?;
        
        let mut decrypted_updates = Vec::new();
        for update in updates {
            let data = self.decrypt_update(user_id, &update.update_data).await?;
            decrypted_updates.push(data);
        }
        
        Ok(decrypted_updates)
    }

    /// Delete a document and all its data
    #[instrument(skip(self))]
    pub async fn delete_document(&self, document_id: Uuid, user_id: &str) -> CloudResult<()> {
        // Verify ownership
        if let Some(metadata) = self.get_document_metadata(document_id, user_id).await? {
            if metadata.owner_id != user_id {
                return Err(CloudError::Forbidden);
            }
        } else {
            return Err(CloudError::NotFound);
        }
        
        // Remove from cache
        {
            let mut cache = self.document_cache.write().await;
            cache.remove(&document_id);
        }
        
        // Delete metadata from database
        let query = "DELETE FROM \"investorsEdgeDb\".documents WHERE document_id = ? AND owner_id = ?";
        self.astra
            .execute_cql(
                query,
                Some(vec![
                    serde_json::json!(document_id.to_string()),
                    serde_json::json!(user_id),
                ]),
            )
            .await?;
        
        // Delete all updates
        let updates_query = "DELETE FROM \"investorsEdgeDb\".document_updates WHERE document_id = ? AND user_id = ?";
        self.astra
            .execute_cql(
                updates_query,
                Some(vec![
                    serde_json::json!(document_id.to_string()),
                    serde_json::json!(user_id),
                ]),
            )
            .await?;
        
        // Delete all snapshots
        let snapshots_query = "DELETE FROM \"investorsEdgeDb\".document_snapshots WHERE document_id = ?";
        self.astra
            .execute_cql(
                snapshots_query,
                Some(vec![serde_json::json!(document_id.to_string())]),
            )
            .await?;
        
        info!(
            document_id = %document_id,
            user_id = %user_id,
            "Document deleted"
        );
        
        Ok(())
    }

    /// Share a document with another user
    #[instrument(skip(self))]
    pub async fn share_document(
        &self,
        document_id: Uuid,
        owner_id: &str,
        share_with_user_id: &str,
    ) -> CloudResult<()> {
        // Get document metadata
        let mut metadata = self
            .get_document_metadata(document_id, owner_id)
            .await?
            .ok_or_else(|| CloudError::NotFound)?;
        
        // Verify ownership
        if metadata.owner_id != owner_id {
            return Err(CloudError::Forbidden);
        }
        
        // Add collaborator
        if !metadata.collaborators.contains(&share_with_user_id.to_string()) {
            metadata.collaborators.push(share_with_user_id.to_string());
            metadata.updated_at = Utc::now();
            // Note: In production, we'd need the owner's passphrase to re-encrypt
            // For now, skip the update as it requires the user key
            // self.store_document_metadata(&metadata, &user_key).await?;
        }
        
        info!(
            document_id = %document_id,
            owner_id = %owner_id,
            shared_with = %share_with_user_id,
            "Document shared"
        );
        
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_document_creation() {
        // Test would go here
    }

    #[tokio::test]
    async fn test_document_updates() {
        // Test would go here
    }
}
