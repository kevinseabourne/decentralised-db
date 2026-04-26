#![allow(dead_code)]

//! Zero-Knowledge Encrypted Cloud Storage
//! 
//! This module implements end-to-end encryption for all cloud storage operations.
//! The server never has access to plaintext data or encryption keys.

use crate::{
    astra::client::{AstraClient, AstraConfig},
    config::CloudConfig,
    encryption::{EncryptedData, EncryptionService, UserKeyManager},
    error::{CloudError, CloudResult},
    key_vault::KeyVault,
    storage::{GenericContent, GenericInteraction},
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

/// Zero-Knowledge Encrypted Cloud Storage
/// 
/// All data is encrypted client-side before being sent to the server.
/// The server stores only encrypted data and wrapped keys.
#[derive(Clone)]
pub struct EncryptedCloudStorage {
    /// Astra client for database operations
    astra: Arc<AstraClient>,
    /// Key vault for managing wrapped encryption keys
    key_vault: Arc<KeyVault>,
    /// Keyspace for database operations
    keyspace: String,
    /// Cache of user encryption managers (temporary, cleared on logout)
    user_encryption_cache: Arc<RwLock<HashMap<Uuid, Arc<UserKeyManager>>>>,
    /// System encryption for non-user data (metadata only)
    system_encryption: Arc<EncryptionService>,
}

impl EncryptedCloudStorage {
    /// Create a new encrypted cloud storage instance
    pub async fn new(config: CloudConfig) -> CloudResult<Self> {
        info!("Initializing Zero-Knowledge Encrypted Cloud Storage");
        
        // Initialize Astra client with proper config conversion
        // Note: We need to get the token from environment variables since 
        // config::AstraConfig uses client_id/secret instead of token
        let token = std::env::var("ASTRA_DB_APPLICATION_TOKEN")
            .or_else(|_| std::env::var("ASTRA_TOKEN"))
            .or_else(|_| std::env::var("DATASTAX_TOKEN"))
            .map_err(|_| CloudError::ConfigError("ASTRA_TOKEN not set".into()))?;
        
        let astra_config = AstraConfig {
            token,
            database_id: config.astra.database_id.clone(),
            region: config.astra.region.clone(),
            keyspace: config.astra.keyspace.clone(),
            base_url: None,
            timeout: std::time::Duration::from_secs(config.astra.connection_timeout),
            max_retries: 3,
        };
        let astra = Arc::new(AstraClient::new(astra_config).await?);
        
        // Initialize key vault with existing astra client and encryption service
        let system_encryption = Arc::new(EncryptionService::new()?);
        let key_vault = Arc::new(KeyVault::with_clients(
            astra.clone(),
            system_encryption.clone(),
        ));
        
        let keyspace = config.astra.keyspace.clone();
        
        Ok(Self {
            astra,
            key_vault,
            keyspace,
            user_encryption_cache: Arc::new(RwLock::new(HashMap::new())),
            system_encryption,
        })
    }

    /// Store encrypted content for a user
    #[instrument(skip(self, passphrase, content))]
    pub async fn store_encrypted_content(
        &self,
        user_id: Uuid,
        passphrase: &str,
        content: &GenericContent,
    ) -> CloudResult<()> {
        debug!("Storing encrypted content");
        
        // Get or create user encryption manager
        let user_encryption = self.get_or_create_user_encryption(user_id, passphrase).await?;
        
        // Serialize content to bytes
        let content_bytes = serde_json::to_vec(content)
            .map_err(|e| CloudError::EncryptionError(format!("Failed to serialize content: {}", e)))?;
        
        // Encrypt content using user's derived key
        let encrypted_data = user_encryption.encrypt_user_data(&content_bytes)?;
        
        // Store encrypted data in Astra
        let query = format!(
            "INSERT INTO {}.encrypted_content (user_id, content_id, encrypted_data, nonce, created_at) \
             VALUES (?, ?, ?, ?, ?)",
            self.keyspace
        );
        
        let values = vec![
            serde_json::json!(user_id.to_string()),
            serde_json::json!(content.id.to_string()),
            serde_json::json!(BASE64.encode(&encrypted_data.ciphertext)),
            serde_json::json!(BASE64.encode(&encrypted_data.nonce)),
            serde_json::json!(Utc::now().timestamp_millis()),
        ];
        
        self.astra.execute_cql(&query, Some(values))
            .await
            .map_err(|e| CloudError::QueryError(format!("Failed to store encrypted content: {:?}", e)))?;
        
        info!("Successfully stored encrypted content");
        Ok(())
    }

    /// Retrieve and decrypt content for a user
    #[instrument(skip(self, passphrase))]
    pub async fn get_encrypted_content(
        &self,
        user_id: Uuid,
        passphrase: &str,
        content_id: Uuid,
    ) -> CloudResult<Option<GenericContent>> {
        debug!("Retrieving encrypted content");
        
        // Get user encryption manager
        let user_encryption = self.get_or_create_user_encryption(user_id, passphrase).await?;
        
        // Query encrypted data from Astra
        let query = format!(
            "SELECT encrypted_data, nonce FROM {}.encrypted_content \
             WHERE user_id = ? AND content_id = ?",
            self.keyspace
        );
        
        let values = vec![
            serde_json::json!(user_id.to_string()),
            serde_json::json!(content_id.to_string()),
        ];
        
        let result = self.astra.execute_cql(&query, Some(values))
            .await
            .map_err(|e| CloudError::QueryError(format!("Failed to query encrypted content: {:?}", e)))?;
        
        let row = result.data.into_iter().next();
        
        match row {
            Some(row) => {
                let encrypted_data_str = row.get("encrypted_data")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| CloudError::QueryError("Invalid encrypted data".to_string()))?;
                let nonce_str = row.get("nonce")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| CloudError::QueryError("Invalid nonce".to_string()))?;
                
                let encrypted_data = BASE64.decode(encrypted_data_str)
                    .map_err(|e| CloudError::SerializationError(format!("Failed to decode encrypted data: {}", e)))?;
                let nonce = BASE64.decode(nonce_str)
                    .map_err(|e| CloudError::SerializationError(format!("Failed to decode nonce: {}", e)))?;
                
                // Decrypt content
                let decrypted_data = user_encryption.decrypt_user_data(&EncryptedData {
                    ciphertext: BASE64.encode(&encrypted_data),
                    nonce: BASE64.encode(&nonce),
                    key_id: "user_key".to_string(), // This should be retrieved from user's key metadata
                    algorithm: "AES-256-GCM".to_string(),
                })?;
                
                // Deserialize content
                let content: GenericContent = serde_json::from_slice(&decrypted_data)
                    .map_err(|e| CloudError::EncryptionError(format!("Failed to deserialize content: {}", e)))?;
                
                debug!("Successfully retrieved and decrypted content");
                Ok(Some(content))
            },
            None => {
                debug!("Encrypted content not found");
                Ok(None)
            }
        }
    }

    /// Store encrypted interaction for a user
    #[instrument(skip(self, passphrase, interaction))]
    pub async fn store_encrypted_interaction(
        &self,
        user_id: Uuid,
        passphrase: &str,
        interaction: &GenericInteraction,
    ) -> CloudResult<()> {
        debug!("Storing encrypted interaction");
        
        // Get or create user encryption manager
        let user_encryption = self.get_or_create_user_encryption(user_id, passphrase).await?;
        
        // Serialize interaction to bytes
        let interaction_bytes = serde_json::to_vec(interaction)
            .map_err(|e| CloudError::EncryptionError(format!("Failed to serialize interaction: {}", e)))?;
        
        // Encrypt interaction using user's derived key
        let encrypted_data = user_encryption.encrypt_user_data(&interaction_bytes)?;
        
        // Store encrypted data in Astra
        let query = format!(
            "INSERT INTO {}.encrypted_interactions (user_id, interaction_id, encrypted_data, nonce, created_at) \
             VALUES (?, ?, ?, ?, ?)",
            self.keyspace
        );
        
        let values = vec![
            serde_json::json!(user_id.to_string()),
            serde_json::json!(interaction.id.to_string()),
            serde_json::json!(BASE64.encode(&encrypted_data.ciphertext)),
            serde_json::json!(BASE64.encode(&encrypted_data.nonce)),
            serde_json::json!(Utc::now().timestamp_millis()),
        ];
        
        self.astra.execute_cql(&query, Some(values))
            .await
            .map_err(|e| CloudError::QueryError(format!("Failed to store encrypted interaction: {:?}", e)))?;
        
        info!("Successfully stored encrypted interaction");
        Ok(())
    }

    /// Delete all encrypted user data (GDPR compliance)
    #[instrument(skip(self))]
    pub async fn delete_all_encrypted_user_data(&self, user_id: Uuid) -> CloudResult<()> {
        warn!("Deleting all encrypted data for a user");
        
        // Delete from encrypted_content table
        let query = format!(
            "DELETE FROM {}.encrypted_content WHERE user_id = ?",
            self.keyspace
        );
        let values = vec![serde_json::json!(user_id.to_string())];
        self.astra.execute_cql(&query, Some(values))
            .await
            .map_err(|e| CloudError::QueryError(format!("Failed to delete content: {:?}", e)))?;
        
        // Delete from encrypted_interactions table
        let query = format!(
            "DELETE FROM {}.encrypted_interactions WHERE user_id = ?",
            self.keyspace
        );
        let values = vec![serde_json::json!(user_id.to_string())];
        self.astra.execute_cql(&query, Some(values))
            .await
            .map_err(|e| CloudError::QueryError(format!("Failed to delete interactions: {:?}", e)))?;
        
        // Delete user's wrapped keys from key vault
        self.key_vault.delete_user_keys(user_id).await?;
        
        // Clear user from encryption cache
        let mut cache = self.user_encryption_cache.write().await;
        cache.remove(&user_id);
        
        info!("Successfully deleted all encrypted user data");
        Ok(())
    }

    /// Get or create user encryption manager
    async fn get_or_create_user_encryption(
        &self,
        user_id: Uuid,
        passphrase: &str,
    ) -> CloudResult<Arc<UserKeyManager>> {
        // Check cache first
        {
            let cache = self.user_encryption_cache.read().await;
            if let Some(manager) = cache.get(&user_id) {
                return Ok(manager.clone());
            }
        }
        
        // Create new user encryption manager
        let manager = Arc::new(UserKeyManager::new(
            user_id.to_string(),
            passphrase,
        )?);
        
        // Store in cache
        let mut cache = self.user_encryption_cache.write().await;
        cache.insert(user_id, manager.clone());
        
        Ok(manager)
    }
    
    /// Clear user from encryption cache (on logout)
    pub async fn clear_user_cache(&self, user_id: Uuid) {
        let mut cache = self.user_encryption_cache.write().await;
        cache.remove(&user_id);
        debug!("Cleared encryption cache");
    }
    
    /// Rotate user's encryption keys
    #[instrument(skip(self, old_passphrase, new_passphrase))]
    pub async fn rotate_user_keys(
        &self,
        user_id: Uuid,
        old_passphrase: &str,
        new_passphrase: &str,
    ) -> CloudResult<()> {
        info!("Rotating user encryption keys");
        
        // Rotate keys in key vault
        self.key_vault.rotate_user_key(user_id, old_passphrase, new_passphrase).await?;
        
        // Clear old encryption manager from cache
        self.clear_user_cache(user_id).await;
        
        info!("Successfully rotated user encryption keys");
        Ok(())
    }
    
    /// Batch store multiple encrypted contents
    #[instrument(skip(self, passphrase, contents))]
    pub async fn batch_store_encrypted_content(
        &self,
        user_id: Uuid,
        passphrase: &str,
        contents: &[GenericContent],
    ) -> CloudResult<()> {
        debug!("Batch storing encrypted content");
        
        let user_encryption = self.get_or_create_user_encryption(user_id, passphrase).await?;
        
        // Note: Astra REST API doesn't support batching directly, so we'll execute sequentially
        // For production, consider using the DataStax driver which supports true batch operations
        for content in contents {
            let content_bytes = serde_json::to_vec(content)
                .map_err(|e| CloudError::EncryptionError(format!("Failed to serialize content: {}", e)))?;
            let encrypted_data = user_encryption.encrypt_user_data(&content_bytes)?;
            
            let query = format!(
                "INSERT INTO {}.encrypted_content (user_id, content_id, encrypted_data, nonce, created_at) \
                 VALUES (?, ?, ?, ?, ?)",
                self.keyspace
            );
            
            let values = vec![
                serde_json::json!(user_id.to_string()),
                serde_json::json!(content.id.to_string()),
                serde_json::json!(BASE64.encode(&encrypted_data.ciphertext)),
                serde_json::json!(BASE64.encode(&encrypted_data.nonce)),
                serde_json::json!(Utc::now().timestamp_millis()),
            ];
            
            self.astra.execute_cql(&query, Some(values))
                .await
                .map_err(|e| CloudError::QueryError(format!("Failed to store encrypted content: {:?}", e)))?;
        }
        
        info!("Successfully batch stored {} encrypted contents", contents.len());
        Ok(())
    }
    
    /// Encrypt a specific field value for storage
    pub fn encrypt_field(
        &self,
        user_encryption: &UserKeyManager,
        field_value: &str,
    ) -> CloudResult<EncryptedData> {
        let field_bytes = field_value.as_bytes();
        user_encryption.encrypt_user_data(field_bytes)
    }
    
    /// Decrypt a specific field value
    pub fn decrypt_field(
        &self,
        user_encryption: &UserKeyManager,
        encrypted_data: &EncryptedData,
    ) -> CloudResult<String> {
        let decrypted_bytes = user_encryption.decrypt_user_data(encrypted_data)?;
        String::from_utf8(decrypted_bytes)
            .map_err(|e| CloudError::EncryptionError(format!("Invalid UTF-8 in decrypted field: {}", e)))
    }
    
    /// Store user metadata with selective field encryption
    #[instrument(skip(self, passphrase, metadata))]
    pub async fn store_encrypted_metadata(
        &self,
        user_id: Uuid,
        passphrase: &str,
        metadata: serde_json::Value,
    ) -> CloudResult<()> {
        debug!("Storing encrypted metadata");
        
        let user_encryption = self.get_or_create_user_encryption(user_id, passphrase).await?;
        
        // Implement field-level encryption policy
        let encrypted_metadata = self.apply_field_encryption(&user_encryption, metadata)?;
        
        let query = format!(
            "INSERT INTO {}.user_metadata (user_id, metadata, updated_at) VALUES (?, ?, ?)",
            self.keyspace
        );
        
        let values = vec![
            serde_json::json!(user_id.to_string()),
            encrypted_metadata,
            serde_json::json!(Utc::now().timestamp_millis()),
        ];
        
        self.astra.execute_cql(&query, Some(values))
            .await
            .map_err(|e| CloudError::QueryError(format!("Failed to store metadata: {:?}", e)))?;
        
        Ok(())
    }
    
    /// Apply field-level encryption based on policy
    fn apply_field_encryption(
        &self,
        user_encryption: &UserKeyManager,
        mut metadata: serde_json::Value,
    ) -> CloudResult<serde_json::Value> {
        // Define sensitive fields that need encryption
        const SENSITIVE_FIELDS: &[&str] = &["email", "phone", "address", "ssn", "credit_card"];
        
        if let serde_json::Value::Object(ref mut map) = metadata {
            for field in SENSITIVE_FIELDS {
                if let Some(value) = map.get(*field) {
                    if let Some(str_value) = value.as_str() {
                        let encrypted = self.encrypt_field(user_encryption, str_value)?;
                        let encrypted_json = serde_json::json!({
                            "encrypted": true,
                            "data": BASE64.encode(&encrypted.ciphertext),
                            "nonce": BASE64.encode(&encrypted.nonce),
                        });
                        map.insert(field.to_string(), encrypted_json);
                    }
                }
            }
        }
        
        Ok(metadata)
    }
}

/// Secure passphrase holder that zeros memory on drop
#[derive(ZeroizeOnDrop)]
pub struct SecurePassphrase {
    inner: String,
}

impl SecurePassphrase {
    pub fn new(passphrase: String) -> Self {
        Self { inner: passphrase }
    }
    
    pub fn as_str(&self) -> &str {
        &self.inner
    }
}

impl From<String> for SecurePassphrase {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

/// Encrypted content record for database storage
#[derive(Debug, Serialize, Deserialize)]
pub struct EncryptedContentRecord {
    pub user_id: Uuid,
    pub content_id: Uuid,
    pub encrypted_data: Vec<u8>,
    pub nonce: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Encrypted interaction record for database storage  
#[derive(Debug, Serialize, Deserialize)]
pub struct EncryptedInteractionRecord {
    pub user_id: Uuid,
    pub interaction_id: Uuid,
    pub encrypted_data: Vec<u8>,
    pub nonce: Vec<u8>,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AstraConfig, CloudConfig};
    use uuid::Uuid;
    
    #[tokio::test]
    async fn test_field_encryption() {
        let config = CloudConfig {
            astra: AstraConfig {
                database_id: Uuid::new_v4().to_string(),
                keyspace: "test_keyspace".to_string(),
                region: "us-east-1".to_string(),
                client_id: "test-client".to_string(),
                client_secret: "test-secret".to_string(),
                secure_bundle_path: std::path::PathBuf::from("./test-bundle.zip"),
                connection_timeout: 30,
                max_connections: 10,
            },
            privacy: Default::default(),
            sync: Default::default(),
            rate_limits: Default::default(),
        };
        
        // This would normally connect to a real database
        // For testing, we'd use a mock
        // let storage = EncryptedCloudStorage::new(config).await.unwrap();
    }
    
    #[test]
    fn test_secure_passphrase() {
        let passphrase = SecurePassphrase::new("test_password".to_string());
        assert_eq!(passphrase.as_str(), "test_password");
        // Memory will be zeroed when passphrase goes out of scope
    }
}
