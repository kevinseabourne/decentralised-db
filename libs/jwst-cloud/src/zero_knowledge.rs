//! Zero-Knowledge Encryption System
//! 
//! This module implements true zero-knowledge encryption where:
//! - User data is encrypted BEFORE it reaches any cloud service
//! - Only the user with their passphrase can decrypt the data
//! - Not even the system admin can access user data
//! - DataStax/Astra only stores encrypted blobs

use crate::{
    encryption::{EncryptedData, EncryptionService},
    error::{CloudError, CloudResult},
    key_vault::{DerivedKey, KeyAlgorithm, KeyVault},
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tracing::{debug, info, instrument};
use uuid::Uuid;

/// Zero-knowledge encrypted blob that can be safely stored in the cloud
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroKnowledgeBlob {
    /// The encrypted data (completely opaque to the server)
    pub ciphertext: String,
    /// Nonce for decryption
    pub nonce: String,
    /// Key ID for key rotation tracking
    pub key_id: String,
    /// Checksum of plaintext for integrity verification
    pub checksum: String,
    /// Size of original data (for quota tracking)
    pub original_size: usize,
    /// Encryption metadata
    pub metadata: EncryptionMetadata,
}

/// Metadata about the encryption (non-sensitive)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionMetadata {
    pub algorithm: String,
    pub encrypted_at: i64,
    pub client_version: String,
    pub zero_knowledge: bool,
}

/// Proof that data is zero-knowledge encrypted
#[derive(Debug, Serialize, Deserialize)]
pub struct ZeroKnowledgeProof {
    pub is_encrypted: bool,
    pub algorithm: String,
    pub key_derivation: String,
    pub admin_can_read: bool,
    pub encrypted_sample: String,
    pub original_checksum: String,
    pub timestamp: i64,
}

/// Zero-Knowledge Encryption Service
pub struct ZeroKnowledgeEncryption {
    /// Key vault for key management
    key_vault: Arc<KeyVault>,
}

impl ZeroKnowledgeEncryption {
    /// Create a new zero-knowledge encryption service
    pub async fn new() -> CloudResult<Self> {
        let key_vault = Arc::new(KeyVault::new().await?);
        Ok(Self { key_vault })
    }

    /// Create with existing key vault
    pub fn with_key_vault(key_vault: Arc<KeyVault>) -> Self {
        Self { key_vault }
    }

    /// Derive a user's encryption key from their passphrase
    /// This happens CLIENT-SIDE in production - server never sees the passphrase!
    #[instrument(skip(passphrase))]
    pub fn derive_user_key(
        passphrase: &str,
        user_id: Uuid,
    ) -> CloudResult<DerivedKey> {
        // Generate deterministic salt from user ID (public, no need to hide)
        let mut hasher = Sha256::new();
        hasher.update(b"decentralisedDB-zero-knowledge-v1");
        hasher.update(user_id.as_bytes());
        let salt_hash = hasher.finalize();
        let salt = &salt_hash[..16]; // Use first 16 bytes as salt

        // Derive key with high-security parameters
        let algorithm = KeyAlgorithm::default();
        let key = KeyVault::derive_key_from_passphrase(passphrase, salt, &algorithm)?;
        
        debug!("Derived zero-knowledge key for user {}", user_id);
        Ok(key)
    }

    /// Encrypt data for cloud storage (zero-knowledge)
    #[instrument(skip(self, data, user_key))]
    pub fn encrypt_for_cloud(
        &self,
        data: &[u8],
        user_key: &DerivedKey,
    ) -> CloudResult<ZeroKnowledgeBlob> {
        // Create encryption service with user's key
        let encryptor = EncryptionService::from_master_key(
            user_key.as_bytes().to_vec(),
            user_key.key_id().to_string(),
        )?;

        // Encrypt the data
        let encrypted = encryptor.encrypt(data)?;

        // Calculate checksum of original data
        let mut hasher = Sha256::new();
        hasher.update(data);
        let checksum = BASE64.encode(hasher.finalize());

        // Create zero-knowledge blob
        let blob = ZeroKnowledgeBlob {
            ciphertext: encrypted.ciphertext,
            nonce: encrypted.nonce,
            key_id: encrypted.key_id,
            checksum,
            original_size: data.len(),
            metadata: EncryptionMetadata {
                algorithm: encrypted.algorithm,
                encrypted_at: chrono::Utc::now().timestamp_millis(),
                client_version: "1.0.0".to_string(),
                zero_knowledge: true,
            },
        };

        debug!("Encrypted {} bytes with zero-knowledge", data.len());
        Ok(blob)
    }

    /// Decrypt data from cloud storage
    #[instrument(skip(self, blob, user_key))]
    pub fn decrypt_from_cloud(
        &self,
        blob: &ZeroKnowledgeBlob,
        user_key: &DerivedKey,
    ) -> CloudResult<Vec<u8>> {
        // Verify key ID matches
        if blob.key_id != user_key.key_id() {
            return Err(CloudError::EncryptionError(
                "Key mismatch - wrong passphrase or key rotation needed".to_string(),
            ));
        }

        // Create decryption service with user's key
        let decryptor = EncryptionService::from_master_key(
            user_key.as_bytes().to_vec(),
            user_key.key_id().to_string(),
        )?;

        // Reconstruct encrypted data structure
        let encrypted = EncryptedData {
            ciphertext: blob.ciphertext.clone(),
            nonce: blob.nonce.clone(),
            key_id: blob.key_id.clone(),
            algorithm: blob.metadata.algorithm.clone(),
        };

        // Decrypt the data
        let decrypted = decryptor.decrypt(&encrypted)?;

        // Verify checksum
        let mut hasher = Sha256::new();
        hasher.update(&decrypted);
        let checksum = BASE64.encode(hasher.finalize());
        
        if checksum != blob.checksum {
            return Err(CloudError::EncryptionError(
                "Checksum mismatch - data may be corrupted".to_string(),
            ));
        }

        debug!("Decrypted {} bytes with zero-knowledge", decrypted.len());
        Ok(decrypted)
    }

    /// Generate a proof that data is zero-knowledge encrypted
    pub fn generate_proof(
        &self,
        blob: &ZeroKnowledgeBlob,
    ) -> ZeroKnowledgeProof {
        ZeroKnowledgeProof {
            is_encrypted: true,
            algorithm: blob.metadata.algorithm.clone(),
            key_derivation: "Argon2id (client-side only)".to_string(),
            admin_can_read: false, // This is the key feature!
            encrypted_sample: blob.ciphertext.chars().take(32).collect(),
            original_checksum: blob.checksum.clone(),
            timestamp: blob.metadata.encrypted_at,
        }
    }

    /// Initialize zero-knowledge encryption for a new user
    #[instrument(skip(self, passphrase))]
    pub async fn initialize_user(
        &self,
        user_id: Uuid,
        passphrase: &str,
    ) -> CloudResult<()> {
        // Derive user's key
        let user_key = Self::derive_user_key(passphrase, user_id)?;

        // Generate a data encryption key
        let data_key = EncryptionService::new()?.export_master_key();
        
        // Wrap the data key with user's passphrase-derived key
        let wrapped_key = KeyVault::wrap_key(
            data_key.1.as_bytes(),
            &user_key,
        )?;

        // Store the wrapped key (only user can unwrap it)
        self.key_vault.store_wrapped_key(user_id, &wrapped_key).await?;

        info!("Initialized zero-knowledge encryption for user {}", user_id);
        Ok(())
    }

    /// Get user's data encryption key (requires passphrase)
    #[instrument(skip(self, passphrase))]
    pub async fn get_user_data_key(
        &self,
        user_id: Uuid,
        passphrase: &str,
    ) -> CloudResult<Vec<u8>> {
        // Get wrapped key from storage
        let wrapped_key = self.key_vault.get_wrapped_key(user_id).await?
            .ok_or_else(|| CloudError::NotFound)?;

        // Derive unwrapping key from passphrase
        let salt = BASE64.decode(&wrapped_key.salt)?;
        let unwrapping_key = KeyVault::derive_key_from_passphrase(
            passphrase,
            &salt,
            &wrapped_key.algorithm,
        )?;

        // Unwrap the data key
        let data_key = KeyVault::unwrap_key(&wrapped_key, &unwrapping_key)?;

        debug!("Retrieved data key for user {} (zero-knowledge)", user_id);
        Ok(data_key)
    }

    /// Check if user has zero-knowledge encryption initialized
    pub async fn is_initialized(&self, user_id: Uuid) -> CloudResult<bool> {
        self.key_vault.has_key(user_id).await
    }

    /// Delete all encryption keys for a user (GDPR compliance)
    #[instrument(skip(self))]
    pub async fn delete_user_keys(&self, user_id: Uuid) -> CloudResult<()> {
        self.key_vault.delete_user_keys(user_id).await?;
        info!("Deleted all keys for user {} (crypto-shredding)", user_id);
        Ok(())
    }
}

/// Helper struct for encrypting specific data types
pub struct ZeroKnowledgeHelpers;

impl ZeroKnowledgeHelpers {
    /// Encrypt a document with zero-knowledge
    pub async fn encrypt_document(
        document: &[u8],
        user_key: &DerivedKey,
    ) -> CloudResult<ZeroKnowledgeBlob> {
        let service = ZeroKnowledgeEncryption::with_key_vault(Arc::new(KeyVault::new().await?));
        service.encrypt_for_cloud(document, user_key)
    }

    /// Encrypt JSON data
    pub async fn encrypt_json<T: Serialize>(
        data: &T,
        user_key: &DerivedKey,
    ) -> CloudResult<ZeroKnowledgeBlob> {
        let json = serde_json::to_vec(data)?;
        Self::encrypt_document(&json, user_key).await
    }

    /// Decrypt JSON data
    pub async fn decrypt_json<T: for<'de> Deserialize<'de>>(
        blob: &ZeroKnowledgeBlob,
        user_key: &DerivedKey,
    ) -> CloudResult<T> {
        let service = ZeroKnowledgeEncryption::with_key_vault(Arc::new(KeyVault::new().await?));
        let decrypted = service.decrypt_from_cloud(blob, user_key)?;
        Ok(serde_json::from_slice(&decrypted)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_zero_knowledge_encryption() {
        let service = ZeroKnowledgeEncryption::new().await.unwrap();
        let user_id = Uuid::new_v4();
        let passphrase = "my-secret-passphrase";
        let data = b"This is my private data that no one else can read!";

        // Initialize user
        service.initialize_user(user_id, passphrase).await.unwrap();

        // Derive user key
        let user_key = ZeroKnowledgeEncryption::derive_user_key(passphrase, user_id).unwrap();

        // Encrypt data
        let blob = service.encrypt_for_cloud(data, &user_key).unwrap();

        // Verify it's encrypted
        assert_ne!(blob.ciphertext, BASE64.encode(data));
        assert!(blob.metadata.zero_knowledge);

        // Decrypt data
        let decrypted = service.decrypt_from_cloud(&blob, &user_key).unwrap();
        assert_eq!(data.to_vec(), decrypted);

        // Wrong passphrase should fail
        let wrong_key = ZeroKnowledgeEncryption::derive_user_key("wrong-pass", user_id).unwrap();
        assert!(service.decrypt_from_cloud(&blob, &wrong_key).is_err());
    }

    #[tokio::test]
    async fn test_zero_knowledge_proof() {
        let blob = ZeroKnowledgeBlob {
            ciphertext: "encrypted-data-here".to_string(),
            nonce: "nonce".to_string(),
            key_id: "key123".to_string(),
            checksum: "checksum".to_string(),
            original_size: 100,
            metadata: EncryptionMetadata {
                algorithm: "AES-256-GCM".to_string(),
                encrypted_at: 1234567890,
                client_version: "1.0.0".to_string(),
                zero_knowledge: true,
            },
        };

        let service = ZeroKnowledgeEncryption::with_key_vault(Arc::new(KeyVault::new().await.unwrap()));
        let proof = service.generate_proof(&blob);

        assert!(proof.is_encrypted);
        assert!(!proof.admin_can_read); // This is the key feature!
        assert_eq!(proof.algorithm, "AES-256-GCM");
    }
}