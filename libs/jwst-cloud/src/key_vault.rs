//! Zero-Knowledge Key Vault
//! 
//! This module implements secure key storage where even the admin cannot access user keys.
//! Keys are encrypted with the user's passphrase-derived key before storage.

use crate::{
    astra::{AstraClient, AstraConfig},
    encryption::{EncryptedData, EncryptionService},
    error::{CloudError, CloudResult},
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

/// A wrapped key that can only be unwrapped with the user's passphrase
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedKey {
    /// The encrypted key material
    pub encrypted_key: EncryptedData,
    /// Key identifier for versioning
    pub key_id: String,
    /// When this key was created
    pub created_at: DateTime<Utc>,
    /// When this key was last rotated
    pub rotated_at: Option<DateTime<Utc>>,
    /// Salt used for key derivation (public, no need to hide)
    pub salt: String,
    /// Algorithm parameters
    pub algorithm: KeyAlgorithm,
}

/// Key algorithm configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyAlgorithm {
    pub kdf: String,        // "argon2id"
    pub cipher: String,     // "aes-256-gcm"
    pub iterations: u32,    // Argon2 iterations
    pub memory: u32,        // Argon2 memory cost
    pub parallelism: u32,   // Argon2 parallelism
}

impl Default for KeyAlgorithm {
    fn default() -> Self {
        Self {
            kdf: "argon2id".to_string(),
            cipher: "aes-256-gcm".to_string(),
            iterations: 3,        // OWASP recommendation
            memory: 65536,        // 64 MB
            parallelism: 4,       // 4 threads
        }
    }
}

/// User's derived key (never stored, only in memory)
#[derive(ZeroizeOnDrop)]
pub struct DerivedKey {
    key_material: Vec<u8>,
    key_id: String,
}

impl DerivedKey {
    pub fn new(key_material: Vec<u8>) -> Self {
        let key_id = Self::generate_key_id(&key_material);
        Self {
            key_material,
            key_id,
        }
    }

    fn generate_key_id(key_material: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(key_material);
        let result = hasher.finalize();
        BASE64.encode(&result[..8])
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.key_material
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

/// Zero-Knowledge Key Vault
pub struct KeyVault {
    /// Astra client for storage
    astra: Arc<AstraClient>,
    /// Master encryption service (only for metadata, not user data!)
    _master_encryption: Arc<EncryptionService>,
    /// Cache of wrapped keys (still need passphrase to unwrap)
    wrapped_key_cache: Arc<RwLock<HashMap<Uuid, WrappedKey>>>,
}

impl KeyVault {
    /// Create a new key vault
    pub async fn new() -> CloudResult<Self> {
        let config = AstraConfig::from_env()?;
        let astra = Arc::new(AstraClient::new(config).await?);
        let master_encryption = Arc::new(EncryptionService::new()?);
        
        Ok(Self {
            astra,
            _master_encryption: master_encryption,
            wrapped_key_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Create with existing clients
    pub fn with_clients(
        astra: Arc<AstraClient>,
        master_encryption: Arc<EncryptionService>,
    ) -> Self {
        Self {
            astra,
            _master_encryption: master_encryption,
            wrapped_key_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Derive a key from user's passphrase (client-side in production)
    #[instrument(skip(passphrase))]
    pub fn derive_key_from_passphrase(
        passphrase: &str,
        salt: &[u8],
        algorithm: &KeyAlgorithm,
    ) -> CloudResult<DerivedKey> {
        use argon2::{
            password_hash::{PasswordHasher, Salt},
            Argon2, Params, Version,
        };

        // Create Argon2 with custom params for maximum security
        let params = Params::new(
            algorithm.memory * 1024, // Convert to KiB
            algorithm.iterations,
            algorithm.parallelism,
            Some(32), // Output 32 bytes for AES-256
        ).map_err(|e| CloudError::EncryptionError(format!("Invalid Argon2 params: {}", e)))?;

        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            Version::V0x13,
            params,
        );

        // Derive the key
        let salt_b64 = BASE64.encode(salt);
        let salt_obj = Salt::from_b64(&salt_b64)
            .map_err(|e| CloudError::EncryptionError(format!("Invalid salt: {}", e)))?;

        let hash = argon2
            .hash_password(passphrase.as_bytes(), salt_obj)
            .map_err(|e| CloudError::EncryptionError(format!("Key derivation failed: {}", e)))?;

        let hash_bytes = hash
            .hash
            .ok_or_else(|| CloudError::EncryptionError("No hash generated".to_string()))?;

        let key_material = hash_bytes.as_bytes()[..32].to_vec();
        
        debug!("Derived key from passphrase (key_id: {})", 
               DerivedKey::generate_key_id(&key_material));
        
        Ok(DerivedKey::new(key_material))
    }

    /// Generate a random salt for key derivation
    pub fn generate_salt() -> Vec<u8> {
        use rand::RngCore;
        let mut salt = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        salt
    }

    /// Wrap a key with user's passphrase-derived key
    pub fn wrap_key(
        key_to_wrap: &[u8],
        wrapping_key: &DerivedKey,
    ) -> CloudResult<WrappedKey> {
        // Create a temporary encryption service with the wrapping key
        let wrapper = EncryptionService::from_master_key(
            wrapping_key.as_bytes().to_vec(),
            wrapping_key.key_id().to_string(),
        )?;

        // Encrypt the key
        let encrypted_key = wrapper.encrypt(key_to_wrap)?;
        
        Ok(WrappedKey {
            encrypted_key,
            key_id: Uuid::new_v4().to_string(),
            created_at: Utc::now(),
            rotated_at: None,
            salt: BASE64.encode(Self::generate_salt()),
            algorithm: KeyAlgorithm::default(),
        })
    }

    /// Unwrap a key with user's passphrase-derived key
    pub fn unwrap_key(
        wrapped: &WrappedKey,
        unwrapping_key: &DerivedKey,
    ) -> CloudResult<Vec<u8>> {
        // Create a temporary encryption service with the unwrapping key
        let wrapper = EncryptionService::from_master_key(
            unwrapping_key.as_bytes().to_vec(),
            unwrapping_key.key_id().to_string(),
        )?;

        // Decrypt the key
        wrapper.decrypt(&wrapped.encrypted_key)
    }

    /// Store a wrapped key for a user (the key is already encrypted with their passphrase)
    #[instrument(skip(self, wrapped_key))]
    pub async fn store_wrapped_key(
        &self,
        user_id: Uuid,
        wrapped_key: &WrappedKey,
    ) -> CloudResult<()> {
        // Serialize the wrapped key
        let wrapped_json = serde_json::to_string(wrapped_key)?;
        
        // Store in DataStax (it's already encrypted with user's passphrase)
        let query = "INSERT INTO \"investorsEdgeDb\".encryption_keys (
                user_id, key_id, encrypted_key, algorithm, 
                created_at, rotated_at, is_active
            ) VALUES (?, ?, ?, ?, ?, ?, true)";
        let params = vec![
            serde_json::json!(user_id.to_string()),
            serde_json::json!(wrapped_key.key_id.clone()),
            serde_json::json!(BASE64.encode(wrapped_json.as_bytes())),
            serde_json::json!(serde_json::to_string(&wrapped_key.algorithm)?),
            serde_json::json!(wrapped_key.created_at.timestamp_millis()),
            wrapped_key
                .rotated_at
                .map(|t| serde_json::json!(t.timestamp_millis()))
                .unwrap_or(serde_json::Value::Null),
        ];

        self.astra.execute_cql(query, Some(params)).await?;
        
        // Update cache
        {
            let mut cache = self.wrapped_key_cache.write().await;
            cache.insert(user_id, wrapped_key.clone());
        }

        info!("Stored wrapped key");
        Ok(())
    }

    /// Retrieve a wrapped key (still needs user's passphrase to unwrap)
    #[instrument(skip(self))]
    pub async fn get_wrapped_key(
        &self,
        user_id: Uuid,
    ) -> CloudResult<Option<WrappedKey>> {
        // Check cache first
        {
            let cache = self.wrapped_key_cache.read().await;
            if let Some(wrapped) = cache.get(&user_id) {
                debug!("Found wrapped key in cache");
                return Ok(Some(wrapped.clone()));
            }
        }

        // Query from DataStax
        let query = "SELECT key_id, encrypted_key, algorithm, created_at, rotated_at, is_active
             FROM \"investorsEdgeDb\".encryption_keys 
             WHERE user_id = ?";

        let result = self
            .astra
            .execute_cql(query, Some(vec![serde_json::json!(user_id.to_string())]))
            .await?;
        
        let active_row = result.data.iter().filter(|row| {
            row.get("is_active").and_then(|value| value.as_bool()).unwrap_or(false)
        }).max_by_key(|row| {
            row.get("rotated_at")
                .and_then(|value| value.as_i64())
                .or_else(|| row.get("created_at").and_then(|value| value.as_i64()))
                .unwrap_or_default()
        });

        if let Some(row) = active_row {
            // Deserialize the wrapped key
            let encrypted_key_b64 = row.get("encrypted_key")
                .and_then(|v| v.as_str())
                .ok_or_else(|| CloudError::Internal("Missing encrypted_key".to_string()))?;
            
            let wrapped_json = BASE64.decode(encrypted_key_b64)?;
            let wrapped_key: WrappedKey = serde_json::from_slice(&wrapped_json)?;
            
            // Update cache
            {
                let mut cache = self.wrapped_key_cache.write().await;
                cache.insert(user_id, wrapped_key.clone());
            }
            
            debug!("Retrieved wrapped key (still encrypted)");
            Ok(Some(wrapped_key))
        } else {
            Ok(None)
        }
    }

    /// Delete all keys for a user (GDPR compliance)
    #[instrument(skip(self))]
    pub async fn delete_user_keys(&self, user_id: Uuid) -> CloudResult<()> {
        // Delete from DataStax
        let query = "DELETE FROM \"investorsEdgeDb\".encryption_keys WHERE user_id = ?";
        
        self.astra
            .execute_cql(query, Some(vec![serde_json::json!(user_id.to_string())]))
            .await?;
        
        // Remove from cache
        {
            let mut cache = self.wrapped_key_cache.write().await;
            cache.remove(&user_id);
        }
        
        info!("Deleted all user keys (GDPR compliance)");
        Ok(())
    }

    /// Rotate a user's key (requires old passphrase)
    #[instrument(skip(self, old_passphrase, new_passphrase))]
    pub async fn rotate_user_key(
        &self,
        user_id: Uuid,
        old_passphrase: &str,
        new_passphrase: &str,
    ) -> CloudResult<()> {
        // Get the current wrapped key
        let wrapped_key = self.get_wrapped_key(user_id).await?
            .ok_or_else(|| CloudError::NotFound)?;

        // Derive old key from old passphrase
        let salt = BASE64.decode(&wrapped_key.salt)?;
        let old_derived = Self::derive_key_from_passphrase(
            old_passphrase,
            &salt,
            &wrapped_key.algorithm,
        )?;

        // Unwrap the actual key
        let actual_key = Self::unwrap_key(&wrapped_key, &old_derived)?;

        // Generate new salt and derive new key
        let new_salt = Self::generate_salt();
        let new_derived = Self::derive_key_from_passphrase(
            new_passphrase,
            &new_salt,
            &wrapped_key.algorithm,
        )?;

        // Wrap with new key
        let mut new_wrapped = Self::wrap_key(&actual_key, &new_derived)?;
        new_wrapped.rotated_at = Some(Utc::now());
        new_wrapped.salt = BASE64.encode(new_salt);

        // Store the new wrapped key
        self.store_wrapped_key(user_id, &new_wrapped).await?;

        info!("Rotated wrapped user key (zero-knowledge maintained)");
        Ok(())
    }

    /// Check if a user has a key stored
    pub async fn has_key(&self, user_id: Uuid) -> CloudResult<bool> {
        Ok(self.get_wrapped_key(user_id).await?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation() {
        let passphrase = "test-passphrase-123";
        let salt = KeyVault::generate_salt();
        let algorithm = KeyAlgorithm::default();

        let key1 = KeyVault::derive_key_from_passphrase(passphrase, &salt, &algorithm).unwrap();
        let key2 = KeyVault::derive_key_from_passphrase(passphrase, &salt, &algorithm).unwrap();

        // Same passphrase + salt should give same key
        assert_eq!(key1.as_bytes(), key2.as_bytes());
        assert_eq!(key1.key_id(), key2.key_id());

        // Different salt should give different key
        let salt2 = KeyVault::generate_salt();
        let key3 = KeyVault::derive_key_from_passphrase(passphrase, &salt2, &algorithm).unwrap();
        assert_ne!(key1.as_bytes(), key3.as_bytes());
    }

    #[test]
    fn test_key_wrapping() {
        let secret_key = b"my-secret-data-encryption-key!!"; // 32 bytes
        let passphrase = "user-passphrase";
        let salt = KeyVault::generate_salt();
        let algorithm = KeyAlgorithm::default();

        // Derive wrapping key from passphrase
        let wrapping_key = KeyVault::derive_key_from_passphrase(
            passphrase,
            &salt,
            &algorithm,
        ).unwrap();

        // Wrap the secret key
        let mut wrapped = KeyVault::wrap_key(secret_key, &wrapping_key).unwrap();
        // Fix the salt encoding for the test
        wrapped.salt = BASE64.encode(&salt);

        // For unwrapping, decode the salt from Base64
        let salt_for_unwrap = BASE64.decode(&wrapped.salt).unwrap();
        let unwrapping_key = KeyVault::derive_key_from_passphrase(
            passphrase,
            &salt_for_unwrap,
            &algorithm,
        ).unwrap();

        // Unwrap should give back the original
        let unwrapped = KeyVault::unwrap_key(&wrapped, &unwrapping_key).unwrap();
        assert_eq!(secret_key.to_vec(), unwrapped);

        // Wrong passphrase should fail
        let wrong_key = KeyVault::derive_key_from_passphrase(
            "wrong-passphrase",
            &salt_for_unwrap,
            &algorithm,
        ).unwrap();
        assert!(KeyVault::unwrap_key(&wrapped, &wrong_key).is_err());
    }
}
