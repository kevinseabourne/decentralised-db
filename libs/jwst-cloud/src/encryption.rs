#![allow(dead_code)]

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zeroize::ZeroizeOnDrop;

use crate::error::{CloudError, CloudResult};

/// Encrypted data container
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedData {
    /// Base64 encoded ciphertext
    pub ciphertext: String,
    /// Base64 encoded nonce
    pub nonce: String,
    /// Key ID for key rotation
    pub key_id: String,
    /// Algorithm used
    pub algorithm: String,
}

/// Master encryption key wrapper with automatic zeroing
#[derive(ZeroizeOnDrop)]
pub struct MasterKey {
    #[zeroize(skip)]
    key_id: String,
    key_material: Vec<u8>,
}

/// Encryption service for data at rest
#[derive(Clone)]
pub struct EncryptionService {
    master_key: Arc<MasterKey>,
    cipher: Arc<Aes256Gcm>,
}

impl EncryptionService {
    /// Create new encryption service with a generated master key
    pub fn new() -> CloudResult<Self> {
        let master_key = Self::generate_master_key()?;
        let cipher = Self::create_cipher(&master_key)?;

        Ok(Self {
            master_key: Arc::new(master_key),
            cipher: Arc::new(cipher),
        })
    }

    /// Create encryption service from existing master key (for key recovery)
    pub fn from_master_key(key_material: Vec<u8>, key_id: String) -> CloudResult<Self> {
        if key_material.len() != 32 {
            return Err(CloudError::EncryptionError("Invalid master key length".to_string()));
        }

        let master_key = MasterKey { key_id, key_material };
        let cipher = Self::create_cipher(&master_key)?;

        Ok(Self {
            master_key: Arc::new(master_key),
            cipher: Arc::new(cipher),
        })
    }

    /// Create encryption service from passphrase (for user-derived keys)
    pub fn from_passphrase(passphrase: &str, salt: &str) -> CloudResult<Self> {
        let key_material = Self::derive_key_from_passphrase(passphrase, salt)?;
        let key_id = Self::generate_key_id(&key_material);

        let master_key = MasterKey {
            key_id,
            key_material: key_material.to_vec(),
        };
        let cipher = Self::create_cipher(&master_key)?;

        Ok(Self {
            master_key: Arc::new(master_key),
            cipher: Arc::new(cipher),
        })
    }

    /// Encrypt data with AES-256-GCM
    pub fn encrypt(&self, plaintext: &[u8]) -> CloudResult<EncryptedData> {
        // Generate a unique nonce for this encryption
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

        // Encrypt the data
        let ciphertext = self
            .cipher
            .encrypt(&nonce, plaintext)
            .map_err(|e| CloudError::EncryptionError(format!("Encryption failed: {}", e)))?;

        Ok(EncryptedData {
            ciphertext: BASE64.encode(&ciphertext),
            nonce: BASE64.encode(nonce),
            key_id: self.master_key.key_id.clone(),
            algorithm: "AES-256-GCM".to_string(),
        })
    }

    /// Decrypt data
    pub fn decrypt(&self, encrypted: &EncryptedData) -> CloudResult<Vec<u8>> {
        // Verify this is the correct key
        if encrypted.key_id != self.master_key.key_id {
            return Err(CloudError::EncryptionError(format!(
                "Key mismatch: expected {}, got {}",
                self.master_key.key_id, encrypted.key_id
            )));
        }

        // Decode from base64
        let ciphertext = BASE64
            .decode(&encrypted.ciphertext)
            .map_err(|e| CloudError::EncryptionError(format!("Invalid ciphertext: {}", e)))?;
        let nonce_bytes = BASE64
            .decode(&encrypted.nonce)
            .map_err(|e| CloudError::EncryptionError(format!("Invalid nonce: {}", e)))?;
        let nonce_bytes: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| CloudError::EncryptionError("Invalid nonce length".to_string()))?;

        // Convert nonce bytes to fixed size
        let nonce = Nonce::from(nonce_bytes);

        // Decrypt
        let plaintext = self
            .cipher
            .decrypt(&nonce, ciphertext.as_ref())
            .map_err(|e| CloudError::EncryptionError(format!("Decryption failed: {}", e)))?;

        Ok(plaintext)
    }

    /// Encrypt JSON data
    pub fn encrypt_json<T: Serialize>(&self, data: &T) -> CloudResult<EncryptedData> {
        let json = serde_json::to_vec(data)
            .map_err(|e| CloudError::EncryptionError(format!("JSON serialization failed: {}", e)))?;
        self.encrypt(&json)
    }

    /// Decrypt JSON data
    pub fn decrypt_json<T: for<'de> Deserialize<'de>>(&self, encrypted: &EncryptedData) -> CloudResult<T> {
        let plaintext = self.decrypt(encrypted)?;
        serde_json::from_slice(&plaintext)
            .map_err(|e| CloudError::EncryptionError(format!("JSON deserialization failed: {}", e)))
    }

    /// Generate a new master key
    fn generate_master_key() -> CloudResult<MasterKey> {
        let mut key_material = vec![0u8; 32];
        OsRng.fill_bytes(&mut key_material);
        let key_id = Self::generate_key_id(&key_material);

        Ok(MasterKey { key_id, key_material })
    }

    /// Create cipher from master key
    fn create_cipher(master_key: &MasterKey) -> CloudResult<Aes256Gcm> {
        Aes256Gcm::new_from_slice(&master_key.key_material)
            .map_err(|e| CloudError::EncryptionError(format!("Invalid master key: {}", e)))
    }

    /// Derive key from passphrase using Argon2
    fn derive_key_from_passphrase(passphrase: &str, salt: &str) -> CloudResult<[u8; 32]> {
        use argon2::password_hash::{PasswordHasher, Salt};

        let argon2 = Argon2::default();
        let salt = Salt::from_b64(salt).map_err(|e| CloudError::EncryptionError(format!("Invalid salt: {}", e)))?;

        // Use the PasswordHasher trait to generate hash
        let password_hash = argon2
            .hash_password(passphrase.as_bytes(), salt)
            .map_err(|e| CloudError::EncryptionError(format!("Key derivation failed: {}", e)))?;

        // Extract the hash bytes
        let hash_bytes = password_hash
            .hash
            .ok_or_else(|| CloudError::EncryptionError("No hash generated".to_string()))?;

        let bytes = hash_bytes.as_bytes();
        if bytes.len() < 32 {
            return Err(CloudError::EncryptionError("Hash too short".to_string()));
        }

        let mut output = [0u8; 32];
        output.copy_from_slice(&bytes[..32]);
        Ok(output)
    }

    /// Generate deterministic key ID from key material
    fn generate_key_id(key_material: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(key_material);
        let result = hasher.finalize();
        BASE64.encode(&result[..8]) // Use first 8 bytes of hash
    }

    /// Get the current key ID
    pub fn key_id(&self) -> &str {
        &self.master_key.key_id
    }

    /// Export master key for backup (BE VERY CAREFUL WITH THIS)
    pub fn export_master_key(&self) -> (String, String) {
        (
            self.master_key.key_id.clone(),
            BASE64.encode(&self.master_key.key_material),
        )
    }
}

/// Per-user encryption key management
pub struct UserKeyManager {
    /// User's identity ID
    user_id: String,
    /// User-specific encryption service
    encryption_service: EncryptionService,
}

impl UserKeyManager {
    /// Create new user key manager with derived key
    pub fn new(user_id: String, user_secret: &str) -> CloudResult<Self> {
        // Derive a user-specific key from their secret
        let salt = Self::generate_user_salt(&user_id);
        let encryption_service = EncryptionService::from_passphrase(user_secret, &salt)?;

        Ok(Self {
            user_id,
            encryption_service,
        })
    }

    /// Generate deterministic salt for a user
    fn generate_user_salt(user_id: &str) -> String {
        use argon2::password_hash::SaltString;

        let mut hasher = Sha256::new();
        hasher.update(b"jwst-cloud:user-key-manager:v1");
        hasher.update(user_id.as_bytes());
        let digest = hasher.finalize();

        SaltString::encode_b64(&digest[..16])
            .expect("fixed-length user salt should always be encodable")
            .to_string()
    }

    /// Encrypt user data
    pub fn encrypt_user_data(&self, data: &[u8]) -> CloudResult<EncryptedData> {
        self.encryption_service.encrypt(data)
    }

    /// Decrypt user data
    pub fn decrypt_user_data(&self, encrypted: &EncryptedData) -> CloudResult<Vec<u8>> {
        self.encryption_service.decrypt(encrypted)
    }

    /// Get user ID
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
}

/// Field-level encryption for selective encryption
pub struct FieldEncryption;

impl FieldEncryption {
    /// Encrypt a specific field value
    pub fn encrypt_field(service: &EncryptionService, field_name: &str, value: &str) -> CloudResult<String> {
        let plaintext = format!("{}:{}", field_name, value);
        let encrypted = service.encrypt(plaintext.as_bytes())?;
        Ok(BASE64.encode(serde_json::to_vec(&encrypted)?))
    }

    /// Decrypt a specific field value
    pub fn decrypt_field(service: &EncryptionService, encrypted_value: &str) -> CloudResult<String> {
        let encrypted_bytes = BASE64
            .decode(encrypted_value)
            .map_err(|e| CloudError::EncryptionError(format!("Invalid encrypted field: {}", e)))?;
        let encrypted: EncryptedData = serde_json::from_slice(&encrypted_bytes)
            .map_err(|e| CloudError::EncryptionError(format!("Invalid encrypted data: {}", e)))?;

        let plaintext = service.decrypt(&encrypted)?;
        let decrypted =
            String::from_utf8(plaintext).map_err(|e| CloudError::EncryptionError(format!("Invalid UTF-8: {}", e)))?;

        // Extract the value part (after the colon)
        let parts: Vec<&str> = decrypted.splitn(2, ':').collect();
        if parts.len() != 2 {
            return Err(CloudError::EncryptionError("Invalid field format".to_string()));
        }

        Ok(parts[1].to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encryption_decryption() {
        let service = EncryptionService::new().unwrap();
        let plaintext = b"Hello, World!";

        let encrypted = service.encrypt(plaintext).unwrap();
        let decrypted = service.decrypt(&encrypted).unwrap();

        assert_eq!(plaintext, &decrypted[..]);
    }

    #[test]
    fn test_json_encryption() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct TestData {
            name: String,
            value: i32,
        }

        let service = EncryptionService::new().unwrap();
        let data = TestData {
            name: "test".to_string(),
            value: 42,
        };

        let encrypted = service.encrypt_json(&data).unwrap();
        let decrypted: TestData = service.decrypt_json(&encrypted).unwrap();

        assert_eq!(data, decrypted);
    }

    #[test]
    fn test_user_key_manager() {
        let user_id = "user123".to_string();
        let user_secret = "user-secret-passphrase";

        let manager = UserKeyManager::new(user_id.clone(), user_secret).unwrap();
        let manager_reloaded = UserKeyManager::new(user_id.clone(), user_secret).unwrap();
        let plaintext = b"User specific data";

        let encrypted = manager.encrypt_user_data(plaintext).unwrap();
        let decrypted = manager_reloaded.decrypt_user_data(&encrypted).unwrap();

        assert_eq!(plaintext, &decrypted[..]);
        assert_eq!(manager.user_id(), &user_id);
    }

    #[test]
    fn test_field_encryption() {
        let service = EncryptionService::new().unwrap();
        let field_name = "email";
        let field_value = "user@example.com";

        let encrypted = FieldEncryption::encrypt_field(&service, field_name, field_value).unwrap();
        let decrypted = FieldEncryption::decrypt_field(&service, &encrypted).unwrap();

        assert_eq!(field_value, decrypted);
    }
}
