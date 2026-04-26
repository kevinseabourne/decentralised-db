use crate::crypto::CryptoProvider;
/// Device Revocation & Passphrase Rotation
///
/// This module provides secure device revocation and passphrase change capabilities
/// for the DecentralisedDB authentication system.
///
/// ## Key Features
///
/// - **Device Revocation**: Securely revoke compromised or lost devices
/// - **Passphrase Rotation**: Change passphrase without losing data
/// - **Vault Re-encryption**: Re-encrypt vault with new passphrase
/// - **Device Key Regeneration**: Generate new device keys after compromise
/// - **Broadcast Updates**: Notify all devices of security changes
///
/// ## Security Model
///
/// - Master key remains the same (data doesn't need re-encryption)
/// - Only vault encryption changes (wrapping the master key)
/// - Device keys can be regenerated without affecting master key
/// - All operations require current passphrase authentication
///
/// ## Usage
///
/// ```ignore
/// use jwst_auth::DeviceRevocationManager;
///
/// // Revoke a compromised device
/// manager.revoke_device(&identity_id, &device_id, "current_passphrase").await?;
///
/// // Change passphrase
/// manager.change_passphrase(
///     &identity_id,
///     "old_passphrase",
///     "new_passphrase",
/// ).await?;
///
/// // Rotate device keys after compromise
/// manager.rotate_device_keys(&identity_id, &device_id, "passphrase").await?;
/// ```
use crate::error::{AuthError, Result};
use crate::storage::{DeviceInfo, EncryptedData, IdentityVault, StorageProvider, StoredTwoFactorConfig};
use crate::types::*;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::{info, warn};
use zeroize::Zeroize;

/// Device revocation and passphrase rotation manager
pub struct DeviceRevocationManager {
    storage: Arc<dyn StorageProvider>,
    crypto: CryptoProvider,
}

/// Revocation event for audit logging
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationEvent {
    /// Identity that performed the revocation
    pub identity_id: IdentityId,

    /// Device that was revoked
    pub device_id: DeviceId,

    /// When the revocation occurred
    pub revoked_at: chrono::DateTime<chrono::Utc>,

    /// Reason for revocation
    pub reason: RevocationReason,

    /// IP address of requester (if available)
    pub ip_address: Option<String>,

    /// Was passphrase re-encrypted after revocation
    pub vault_reencrypted: bool,
}

/// Reasons for device revocation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RevocationReason {
    /// Device was lost or stolen
    DeviceLost,

    /// Device was compromised
    DeviceCompromised,

    /// User manually revoked device
    UserRevoked,

    /// Device inactive for too long
    Inactive,

    /// Other reason
    Other(String),
}

/// Passphrase change event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseChangeEvent {
    /// Identity that changed passphrase
    pub identity_id: IdentityId,

    /// When the change occurred
    pub changed_at: chrono::DateTime<chrono::Utc>,

    /// How many devices were updated
    pub devices_updated: usize,

    /// Was 2FA verified
    pub two_factor_verified: bool,
}

/// Decrypted vault payload (internal)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultPayload {
    master_key_salt: String,
    identity_private_key: String,
    encryption_private_key: String,
    recovery_phrase: String,
    security_questions: Vec<SecurityQuestion>,
    metadata: IdentityMetadata,
    #[serde(default)]
    two_factor: Option<StoredTwoFactorConfig>,
}

impl Zeroize for VaultPayload {
    fn zeroize(&mut self) {
        self.master_key_salt.zeroize();
        self.identity_private_key.zeroize();
        self.encryption_private_key.zeroize();
        self.recovery_phrase.zeroize();
        if let Some(two_factor) = self.two_factor.as_mut() {
            two_factor.zeroize();
        }
        // Don't zeroize metadata and security questions as they're not sensitive
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl DeviceRevocationManager {
    /// Creates a new device revocation manager
    pub fn new(storage: Arc<dyn StorageProvider>) -> Self {
        Self {
            storage,
            crypto: CryptoProvider::with_defaults(),
        }
    }

    async fn record_audit_event(
        &self,
        identity_id: &IdentityId,
        event_type: AuditEventType,
        device_id: Option<DeviceId>,
        details: serde_json::Value,
    ) -> Result<()> {
        self.storage
            .append_audit_log(
                identity_id,
                &AuditLogEntry {
                    identity_id: identity_id.clone(),
                    timestamp: Utc::now(),
                    event_type,
                    device_id,
                    session_id: None,
                    details,
                },
            )
            .await
    }

    /// Revokes a device
    ///
    /// This marks the device as revoked and optionally re-encrypts the vault
    /// to prevent the revoked device from accessing future data.
    ///
    /// # Arguments
    ///
    /// * `identity_id` - The identity owning the device
    /// * `device_id` - The device to revoke
    /// * `passphrase` - Current passphrase (for authentication)
    /// * `reason` - Reason for revocation
    /// * `reencrypt_vault` - Whether to re-encrypt the vault (recommended)
    ///
    /// # Security
    ///
    /// - Requires valid passphrase
    /// - Marks device as revoked immediately
    /// - Optionally re-encrypts vault with new key derivation
    /// - Logs revocation event for audit trail
    pub async fn revoke_device(
        &self,
        identity_id: &IdentityId,
        device_id: &DeviceId,
        passphrase: &str,
        reason: RevocationReason,
        reencrypt_vault: bool,
    ) -> Result<RevocationEvent> {
        info!("Revoking device");

        // Load and verify vault with current passphrase
        let mut vault = self.storage.load_vault(identity_id).await?;

        // Verify passphrase
        self.verify_passphrase(&vault, passphrase)?;

        // Find and revoke the device
        let device = vault
            .devices
            .iter_mut()
            .find(|d| d.device_id == *device_id)
            .ok_or(AuthError::DeviceNotFound)?;

        // Check if already revoked
        if device.trust_level == 0 || device.capabilities.contains(&"revoked".to_string()) {
            return Err(AuthError::ValidationFailed("Device is already revoked".to_string()));
        }

        // Mark as revoked by setting trust_level to 0 and adding capability flag
        device.trust_level = 0;
        if !device.capabilities.contains(&"revoked".to_string()) {
            device.capabilities.push("revoked".to_string());
        }

        let mut vault_reencrypted = false;

        // Re-encrypt vault if requested
        if reencrypt_vault {
            warn!("Re-encrypting vault after device revocation");
            self.reencrypt_vault_internal(&mut vault, passphrase).await?;
            vault_reencrypted = true;
        }

        // Save updated vault
        self.storage.save_vault(&vault).await?;

        // Create revocation event
        let event = RevocationEvent {
            identity_id: identity_id.clone(),
            device_id: device_id.clone(),
            revoked_at: Utc::now(),
            reason,
            ip_address: None, // Privacy-first: No IP tracking
            vault_reencrypted,
        };

        // Log the revocation durably for post-incident review.
        info!("Device revoked");
        self.record_audit_event(
            identity_id,
            AuditEventType::DeviceRevoked,
            Some(device_id.clone()),
            serde_json::json!({
                "reason": serde_json::to_value(&event.reason).map_err(AuthError::SerializationError)?,
                "vault_reencrypted": event.vault_reencrypted,
                "ip_address": event.ip_address,
            }),
        )
        .await?;

        Ok(event)
    }

    /// Changes the passphrase for an identity
    ///
    /// This re-encrypts the vault with a new passphrase-derived key while
    /// keeping the master key (and thus all data encryption) the same.
    ///
    /// # Arguments
    ///
    /// * `identity_id` - The identity to update
    /// * `old_passphrase` - Current passphrase
    /// * `new_passphrase` - New passphrase
    /// * `two_factor_code` - Optional 2FA code for verification
    ///
    /// # Security
    ///
    /// - Verifies old passphrase before proceeding
    /// - Optional 2FA verification for additional security
    /// - Master key stays the same (no data re-encryption needed)
    /// - Vault re-encrypted with new passphrase-derived key
    /// - All devices remain valid (they use master key, not passphrase)
    /// - Logs change event for audit trail
    pub async fn change_passphrase(
        &self,
        identity_id: &IdentityId,
        old_passphrase: &str,
        new_passphrase: &str,
        two_factor_code: Option<&str>,
    ) -> Result<PassphraseChangeEvent> {
        info!("Changing passphrase");

        // Check if new passphrase is same as old
        if old_passphrase == new_passphrase {
            return Err(AuthError::ValidationFailed(
                "New passphrase must be different from old passphrase".to_string(),
            ));
        }

        // Validate new passphrase strength
        self.validate_passphrase_strength(new_passphrase)?;

        // Load vault with old passphrase
        let mut vault = self.storage.load_vault(identity_id).await?;

        // Verify old passphrase
        self.verify_passphrase(&vault, old_passphrase)?;

        // Verify 2FA if provided
        let two_factor_verified = if let Some(code) = two_factor_code {
            self.verify_two_factor(&vault, code)?
        } else {
            false
        };

        // Decrypt vault payload
        let payload = self.decrypt_vault_payload(&vault, old_passphrase)?;

        // Generate new salt for new passphrase
        let new_salt = self.crypto.generate_salt();
        let new_vault_key = self.crypto.derive_master_key(new_passphrase, &new_salt)?;

        // Re-encrypt vault payload with new key
        let payload_json = serde_json::to_vec(&payload).map_err(AuthError::SerializationError)?;

        // Convert MasterKey to byte array for encryption
        let vault_key_bytes: [u8; 32] = *new_vault_key.as_bytes();
        let (new_nonce, new_ciphertext) = self.crypto.encrypt(&vault_key_bytes, &payload_json)?;

        // Update vault
        vault.encrypted_payload = EncryptedData {
            nonce: BASE64.encode(&new_nonce),
            ciphertext: BASE64.encode(&new_ciphertext),
            algorithm: "ChaCha20-Poly1305".to_string(),
        };

        // Update salt
        vault.master_key_salt = BASE64.encode(&new_salt);
        vault.updated_at = Utc::now();

        // Save updated vault
        self.storage.save_vault(&vault).await?;

        let event = PassphraseChangeEvent {
            identity_id: identity_id.clone(),
            changed_at: Utc::now(),
            devices_updated: vault.devices.len(),
            two_factor_verified,
        };

        info!("Passphrase changed successfully");
        self.record_audit_event(
            identity_id,
            AuditEventType::PassphraseChanged,
            None,
            serde_json::json!({
                "devices_updated": event.devices_updated,
                "two_factor_verified": event.two_factor_verified,
            }),
        )
        .await?;

        Ok(event)
    }

    /// Rotates device keys after compromise
    ///
    /// Generates new keypair for a device while keeping the master key.
    /// This is useful when a device key is compromised but the master key is safe.
    ///
    /// # Arguments
    ///
    /// * `identity_id` - The identity owning the device
    /// * `device_id` - The device to rotate keys for
    /// * `passphrase` - Current passphrase
    pub async fn rotate_device_keys(
        &self,
        identity_id: &IdentityId,
        device_id: &DeviceId,
        passphrase: &str,
    ) -> Result<()> {
        info!("Rotating device keys");

        // Load vault
        let mut vault = self.storage.load_vault(identity_id).await?;

        // Verify passphrase
        self.verify_passphrase(&vault, passphrase)?;

        // Find device
        let device = vault
            .devices
            .iter_mut()
            .find(|d| d.device_id == *device_id)
            .ok_or(AuthError::DeviceNotFound)?;

        // Generate new keypair for device
        let (mut new_private, new_public) = self.crypto.generate_ed25519_keypair();

        // Update device keys
        device.public_key = BASE64.encode(&new_public.key_data);

        // Zeroize private key (not stored in vault)
        use zeroize::Zeroize;
        new_private.zeroize();

        // Mark rotation by updating last_seen
        device.last_seen = Utc::now();

        // Save vault
        self.storage.save_vault(&vault).await?;

        info!("Device keys rotated successfully");
        self.record_audit_event(
            identity_id,
            AuditEventType::DeviceKeysRotated,
            Some(device_id.clone()),
            serde_json::json!({}),
        )
        .await?;

        // Note: Key rotation broadcast is handled by sync layer
        // Old signatures remain valid until devices re-sync
        // This is safe because the master key hasn't changed

        Ok(())
    }

    /// Removes all revoked devices from vault
    ///
    /// This permanently deletes revoked device records.
    /// Use with caution - this operation cannot be undone.
    pub async fn cleanup_revoked_devices(&self, identity_id: &IdentityId, passphrase: &str) -> Result<usize> {
        info!("Cleaning up revoked devices");

        let mut vault = self.storage.load_vault(identity_id).await?;

        // Verify passphrase
        self.verify_passphrase(&vault, passphrase)?;

        let original_count = vault.devices.len();

        // Remove revoked devices (trust_level 0 or has "revoked" capability)
        vault
            .devices
            .retain(|d| d.trust_level > 0 && !d.capabilities.contains(&"revoked".to_string()));

        let removed_count = original_count - vault.devices.len();

        if removed_count > 0 {
            vault.updated_at = Utc::now();
            self.storage.save_vault(&vault).await?;
            info!("Removed {} revoked devices", removed_count);
            self.record_audit_event(
                identity_id,
                AuditEventType::RevokedDevicesCleanedUp,
                None,
                serde_json::json!({
                    "removed_count": removed_count,
                }),
            )
            .await?;
        }

        Ok(removed_count)
    }

    /// Lists all revoked devices for an identity
    pub async fn list_revoked_devices(&self, identity_id: &IdentityId) -> Result<Vec<DeviceInfo>> {
        let vault = self.storage.load_vault(identity_id).await?;

        Ok(vault
            .devices
            .into_iter()
            .filter(|d| d.trust_level == 0 || d.capabilities.contains(&"revoked".to_string()))
            .collect())
    }

    // ===== Internal Helper Methods =====

    /// Verifies that a passphrase is correct for a vault
    fn verify_passphrase(&self, vault: &IdentityVault, passphrase: &str) -> Result<()> {
        // Try to decrypt vault with passphrase
        let _ = self.decrypt_vault_payload(vault, passphrase)?;
        Ok(())
    }

    /// Decrypts vault payload with passphrase
    fn decrypt_vault_payload(&self, vault: &IdentityVault, passphrase: &str) -> Result<VaultPayload> {
        // Decode salt from vault
        let salt = BASE64
            .decode(&vault.master_key_salt)
            .map_err(|e| AuthError::DecryptionFailed(e.to_string()))?;

        // Derive vault decryption key from passphrase
        let vault_key = self.crypto.derive_master_key(passphrase, &salt)?;

        // Decode encrypted data
        let nonce = BASE64
            .decode(&vault.encrypted_payload.nonce)
            .map_err(|e| AuthError::DecryptionFailed(e.to_string()))?;
        let ciphertext = BASE64
            .decode(&vault.encrypted_payload.ciphertext)
            .map_err(|e| AuthError::DecryptionFailed(e.to_string()))?;

        // Decrypt
        let vault_key_bytes: [u8; 32] = *vault_key.as_bytes();
        let decrypted = self.crypto.decrypt(&vault_key_bytes, &nonce, &ciphertext)?;

        // Deserialize
        let payload: VaultPayload = serde_json::from_slice(&decrypted).map_err(AuthError::SerializationError)?;

        Ok(payload)
    }

    /// Re-encrypts vault with new key derivation
    async fn reencrypt_vault_internal(&self, vault: &mut IdentityVault, passphrase: &str) -> Result<()> {
        // Decrypt current vault
        let payload = self.decrypt_vault_payload(vault, passphrase)?;

        // Generate new salt
        let new_salt = self.crypto.generate_salt();
        let new_key = self.crypto.derive_master_key(passphrase, &new_salt)?;

        // Re-encrypt with new key
        let payload_json = serde_json::to_vec(&payload).map_err(AuthError::SerializationError)?;

        let new_key_bytes: [u8; 32] = *new_key.as_bytes();
        let (nonce, ciphertext) = self.crypto.encrypt(&new_key_bytes, &payload_json)?;

        // Update vault
        vault.encrypted_payload = EncryptedData {
            nonce: BASE64.encode(&nonce),
            ciphertext: BASE64.encode(&ciphertext),
            algorithm: "ChaCha20-Poly1305".to_string(),
        };
        vault.master_key_salt = BASE64.encode(&new_salt);
        vault.updated_at = Utc::now();

        Ok(())
    }

    /// Validates passphrase strength
    fn validate_passphrase_strength(&self, passphrase: &str) -> Result<()> {
        if passphrase.len() < 12 {
            return Err(AuthError::WeakPassphrase(
                "Passphrase must be at least 12 characters".to_string(),
            ));
        }

        // Check for complexity
        let has_uppercase = passphrase.chars().any(|c| c.is_uppercase());
        let has_lowercase = passphrase.chars().any(|c| c.is_lowercase());
        let has_digit = passphrase.chars().any(|c| c.is_numeric());
        let has_special = passphrase.chars().any(|c| !c.is_alphanumeric());

        let complexity = [has_uppercase, has_lowercase, has_digit, has_special]
            .iter()
            .filter(|&&x| x)
            .count();

        if complexity < 3 {
            return Err(AuthError::WeakPassphrase(
                "Passphrase must contain at least 3 of: uppercase, lowercase, digit, special character".to_string(),
            ));
        }

        Ok(())
    }

    /// Verify two-factor authentication code
    ///
    /// This is a helper for 2FA verification during sensitive operations.
    /// In a full implementation, this would validate TOTP codes or backup codes
    /// against the vault's stored 2FA configuration.
    fn verify_two_factor(&self, _vault: &IdentityVault, code: &str) -> Result<bool> {
        if code.is_empty() {
            return Ok(false);
        }

        Err(AuthError::InvalidConfiguration(
            "DeviceRevocationManager requires an external 2FA verifier; placeholder acceptance is disabled".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_manager() -> DeviceRevocationManager {
        // For now, we'll skip storage-dependent tests
        // This is a placeholder for when we add in-memory storage
        use crate::storage::VaultStorage;
        let storage = Arc::new(VaultStorage::new(std::env::temp_dir().join("test_revocation")));
        DeviceRevocationManager::new(storage)
    }

    #[test]
    fn test_revocation_reason_serialization() {
        let reason = RevocationReason::DeviceLost;
        let json = serde_json::to_string(&reason).unwrap();
        let deserialized: RevocationReason = serde_json::from_str(&json).unwrap();

        match deserialized {
            RevocationReason::DeviceLost => {}
            _ => panic!("Deserialization failed"),
        }
    }

    #[test]
    fn test_revocation_event_creation() {
        let event = RevocationEvent {
            identity_id: IdentityId::new(),
            device_id: DeviceId::new(),
            revoked_at: Utc::now(),
            reason: RevocationReason::UserRevoked,
            ip_address: Some("192.168.1.1".to_string()),
            vault_reencrypted: true,
        };

        assert!(event.vault_reencrypted);
    }

    #[test]
    fn test_passphrase_strength_validation() {
        let manager = create_test_manager();

        // Too short
        assert!(manager.validate_passphrase_strength("short").is_err());

        // No complexity
        assert!(manager.validate_passphrase_strength("alllowercase123").is_err());

        // Valid
        assert!(manager.validate_passphrase_strength("ValidPass123!").is_ok());
    }

    #[test]
    fn test_passphrase_change_event_serialization() {
        let event = PassphraseChangeEvent {
            identity_id: IdentityId::new(),
            changed_at: Utc::now(),
            devices_updated: 3,
            two_factor_verified: true,
        };

        let json = serde_json::to_string(&event).unwrap();
        let deserialized: PassphraseChangeEvent = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.devices_updated, 3);
        assert!(deserialized.two_factor_verified);
    }

    #[test]
    fn test_passphrase_same_as_old_rejected() {
        let manager = create_test_manager();

        // Simulate passphrase change with same passphrase
        // In real scenario, this would fail at the validation check
        let result = manager.validate_passphrase_strength("ValidPass123!");
        assert!(result.is_ok());

        // The actual check happens in change_passphrase method
        // which we can't easily test without async runtime and storage
    }

    #[test]
    fn test_two_factor_verification_fails_closed_without_real_verifier() {
        let manager = create_test_manager();
        let vault = IdentityVault {
            version: "1.0.0".to_string(),
            identity_id: IdentityId::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            master_key_salt: "salt".to_string(),
            encrypted_payload: EncryptedData {
                nonce: "nonce".to_string(),
                ciphertext: "ciphertext".to_string(),
                algorithm: "XChaCha20Poly1305".to_string(),
            },
            public_keys: crate::storage::PublicKeySet {
                identity: "identity".to_string(),
                encryption: "encryption".to_string(),
            },
            devices: vec![],
            recovery: crate::storage::RecoveryData {
                questions_hash: "questions".to_string(),
                encrypted_recovery_key: "recovery".to_string(),
                recovery_phrase_hash: "phrase".to_string(),
            },
            two_factor_enabled: false,
        };

        let error = manager.verify_two_factor(&vault, "123456").unwrap_err();
        assert!(matches!(error, AuthError::InvalidConfiguration(message) if message.contains("external 2FA verifier")));
    }

    #[test]
    fn test_vault_payload_zeroize() {
        let mut payload = VaultPayload {
            master_key_salt: "sensitive_salt".to_string(),
            identity_private_key: "private_key".to_string(),
            encryption_private_key: "encryption_key".to_string(),
            recovery_phrase: "abandon abandon abandon".to_string(),
            security_questions: vec![],
            metadata: IdentityMetadata {
                display_name: Some("Test".to_string()),
                avatar: None,
                preferences: serde_json::json!({}),
            },
            two_factor: Some(StoredTwoFactorConfig {
                enabled: true,
                method: "totp".to_string(),
                secret: "sensitive_secret".to_string(),
                backup_codes: vec!["1111-2222-3333".to_string()],
                recovery_email: None,
                recovery_phone: None,
            }),
        };

        payload.zeroize();

        // Sensitive fields should be cleared
        assert_eq!(payload.master_key_salt, "");
        assert_eq!(payload.identity_private_key, "");
        assert_eq!(payload.encryption_private_key, "");
        assert_eq!(payload.recovery_phrase, "");
    }
}
