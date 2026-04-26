//! Two-Factor Authentication (2FA)
//!
//! TOTP-based 2FA implementation for enhanced security

use crate::crypto::CryptoProvider;
use crate::error::{AuthError, Result};
use crate::{
    audit::{append_audit_event, default_audit_storage},
    storage::{EncryptedData, IdentityVault, StorageProvider, StoredTwoFactorConfig},
    types::{AuditEventType, IdentityId, IdentityMetadata, SecurityQuestion},
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};
use zeroize::Zeroize;

/// 2FA method types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TwoFactorMethod {
    TOTP,
    SMS,
    Email,
    BackupCodes,
}

/// 2FA configuration for a user
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoFactorConfig {
    pub enabled: bool,
    pub method: TwoFactorMethod,
    pub secret: String,
    pub backup_codes: Vec<String>,
    pub recovery_email: Option<String>,
    pub recovery_phone: Option<String>,
}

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
    }
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Two-factor authentication manager
pub struct TwoFactorManager {
    crypto: CryptoProvider,
    issuer: String,
    storage: Arc<dyn StorageProvider>,
}

impl TwoFactorManager {
    pub fn new(issuer: String) -> Self {
        Self {
            crypto: CryptoProvider::with_defaults(),
            issuer,
            storage: default_audit_storage(),
        }
    }

    pub fn with_storage(issuer: String, storage: Arc<dyn StorageProvider>) -> Self {
        Self {
            crypto: CryptoProvider::with_defaults(),
            issuer,
            storage,
        }
    }

    fn stored_method_name(method: &TwoFactorMethod) -> &'static str {
        match method {
            TwoFactorMethod::TOTP => "totp",
            TwoFactorMethod::SMS => "sms",
            TwoFactorMethod::Email => "email",
            TwoFactorMethod::BackupCodes => "backup_codes",
        }
    }

    fn parse_stored_method(method: &str) -> Result<TwoFactorMethod> {
        match method {
            "totp" => Ok(TwoFactorMethod::TOTP),
            "sms" => Ok(TwoFactorMethod::SMS),
            "email" => Ok(TwoFactorMethod::Email),
            "backup_codes" => Ok(TwoFactorMethod::BackupCodes),
            _ => Err(AuthError::StorageError("Invalid stored 2FA method".to_string())),
        }
    }

    fn to_stored_config(config: &TwoFactorConfig) -> StoredTwoFactorConfig {
        StoredTwoFactorConfig {
            enabled: config.enabled,
            method: Self::stored_method_name(&config.method).to_string(),
            secret: config.secret.clone(),
            backup_codes: config.backup_codes.clone(),
            recovery_email: config.recovery_email.clone(),
            recovery_phone: config.recovery_phone.clone(),
        }
    }

    fn from_stored_config(config: StoredTwoFactorConfig) -> Result<TwoFactorConfig> {
        Ok(TwoFactorConfig {
            enabled: config.enabled,
            method: Self::parse_stored_method(&config.method)?,
            secret: config.secret,
            backup_codes: config.backup_codes,
            recovery_email: config.recovery_email,
            recovery_phone: config.recovery_phone,
        })
    }

    async fn record_audit_event(
        &self,
        identity_id: &IdentityId,
        event_type: AuditEventType,
        details: serde_json::Value,
    ) -> Result<()> {
        append_audit_event(self.storage.as_ref(), identity_id, event_type, None, None, details).await
    }

    fn decrypt_vault_payload(&self, vault: &IdentityVault, passphrase: &str) -> Result<VaultPayload> {
        let salt = BASE64
            .decode(&vault.master_key_salt)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        let nonce = BASE64
            .decode(&vault.encrypted_payload.nonce)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        let ciphertext = BASE64
            .decode(&vault.encrypted_payload.ciphertext)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        let master_key = self.crypto.derive_master_key(passphrase, &salt)?;
        let encryption_key = self.crypto.derive_encryption_key(&master_key, b"vault");
        let decrypted = self
            .crypto
            .decrypt(&encryption_key, &nonce, &ciphertext)
            .map_err(|_| AuthError::InvalidPassphrase)?;

        serde_json::from_slice(&decrypted).map_err(AuthError::SerializationError)
    }

    async fn persist_vault_payload(
        &self,
        vault: &mut IdentityVault,
        passphrase: &str,
        payload: &VaultPayload,
    ) -> Result<()> {
        let salt = BASE64
            .decode(&vault.master_key_salt)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        let master_key = self.crypto.derive_master_key(passphrase, &salt)?;
        let encryption_key = self.crypto.derive_encryption_key(&master_key, b"vault");
        let payload_json = serde_json::to_vec(payload).map_err(AuthError::SerializationError)?;
        let (nonce, ciphertext) = self.crypto.encrypt(&encryption_key, &payload_json)?;

        vault.encrypted_payload = EncryptedData {
            nonce: BASE64.encode(nonce),
            ciphertext: BASE64.encode(ciphertext),
            algorithm: "XChaCha20Poly1305".to_string(),
        };
        vault.updated_at = chrono::Utc::now();

        self.storage.save_vault(vault).await
    }

    async fn load_two_factor_state(
        &self,
        identity_id: &IdentityId,
        passphrase: &str,
    ) -> Result<(IdentityVault, VaultPayload, TwoFactorConfig)> {
        let vault = self.storage.load_vault(identity_id).await?;
        let payload = self.decrypt_vault_payload(&vault, passphrase)?;
        let config = payload
            .two_factor
            .clone()
            .ok_or_else(|| AuthError::ValidationFailed("2FA not configured".to_string()))
            .and_then(Self::from_stored_config)?;

        Ok((vault, payload, config))
    }

    async fn verify_recovery_phrase(&self, identity_id: &IdentityId, recovery_phrase: &str) -> Result<()> {
        let vault = self.storage.load_vault(identity_id).await?;
        let actual_hash = BASE64.encode(self.crypto.hash(recovery_phrase.as_bytes()));
        if actual_hash == vault.recovery.recovery_phrase_hash {
            Ok(())
        } else {
            Err(AuthError::InvalidRecoveryPhrase)
        }
    }

    /// Enable 2FA for an identity
    pub async fn enable_2fa(
        &self,
        identity_id: &IdentityId,
        passphrase: &str,
        method: TwoFactorMethod,
    ) -> Result<TwoFactorSetup> {
        info!("Enabling 2FA");
        let mut vault = self.storage.load_vault(identity_id).await?;
        let mut payload = self.decrypt_vault_payload(&vault, passphrase)?;

        let secret = self.generate_secret();
        let backup_codes = self.generate_backup_codes(8);

        let config = TwoFactorConfig {
            enabled: false, // Not enabled until verified
            method: method.clone(),
            secret: secret.clone(),
            backup_codes: backup_codes.clone(),
            recovery_email: None,
            recovery_phone: None,
        };

        payload.two_factor = Some(Self::to_stored_config(&config));
        vault.two_factor_enabled = false;
        self.persist_vault_payload(&mut vault, passphrase, &payload).await?;

        // Generate QR code URL for TOTP
        let qr_url = if method == TwoFactorMethod::TOTP {
            Some(self.generate_totp_url(identity_id.to_string(), &secret))
        } else {
            None
        };

        Ok(TwoFactorSetup {
            secret: secret.clone(),
            qr_code_url: qr_url,
            backup_codes,
            manual_entry_key: base32::encode(base32::Alphabet::Rfc4648 { padding: false }, secret.as_bytes()),
        })
    }

    /// Verify 2FA setup with initial code
    pub async fn verify_setup(&self, identity_id: &IdentityId, passphrase: &str, code: &str) -> Result<()> {
        let (mut vault, mut payload, mut config) = self.load_two_factor_state(identity_id, passphrase).await?;

        if !self.verify_totp_code(&config.secret, code)? {
            return Err(AuthError::ValidationFailed("Invalid verification code".to_string()));
        }

        let previous_payload = payload.clone();
        let previous_enabled = vault.two_factor_enabled;
        config.enabled = true;
        let method = config.method.clone();
        payload.two_factor = Some(Self::to_stored_config(&config));
        vault.two_factor_enabled = true;
        self.persist_vault_payload(&mut vault, passphrase, &payload).await?;

        if let Err(err) = self
            .record_audit_event(
                identity_id,
                AuditEventType::TwoFactorEnabled,
                serde_json::json!({
                    "method": serde_json::to_value(&method).map_err(AuthError::SerializationError)?,
                }),
            )
            .await
        {
            vault.two_factor_enabled = previous_enabled;
            self.persist_vault_payload(&mut vault, passphrase, &previous_payload)
                .await?;
            return Err(err);
        }
        info!("2FA enabled successfully");

        Ok(())
    }

    /// Verify 2FA code during login
    pub async fn verify_code(&self, identity_id: &IdentityId, passphrase: &str, code: &str) -> Result<bool> {
        enum VerificationAttempt {
            PassThrough,
            BackupCode { remaining: usize },
            Totp { secret: String, method: TwoFactorMethod },
        }

        let (mut vault, mut payload, mut config) = self.load_two_factor_state(identity_id, passphrase).await?;
        let previous_payload = payload.clone();
        let attempt = if !config.enabled {
            VerificationAttempt::PassThrough
        } else if let Some(index) = config.backup_codes.iter().position(|candidate| candidate == code) {
            config.backup_codes.remove(index);
            let remaining = config.backup_codes.len();
            payload.two_factor = Some(Self::to_stored_config(&config));
            VerificationAttempt::BackupCode { remaining }
        } else {
            VerificationAttempt::Totp {
                method: config.method.clone(),
                secret: config.secret.clone(),
            }
        };

        match attempt {
            VerificationAttempt::PassThrough => Ok(true),
            VerificationAttempt::BackupCode { remaining } => {
                self.persist_vault_payload(&mut vault, passphrase, &payload).await?;
                warn!("Backup code used");
                if let Err(err) = self
                    .record_audit_event(
                        identity_id,
                        AuditEventType::BackupCodeUsed,
                        serde_json::json!({
                            "remaining_backup_codes": remaining,
                        }),
                    )
                    .await
                {
                    self.persist_vault_payload(&mut vault, passphrase, &previous_payload)
                        .await?;
                    return Err(err);
                }
                Ok(true)
            }
            VerificationAttempt::Totp { method, secret } => match method {
                TwoFactorMethod::TOTP => self.verify_totp_code(&secret, code),
                _ => Err(AuthError::ValidationFailed("Unsupported 2FA method".to_string())),
            },
        }
    }

    /// Verify with recovery phrase (bypasses MFA)
    /// This allows users to access their account if they lose their MFA device
    /// The recovery phrase proves ownership of the identity
    pub async fn verify_with_recovery_phrase(&self, identity_id: &IdentityId, recovery_phrase: &str) -> Result<bool> {
        let vault = self.storage.load_vault(identity_id).await?;
        if !vault.two_factor_enabled {
            return Err(AuthError::ValidationFailed("2FA not enabled".to_string()));
        }

        self.verify_recovery_phrase(identity_id, recovery_phrase).await?;

        warn!("MFA bypassed via recovery phrase");
        info!("Security event: Recovery phrase used to bypass MFA");
        self.record_audit_event(
            identity_id,
            AuditEventType::TwoFactorRecoveryBypass,
            serde_json::json!({}),
        )
        .await?;

        Ok(true)
    }

    /// Disable 2FA
    pub async fn disable_2fa(&self, identity_id: &IdentityId, passphrase: &str) -> Result<()> {
        let (mut vault, mut payload, _config) = self.load_two_factor_state(identity_id, passphrase).await?;
        let previous_payload = payload.clone();
        let previous_enabled = vault.two_factor_enabled;
        payload.two_factor = None;
        vault.two_factor_enabled = false;
        self.persist_vault_payload(&mut vault, passphrase, &payload).await?;

        if let Err(err) = self
            .record_audit_event(identity_id, AuditEventType::TwoFactorDisabled, serde_json::json!({}))
            .await
        {
            vault.two_factor_enabled = previous_enabled;
            self.persist_vault_payload(&mut vault, passphrase, &previous_payload)
                .await?;
            return Err(err);
        }

        info!("2FA disabled");
        Ok(())
    }

    /// Generate TOTP secret
    fn generate_secret(&self) -> String {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let bytes: Vec<u8> = (0..20).map(|_| rng.gen()).collect();
        BASE64.encode(bytes)
    }

    /// Generate backup codes
    fn generate_backup_codes(&self, count: usize) -> Vec<String> {
        use rand::Rng;
        let mut rng = rand::thread_rng();

        (0..count)
            .map(|_| {
                format!(
                    "{:04}-{:04}-{:04}",
                    rng.gen_range(0..10000),
                    rng.gen_range(0..10000),
                    rng.gen_range(0..10000)
                )
            })
            .collect()
    }

    /// Generate TOTP URL for QR code
    fn generate_totp_url(&self, account: String, secret: &str) -> String {
        let encoded_secret = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, secret.as_bytes());
        format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}",
            self.issuer, account, encoded_secret, self.issuer
        )
    }

    /// Verify TOTP code
    fn verify_totp_code(&self, secret: &str, code: &str) -> Result<bool> {
        use hmac::{Hmac, Mac};
        use sha1::Sha1;

        type HmacSha1 = Hmac<Sha1>;

        // Get current time counter
        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;

        // Check current time and ±1 window for clock skew
        for window in -1i64..=1 {
            let counter = (time as i64 + window) as u64;
            let counter_bytes = counter.to_be_bytes();

            // HMAC-SHA1
            let mut mac =
                HmacSha1::new_from_slice(secret.as_bytes()).map_err(|e| AuthError::CryptoError(e.to_string()))?;
            mac.update(&counter_bytes);
            let result = mac.finalize();
            let hmac_bytes = result.into_bytes();

            // Dynamic truncation
            let offset = (hmac_bytes[19] & 0xf) as usize;
            let truncated = u32::from_be_bytes([
                hmac_bytes[offset] & 0x7f,
                hmac_bytes[offset + 1],
                hmac_bytes[offset + 2],
                hmac_bytes[offset + 3],
            ]);

            let otp = truncated % 1_000_000;
            let expected = format!("{:06}", otp);

            if expected == code {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Check if 2FA is enabled for an identity
    pub async fn is_2fa_enabled(&self, identity_id: &IdentityId) -> Result<bool> {
        Ok(self.storage.load_vault(identity_id).await?.two_factor_enabled)
    }
}

/// 2FA setup response
#[derive(Debug, Serialize, Deserialize)]
pub struct TwoFactorSetup {
    pub secret: String,
    pub qr_code_url: Option<String>,
    pub backup_codes: Vec<String>,
    pub manual_entry_key: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityManager;
    use crate::storage::{StorageProvider, VaultStorage};
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tempfile::TempDir;

    fn create_storage() -> (Arc<dyn StorageProvider>, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(VaultStorage::new(temp_dir.path().to_path_buf()));
        (storage, temp_dir)
    }

    async fn create_identity(storage: Arc<dyn StorageProvider>) -> (IdentityId, String, String) {
        let manager = IdentityManager::with_storage(storage);
        let passphrase = "CorrectHorseBatteryStaple123!".to_string();
        let identity = manager
            .create_identity(&passphrase, Some("2fa-test".to_string()), vec![])
            .await
            .unwrap();
        let recovery_phrase = identity.recovery_phrase.clone().unwrap();
        (identity.identity_id, passphrase, recovery_phrase)
    }

    fn current_totp(secret: &str) -> String {
        type HmacSha1 = Hmac<Sha1>;

        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() / 30;
        let counter_bytes = time.to_be_bytes();
        let mut mac = HmacSha1::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&counter_bytes);
        let hmac_bytes = mac.finalize().into_bytes();
        let offset = (hmac_bytes[19] & 0xf) as usize;
        let truncated = u32::from_be_bytes([
            hmac_bytes[offset] & 0x7f,
            hmac_bytes[offset + 1],
            hmac_bytes[offset + 2],
            hmac_bytes[offset + 3],
        ]);

        format!("{:06}", truncated % 1_000_000)
    }

    #[tokio::test]
    async fn test_2fa_setup() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, _recovery_phrase) = create_identity(storage).await;

        // Enable 2FA
        let setup = manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();

        assert!(!setup.secret.is_empty());
        assert!(setup.qr_code_url.is_some());
        assert_eq!(setup.backup_codes.len(), 8);

        // 2FA should not be enabled yet
        assert!(!manager.is_2fa_enabled(&identity_id).await.unwrap());
    }

    #[tokio::test]
    async fn test_backup_codes() {
        let manager = TwoFactorManager::new("DecentralisedDB".to_string());
        let codes = manager.generate_backup_codes(5);

        assert_eq!(codes.len(), 5);
        for code in codes {
            // Format: XXXX-XXXX-XXXX
            assert_eq!(code.len(), 14);
            assert_eq!(code.chars().filter(|c| *c == '-').count(), 2);
        }
    }

    #[tokio::test]
    async fn test_recovery_phrase_bypass() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, recovery_phrase) = create_identity(storage).await;

        // Enable and verify 2FA
        let setup = manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();
        let code = current_totp(&setup.secret);
        manager.verify_setup(&identity_id, &passphrase, &code).await.unwrap();

        // Recovery phrase should bypass 2FA
        let result = manager
            .verify_with_recovery_phrase(&identity_id, &recovery_phrase)
            .await;

        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_recovery_phrase_requires_2fa_enabled() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, _recovery_phrase) = create_identity(storage).await;

        // Try recovery phrase without 2FA configured
        let result = manager.verify_with_recovery_phrase(&identity_id, "test phrase").await;

        assert!(result.is_err());

        // Enable 2FA but don't verify it (enabled = false)
        manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();

        // Should still fail since 2FA is not enabled
        let result = manager.verify_with_recovery_phrase(&identity_id, "test phrase").await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_recovery_phrase_bypass_rejects_invalid_phrase() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, _recovery_phrase) = create_identity(storage).await;

        let setup = manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();
        manager
            .verify_setup(&identity_id, &passphrase, &current_totp(&setup.secret))
            .await
            .unwrap();

        let error = manager
            .verify_with_recovery_phrase(&identity_id, "not the real recovery phrase")
            .await
            .unwrap_err();
        assert!(matches!(error, AuthError::InvalidRecoveryPhrase));
    }

    #[tokio::test]
    async fn test_backup_codes_are_single_use() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, _recovery_phrase) = create_identity(storage.clone()).await;
        let setup = manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();
        let backup_code = setup.backup_codes[0].clone();
        manager
            .verify_setup(&identity_id, &passphrase, &current_totp(&setup.secret))
            .await
            .unwrap();

        assert!(manager
            .verify_code(&identity_id, &passphrase, &backup_code)
            .await
            .unwrap());
        assert!(!manager
            .verify_code(&identity_id, &passphrase, &backup_code)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn test_recovery_bypass_audit_is_durable_when_storage_is_configured() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, recovery_phrase) = create_identity(storage.clone()).await;

        let setup = manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();
        manager
            .verify_setup(&identity_id, &passphrase, &current_totp(&setup.secret))
            .await
            .unwrap();

        assert!(manager
            .verify_with_recovery_phrase(&identity_id, &recovery_phrase)
            .await
            .unwrap());

        let entries = storage.load_audit_log(&identity_id).await.unwrap();
        assert!(entries
            .iter()
            .any(|entry| entry.event_type == AuditEventType::TwoFactorRecoveryBypass));
    }

    #[tokio::test]
    async fn test_disable_2fa_requires_valid_passphrase() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, _recovery_phrase) = create_identity(storage).await;

        let setup = manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();
        manager
            .verify_setup(&identity_id, &passphrase, &current_totp(&setup.secret))
            .await
            .unwrap();

        let error = manager.disable_2fa(&identity_id, "wrong-passphrase").await.unwrap_err();
        assert!(matches!(error, AuthError::InvalidPassphrase));
        assert!(manager.is_2fa_enabled(&identity_id).await.unwrap());

        manager.disable_2fa(&identity_id, &passphrase).await.unwrap();
        assert!(!manager.is_2fa_enabled(&identity_id).await.unwrap());
    }

    #[tokio::test]
    async fn test_2fa_state_persists_across_manager_instances() {
        let (storage, _temp_dir) = create_storage();
        let manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        let (identity_id, passphrase, _recovery_phrase) = create_identity(storage.clone()).await;

        let setup = manager
            .enable_2fa(&identity_id, &passphrase, TwoFactorMethod::TOTP)
            .await
            .unwrap();
        let backup_code = setup.backup_codes[0].clone();
        manager
            .verify_setup(&identity_id, &passphrase, &current_totp(&setup.secret))
            .await
            .unwrap();

        let reloaded_manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage.clone());
        assert!(reloaded_manager.is_2fa_enabled(&identity_id).await.unwrap());
        assert!(reloaded_manager
            .verify_code(&identity_id, &passphrase, &backup_code)
            .await
            .unwrap());

        let second_manager = TwoFactorManager::with_storage("DecentralisedDB".to_string(), storage);
        assert!(!second_manager
            .verify_code(&identity_id, &passphrase, &backup_code)
            .await
            .unwrap());
    }
}
