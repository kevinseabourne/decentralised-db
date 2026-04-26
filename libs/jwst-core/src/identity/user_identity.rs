/// User Identity - Main API
///
/// Central user identity that combines all authentication components:
/// - Passphrase-based key derivation
/// - Ed25519 keypair for signing
/// - Recovery phrase (BIP39)
/// - Multi-device support
///
/// ## Usage
///
/// ```rust
/// use jwst_core::identity::UserIdentity;
///
/// # async fn run() -> jwst_core::identity::Result<()> {
/// let identity = UserIdentity::from_passphrase("my-passphrase", None).await?;
/// let recovery = identity.recovery_phrase()?;
/// println!("Save this: {}", recovery);
///
/// let restored = UserIdentity::from_recovery_phrase(
///     &recovery.to_phrase(),
///     "new-passphrase"
/// ).await?;
/// # let _ = restored;
/// # Ok(())
/// # }
/// ```
use serde::{Deserialize, Serialize};

use super::{Device, DeviceManager, IdentityError, Keypair, PassphraseDerivation, PublicKey, RecoveryPhrase, Result};

/// Complete user identity
#[derive(Debug, Clone)]
pub struct UserIdentity {
    /// User's master keypair
    keypair: Keypair,

    /// Recovery phrase (encrypted in production)
    recovery: Option<RecoveryPhrase>,

    /// Salt used for passphrase derivation (needed for re-derivation)
    salt: String,

    /// Passphrase derivation config
    #[allow(dead_code)]
    passphrase_config: PassphraseDerivation,

    /// Device manager
    device_manager: DeviceManager,
}

impl UserIdentity {
    /// Creates a new identity from a passphrase
    ///
    /// # Arguments
    ///
    /// * `passphrase` - User's passphrase (should be strong)
    /// * `salt` - Optional salt (if None, generates new random salt)
    ///
    /// # Returns
    ///
    /// A new `UserIdentity` with:
    /// - Generated keypair
    /// - Recovery phrase (24 words)
    /// - Empty device list
    pub async fn from_passphrase(passphrase: &str, salt: Option<&str>) -> Result<Self> {
        let config = PassphraseDerivation::default();

        // Generate recovery phrase first (this is the SOURCE OF TRUTH)
        let recovery = RecoveryPhrase::generate()?;

        // Derive keypair from recovery phrase
        let seed = recovery.to_seed(None);
        let mut keypair_seed = [0u8; 32];
        keypair_seed.copy_from_slice(&seed[..32]);
        let keypair = Keypair::from_seed(&keypair_seed)?;

        // Derive salt for passphrase (for future authentication)
        let (_, salt_string) = config.derive(passphrase, salt).await?;

        Ok(Self {
            keypair,
            recovery: Some(recovery),
            salt: salt_string,
            passphrase_config: config,
            device_manager: DeviceManager::new(),
        })
    }

    /// Restores identity from recovery phrase
    ///
    /// # Arguments
    ///
    /// * `recovery_phrase` - The 24-word recovery phrase
    /// * `new_passphrase` - New passphrase to use
    pub async fn from_recovery_phrase(recovery_phrase: &str, new_passphrase: &str) -> Result<Self> {
        let recovery = RecoveryPhrase::from_phrase(recovery_phrase)?;
        let config = PassphraseDerivation::default();

        // Derive seed from recovery phrase
        let seed = recovery.to_seed(None);

        // Take first 32 bytes as keypair seed
        let mut keypair_seed = [0u8; 32];
        keypair_seed.copy_from_slice(&seed[..32]);
        let keypair = Keypair::from_seed(&keypair_seed)?;

        // Derive new salt for the new passphrase
        let (_, new_salt) = config.derive(new_passphrase, None).await?;

        Ok(Self {
            keypair,
            recovery: Some(recovery),
            salt: new_salt,
            passphrase_config: config,
            device_manager: DeviceManager::new(),
        })
    }

    /// Returns the user ID (public key in base58)
    pub fn user_id(&self) -> String {
        self.keypair.public_key().to_base58()
    }

    /// Returns the public key
    pub fn public_key(&self) -> &PublicKey {
        self.keypair.public_key()
    }

    /// Returns the keypair (for signing)
    pub fn keypair(&self) -> &Keypair {
        &self.keypair
    }

    /// Returns the recovery phrase
    ///
    /// **WARNING**: This should be shown to the user ONCE during account
    /// creation and then encrypted for storage (or not stored at all).
    pub fn recovery_phrase(&self) -> Result<&RecoveryPhrase> {
        self.recovery
            .as_ref()
            .ok_or_else(|| IdentityError::CryptoError("Recovery phrase not available".to_string()))
    }

    /// Returns the salt (needed for passphrase re-derivation)
    pub fn salt(&self) -> &str {
        &self.salt
    }

    /// Registers a new device
    pub fn register_device(&mut self, name: String, device_keypair: &Keypair) -> Result<Device> {
        let device = Device::new(name, device_keypair, &self.keypair)?;
        self.device_manager.register(device.clone())?;
        Ok(device)
    }

    /// Lists all devices
    pub fn devices(&self) -> &[Device] {
        self.device_manager.list()
    }

    /// Revokes a device
    pub fn revoke_device(&mut self, device_id: &super::DeviceId) -> Result<()> {
        self.device_manager.revoke(device_id)
    }

    /// Creates a serializable version (without private keys)
    pub fn to_public_info(&self) -> PublicIdentityInfo {
        PublicIdentityInfo {
            user_id: self.user_id(),
            public_key: self.keypair.public_key().clone(),
            salt: self.salt.clone(),
            device_count: self.device_manager.count(),
            active_device_count: self.device_manager.count_active(),
        }
    }
}

/// Public identity information (safe to share/store)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicIdentityInfo {
    pub user_id: String,
    pub public_key: PublicKey,
    pub salt: String,
    pub device_count: usize,
    pub active_device_count: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_create_identity_from_passphrase() {
        let identity = UserIdentity::from_passphrase("test-passphrase", None).await.unwrap();

        assert!(!identity.user_id().is_empty());
        assert!(identity.recovery_phrase().is_ok());
        assert!(!identity.salt().is_empty());
    }

    #[tokio::test]
    async fn test_deterministic_identity_with_salt() {
        let passphrase = "test-passphrase";

        // Create first identity
        let identity1 = UserIdentity::from_passphrase(passphrase, None).await.unwrap();
        let salt = identity1.salt().to_string();

        // With Phase 2 architecture, recovery phrase is the source of truth.
        // Each call to from_passphrase generates a NEW recovery phrase,
        // so identities will be different even with same passphrase+salt.
        // This is correct because:
        // 1. You can change your passphrase without changing your identity
        // 2. Recovery phrase is what truly identifies you

        let identity2 = UserIdentity::from_passphrase(passphrase, Some(&salt)).await.unwrap();

        // Different recovery phrases -> different identities
        assert_ne!(identity1.user_id(), identity2.user_id());

        // But: same recovery phrase + different passphrase -> SAME identity
        let recovery_phrase = identity1.recovery_phrase().unwrap().to_phrase();
        let restored = UserIdentity::from_recovery_phrase(&recovery_phrase, "different-passphrase")
            .await
            .unwrap();

        assert_eq!(identity1.user_id(), restored.user_id());
    }

    #[tokio::test]
    async fn test_recovery_phrase_restore() {
        let identity = UserIdentity::from_passphrase("original-passphrase", None)
            .await
            .unwrap();

        let recovery_phrase = identity.recovery_phrase().unwrap().to_phrase();
        let original_user_id = identity.user_id();

        // Restore with new passphrase
        let restored = UserIdentity::from_recovery_phrase(&recovery_phrase, "new-passphrase-long")
            .await
            .unwrap();

        // With Phase 2 deterministic key derivation, recovery phrase
        // should restore the same user ID
        assert_eq!(original_user_id, restored.user_id());
    }

    #[tokio::test]
    async fn test_register_device() {
        let mut identity = UserIdentity::from_passphrase("test-passphrase-long", None)
            .await
            .unwrap();

        let device_keypair = Keypair::generate().unwrap();
        let device = identity
            .register_device("Test Device".to_string(), &device_keypair)
            .unwrap();

        assert_eq!(device.name, "Test Device");
        assert_eq!(identity.devices().len(), 1);

        // Verify device signature
        device.verify(identity.public_key()).unwrap();
    }

    #[tokio::test]
    async fn test_multiple_devices() {
        let mut identity = UserIdentity::from_passphrase("test-passphrase-long", None)
            .await
            .unwrap();

        for i in 0..3 {
            let device_keypair = Keypair::generate().unwrap();
            identity
                .register_device(format!("Device {}", i), &device_keypair)
                .unwrap();
        }

        assert_eq!(identity.devices().len(), 3);
    }

    #[tokio::test]
    async fn test_revoke_device() {
        let mut identity = UserIdentity::from_passphrase("test-passphrase-long", None)
            .await
            .unwrap();

        let device_keypair = Keypair::generate().unwrap();
        let device = identity
            .register_device("Test Device".to_string(), &device_keypair)
            .unwrap();

        let device_id = device.device_id.clone();

        identity.revoke_device(&device_id).unwrap();

        let devices = identity.devices();
        assert_eq!(devices.len(), 1);
        assert!(!devices[0].is_active());
    }

    #[tokio::test]
    async fn test_public_info_serialization() {
        let identity = UserIdentity::from_passphrase("test-passphrase-long", None)
            .await
            .unwrap();

        let public_info = identity.to_public_info();

        assert_eq!(public_info.user_id, identity.user_id());
        assert_eq!(public_info.device_count, 0);

        // Serialize and deserialize
        let json = serde_json::to_string(&public_info).unwrap();
        let deserialized: PublicIdentityInfo = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.user_id, public_info.user_id);
    }

    #[tokio::test]
    async fn test_weak_passphrase_fails() {
        let result = UserIdentity::from_passphrase("weak", None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_empty_passphrase_fails() {
        let result = UserIdentity::from_passphrase("", None).await;
        assert!(result.is_err());
    }
}
