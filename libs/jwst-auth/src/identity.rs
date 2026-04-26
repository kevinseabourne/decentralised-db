use crate::crypto::CryptoProvider;
use crate::error::{AuthError, Result};
use crate::storage::{
    DeviceInfo, EncryptedData, IdentityVault, PublicKeySet, RecoveryData, StorageProvider, StoredTwoFactorConfig,
    VaultStorage,
};
use crate::types::*;

/// Generate warning message based on deletion risk
fn generate_warning_message(risk_level: RiskLevel, _is_only_device: bool, device_count: usize) -> String {
    match risk_level {
        RiskLevel::Critical => "⚠️ CRITICAL WARNING: This is the ONLY device with this account!\n\n\
                If you delete this account from this device:\n\
                • All data will be PERMANENTLY LOST\n\
                • You will NOT be able to recover it unless you have your 24-word recovery phrase\n\
                • No other devices have this data\n\n\
                ARE YOU SURE you want to delete this account?\n\n\
                ✅ Make sure you have saved your recovery phrase before proceeding!"
            .to_string(),
        RiskLevel::High => {
            format!(
                "⚠️ HIGH RISK: This account has only {} device{}!\n\n\
                If you delete this account:\n\
                • Data will be removed from THIS device\n\
                • Only {} other device has the data\n\
                • If that device is lost, data may be unrecoverable\n\n\
                Consider syncing to more devices before deleting.",
                device_count,
                if device_count == 1 { "" } else { "s" },
                device_count - 1
            )
        }
        RiskLevel::Medium => {
            format!(
                "⚠️ MEDIUM RISK: This account has {} devices.\n\n\
                If you delete this account:\n\
                • Data will be removed from THIS device\n\
                • {} other devices still have the data\n\
                • You can restore from those devices\n\n\
                The data is backed up, but consider keeping more copies.",
                device_count,
                device_count - 1
            )
        }
        RiskLevel::Low => {
            format!(
                "✅ LOW RISK: This account has {} devices.\n\n\
                If you delete this account:\n\
                • Data will be removed from THIS device only\n\
                • {} other devices have the data\n\
                • You can easily restore from other devices\n\n\
                Your data is well backed up across multiple devices.",
                device_count,
                device_count - 1
            )
        }
    }
}
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bip39::{Language, Mnemonic};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Identity represents a user's cryptographic identity
#[derive(Debug, Clone)]
pub struct Identity {
    pub identity_id: IdentityId,
    pub master_key: Option<MasterKey>,
    pub private_keys: Option<IdentityKeys>,
    pub public_keys: PublicKeyPair,
    pub devices: Vec<Device>,
    pub metadata: IdentityMetadata,
    pub recovery_phrase: Option<String>,
}

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeys {
    pub identity_key: Vec<u8>,   // Ed25519 private key
    pub encryption_key: Vec<u8>, // X25519 private key
}

#[derive(Debug, Clone)]
pub struct PublicKeyPair {
    pub identity: PublicKey,
    pub encryption: PublicKey,
}

/// Decrypted vault payload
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

/// Identity manager handles all identity operations
pub struct IdentityManager {
    storage: Arc<dyn StorageProvider>,
    crypto: CryptoProvider,
    current_identity: Arc<RwLock<Option<Identity>>>,
    current_device: Arc<RwLock<Option<DeviceId>>>,
}

impl IdentityManager {
    pub async fn new() -> Result<Self> {
        let storage = Arc::new(VaultStorage::init().await?);
        Ok(Self {
            storage,
            crypto: CryptoProvider::with_defaults(),
            current_identity: Arc::new(RwLock::new(None)),
            current_device: Arc::new(RwLock::new(None)),
        })
    }

    pub fn with_storage(storage: Arc<dyn StorageProvider>) -> Self {
        Self {
            storage,
            crypto: CryptoProvider::with_defaults(),
            current_identity: Arc::new(RwLock::new(None)),
            current_device: Arc::new(RwLock::new(None)),
        }
    }

    async fn record_audit_event(
        &self,
        identity_id: &IdentityId,
        event_type: AuditEventType,
        device_id: Option<DeviceId>,
        session_id: Option<SessionId>,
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
                    session_id,
                    details,
                },
            )
            .await
    }

    /// Create a new identity
    pub async fn create_identity(
        &self,
        passphrase: &str,
        display_name: Option<String>,
        security_questions: Vec<(String, String)>,
    ) -> Result<Identity> {
        info!("Creating new identity");

        // Generate identity ID
        let identity_id = IdentityId::new();

        // Check if identity already exists
        if self.storage.vault_exists(&identity_id).await? {
            return Err(AuthError::IdentityAlreadyExists);
        }

        // Generate salt and derive master key
        let salt = self.crypto.generate_salt();
        let master_key = self.crypto.derive_master_key(passphrase, &salt)?;

        // Generate key pairs
        let (identity_private, identity_public) = self.crypto.generate_ed25519_keypair();
        let (encryption_private, encryption_public) = self.crypto.generate_x25519_keypair();

        // Generate recovery phrase
        let mnemonic =
            Mnemonic::generate_in(Language::English, 24).map_err(|e| AuthError::CryptoError(e.to_string()))?;
        let recovery_phrase = mnemonic.to_string();

        // Hash security questions
        let mut hashed_questions = Vec::new();
        for (question, answer) in security_questions {
            let answer_hash = self.crypto.hash_password(&answer)?;
            let question_id = hashed_questions.len() + 1;
            hashed_questions.push(SecurityQuestion {
                id: question_id.to_string(),
                question,
                answer_hash,
            });
        }

        // Create vault payload
        let payload = VaultPayload {
            master_key_salt: BASE64.encode(&salt),
            identity_private_key: BASE64.encode(&identity_private.key_data),
            encryption_private_key: BASE64.encode(&encryption_private.key_data),
            recovery_phrase: recovery_phrase.clone(),
            security_questions: hashed_questions.clone(),
            metadata: IdentityMetadata {
                display_name: display_name.clone(),
                avatar: None,
                preferences: serde_json::json!({}),
            },
            two_factor: None,
        };

        // Encrypt payload
        let payload_json = serde_json::to_vec(&payload)?;
        let encryption_key = self.crypto.derive_encryption_key(&master_key, b"vault");
        let (nonce, ciphertext) = self.crypto.encrypt(&encryption_key, &payload_json)?;

        // Generate current device
        let device_id = DeviceId::new();
        let (device_private, device_public) = self.crypto.generate_ed25519_keypair();

        // Save device key
        self.storage
            .save_device_key(&device_id, &device_private.key_data)
            .await?;

        let device_info = DeviceInfo {
            device_id: device_id.clone(),
            name: "Primary Device".to_string(),
            public_key: device_public.key_data.clone(),
            added_at: Utc::now(),
            last_seen: Utc::now(),
            capabilities: vec!["read".to_string(), "write".to_string(), "sync".to_string()],
            trust_level: 10,
        };

        // Create recovery data
        let questions_hash = BASE64.encode(self.crypto.hash(&serde_json::to_vec(&hashed_questions)?));
        let recovery_key_hash = BASE64.encode(self.crypto.hash(recovery_phrase.as_bytes()));

        // Create vault
        let vault = IdentityVault {
            version: "1.0.0".to_string(),
            identity_id: identity_id.clone(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            master_key_salt: BASE64.encode(&salt), // Store salt separately for unlock
            encrypted_payload: EncryptedData {
                nonce: BASE64.encode(nonce),
                ciphertext: BASE64.encode(ciphertext),
                algorithm: "XChaCha20Poly1305".to_string(),
            },
            public_keys: PublicKeySet {
                identity: identity_public.key_data.clone(),
                encryption: encryption_public.key_data.clone(),
            },
            devices: vec![device_info.clone()],
            recovery: RecoveryData {
                questions_hash,
                encrypted_recovery_key: String::new(), // Will be set during recovery setup
                recovery_phrase_hash: recovery_key_hash,
            },
            two_factor_enabled: false,
        };

        // Save vault
        self.storage.save_vault(&vault).await?;

        // Create identity object
        let identity = Identity {
            identity_id: identity_id.clone(),
            master_key: Some(master_key),
            private_keys: Some(IdentityKeys {
                identity_key: identity_private.key_data.clone(),
                encryption_key: encryption_private.key_data.clone(),
            }),
            public_keys: PublicKeyPair {
                identity: identity_public,
                encryption: encryption_public,
            },
            devices: vec![Device {
                device_id: device_id.clone(),
                name: device_info.name,
                public_key: device_public,
                added_at: device_info.added_at,
                last_seen: device_info.last_seen,
                capabilities: vec![Capability::Read, Capability::Write, Capability::Sync],
                trust_level: device_info.trust_level,
            }],
            metadata: IdentityMetadata {
                display_name,
                avatar: None,
                preferences: serde_json::json!({}),
            },
            recovery_phrase: Some(recovery_phrase),
        };

        // Store current identity and device
        *self.current_identity.write().await = Some(identity.clone());
        *self.current_device.write().await = Some(device_id);

        self.record_audit_event(
            &identity_id,
            AuditEventType::IdentityCreated,
            identity.devices.first().map(|device| device.device_id.clone()),
            None,
            serde_json::json!({
                "display_name_set": identity.metadata.display_name.is_some(),
                "device_count": identity.devices.len(),
                "security_question_count": hashed_questions.len(),
            }),
        )
        .await?;

        info!("Identity created successfully");
        Ok(identity)
    }

    /// Unlock an existing identity
    pub async fn unlock_identity(&self, identity_id: &IdentityId, passphrase: &str) -> Result<Identity> {
        info!("Unlocking identity");

        // Load vault
        let vault = self.storage.load_vault(identity_id).await?;

        // Decode encrypted payload
        let nonce = BASE64
            .decode(&vault.encrypted_payload.nonce)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        let ciphertext = BASE64
            .decode(&vault.encrypted_payload.ciphertext)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        // Try to decrypt with derived key
        let salt = BASE64
            .decode(&vault.master_key_salt)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        let master_key = self.crypto.derive_master_key(passphrase, &salt)?;
        let encryption_key = self.crypto.derive_encryption_key(&master_key, b"vault");

        // Decrypt payload
        let decrypted = self
            .crypto
            .decrypt(&encryption_key, &nonce, &ciphertext)
            .map_err(|_| AuthError::InvalidPassphrase)?;

        let payload: VaultPayload = serde_json::from_slice(&decrypted)?;

        // Decode keys
        let identity_key = BASE64
            .decode(&payload.identity_private_key)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        let encryption_key_data = BASE64
            .decode(&payload.encryption_private_key)
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        // Create identity object
        let identity = Identity {
            identity_id: identity_id.clone(),
            master_key: Some(master_key),
            private_keys: Some(IdentityKeys {
                identity_key,
                encryption_key: encryption_key_data,
            }),
            public_keys: PublicKeyPair {
                identity: PublicKey {
                    key_type: KeyType::Ed25519,
                    key_data: vault.public_keys.identity,
                },
                encryption: PublicKey {
                    key_type: KeyType::X25519,
                    key_data: vault.public_keys.encryption,
                },
            },
            devices: vault
                .devices
                .iter()
                .map(|d| Device {
                    device_id: d.device_id.clone(),
                    name: d.name.clone(),
                    public_key: PublicKey {
                        key_type: KeyType::Ed25519,
                        key_data: d.public_key.clone(),
                    },
                    added_at: d.added_at,
                    last_seen: d.last_seen,
                    capabilities: d
                        .capabilities
                        .iter()
                        .map(|c| match c.as_str() {
                            "read" => Capability::Read,
                            "write" => Capability::Write,
                            "sync" => Capability::Sync,
                            "admin" => Capability::Admin,
                            _ => Capability::Read,
                        })
                        .collect(),
                    trust_level: d.trust_level,
                })
                .collect(),
            metadata: payload.metadata.clone(),
            recovery_phrase: Some(payload.recovery_phrase.clone()),
        };

        // Store current identity
        *self.current_identity.write().await = Some(identity.clone());

        self.record_audit_event(
            identity_id,
            AuditEventType::IdentityUnlocked,
            None,
            None,
            serde_json::json!({
                "device_count": identity.devices.len(),
            }),
        )
        .await?;

        info!("Identity unlocked successfully");
        Ok(identity)
    }

    /// Lock the current identity
    pub async fn lock_identity(&self) -> Result<()> {
        info!("Locking identity");

        let audit_identity = self
            .current_identity
            .read()
            .await
            .as_ref()
            .map(|identity| identity.identity_id.clone());
        let audit_device = self.current_device.read().await.clone();

        // Clear sensitive data
        let mut identity = self.current_identity.write().await;
        if let Some(mut id) = identity.take() {
            // Zeroize sensitive fields
            if let Some(ref mut keys) = id.private_keys {
                keys.zeroize();
            }
            if let Some(ref mut master) = id.master_key {
                master.zeroize();
            }
            if let Some(ref mut phrase) = id.recovery_phrase {
                phrase.zeroize();
            }
            // Identity is dropped here, fully clearing it
        }

        *self.current_device.write().await = None;

        // Clear session
        self.storage.clear_session().await?;

        if let Some(identity_id) = audit_identity {
            self.record_audit_event(
                &identity_id,
                AuditEventType::IdentityLocked,
                audit_device,
                None,
                serde_json::json!({}),
            )
            .await?;
        }

        info!("Identity locked");
        Ok(())
    }

    /// Get current identity
    pub async fn current_identity(&self) -> Option<Identity> {
        self.current_identity.read().await.clone()
    }

    /// List all identities
    pub async fn list_identities(&self) -> Result<Vec<IdentityId>> {
        self.storage.list_vaults().await
    }

    /// Get detailed information about all identities on this device
    pub async fn list_account_info(&self) -> Result<Vec<AccountInfo>> {
        let identity_ids = self.storage.list_vaults().await?;
        let mut accounts = Vec::new();

        for identity_id in identity_ids {
            let vault = self.storage.load_vault(&identity_id).await?;
            let device_count = vault.devices.len();

            // Calculate approximate storage size (simplified)
            let storage_size_bytes = std::mem::size_of_val(&vault) + vault.encrypted_payload.ciphertext.len();

            accounts.push(AccountInfo {
                identity_id: identity_id.clone(),
                display_name: None, // Encrypted in vault, can't show without passphrase
                device_count,
                created_at: vault.created_at,
                last_updated: vault.updated_at,
                storage_size_bytes,
                is_current: self
                    .current_identity
                    .read()
                    .await
                    .as_ref()
                    .map(|id| id.identity_id == identity_id)
                    .unwrap_or(false),
            });
        }

        Ok(accounts)
    }

    /// Get deletion risk assessment for an account
    pub async fn get_deletion_risk(&self, identity_id: &IdentityId) -> Result<DeletionRisk> {
        let vault = self.storage.load_vault(identity_id).await?;
        let device_count = vault.devices.len();

        // Check if this is the only device
        let is_only_device = device_count == 1;

        // Check if there are other devices that might have the data
        let has_backup_devices = device_count > 1;

        // Calculate risk level
        let risk_level = if is_only_device {
            RiskLevel::Critical // No other devices, all data will be lost
        } else if device_count == 2 {
            RiskLevel::High // Only one backup device
        } else if device_count <= 3 {
            RiskLevel::Medium // Few backup devices
        } else {
            RiskLevel::Low // Multiple backup devices
        };

        Ok(DeletionRisk {
            risk_level,
            is_only_device,
            device_count,
            has_backup_devices,
            warning_message: generate_warning_message(risk_level, is_only_device, device_count),
        })
    }

    /// Delete an identity
    pub async fn delete_identity(&self, identity_id: &IdentityId) -> Result<()> {
        info!("Deleting identity");

        // Lock if this is the current identity
        let current = self.current_identity.read().await;
        if let Some(ref id) = *current {
            if id.identity_id == *identity_id {
                drop(current);
                self.lock_identity().await?;
            }
        }

        // Delete vault
        self.storage.delete_vault(identity_id).await?;

        self.record_audit_event(
            identity_id,
            AuditEventType::IdentityDeleted,
            None,
            None,
            serde_json::json!({}),
        )
        .await?;

        info!("Identity deleted");
        Ok(())
    }

    /// Create a new session for an identity
    pub async fn create_session(&self, _identity_id: &IdentityId) -> Result<String> {
        Err(AuthError::ValidationFailed(
            "IdentityManager::create_session is disabled until the JWT-backed SessionManager flow is wired in"
                .to_string(),
        ))
    }

    /// Resolve identity from email or ID
    pub async fn resolve_identity(&self, email_or_id: &str) -> Result<IdentityId> {
        Err(AuthError::ValidationFailed(format!(
            "Identity lookup by '{email_or_id}' is disabled until a verified identity directory is implemented"
        )))
    }

    /// Verify recovery phrase for an identity
    pub async fn verify_recovery_phrase(&self, identity_id: &IdentityId, phrase: &str) -> Result<bool> {
        let vault = self.storage.load_vault(identity_id).await?;
        let actual_hash = BASE64.encode(self.crypto.hash(phrase.as_bytes()));
        Ok(actual_hash == vault.recovery.recovery_phrase_hash)
    }
}
