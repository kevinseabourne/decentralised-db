use crate::types::{AuditLogEntry, AuthConfig, DeviceId, IdentityId};
use crate::{
    crypto::{decrypt_data, encrypt_data, generate_salt},
    error::{AuthError, Result},
};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{env, path::PathBuf};
use tokio::{
    fs,
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
};
use zeroize::Zeroize;

/// Identity vault structure stored on disk
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityVault {
    pub version: String,
    pub identity_id: IdentityId,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub master_key_salt: String, // Base64 encoded salt for key derivation
    pub encrypted_payload: EncryptedData,
    pub public_keys: PublicKeySet,
    pub devices: Vec<DeviceInfo>,
    pub recovery: RecoveryData,
    #[serde(default)]
    pub two_factor_enabled: bool,
}

/// Encrypted data structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedData {
    pub nonce: String,      // Base64
    pub ciphertext: String, // Base64
    pub algorithm: String,
}

/// Public key set
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeySet {
    pub identity: String,   // Ed25519 public key (base64)
    pub encryption: String, // X25519 public key (base64)
}

/// Device information stored in vault
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: DeviceId,
    pub name: String,
    pub public_key: String, // Ed25519 public key (base64)
    pub added_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub capabilities: Vec<String>,
    pub trust_level: u8,
}

/// Recovery data stored in vault
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryData {
    pub questions_hash: String,
    pub encrypted_recovery_key: String,
    pub recovery_phrase_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(crate) struct StoredTwoFactorConfig {
    pub enabled: bool,
    pub method: String,
    pub secret: String,
    pub backup_codes: Vec<String>,
    pub recovery_email: Option<String>,
    pub recovery_phone: Option<String>,
}

impl Zeroize for StoredTwoFactorConfig {
    fn zeroize(&mut self) {
        self.method.zeroize();
        self.secret.zeroize();
        for code in &mut self.backup_codes {
            code.zeroize();
        }
        if let Some(email) = self.recovery_email.as_mut() {
            email.zeroize();
        }
        if let Some(phone) = self.recovery_phone.as_mut() {
            phone.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSessionEnvelope {
    nonce: String,
    ciphertext: String,
}

fn unsupported_storage_operation(operation: &str) -> AuthError {
    AuthError::StorageError(format!("StorageProvider does not implement {operation}"))
}

/// Storage provider trait
#[async_trait]
pub trait StorageProvider: Send + Sync {
    async fn load_vault(&self, identity_id: &IdentityId) -> Result<IdentityVault>;
    async fn save_vault(&self, vault: &IdentityVault) -> Result<()>;
    async fn delete_vault(&self, identity_id: &IdentityId) -> Result<()>;
    async fn vault_exists(&self, identity_id: &IdentityId) -> Result<bool>;
    async fn list_vaults(&self) -> Result<Vec<IdentityId>>;
    async fn load_config(&self) -> Result<AuthConfig>;
    async fn save_config(&self, config: &AuthConfig) -> Result<()>;
    async fn save_device_key(&self, _device_id: &DeviceId, _key_data: &[u8]) -> Result<()> {
        Err(unsupported_storage_operation("save_device_key"))
    }
    async fn save_session(&self, _token: &str) -> Result<()> {
        Err(unsupported_storage_operation("save_session"))
    }
    async fn load_session(&self) -> Result<Option<String>> {
        Err(unsupported_storage_operation("load_session"))
    }
    async fn clear_session(&self) -> Result<()> {
        Err(unsupported_storage_operation("clear_session"))
    }
    async fn append_audit_log(&self, _identity_id: &IdentityId, _entry: &AuditLogEntry) -> Result<()> {
        Err(unsupported_storage_operation("append_audit_log"))
    }
    async fn load_audit_log(&self, _identity_id: &IdentityId) -> Result<Vec<AuditLogEntry>> {
        Err(unsupported_storage_operation("load_audit_log"))
    }
}

/// Local file system storage implementation
pub struct VaultStorage {
    base_path: PathBuf,
}

impl VaultStorage {
    const EXTERNAL_SESSION_KEY_ENV: &'static str = "JWST_AUTH_SESSION_SEALING_KEY_B64";
    const REQUIRE_EXTERNAL_SESSION_KEY_ENV: &'static str = "JWST_AUTH_REQUIRE_EXTERNAL_SESSION_SEALING_KEY";
    const ALLOW_LOCAL_SESSION_KEY_IN_PRODUCTION_ENV: &'static str =
        "JWST_AUTH_ALLOW_LOCAL_SESSION_SEALING_KEY_IN_PRODUCTION";

    pub fn new(base_path: PathBuf) -> Self {
        // Create directories synchronously for test compatibility
        let _ = std::fs::create_dir_all(base_path.join("identity"));
        let _ = std::fs::create_dir_all(base_path.join("identity/audit"));
        let _ = std::fs::create_dir_all(base_path.join("identity/devices"));
        let _ = std::fs::create_dir_all(base_path.join("identity/sessions"));
        let _ = std::fs::create_dir_all(base_path.join("cache"));
        let _ = std::fs::create_dir_all(base_path.join("config"));

        Self { base_path }
    }

    pub async fn init() -> Result<Self> {
        let base_path = dirs::home_dir()
            .ok_or_else(|| AuthError::StorageError("Could not determine home directory".into()))?
            .join(".decentralisedDB");

        // Create directories if they don't exist
        fs::create_dir_all(&base_path.join("identity"))
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        fs::create_dir_all(&base_path.join("identity/audit"))
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        fs::create_dir_all(&base_path.join("identity/devices"))
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        fs::create_dir_all(&base_path.join("identity/sessions"))
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        fs::create_dir_all(&base_path.join("cache"))
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        fs::create_dir_all(&base_path.join("config"))
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        Ok(Self { base_path })
    }

    fn vault_path(&self, identity_id: &IdentityId) -> PathBuf {
        self.base_path
            .join("identity")
            .join(format!("{}.vault.json", identity_id.0))
    }

    fn config_path(&self) -> PathBuf {
        self.base_path.join("config").join("auth.toml")
    }

    fn audit_path(&self, identity_id: &IdentityId) -> PathBuf {
        self.base_path
            .join("identity/audit")
            .join(format!("{}.audit.jsonl", identity_id.0))
    }

    fn session_path(&self) -> PathBuf {
        self.base_path.join("identity/sessions/current.jwt")
    }

    fn session_key_path(&self) -> PathBuf {
        self.base_path.join("identity/sessions/current.key")
    }

    fn parse_env_bool(value: Option<String>) -> bool {
        matches!(
            value.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref(),
            Some("1" | "true" | "yes" | "on")
        )
    }

    fn running_in_production() -> bool {
        matches!(
            env::var("ENVIRONMENT")
                .ok()
                .or_else(|| env::var("NODE_ENV").ok())
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("production")
        )
    }

    fn local_session_key_allowed_in_production() -> bool {
        Self::parse_env_bool(env::var(Self::ALLOW_LOCAL_SESSION_KEY_IN_PRODUCTION_ENV).ok())
    }

    fn require_external_session_key_due_to_runtime() -> bool {
        Self::running_in_production() && !Self::local_session_key_allowed_in_production()
    }

    fn missing_external_session_key_error() -> AuthError {
        if Self::require_external_session_key_due_to_runtime() {
            return AuthError::InvalidConfiguration(format!(
                "{} is required when ENVIRONMENT/NODE_ENV is production; set {} to a base64-encoded 32-byte key or explicitly allow local session sealing with {}",
                Self::EXTERNAL_SESSION_KEY_ENV,
                Self::EXTERNAL_SESSION_KEY_ENV,
                Self::ALLOW_LOCAL_SESSION_KEY_IN_PRODUCTION_ENV
            ));
        }

        AuthError::InvalidConfiguration(format!(
            "{} is enabled but {} is not configured",
            Self::REQUIRE_EXTERNAL_SESSION_KEY_ENV,
            Self::EXTERNAL_SESSION_KEY_ENV
        ))
    }

    fn external_session_key() -> Result<Option<[u8; 32]>> {
        let raw = match env::var(Self::EXTERNAL_SESSION_KEY_ENV) {
            Ok(value) if !value.trim().is_empty() => value,
            Ok(_) => {
                return Err(AuthError::InvalidConfiguration(format!(
                    "{} must not be empty when set",
                    Self::EXTERNAL_SESSION_KEY_ENV
                )))
            }
            Err(env::VarError::NotPresent) => return Ok(None),
            Err(env::VarError::NotUnicode(_)) => {
                return Err(AuthError::InvalidConfiguration(format!(
                    "{} must be valid UTF-8 base64",
                    Self::EXTERNAL_SESSION_KEY_ENV
                )))
            }
        };

        let decoded = BASE64.decode(raw.trim()).map_err(|error| {
            AuthError::InvalidConfiguration(format!(
                "{} must be a base64-encoded 32-byte key: {}",
                Self::EXTERNAL_SESSION_KEY_ENV,
                error
            ))
        })?;
        let key: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            AuthError::InvalidConfiguration(format!(
                "{} must decode to exactly 32 bytes",
                Self::EXTERNAL_SESSION_KEY_ENV
            ))
        })?;

        Ok(Some(key))
    }

    fn require_external_session_key() -> bool {
        Self::parse_env_bool(env::var(Self::REQUIRE_EXTERNAL_SESSION_KEY_ENV).ok())
            || Self::require_external_session_key_due_to_runtime()
    }

    async fn set_restrictive_permissions(&self, path: &PathBuf) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(path)
                .await
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(path, permissions)
                .await
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
        }

        Ok(())
    }

    pub async fn save_device_key(&self, device_id: &DeviceId, key_data: &[u8]) -> Result<()> {
        let path = self
            .base_path
            .join("identity/devices")
            .join(format!("{}.key", device_id.0));

        let encoded = BASE64.encode(key_data);
        fs::write(&path, encoded)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        self.set_restrictive_permissions(&path).await?;

        Ok(())
    }

    pub async fn load_device_key(&self, device_id: &DeviceId) -> Result<Vec<u8>> {
        let path = self
            .base_path
            .join("identity/devices")
            .join(format!("{}.key", device_id.0));

        let encoded = fs::read_to_string(&path)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        BASE64
            .decode(encoded.trim())
            .map_err(|e| AuthError::StorageError(e.to_string()))
    }

    pub async fn save_session(&self, token: &str) -> Result<()> {
        let path = self.session_path();
        let key = self.load_or_create_session_key().await?;
        let (ciphertext, nonce) = encrypt_data(token.as_bytes(), &key)?;
        let envelope = StoredSessionEnvelope {
            nonce: BASE64.encode(nonce),
            ciphertext: BASE64.encode(ciphertext),
        };

        fs::write(&path, serde_json::to_vec(&envelope)?)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        self.set_restrictive_permissions(&path).await?;

        Ok(())
    }

    pub async fn load_session(&self) -> Result<Option<String>> {
        let path = self.session_path();

        if !path.exists() {
            return Ok(None);
        }

        let raw = fs::read(&path)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        if let Ok(envelope) = serde_json::from_slice::<StoredSessionEnvelope>(&raw) {
            let key = self
                .load_session_key()
                .await?
                .ok_or_else(|| AuthError::StorageError("Missing stored session key".into()))?;
            let nonce_bytes = BASE64
                .decode(envelope.nonce.trim())
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
            let nonce: [u8; 24] = nonce_bytes
                .as_slice()
                .try_into()
                .map_err(|_| AuthError::StorageError("Invalid stored session nonce".into()))?;
            let ciphertext = BASE64
                .decode(envelope.ciphertext.trim())
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
            let plaintext = decrypt_data(&ciphertext, &nonce, &key)?;
            let token = String::from_utf8(plaintext).map_err(|e| AuthError::StorageError(e.to_string()))?;
            return Ok(Some(token));
        }

        let legacy_token = String::from_utf8(raw).map_err(|e| AuthError::StorageError(e.to_string()))?;
        self.save_session(&legacy_token).await?;
        Ok(Some(legacy_token))
    }

    pub async fn clear_session(&self) -> Result<()> {
        let path = self.session_path();
        let key_path = self.session_key_path();

        if path.exists() {
            fs::remove_file(&path)
                .await
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
        }

        if key_path.exists() {
            fs::remove_file(&key_path)
                .await
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
        }

        Ok(())
    }

    async fn load_or_create_session_key(&self) -> Result<[u8; 32]> {
        if let Some(external) = Self::external_session_key()? {
            return Ok(external);
        }

        if Self::require_external_session_key() {
            return Err(Self::missing_external_session_key_error());
        }

        if let Some(existing) = self.load_session_key().await? {
            return Ok(existing);
        }

        let key = generate_salt();
        self.store_session_key(&key).await?;
        Ok(key)
    }

    async fn load_session_key(&self) -> Result<Option<[u8; 32]>> {
        if let Some(external) = Self::external_session_key()? {
            return Ok(Some(external));
        }

        if Self::require_external_session_key() {
            return Err(Self::missing_external_session_key_error());
        }

        let path = self.session_key_path();
        if path.exists() {
            let encoded = fs::read_to_string(&path)
                .await
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
            let bytes = BASE64
                .decode(encoded.trim())
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
            let key: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| AuthError::StorageError("Invalid stored session key".into()))?;
            return Ok(Some(key));
        }

        Ok(None)
    }

    async fn store_session_key(&self, key: &[u8; 32]) -> Result<()> {
        if Self::external_session_key()?.is_some() {
            return Ok(());
        }

        if Self::require_external_session_key() {
            return Err(Self::missing_external_session_key_error());
        }

        let path = self.session_key_path();
        fs::write(&path, BASE64.encode(key))
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        self.set_restrictive_permissions(&path).await?;
        Ok(())
    }
}

#[async_trait]
impl StorageProvider for VaultStorage {
    async fn load_vault(&self, identity_id: &IdentityId) -> Result<IdentityVault> {
        let path = self.vault_path(identity_id);

        if !path.exists() {
            return Err(AuthError::IdentityNotFound);
        }

        let data = fs::read_to_string(&path)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        serde_json::from_str(&data).map_err(AuthError::SerializationError)
    }

    async fn save_vault(&self, vault: &IdentityVault) -> Result<()> {
        let path = self.vault_path(&vault.identity_id);
        let data = serde_json::to_string_pretty(vault)?;

        fs::write(&path, data)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        self.set_restrictive_permissions(&path).await?;

        Ok(())
    }

    async fn delete_vault(&self, identity_id: &IdentityId) -> Result<()> {
        let path = self.vault_path(identity_id);

        if path.exists() {
            fs::remove_file(&path)
                .await
                .map_err(|e| AuthError::StorageError(e.to_string()))?;
        }

        Ok(())
    }

    async fn vault_exists(&self, identity_id: &IdentityId) -> Result<bool> {
        Ok(self.vault_path(identity_id).exists())
    }

    async fn list_vaults(&self) -> Result<Vec<IdentityId>> {
        let identity_dir = self.base_path.join("identity");
        let mut identities = Vec::new();

        let mut entries = fs::read_dir(&identity_dir)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?
        {
            let path = entry.path();
            if let Some(filename) = path.file_name() {
                if let Some(name) = filename.to_str() {
                    if name.ends_with(".vault.json") {
                        let id = name.trim_end_matches(".vault.json");
                        if let Ok(identity_id) = IdentityId::from_string(id) {
                            identities.push(identity_id);
                        }
                    }
                }
            }
        }

        Ok(identities)
    }

    async fn load_config(&self) -> Result<AuthConfig> {
        let path = self.config_path();

        if !path.exists() {
            return Ok(AuthConfig::default());
        }

        let data = fs::read_to_string(&path)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        toml::from_str(&data).map_err(|e| AuthError::StorageError(e.to_string()))
    }

    async fn save_config(&self, config: &AuthConfig) -> Result<()> {
        let path = self.config_path();
        let data = toml::to_string(config).map_err(|e| AuthError::StorageError(e.to_string()))?;

        fs::write(&path, data)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        Ok(())
    }

    async fn save_device_key(&self, device_id: &DeviceId, key_data: &[u8]) -> Result<()> {
        VaultStorage::save_device_key(self, device_id, key_data).await
    }

    async fn save_session(&self, token: &str) -> Result<()> {
        VaultStorage::save_session(self, token).await
    }

    async fn load_session(&self) -> Result<Option<String>> {
        VaultStorage::load_session(self).await
    }

    async fn clear_session(&self) -> Result<()> {
        VaultStorage::clear_session(self).await
    }

    async fn append_audit_log(&self, identity_id: &IdentityId, entry: &AuditLogEntry) -> Result<()> {
        let path = self.audit_path(identity_id);
        let parent = path
            .parent()
            .ok_or_else(|| AuthError::StorageError("Invalid audit log path".into()))?;
        fs::create_dir_all(parent)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;

        let serialized = serde_json::to_string(entry).map_err(AuthError::SerializationError)?;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        file.write_all(serialized.as_bytes())
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        file.write_all(b"\n")
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        file.flush().await.map_err(|e| AuthError::StorageError(e.to_string()))?;
        self.set_restrictive_permissions(&path).await?;

        Ok(())
    }

    async fn load_audit_log(&self, identity_id: &IdentityId) -> Result<Vec<AuditLogEntry>> {
        let path = self.audit_path(identity_id);
        if !path.exists() {
            return Ok(Vec::new());
        }

        let file = fs::File::open(&path)
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?;
        let mut lines = BufReader::new(file).lines();
        let mut entries = Vec::new();

        while let Some(line) = lines
            .next_line()
            .await
            .map_err(|e| AuthError::StorageError(e.to_string()))?
        {
            if line.trim().is_empty() {
                continue;
            }
            entries.push(serde_json::from_str(&line).map_err(AuthError::SerializationError)?);
        }

        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;
    use tempfile::TempDir;
    use tokio::sync::Mutex;

    fn env_lock() -> &'static Mutex<()> {
        static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        ENV_LOCK.get_or_init(|| Mutex::new(()))
    }

    fn clear_session_key_env() {
        std::env::remove_var(VaultStorage::EXTERNAL_SESSION_KEY_ENV);
        std::env::remove_var(VaultStorage::REQUIRE_EXTERNAL_SESSION_KEY_ENV);
        std::env::remove_var(VaultStorage::ALLOW_LOCAL_SESSION_KEY_IN_PRODUCTION_ENV);
        std::env::remove_var("ENVIRONMENT");
        std::env::remove_var("NODE_ENV");
    }

    async fn create_test_storage() -> (VaultStorage, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let storage = VaultStorage::new(temp_dir.path().to_path_buf());

        // Initialize directories
        tokio::fs::create_dir_all(temp_dir.path().join("identity"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(temp_dir.path().join("identity/audit"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(temp_dir.path().join("identity/devices"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(temp_dir.path().join("identity/sessions"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(temp_dir.path().join("config")).await.unwrap();

        (storage, temp_dir)
    }

    #[tokio::test]
    async fn test_vault_storage() {
        let (storage, _temp_dir) = create_test_storage().await;
        let identity_id = IdentityId::new();

        // Vault should not exist initially
        assert!(!storage.vault_exists(&identity_id).await.unwrap());

        // Create a test vault
        let vault = IdentityVault {
            version: "1.0.0".to_string(),
            identity_id: identity_id.clone(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            master_key_salt: "test_salt_base64".to_string(),
            encrypted_payload: EncryptedData {
                nonce: "test_nonce".to_string(),
                ciphertext: "test_ciphertext".to_string(),
                algorithm: "XChaCha20Poly1305".to_string(),
            },
            public_keys: PublicKeySet {
                identity: "test_identity_key".to_string(),
                encryption: "test_encryption_key".to_string(),
            },
            devices: vec![],
            recovery: RecoveryData {
                questions_hash: "test_hash".to_string(),
                encrypted_recovery_key: "test_key".to_string(),
                recovery_phrase_hash: "test_phrase".to_string(),
            },
            two_factor_enabled: false,
        };

        // Save vault
        storage.save_vault(&vault).await.unwrap();
        assert!(storage.vault_exists(&identity_id).await.unwrap());

        // Load vault
        let loaded = storage.load_vault(&identity_id).await.unwrap();
        assert_eq!(loaded.identity_id.0, vault.identity_id.0);

        // List vaults
        let vaults = storage.list_vaults().await.unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].0, identity_id.0);

        // Delete vault
        storage.delete_vault(&identity_id).await.unwrap();
        assert!(!storage.vault_exists(&identity_id).await.unwrap());
    }

    #[tokio::test]
    async fn test_session_storage() {
        let _guard = env_lock().lock().await;
        clear_session_key_env();
        let (storage, _temp_dir) = create_test_storage().await;
        let session_path = storage.session_path();
        let session_key_path = storage.session_key_path();

        // No session initially
        assert!(storage.load_session().await.unwrap().is_none());

        // Save session
        let token = "test_jwt_token";
        storage.save_session(token).await.unwrap();
        let stored = fs::read_to_string(&session_path).await.unwrap();
        assert!(!stored.contains(token));
        assert!(session_key_path.exists());

        // Load session
        let loaded = storage.load_session().await.unwrap();
        assert_eq!(loaded, Some(token.to_string()));

        // Clear session
        storage.clear_session().await.unwrap();
        assert!(storage.load_session().await.unwrap().is_none());
        assert!(!session_key_path.exists());
    }

    #[tokio::test]
    async fn test_session_storage_fails_closed_when_key_is_missing() {
        let _guard = env_lock().lock().await;
        clear_session_key_env();
        let (storage, _temp_dir) = create_test_storage().await;
        let session_key_path = storage.session_key_path();

        storage.save_session("sealed-session-token").await.unwrap();
        fs::remove_file(&session_key_path).await.unwrap();

        let error = storage.load_session().await.unwrap_err();
        assert!(matches!(error, AuthError::StorageError(message) if message.contains("Missing stored session key")));
    }

    #[tokio::test]
    async fn test_session_storage_uses_external_key_without_local_key_file() {
        let _guard = env_lock().lock().await;
        clear_session_key_env();
        std::env::set_var(VaultStorage::EXTERNAL_SESSION_KEY_ENV, BASE64.encode([7u8; 32]));
        let (storage, _temp_dir) = create_test_storage().await;

        storage.save_session("sealed-session-token").await.unwrap();

        assert!(!storage.session_key_path().exists());
        assert_eq!(
            storage.load_session().await.unwrap(),
            Some("sealed-session-token".to_string())
        );

        clear_session_key_env();
    }

    #[tokio::test]
    async fn test_session_storage_requires_external_key_when_strict_mode_enabled() {
        let _guard = env_lock().lock().await;
        clear_session_key_env();
        std::env::set_var(VaultStorage::REQUIRE_EXTERNAL_SESSION_KEY_ENV, "true");
        let (storage, _temp_dir) = create_test_storage().await;

        let error = storage.save_session("sealed-session-token").await.unwrap_err();
        assert!(matches!(
            error,
            AuthError::InvalidConfiguration(message)
                if message.contains(VaultStorage::EXTERNAL_SESSION_KEY_ENV)
        ));

        clear_session_key_env();
    }

    #[tokio::test]
    async fn test_session_storage_requires_external_key_in_production_by_default() {
        let _guard = env_lock().lock().await;
        clear_session_key_env();
        std::env::set_var("ENVIRONMENT", "production");
        let (storage, _temp_dir) = create_test_storage().await;

        let error = storage.save_session("sealed-session-token").await.unwrap_err();
        assert!(matches!(
            error,
            AuthError::InvalidConfiguration(message)
                if message.contains(VaultStorage::EXTERNAL_SESSION_KEY_ENV)
                    && message.contains(VaultStorage::ALLOW_LOCAL_SESSION_KEY_IN_PRODUCTION_ENV)
        ));

        clear_session_key_env();
    }

    #[tokio::test]
    async fn test_audit_log_storage_roundtrip() {
        let (storage, _temp_dir) = create_test_storage().await;
        let identity_id = IdentityId::new();

        let first = AuditLogEntry {
            identity_id: identity_id.clone(),
            timestamp: Utc::now(),
            event_type: crate::types::AuditEventType::IdentityCreated,
            device_id: None,
            session_id: None,
            details: serde_json::json!({"source":"test"}),
        };
        let second = AuditLogEntry {
            identity_id: identity_id.clone(),
            timestamp: Utc::now(),
            event_type: crate::types::AuditEventType::PassphraseChanged,
            device_id: Some(DeviceId::new()),
            session_id: None,
            details: serde_json::json!({"two_factor_verified":true}),
        };

        storage.append_audit_log(&identity_id, &first).await.unwrap();
        storage.append_audit_log(&identity_id, &second).await.unwrap();

        let loaded = storage.load_audit_log(&identity_id).await.unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].event_type, crate::types::AuditEventType::IdentityCreated);
        assert_eq!(loaded[1].event_type, crate::types::AuditEventType::PassphraseChanged);
        assert_eq!(loaded[1].identity_id.0, identity_id.0);
    }

    struct MinimalStorage;

    #[async_trait]
    impl StorageProvider for MinimalStorage {
        async fn load_vault(&self, _identity_id: &IdentityId) -> Result<IdentityVault> {
            Err(AuthError::StorageError("not implemented".into()))
        }

        async fn save_vault(&self, _vault: &IdentityVault) -> Result<()> {
            Err(AuthError::StorageError("not implemented".into()))
        }

        async fn delete_vault(&self, _identity_id: &IdentityId) -> Result<()> {
            Err(AuthError::StorageError("not implemented".into()))
        }

        async fn vault_exists(&self, _identity_id: &IdentityId) -> Result<bool> {
            Ok(false)
        }

        async fn list_vaults(&self) -> Result<Vec<IdentityId>> {
            Ok(Vec::new())
        }

        async fn load_config(&self) -> Result<AuthConfig> {
            Ok(AuthConfig::default())
        }

        async fn save_config(&self, _config: &AuthConfig) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn storage_provider_defaults_fail_closed_for_optional_persistence() {
        let storage = MinimalStorage;
        let identity_id = IdentityId::new();
        let device_id = DeviceId::new();
        let audit_entry = AuditLogEntry {
            identity_id: identity_id.clone(),
            timestamp: Utc::now(),
            event_type: crate::types::AuditEventType::IdentityCreated,
            device_id: None,
            session_id: None,
            details: serde_json::json!({"source":"test"}),
        };

        assert!(matches!(
            storage.save_device_key(&device_id, b"secret").await,
            Err(AuthError::StorageError(message)) if message.contains("save_device_key")
        ));
        assert!(matches!(
            storage.save_session("token").await,
            Err(AuthError::StorageError(message)) if message.contains("save_session")
        ));
        assert!(matches!(
            storage.load_session().await,
            Err(AuthError::StorageError(message)) if message.contains("load_session")
        ));
        assert!(matches!(
            storage.clear_session().await,
            Err(AuthError::StorageError(message)) if message.contains("clear_session")
        ));
        assert!(matches!(
            storage.append_audit_log(&identity_id, &audit_entry).await,
            Err(AuthError::StorageError(message)) if message.contains("append_audit_log")
        ));
        assert!(matches!(
            storage.load_audit_log(&identity_id).await,
            Err(AuthError::StorageError(message)) if message.contains("load_audit_log")
        ));
    }
}
