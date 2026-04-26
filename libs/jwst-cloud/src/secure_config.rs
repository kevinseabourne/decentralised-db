//! Secure configuration management for sensitive credentials
//!
//! This module provides encrypted storage for configuration values,
//! with optional UI-based setup wizard.

use crate::error::{CloudError, CloudResult};
use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const CONFIG_NONCE_LEN: usize = 12;
const LEGACY_STATIC_CONFIG_NONCE: [u8; CONFIG_NONCE_LEN] = *b"unique nonce";

/// Configuration data structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureConfig {
    /// DataStax Astra configuration
    pub astra: AstraCredentials,
    /// JWT signing configuration  
    pub auth: AuthConfig,
    /// Privacy settings
    pub privacy: PrivacyConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct AstraCredentials {
    pub database_id: String,
    pub region: String,
    pub keyspace: String,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
#[zeroize(drop)]
pub struct AuthConfig {
    pub jwt_secret: String,
    pub access_token_expires_in: u64,
    pub refresh_token_expires_in: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    pub encrypt_cloud_data: bool,
    pub default_visibility: String,
    pub gdpr_enabled: bool,
}

/// Secure configuration manager
pub struct ConfigManager {
    config_path: PathBuf,
    key_path: PathBuf,
}

impl ConfigManager {
    const EXTERNAL_CONFIG_KEY_ENV: &'static str = "JWST_CLOUD_CONFIG_KEY_B64";
    const REQUIRE_EXTERNAL_CONFIG_KEY_ENV: &'static str = "JWST_CLOUD_REQUIRE_EXTERNAL_CONFIG_KEY";
    const ALLOW_LOCAL_CONFIG_KEY_IN_PRODUCTION_ENV: &'static str = "JWST_CLOUD_ALLOW_LOCAL_CONFIG_KEY_IN_PRODUCTION";

    /// Create a new configuration manager
    pub fn new(config_dir: impl AsRef<Path>) -> Self {
        let config_dir = config_dir.as_ref();
        Self {
            config_path: config_dir.join("config.encrypted"),
            key_path: config_dir.join(".config.key"),
        }
    }

    /// Initialize configuration from environment variables (backward compatibility)
    pub fn from_env() -> CloudResult<SecureConfig> {
        Ok(SecureConfig {
            astra: AstraCredentials {
                database_id: required_env(&["ASTRA_DB_ID"])?,
                region: required_env(&["ASTRA_DB_REGION"])?,
                keyspace: required_env(&["ASTRA_DB_KEYSPACE"])?,
                token: required_env(&["ASTRA_TOKEN"])?,
            },
            auth: AuthConfig {
                jwt_secret: required_jwt_secret_env(&["SIGN_KEY", "JWT_SECRET_KEY"])?,
                access_token_expires_in: std::env::var("JWT_ACCESS_TOKEN_EXPIRES_IN")
                    .unwrap_or_else(|_| "3600".to_string())
                    .parse()
                    .unwrap_or(3600),
                refresh_token_expires_in: std::env::var("JWT_REFRESH_TOKEN_EXPIRES_IN")
                    .unwrap_or_else(|_| "604800".to_string())
                    .parse()
                    .unwrap_or(604800),
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: std::env::var("ENCRYPT_CLOUD_DATA")
                    .unwrap_or_else(|_| "true".to_string())
                    .parse()
                    .unwrap_or(true),
                default_visibility: std::env::var("PRIVACY_DEFAULT_VISIBILITY")
                    .unwrap_or_else(|_| "private".to_string()),
                gdpr_enabled: std::env::var("ENABLE_GDPR")
                    .unwrap_or_else(|_| "true".to_string())
                    .parse()
                    .unwrap_or(true),
            },
        })
    }

    /// Load configuration (encrypted config takes precedence; env is used only when no encrypted config exists)
    pub fn load(&self) -> CloudResult<SecureConfig> {
        // Try to load encrypted config first
        if self.config_path.exists() {
            if !self.key_path.exists() && Self::external_config_key()?.is_none() {
                return Err(CloudError::ConfigError(
                    "Encrypted config exists but key file is missing".to_string(),
                ));
            }

            return self.load_encrypted();
        }

        // Fall back to environment variables
        Self::from_env()
    }

    /// Save configuration encrypted
    pub fn save(&self, config: &SecureConfig) -> CloudResult<()> {
        // Serialize config
        let json = serde_json::to_vec(config).map_err(|e| CloudError::SerializationError(e.to_string()))?;

        // Generate or load encryption key
        let key = if let Some(external_key) = Self::external_config_key()? {
            external_key
        } else if self.key_path.exists() {
            self.load_key()?
        } else {
            self.generate_and_save_key()?
        };

        // Encrypt
        let cipher = Aes256Gcm::new(&key.into());
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let encrypted = cipher
            .encrypt(&nonce, json.as_ref())
            .map_err(|e| CloudError::EncryptionError(e.to_string()))?;
        let mut payload = Vec::with_capacity(CONFIG_NONCE_LEN + encrypted.len());
        payload.extend_from_slice(nonce.as_ref());
        payload.extend_from_slice(&encrypted);

        // Save encrypted config
        self.ensure_config_dir()?;

        fs::write(&self.config_path, payload).map_err(|e| CloudError::ConfigError(e.to_string()))?;
        self.set_restrictive_permissions(&self.config_path, 0o600)?;

        Ok(())
    }

    /// Load encrypted configuration
    fn load_encrypted(&self) -> CloudResult<SecureConfig> {
        // Load key
        let key = self.load_key()?;

        // Load encrypted data
        let encrypted = fs::read(&self.config_path).map_err(|e| CloudError::ConfigError(e.to_string()))?;

        let decrypted = Self::decrypt_config_payload(&key, &encrypted)?;

        // Deserialize
        let config: SecureConfig =
            serde_json::from_slice(&decrypted).map_err(|e| CloudError::SerializationError(e.to_string()))?;

        Ok(config)
    }

    fn decrypt_config_payload(key: &[u8; 32], encrypted: &[u8]) -> CloudResult<Vec<u8>> {
        let cipher = Aes256Gcm::new(&(*key).into());

        if encrypted.len() > CONFIG_NONCE_LEN {
            let mut nonce_bytes = [0u8; CONFIG_NONCE_LEN];
            nonce_bytes.copy_from_slice(&encrypted[..CONFIG_NONCE_LEN]);
            let nonce = Nonce::from(nonce_bytes);

            if let Ok(decrypted) = cipher.decrypt(&nonce, &encrypted[CONFIG_NONCE_LEN..]) {
                return Ok(decrypted);
            }
        }

        let legacy_nonce = Nonce::from(LEGACY_STATIC_CONFIG_NONCE);
        cipher
            .decrypt(&legacy_nonce, encrypted)
            .map_err(|e| CloudError::EncryptionError(e.to_string()))
    }

    /// Generate and save a new encryption key
    fn generate_and_save_key(&self) -> CloudResult<[u8; 32]> {
        if let Some(external_key) = Self::external_config_key()? {
            return Ok(external_key);
        }

        if Self::require_external_config_key() {
            return Err(Self::missing_external_config_key_error());
        }

        use rand::Rng;
        let key: [u8; 32] = rand::thread_rng().gen();

        // Save key (in production, use OS keychain)
        self.ensure_config_dir()?;

        fs::write(&self.key_path, key).map_err(|e| CloudError::ConfigError(e.to_string()))?;
        self.set_restrictive_permissions(&self.key_path, 0o600)?;

        Ok(key)
    }

    /// Load the encryption key
    fn load_key(&self) -> CloudResult<[u8; 32]> {
        if let Some(external_key) = Self::external_config_key()? {
            return Ok(external_key);
        }

        if Self::require_external_config_key() {
            return Err(Self::missing_external_config_key_error());
        }

        let key_bytes = fs::read(&self.key_path).map_err(|e| CloudError::ConfigError(e.to_string()))?;

        if key_bytes.len() != 32 {
            return Err(CloudError::ConfigError("Invalid key size".to_string()));
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);
        Ok(key)
    }

    fn ensure_config_dir(&self) -> CloudResult<()> {
        let dir = self
            .config_path
            .parent()
            .ok_or_else(|| CloudError::ConfigError("Config path has no parent directory".to_string()))?;

        fs::create_dir_all(dir).map_err(|e| CloudError::ConfigError(e.to_string()))?;
        self.set_restrictive_permissions(dir, 0o700)?;
        Ok(())
    }

    fn set_restrictive_permissions(&self, path: &Path, mode: u32) -> CloudResult<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(path).map_err(|e| CloudError::ConfigError(e.to_string()))?;
            let mut perms = metadata.permissions();
            perms.set_mode(mode);
            fs::set_permissions(path, perms).map_err(|e| CloudError::ConfigError(e.to_string()))?;
        }

        #[cfg(not(unix))]
        {
            let _ = (path, mode);
        }

        Ok(())
    }

    fn parse_env_bool(value: Option<String>) -> bool {
        matches!(
            value.as_deref().map(str::trim).map(str::to_ascii_lowercase).as_deref(),
            Some("1" | "true" | "yes" | "on")
        )
    }

    fn running_in_production() -> bool {
        matches!(
            std::env::var("ENVIRONMENT")
                .ok()
                .or_else(|| std::env::var("NODE_ENV").ok())
                .as_deref()
                .map(str::trim)
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("production")
        )
    }

    fn local_config_key_allowed_in_production() -> bool {
        Self::parse_env_bool(std::env::var(Self::ALLOW_LOCAL_CONFIG_KEY_IN_PRODUCTION_ENV).ok())
    }

    fn require_external_config_key_due_to_runtime() -> bool {
        Self::running_in_production() && !Self::local_config_key_allowed_in_production()
    }

    fn missing_external_config_key_error() -> CloudError {
        if Self::require_external_config_key_due_to_runtime() {
            return CloudError::ConfigError(format!(
                "{} is required when ENVIRONMENT/NODE_ENV is production; set {} to a base64-encoded 32-byte key or explicitly allow local encrypted config keys with {}",
                Self::EXTERNAL_CONFIG_KEY_ENV,
                Self::EXTERNAL_CONFIG_KEY_ENV,
                Self::ALLOW_LOCAL_CONFIG_KEY_IN_PRODUCTION_ENV
            ));
        }

        CloudError::ConfigError(format!(
            "{} is enabled but {} is not configured",
            Self::REQUIRE_EXTERNAL_CONFIG_KEY_ENV,
            Self::EXTERNAL_CONFIG_KEY_ENV
        ))
    }

    fn require_external_config_key() -> bool {
        Self::parse_env_bool(std::env::var(Self::REQUIRE_EXTERNAL_CONFIG_KEY_ENV).ok())
            || Self::require_external_config_key_due_to_runtime()
    }

    fn external_config_key() -> CloudResult<Option<[u8; 32]>> {
        let raw = match std::env::var(Self::EXTERNAL_CONFIG_KEY_ENV) {
            Ok(value) if !value.trim().is_empty() => value,
            Ok(_) => {
                return Err(CloudError::ConfigError(format!(
                    "{} must not be empty when set",
                    Self::EXTERNAL_CONFIG_KEY_ENV
                )))
            }
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(CloudError::ConfigError(format!(
                    "{} must be valid UTF-8 base64",
                    Self::EXTERNAL_CONFIG_KEY_ENV
                )))
            }
        };

        let decoded = BASE64.decode(raw.trim()).map_err(|error| {
            CloudError::ConfigError(format!(
                "{} must be a base64-encoded 32-byte key: {}",
                Self::EXTERNAL_CONFIG_KEY_ENV,
                error
            ))
        })?;
        let key: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            CloudError::ConfigError(format!(
                "{} must decode to exactly 32 bytes",
                Self::EXTERNAL_CONFIG_KEY_ENV
            ))
        })?;

        Ok(Some(key))
    }
}

fn required_env(names: &[&str]) -> CloudResult<String> {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() && trimmed != "not-configured" {
                return Ok(trimmed.to_string());
            }

            return Err(CloudError::ConfigError(format!(
                "Invalid placeholder value for required env var {name}"
            )));
        }
    }

    Err(CloudError::ConfigError(format!(
        "Missing required env var {}",
        names.join(" or ")
    )))
}

fn required_jwt_secret_env(names: &[&str]) -> CloudResult<String> {
    let secret = required_env(names)?;
    if secret == "development_secret_key_change_in_production" || secret.len() < 32 {
        return Err(CloudError::ConfigError(format!(
            "{} must be set to a non-placeholder value at least 32 characters long",
            names.join(" or ")
        )));
    }

    Ok(secret)
}

/// Configuration source preference
pub enum ConfigSource {
    /// Use encrypted file storage
    Encrypted,
    /// Use environment variables
    Environment,
    /// Use UI-provided values
    UserInterface,
}

/// Get configuration based on source preference
pub async fn get_config(source: ConfigSource) -> CloudResult<SecureConfig> {
    match source {
        ConfigSource::Encrypted => {
            let manager = ConfigManager::new("./data/config");
            manager.load()
        }
        ConfigSource::Environment => ConfigManager::from_env(),
        ConfigSource::UserInterface => {
            // This would be called from a web UI
            // For now, return error
            Err(CloudError::ConfigError(
                "UI configuration not yet implemented".to_string(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn clear_env() {
        for key in [
            "ASTRA_DB_ID",
            "ASTRA_DB_REGION",
            "ASTRA_DB_KEYSPACE",
            "ASTRA_TOKEN",
            "SIGN_KEY",
            "JWT_SECRET_KEY",
            "JWT_ACCESS_TOKEN_EXPIRES_IN",
            "JWT_REFRESH_TOKEN_EXPIRES_IN",
            "ENCRYPT_CLOUD_DATA",
            "PRIVACY_DEFAULT_VISIBILITY",
            "ENABLE_GDPR",
            ConfigManager::EXTERNAL_CONFIG_KEY_ENV,
            ConfigManager::REQUIRE_EXTERNAL_CONFIG_KEY_ENV,
            ConfigManager::ALLOW_LOCAL_CONFIG_KEY_IN_PRODUCTION_ENV,
            "ENVIRONMENT",
            "NODE_ENV",
        ] {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn test_config_save_and_load() {
        clear_env();
        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "test-db-id".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "test".to_string(),
                token: "secret-token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret: "secret-jwt-key".to_string(),
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        // Save
        manager.save(&config).unwrap();

        // Load
        let loaded = manager.load().unwrap();

        assert_eq!(loaded.astra.database_id, config.astra.database_id);
        assert_eq!(loaded.astra.token, config.astra.token);
    }

    #[cfg(unix)]
    #[test]
    fn test_save_sets_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt;

        clear_env();
        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "test-db-id".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "test".to_string(),
                token: "secret-token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret: "secret-jwt-key".to_string(),
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        manager.save(&config).unwrap();

        let dir_mode = fs::metadata(temp_dir.path()).unwrap().permissions().mode() & 0o777;
        let config_mode = fs::metadata(temp_dir.path().join("config.encrypted"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let key_mode = fs::metadata(temp_dir.path().join(".config.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(dir_mode, 0o700);
        assert_eq!(config_mode, 0o600);
        assert_eq!(key_mode, 0o600);
    }

    #[test]
    fn test_load_legacy_static_nonce_config() {
        clear_env();
        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "legacy-db".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "legacy".to_string(),
                token: "legacy-token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret: "legacy-secret".to_string(),
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        let key = manager.generate_and_save_key().unwrap();
        let json = serde_json::to_vec(&config).unwrap();
        let cipher = Aes256Gcm::new(&key.into());
        let legacy_nonce = Nonce::from(LEGACY_STATIC_CONFIG_NONCE);
        let encrypted = cipher.encrypt(&legacy_nonce, json.as_ref()).unwrap();
        fs::write(temp_dir.path().join("config.encrypted"), encrypted).unwrap();

        let loaded = manager.load().unwrap();

        assert_eq!(loaded.astra.database_id, config.astra.database_id);
        assert_eq!(loaded.auth.jwt_secret, config.auth.jwt_secret);
    }

    #[test]
    fn test_from_env_requires_fixed_jwt_secret() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();
        std::env::set_var("ASTRA_DB_ID", "astra-db");
        std::env::set_var("ASTRA_DB_REGION", "us-west-2");
        std::env::set_var("ASTRA_DB_KEYSPACE", "tenant_a");
        std::env::set_var("ASTRA_TOKEN", "astra-token");

        let error = ConfigManager::from_env().unwrap_err();
        assert!(matches!(error, CloudError::ConfigError(message) if message.contains("SIGN_KEY or JWT_SECRET_KEY")));
    }

    #[test]
    fn test_from_env_rejects_placeholder_token() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();
        std::env::set_var("ASTRA_DB_ID", "astra-db");
        std::env::set_var("ASTRA_DB_REGION", "us-west-2");
        std::env::set_var("ASTRA_DB_KEYSPACE", "tenant_a");
        std::env::set_var("ASTRA_TOKEN", "not-configured");
        std::env::set_var("SIGN_KEY", "unit-test-sign-key-placeholder-".repeat(2));

        let error = ConfigManager::from_env().unwrap_err();
        assert!(matches!(error, CloudError::ConfigError(message) if message.contains("ASTRA_TOKEN")));
    }

    #[test]
    fn test_from_env_rejects_weak_jwt_secret() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();
        std::env::set_var("ASTRA_DB_ID", "astra-db");
        std::env::set_var("ASTRA_DB_REGION", "us-west-2");
        std::env::set_var("ASTRA_DB_KEYSPACE", "tenant_a");
        std::env::set_var("ASTRA_TOKEN", "astra-token");
        std::env::set_var("SIGN_KEY", "too-short");

        let error = ConfigManager::from_env().unwrap_err();
        assert!(matches!(error, CloudError::ConfigError(message) if message.contains("SIGN_KEY or JWT_SECRET_KEY")));
    }

    #[test]
    fn test_load_does_not_fall_back_to_env_on_corrupt_encrypted_config() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();

        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "db".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "tenant".to_string(),
                token: "token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret: "secret".to_string(),
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        manager.save(&config).unwrap();
        fs::write(temp_dir.path().join("config.encrypted"), b"corrupt").unwrap();

        let error = manager.load().unwrap_err();
        assert!(matches!(error, CloudError::EncryptionError(_)));
    }

    #[test]
    fn test_load_fails_when_encrypted_config_has_no_key_file() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();

        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "db".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "tenant".to_string(),
                token: "token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret: "secret".to_string(),
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        manager.save(&config).unwrap();
        fs::remove_file(temp_dir.path().join(".config.key")).unwrap();

        let error = manager.load().unwrap_err();
        assert!(matches!(error, CloudError::ConfigError(message) if message.contains("key file is missing")));
    }

    #[test]
    fn test_save_uses_external_config_key_without_local_key_file() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();

        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());
        std::env::set_var(ConfigManager::EXTERNAL_CONFIG_KEY_ENV, BASE64.encode([9u8; 32]));

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "external-db".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "tenant".to_string(),
                token: "token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret: "external-secret-key-material-1234567890".to_string(),
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        manager.save(&config).unwrap();
        assert!(!temp_dir.path().join(".config.key").exists());

        let loaded = manager.load().unwrap();
        assert_eq!(loaded.astra.database_id, "external-db");
        clear_env();
    }

    #[test]
    fn test_strict_external_key_mode_rejects_local_key_generation() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();

        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());
        std::env::set_var(ConfigManager::REQUIRE_EXTERNAL_CONFIG_KEY_ENV, "true");
        let jwt_secret = "strict-mode-test-secret-material".repeat(2);

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "strict-db".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "tenant".to_string(),
                token: "token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret,
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        let error = manager.save(&config).unwrap_err();
        assert!(matches!(
            error,
            CloudError::ConfigError(message) if message.contains(ConfigManager::EXTERNAL_CONFIG_KEY_ENV)
        ));
        clear_env();
    }

    #[test]
    fn test_production_mode_requires_external_config_key_by_default() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();

        let temp_dir = TempDir::new().unwrap();
        let manager = ConfigManager::new(temp_dir.path());
        std::env::set_var("ENVIRONMENT", "production");
        let jwt_secret = "prod-mode-test-secret-material".repeat(2);

        let config = SecureConfig {
            astra: AstraCredentials {
                database_id: "prod-db".to_string(),
                region: "us-west-2".to_string(),
                keyspace: "tenant".to_string(),
                token: "token".to_string(),
            },
            auth: AuthConfig {
                jwt_secret,
                access_token_expires_in: 3600,
                refresh_token_expires_in: 604800,
            },
            privacy: PrivacyConfig {
                encrypt_cloud_data: true,
                default_visibility: "private".to_string(),
                gdpr_enabled: true,
            },
        };

        let error = manager.save(&config).unwrap_err();
        assert!(matches!(
            error,
            CloudError::ConfigError(message)
                if message.contains(ConfigManager::EXTERNAL_CONFIG_KEY_ENV)
                    && message.contains(ConfigManager::ALLOW_LOCAL_CONFIG_KEY_IN_PRODUCTION_ENV)
        ));
        clear_env();
    }
}
