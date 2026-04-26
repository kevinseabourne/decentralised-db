use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::error::CloudError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudConfig {
    /// DataStax Astra connection settings
    pub astra: AstraConfig,

    /// Privacy default settings
    pub privacy: PrivacyConfig,

    /// Sync configuration
    pub sync: SyncConfig,

    /// Rate limiting
    pub rate_limits: RateLimitConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstraConfig {
    /// Astra database ID
    pub database_id: String,

    /// Astra region
    pub region: String,

    /// Keyspace for public data
    pub keyspace: String,

    /// Client ID for authentication
    pub client_id: String,

    /// Client secret for authentication
    pub client_secret: String,

    /// Secure connect bundle path
    pub secure_bundle_path: PathBuf,

    /// Connection timeout in seconds
    pub connection_timeout: u64,

    /// Max connections in pool
    pub max_connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    /// Default: no cloud sync without explicit consent
    pub require_explicit_consent: bool,

    /// Default: all data is private
    pub default_private: bool,

    /// Allow anonymous public posts
    pub allow_anonymous: bool,

    /// Auto-delete cloud data after days (0 = never)
    pub auto_delete_days: u32,

    /// Enable GDPR compliance features
    pub gdpr_enabled: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            require_explicit_consent: true,
            default_private: true,
            allow_anonymous: false,
            auto_delete_days: 0,
            gdpr_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    /// Batch size for sync operations
    pub batch_size: usize,

    /// Sync interval in seconds
    pub sync_interval: u64,

    /// Retry attempts for failed syncs
    pub max_retries: u32,

    /// Conflict resolution strategy
    pub conflict_strategy: ConflictStrategy,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            batch_size: 100,
            sync_interval: 60,
            max_retries: 3,
            conflict_strategy: ConflictStrategy::LastWriteWins,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub enum ConflictStrategy {
    /// Last write wins
    #[default]
    LastWriteWins,

    /// Local data takes precedence
    LocalFirst,

    /// Cloud data takes precedence
    CloudFirst,

    /// Manual resolution required
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Max requests per minute per user
    pub requests_per_minute: u32,

    /// Max data upload MB per hour
    pub upload_mb_per_hour: u32,

    /// Max comments per hour
    pub comments_per_hour: u32,

    /// Max articles per day
    pub articles_per_day: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            requests_per_minute: 60,
            upload_mb_per_hour: 100,
            comments_per_hour: 50,
            articles_per_day: 10,
        }
    }
}

impl Default for CloudConfig {
    fn default() -> Self {
        Self {
            astra: AstraConfig {
                database_id: String::new(),
                region: String::new(),
                keyspace: String::new(),
                client_id: String::new(),
                client_secret: String::new(),
                secure_bundle_path: PathBuf::new(),
                connection_timeout: 30,
                max_connections: 10,
            },
            privacy: PrivacyConfig {
                require_explicit_consent: true,
                default_private: true,
                allow_anonymous: false,
                auto_delete_days: 0,
                gdpr_enabled: true,
            },
            sync: SyncConfig {
                batch_size: 100,
                sync_interval: 60,
                max_retries: 3,
                conflict_strategy: ConflictStrategy::LastWriteWins,
            },
            rate_limits: RateLimitConfig {
                requests_per_minute: 60,
                upload_mb_per_hour: 100,
                comments_per_hour: 50,
                articles_per_day: 10,
            },
        }
    }
}

impl CloudConfig {
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self, crate::error::CloudError> {
        let mut config = Self::default();
        config.astra.database_id = required_env("DATASTAX_DATABASE_ID")?;
        config.astra.client_id = required_env("DATASTAX_CLIENT_ID")?;
        config.astra.client_secret = required_env("DATASTAX_CLIENT_SECRET")?;
        config.astra.secure_bundle_path = PathBuf::from(required_env("DATASTAX_SECURE_BUNDLE_PATH")?);
        config.astra.region = required_env("DATASTAX_REGION")?;
        config.astra.keyspace = required_env("DATASTAX_KEYSPACE")?;

        Ok(config)
    }
}

fn required_env(name: &str) -> Result<String, CloudError> {
    let value = std::env::var(name).map_err(|_| CloudError::ConfigError(format!("Missing required env var {name}")))?;
    require_non_placeholder(name, value)
}

fn require_non_placeholder(name: &str, value: String) -> Result<String, CloudError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed == "not-configured" {
        Err(CloudError::ConfigError(format!(
            "Invalid placeholder value for required env var {name}"
        )))
    } else {
        Ok(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_env() {
        for key in [
            "DATASTAX_DATABASE_ID",
            "DATASTAX_CLIENT_ID",
            "DATASTAX_CLIENT_SECRET",
            "DATASTAX_SECURE_BUNDLE_PATH",
            "DATASTAX_KEYSPACE",
            "DATASTAX_REGION",
        ] {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn from_env_requires_core_astra_credentials() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();

        let error = CloudConfig::from_env().unwrap_err();
        assert!(matches!(error, CloudError::ConfigError(message) if message.contains("DATASTAX_DATABASE_ID")));
    }

    #[test]
    fn from_env_rejects_placeholder_values() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();
        std::env::set_var("DATASTAX_DATABASE_ID", "db");
        std::env::set_var("DATASTAX_CLIENT_ID", "client");
        std::env::set_var("DATASTAX_CLIENT_SECRET", "secret");
        std::env::set_var("DATASTAX_SECURE_BUNDLE_PATH", "not-configured");
        std::env::set_var("DATASTAX_REGION", "us-west-2");
        std::env::set_var("DATASTAX_KEYSPACE", "tenant_a");

        let error = CloudConfig::from_env().unwrap_err();
        assert!(matches!(error, CloudError::ConfigError(message) if message.contains("DATASTAX_SECURE_BUNDLE_PATH")));
    }

    #[test]
    fn from_env_requires_region_and_keyspace() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        clear_env();
        std::env::set_var("DATASTAX_DATABASE_ID", "db");
        std::env::set_var("DATASTAX_CLIENT_ID", "client");
        std::env::set_var("DATASTAX_CLIENT_SECRET", "secret");
        std::env::set_var("DATASTAX_SECURE_BUNDLE_PATH", "/tmp/bundle.zip");

        let error = CloudConfig::from_env().unwrap_err();
        assert!(matches!(error, CloudError::ConfigError(message) if message.contains("DATASTAX_REGION")));
    }
}
