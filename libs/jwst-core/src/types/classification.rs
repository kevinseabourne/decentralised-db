use serde::{Deserialize, Serialize};

/// Privacy tier for data classification
/// Determines where and how data should be stored
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyTier {
    /// Private data - never stored in cloud in privacy-first mode
    /// Examples: personal documents, financial records, health data
    Private,

    /// Hybrid data - encrypted in cloud, cached locally
    /// Examples: team collaboration documents, shared notes
    Hybrid,

    /// Public data - stored in cloud for performance and scale
    /// Examples: social media posts, public comments, activity feeds
    Public,
}

#[allow(clippy::derivable_impls)]
impl Default for PrivacyTier {
    fn default() -> Self {
        PrivacyTier::Private // Default to most secure
    }
}

/// Storage strategy defining where data can be stored
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStrategy {
    /// Can be stored in cloud (Cloudflare D1 / ScyllaDB)
    pub cloud: bool,

    /// Can be stored in local P2P storage
    pub p2p: bool,

    /// Must be encrypted when stored in cloud
    pub encrypted: bool,

    /// Can be deleted when switching to privacy-first mode
    pub deletable: bool,
}

impl StorageStrategy {
    /// Create storage strategy for private data
    pub fn private() -> Self {
        Self {
            cloud: false,
            p2p: true,
            encrypted: true,
            deletable: false,
        }
    }

    /// Create storage strategy for hybrid data
    pub fn hybrid() -> Self {
        Self {
            cloud: true,
            p2p: true,
            encrypted: true,
            deletable: true,
        }
    }

    /// Create storage strategy for public data
    pub fn public() -> Self {
        Self {
            cloud: true,
            p2p: false,
            encrypted: false,
            deletable: true,
        }
    }

    /// Create strategy from privacy tier
    pub fn from_tier(tier: PrivacyTier) -> Self {
        match tier {
            PrivacyTier::Private => Self::private(),
            PrivacyTier::Hybrid => Self::hybrid(),
            PrivacyTier::Public => Self::public(),
        }
    }
}

/// Migration behavior when user changes privacy mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MigrationAction {
    /// Migrate data to new storage location
    Migrate,

    /// Keep data in current location
    Keep,

    /// Warn user before proceeding
    Warn,
}

/// Migration policy defining what happens during mode transitions
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPolicy {
    /// Action when switching to privacy-first mode
    pub on_privacy_mode: MigrationAction,

    /// Action when switching to cloud mode
    pub on_cloud_mode: MigrationAction,
}

impl MigrationPolicy {
    /// Create migration policy for private data
    pub fn private() -> Self {
        Self {
            on_privacy_mode: MigrationAction::Migrate,
            on_cloud_mode: MigrationAction::Migrate,
        }
    }

    /// Create migration policy for hybrid data
    pub fn hybrid() -> Self {
        Self {
            on_privacy_mode: MigrationAction::Migrate,
            on_cloud_mode: MigrationAction::Migrate,
        }
    }

    /// Create migration policy for public data
    pub fn public() -> Self {
        Self {
            on_privacy_mode: MigrationAction::Warn,
            on_cloud_mode: MigrationAction::Keep,
        }
    }

    /// Create policy from privacy tier
    pub fn from_tier(tier: PrivacyTier) -> Self {
        match tier {
            PrivacyTier::Private => Self::private(),
            PrivacyTier::Hybrid => Self::hybrid(),
            PrivacyTier::Public => Self::public(),
        }
    }
}

/// Complete data classification metadata
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataClassification {
    /// Privacy tier of the data
    pub privacy_tier: PrivacyTier,

    /// Storage strategy
    pub storage_strategy: StorageStrategy,

    /// Migration policy
    pub migration_policy: MigrationPolicy,

    /// Optional user-defined reason for classification
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,

    /// Whether this was auto-classified or manually set
    #[serde(default)]
    pub auto_classified: bool,
}

impl DataClassification {
    /// Create classification for private data
    pub fn private() -> Self {
        Self {
            privacy_tier: PrivacyTier::Private,
            storage_strategy: StorageStrategy::private(),
            migration_policy: MigrationPolicy::private(),
            reason: None,
            auto_classified: false,
        }
    }

    /// Create classification for hybrid data
    pub fn hybrid() -> Self {
        Self {
            privacy_tier: PrivacyTier::Hybrid,
            storage_strategy: StorageStrategy::hybrid(),
            migration_policy: MigrationPolicy::hybrid(),
            reason: None,
            auto_classified: false,
        }
    }

    /// Create classification for public data
    pub fn public() -> Self {
        Self {
            privacy_tier: PrivacyTier::Public,
            storage_strategy: StorageStrategy::public(),
            migration_policy: MigrationPolicy::public(),
            reason: None,
            auto_classified: false,
        }
    }

    /// Create classification from privacy tier
    pub fn from_tier(tier: PrivacyTier) -> Self {
        Self {
            privacy_tier: tier,
            storage_strategy: StorageStrategy::from_tier(tier),
            migration_policy: MigrationPolicy::from_tier(tier),
            reason: None,
            auto_classified: false,
        }
    }

    /// Create auto-classified data
    pub fn auto(tier: PrivacyTier) -> Self {
        let mut classification = Self::from_tier(tier);
        classification.auto_classified = true;
        classification
    }

    /// Set custom reason for classification
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

impl Default for DataClassification {
    fn default() -> Self {
        Self::private() // Default to most secure
    }
}

/// Privacy mode for user/workspace
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrivacyMode {
    /// Cloud-first: Passphrase login, data in cloud, convenient
    Cloud,

    /// Hybrid: Some data in cloud, some local
    Hybrid,

    /// Privacy-first: No cloud auth, P2P only, maximum privacy
    PrivacyFirst,
}

#[allow(clippy::derivable_impls)]
impl Default for PrivacyMode {
    fn default() -> Self {
        PrivacyMode::Cloud // Default to most convenient
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_privacy_tier_default() {
        assert_eq!(PrivacyTier::default(), PrivacyTier::Private);
    }

    #[test]
    fn test_storage_strategy_from_tier() {
        let private = StorageStrategy::from_tier(PrivacyTier::Private);
        assert!(!private.cloud);
        assert!(private.p2p);
        assert!(private.encrypted);

        let hybrid = StorageStrategy::from_tier(PrivacyTier::Hybrid);
        assert!(hybrid.cloud);
        assert!(hybrid.p2p);
        assert!(hybrid.encrypted);

        let public = StorageStrategy::from_tier(PrivacyTier::Public);
        assert!(public.cloud);
        assert!(!public.p2p);
        assert!(!public.encrypted);
    }

    #[test]
    fn test_data_classification_creation() {
        let private = DataClassification::private();
        assert_eq!(private.privacy_tier, PrivacyTier::Private);
        assert!(!private.auto_classified);

        let auto_hybrid = DataClassification::auto(PrivacyTier::Hybrid);
        assert_eq!(auto_hybrid.privacy_tier, PrivacyTier::Hybrid);
        assert!(auto_hybrid.auto_classified);

        let with_reason = DataClassification::public().with_reason("User-generated content");
        assert!(with_reason.reason.is_some());
    }

    #[test]
    fn test_privacy_mode_default() {
        assert_eq!(PrivacyMode::default(), PrivacyMode::Cloud);
    }

    #[test]
    fn test_serialization() {
        let classification = DataClassification::hybrid();
        let json = serde_json::to_string(&classification).unwrap();
        let deserialized: DataClassification = serde_json::from_str(&json).unwrap();
        assert_eq!(classification, deserialized);
    }
}
