use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Decentralized identifier for the identity
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct IdentityId(pub String);

impl Default for IdentityId {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityId {
    pub fn new() -> Self {
        Self(format!("did:octo:{}", Uuid::new_v4()))
    }

    pub fn from_string(s: &str) -> crate::error::Result<Self> {
        Ok(Self(s.to_string()))
    }
}

impl std::fmt::Display for IdentityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Device identifier
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct DeviceId(pub String);

impl Default for DeviceId {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceId {
    pub fn new() -> Self {
        Self(format!("device_{}", Uuid::new_v4().simple()))
    }

    pub fn from_string(s: &str) -> crate::error::Result<Self> {
        Ok(Self(s.to_string()))
    }
}

impl std::fmt::Display for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Session identifier
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct SessionId(pub String);

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionId {
    pub fn new() -> Self {
        Self(format!("sess_{}", Uuid::new_v4().simple()))
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Master key derived from passphrase
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey").finish()
    }
}

/// Public key wrapper with type information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKey {
    pub key_type: KeyType,
    pub key_data: String, // Base64 encoded
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> crate::error::Result<Self> {
        use base64::Engine;
        Ok(Self {
            key_type: KeyType::Ed25519,
            key_data: base64::engine::general_purpose::STANDARD.encode(bytes),
        })
    }
}

/// Private key wrapper (sensitive)
#[derive(Clone)]
pub struct PrivateKey {
    pub key_type: KeyType,
    pub key_data: Vec<u8>,
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.key_data.zeroize();
        // key_type doesn't need zeroizing as it's not sensitive
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Key type enumeration
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    X25519,
}

/// Device information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub device_id: DeviceId,
    pub name: String,
    pub public_key: PublicKey,
    pub added_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub capabilities: Vec<Capability>,
    pub trust_level: u8,
}

/// Device capability
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Capability {
    Read,
    Write,
    Sync,
    Admin,
}

/// Security question
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityQuestion {
    pub id: String,
    pub question: String,
    pub answer_hash: String,
}

/// Identity metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityMetadata {
    pub display_name: Option<String>,
    pub avatar: Option<String>,
    pub preferences: serde_json::Value,
}

/// Encrypted payload wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedPayload {
    pub nonce: String,      // Base64
    pub ciphertext: String, // Base64
    pub algorithm: EncryptionAlgorithm,
}

/// Encryption algorithm
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    XChaCha20Poly1305,
    Aes256Gcm,
}

/// Authentication configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub argon2_memory_kb: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
    pub session_duration_minutes: u32,
    pub refresh_token_duration_days: u32,
    pub max_devices: usize,
    pub require_hardware_key: bool,
    pub allow_recovery: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            argon2_memory_kb: 32 * 1024, // 32MB
            argon2_iterations: 3,
            argon2_parallelism: 1,
            session_duration_minutes: 60 * 24, // 24 hours
            refresh_token_duration_days: 30,
            max_devices: 10,
            require_hardware_key: false,
            allow_recovery: true,
        }
    }
}

/// Session token claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenClaims {
    pub sub: String, // Identity ID
    pub device_id: String,
    pub session_id: String,
    pub capabilities: Vec<Capability>,
    pub iat: i64,
    pub exp: i64,
    pub refresh_token_id: Option<String>,
}

/// Recovery information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryInfo {
    pub questions_hash: String,
    pub encrypted_recovery_key: String,
    pub recovery_phrase_hash: String,
}

/// Audit log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub identity_id: IdentityId,
    pub timestamp: DateTime<Utc>,
    pub event_type: AuditEventType,
    pub device_id: Option<DeviceId>,
    pub session_id: Option<SessionId>,
    pub details: serde_json::Value,
}

/// Audit event types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuditEventType {
    IdentityCreated,
    IdentityUnlocked,
    IdentityLocked,
    IdentityDeleted,
    SessionCreated,
    SessionRefreshed,
    SessionRevoked,
    DeviceAdded,
    DeviceRevoked,
    DeviceKeysRotated,
    RevokedDevicesCleanedUp,
    RecoveryInitiated,
    RecoveryCompleted,
    PasswordResetInitiated,
    PasswordResetCompleted,
    PasswordResetRejected,
    PassphraseChanged,
    HardwareKeyAdded,
    HardwareKeyRemoved,
    TwoFactorEnabled,
    TwoFactorDisabled,
    TwoFactorRecoveryBypass,
    BackupCodeUsed,
}

/// Account information (privacy-preserving)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    pub identity_id: IdentityId,
    pub display_name: Option<String>, // Only available when unlocked
    pub device_count: usize,
    pub created_at: DateTime<Utc>,
    pub last_updated: DateTime<Utc>,
    pub storage_size_bytes: usize,
    pub is_current: bool, // Currently unlocked
}

impl AccountInfo {
    /// Format storage size as human-readable string
    pub fn format_storage_size(&self) -> String {
        let size = self.storage_size_bytes as f64;
        if size < 1024.0 {
            format!("{} B", size)
        } else if size < 1024.0 * 1024.0 {
            format!("{:.2} KB", size / 1024.0)
        } else if size < 1024.0 * 1024.0 * 1024.0 {
            format!("{:.2} MB", size / (1024.0 * 1024.0))
        } else {
            format!("{:.2} GB", size / (1024.0 * 1024.0 * 1024.0))
        }
    }
}

/// Risk level for account deletion
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum RiskLevel {
    Low,      // Multiple devices have the data
    Medium,   // Few backup devices
    High,     // Only one backup device
    Critical, // No other devices, all data will be lost
}

/// Deletion risk assessment
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletionRisk {
    pub risk_level: RiskLevel,
    pub is_only_device: bool,
    pub device_count: usize,
    pub has_backup_devices: bool,
    pub warning_message: String,
}
