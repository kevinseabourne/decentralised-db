mod device;
mod keypair;
/// Identity & Authentication Module
///
/// Phase 1: User Identity Layer
///
/// This module provides user identity management for DecentralisedDB.
/// It implements:
/// - Passphrase-based identity generation
/// - Ed25519 keypair management
/// - Recovery phrase (BIP39)
/// - Multi-device support
///
/// **IMPORTANT**: This module is currently **opt-in** and does not affect
/// existing functionality. All existing APIs continue to work without changes.
///
/// ## Architecture
///
/// ```text
/// Passphrase → Argon2id → Master Key → Ed25519 Keypair
///                                    → Recovery Phrase (BIP39)
///                                    → User ID (Public Key)
/// ```
///
/// ## Security Model
///
/// - **Zero-knowledge**: Master key never leaves device
/// - **Passphrase-based**: No username/password stored
/// - **Recovery**: 12-word BIP39 mnemonic
/// - **Multi-device**: Derived keys for each device
///
/// ## Usage (Opt-In)
///
/// ```rust
/// use jwst_core::identity::UserIdentity;
///
/// # async fn run() -> jwst_core::identity::Result<()> {
/// let identity = UserIdentity::from_passphrase("my-secure-passphrase", None).await?;
/// let user_id = identity.user_id();
/// let recovery = identity.recovery_phrase()?.to_phrase();
/// let restored = UserIdentity::from_recovery_phrase(&recovery, "new-passphrase").await?;
/// # let _ = (user_id, restored);
/// # Ok(())
/// # }
/// ```
mod passphrase;
mod peer_auth;
mod permissions;
mod recovery;
mod tenant;
mod user_identity;

pub use device::{Device, DeviceId, DeviceManager};
pub use keypair::{Keypair, PublicKey, Signature};
pub use passphrase::PassphraseDerivation;
pub use peer_auth::{AuthConfirmation, AuthRequest, AuthResponse, Challenge, PeerAuthSession};
pub use permissions::{AuditAction, AuditEntry, DocumentPermissions, Permission};
pub use recovery::RecoveryPhrase;
pub use tenant::{RequestContext, TenantContext, TenantId, TenantMode, TenantRole};
pub use user_identity::{PublicIdentityInfo, UserIdentity};

/// Identity-related errors
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("Invalid passphrase: {0}")]
    InvalidPassphrase(String),

    #[error("Invalid recovery phrase: {0}")]
    InvalidRecoveryPhrase(String),

    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Signature verification failed")]
    SignatureVerificationFailed,

    #[error("Device not found: {0}")]
    DeviceNotFound(String),

    #[error("Device already registered: {0}")]
    DeviceAlreadyRegistered(String),

    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),
}

pub type Result<T> = std::result::Result<T, IdentityError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_module_exists() {
        // Smoke test to ensure module compiles
        assert!(true);
    }
}
