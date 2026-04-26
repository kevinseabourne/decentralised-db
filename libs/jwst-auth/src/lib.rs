//! Web3-style private authentication system for DecentralisedDB
//!
//! This library provides a completely private, offline-capable authentication
//! system with no external dependencies. All cryptographic operations happen
//! on-device with optional sync capabilities.

mod audit;
pub mod crypto;
pub mod device_revocation;
pub mod error;
pub mod hardware;
pub mod identity;
pub mod local_storage;
pub mod passphrase_history;
pub mod password_reset;
pub mod rate_limit;
pub mod recovery;
pub mod recovery_phrase;
pub mod session;
pub mod storage;
pub mod synced_auth_storage;
pub mod two_factor;
pub mod types;

#[cfg(feature = "cli")]
pub mod cli;

pub use device_revocation::{DeviceRevocationManager, PassphraseChangeEvent, RevocationEvent, RevocationReason};
pub use error::{AuthError, Result as AuthResult};
pub use hardware::{HardwareKeyInfo, HardwareKeyManager, HardwareKeyRegistration, HardwareKeyType};
pub use identity::{Identity, IdentityManager};
pub use local_storage::LocalAuthStorage;
pub use password_reset::{PasswordResetManager, PasswordResetToken};
pub use rate_limit::{AccountLockout, RateLimitConfig, RateLimiter};
pub use session::{Session, SessionInfo, SessionManager, TokenClaims};
pub use two_factor::{TwoFactorManager, TwoFactorMethod, TwoFactorSetup};
pub use types::*;

// Re-export commonly used types
pub use crypto::{derive_master_key, generate_keypair, CryptoProvider};
pub use passphrase_history::{PassphraseHistory, RecoverySessionManager, SecurityQuestionsManager};
pub use recovery::{RecoveryManager, RecoveryMethod};
pub use storage::{StorageProvider, VaultStorage};
pub use synced_auth_storage::{EnhancedIdentityManager, RecoverySession, RecoveryStep, SyncedAuthStorage};
