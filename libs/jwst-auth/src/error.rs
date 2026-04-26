use thiserror::Error;

/// Authentication error types
#[derive(Error, Debug)]
pub enum AuthError {
    #[error("Invalid passphrase")]
    InvalidPassphrase,

    #[error("Identity not found")]
    IdentityNotFound,

    #[error("Identity already exists")]
    IdentityAlreadyExists,

    #[error("Device not found")]
    DeviceNotFound,

    #[error("Session expired")]
    SessionExpired,

    #[error("Invalid session token")]
    InvalidSessionToken,

    #[error("Invalid token: {0}")]
    InvalidToken(String),

    #[error("Token expired")]
    TokenExpired,

    #[error("Token generation failed: {0}")]
    TokenGenerationFailed(String),

    #[error("Insufficient permissions")]
    InsufficientPermissions,

    #[error("Recovery failed: {0}")]
    RecoveryFailed(String),

    #[error("Cryptographic error: {0}")]
    CryptoError(String),

    #[error("Storage error: {0}")]
    StorageError(String),

    #[error("Database error: {0}")]
    Database(String),

    #[error("Encryption error: {0}")]
    EncryptionError(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Key derivation failed")]
    KeyDerivationFailed,

    #[error("Key generation failed")]
    KeyGenerationFailed,

    #[error("Encryption failed")]
    EncryptionFailed,

    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("Signature verification failed")]
    SignatureVerificationFailed,

    #[error("Invalid recovery phrase")]
    InvalidRecoveryPhrase,

    #[error("Invalid security answer")]
    InvalidSecurityAnswer,

    #[error("Hardware key error: {0}")]
    HardwareKeyError(String),

    #[error("Passkey error: {0}")]
    PasskeyError(String),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[error("Invalid configuration: {0}")]
    InvalidConfiguration(String),

    #[error("Validation failed: {0}")]
    ValidationFailed(String),

    #[error("Weak passphrase: {0}")]
    WeakPassphrase(String),

    #[error("Operation cancelled")]
    OperationCancelled,

    #[error("Unknown error: {0}")]
    Unknown(String),
}

pub type Result<T> = std::result::Result<T, AuthError>;

impl From<argon2::Error> for AuthError {
    fn from(err: argon2::Error) -> Self {
        AuthError::CryptoError(err.to_string())
    }
}

impl From<ed25519_dalek::SignatureError> for AuthError {
    fn from(_err: ed25519_dalek::SignatureError) -> Self {
        AuthError::SignatureVerificationFailed
    }
}

impl From<chacha20poly1305::Error> for AuthError {
    fn from(err: chacha20poly1305::Error) -> Self {
        AuthError::DecryptionFailed(err.to_string())
    }
}

impl From<bip39::Error> for AuthError {
    fn from(_err: bip39::Error) -> Self {
        AuthError::InvalidRecoveryPhrase
    }
}

impl From<jsonwebtoken::errors::Error> for AuthError {
    fn from(err: jsonwebtoken::errors::Error) -> Self {
        match err.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => AuthError::SessionExpired,
            _ => AuthError::InvalidSessionToken,
        }
    }
}

impl From<sqlx::Error> for AuthError {
    fn from(err: sqlx::Error) -> Self {
        AuthError::Database(err.to_string())
    }
}
