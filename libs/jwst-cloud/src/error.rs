use thiserror::Error;

pub type CloudResult<T> = Result<T, CloudError>;

#[derive(Debug, Error)]
pub enum CloudError {
    #[error("DataStax connection error: {0}")]
    ConnectionError(String),

    #[error("Authentication failed: {0}")]
    AuthenticationError(String),

    #[error("User provisioning failed: {0}")]
    ProvisioningError(String),

    #[error("Data sync error: {0}")]
    SyncError(String),

    #[error("Privacy violation: {0}")]
    PrivacyError(String),

    #[error("Encryption/Decryption error: {0}")]
    EncryptionError(String),

    #[error("Query execution failed: {0}")]
    QueryError(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("HTTP request failed: {0}")]
    HttpError(#[from] reqwest::Error),

    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("Data not found")]
    NotFound,

    #[error("Operation not permitted")]
    Forbidden,

    #[error("Rate limit exceeded")]
    RateLimited,

    #[error("Internal error: {0}")]
    Internal(String),
}

impl From<serde_json::Error> for CloudError {
    fn from(err: serde_json::Error) -> Self {
        CloudError::SerializationError(err.to_string())
    }
}

impl From<base64::DecodeError> for CloudError {
    fn from(err: base64::DecodeError) -> Self {
        CloudError::SerializationError(format!("Base64 decode error: {}", err))
    }
}

impl From<std::io::Error> for CloudError {
    fn from(err: std::io::Error) -> Self {
        CloudError::Internal(format!("IO error: {}", err))
    }
}
