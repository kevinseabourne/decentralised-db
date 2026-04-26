use thiserror::Error;

/// Migration error types
#[derive(Error, Debug)]
pub enum MigrationError {
    #[error("Migration already in progress: {0}")]
    MigrationInProgress(String),

    #[error("Migration not found: {0}")]
    MigrationNotFound(String),

    #[error("Invalid migration state: {0}")]
    InvalidState(String),

    #[error("Checkpoint error: {0}")]
    CheckpointError(String),

    #[error("Rollback failed: {0}")]
    RollbackFailed(String),

    #[error("Data loss risk: {0}")]
    DataLossRisk(String),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[error("Storage error: {0}")]
    StorageError(String),

    #[error("Offline migration queued: {0}")]
    OfflineQueued(String),

    #[error("User cancelled migration")]
    UserCancelled,

    #[error("Validation failed: {0}")]
    ValidationFailed(String),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error(transparent)]
    StorageApiError(#[from] jwst_storage::JwstStorageError),

    #[error(transparent)]
    CoreError(#[from] jwst_core::JwstError),
}

pub type Result<T> = std::result::Result<T, MigrationError>;
