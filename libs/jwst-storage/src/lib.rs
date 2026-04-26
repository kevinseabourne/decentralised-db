#[forbid(unsafe_code)]
mod compat;
mod entities;
pub mod health;
pub mod integrity; // IBM DB2-grade data integrity
mod rate_limiter;
#[cfg(feature = "search")]
pub mod search;
mod storage;
mod types;

use std::{path::PathBuf, sync::Arc, time::Duration};

use async_trait::async_trait;
use chrono::Utc;
use futures::{Future, Stream};
use jwst_core::{DocStorage, JwstResult};
use jwst_logger::{debug, error, info, trace, warn};
use path_ext::PathExt;
use rate_limiter::{get_bucket, is_in_memory_sqlite, is_sqlite, Bucket};
use sea_orm::{prelude::*, ConnectOptions, Database, DbErr, QuerySelect, Set};
#[cfg(feature = "bucket")]
pub use storage::blobs::MixedBucketDBParam;
// Export compatibility MixedBucketDBParam when bucket feature is not enabled
#[cfg(not(feature = "bucket"))]
pub use compat::MixedBucketDBParam;
pub use storage::{
    blobs::BlobStorageType,
    cloud_router::{CloudStorageRouter, DocumentMetadata, DualWriteCoordinator, StorageBackend, WriteStrategy},
    wal::{WalEntry, WalStats, WalStatus, WriteAheadLog, WriteTargets},
    JwstStorage,
};
pub use types::{JwstStorageError, JwstStorageResult};
// Re-export Workspace for public use
pub use jwst_core::Workspace;

#[inline]
async fn create_connection(database: &str, single_thread: bool) -> JwstStorageResult<DatabaseConnection> {
    let mut options = ConnectOptions::from(database);
    options
        .max_connections(if single_thread { 1 } else { 50 })
        .min_connections(if single_thread { 1 } else { 10 })
        .acquire_timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(5));

    // Recycled in-memory SQLite connections lose the transient schema.
    if is_in_memory_sqlite(database) {
        options
            .idle_timeout(Duration::from_secs(24 * 60 * 60))
            .max_lifetime(Duration::from_secs(24 * 60 * 60));
    } else {
        options
            .idle_timeout(Duration::from_secs(5))
            .max_lifetime(Duration::from_secs(30));
    }

    let connection = Database::connect(options).await?;

    Ok(connection)
}
