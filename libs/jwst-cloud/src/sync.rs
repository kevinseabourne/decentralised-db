//! Sync between local and cloud data

use crate::error::{CloudError, CloudResult};
use jwst_auth::IdentityId;

const SYNC_UNAVAILABLE_MESSAGE: &str =
    "cloud sync is not available in this build; use the authenticated worker SDK runtime";

/// Sync local changes to cloud
pub async fn sync_to_cloud(_user_id: &IdentityId) -> CloudResult<()> {
    Err(CloudError::SyncError(SYNC_UNAVAILABLE_MESSAGE.to_string()))
}

/// Sync cloud changes to local
pub async fn sync_from_cloud(_user_id: &IdentityId) -> CloudResult<()> {
    Err(CloudError::SyncError(SYNC_UNAVAILABLE_MESSAGE.to_string()))
}
