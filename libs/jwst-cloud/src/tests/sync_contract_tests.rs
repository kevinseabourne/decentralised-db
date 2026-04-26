use crate::{
    error::CloudError,
    sync::{sync_from_cloud, sync_to_cloud},
};
use jwst_auth::IdentityId;

fn test_identity() -> IdentityId {
    IdentityId::from_string("did:octo:test-user").expect("test identity")
}

#[tokio::test]
async fn sync_to_cloud_fails_closed_when_runtime_is_unavailable() {
    let error = sync_to_cloud(&test_identity())
        .await
        .expect_err("sync_to_cloud should fail closed");

    match error {
        CloudError::SyncError(message) => {
            assert!(message.contains("not available in this build"));
            assert!(message.contains("worker SDK runtime"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

#[tokio::test]
async fn sync_from_cloud_fails_closed_when_runtime_is_unavailable() {
    let error = sync_from_cloud(&test_identity())
        .await
        .expect_err("sync_from_cloud should fail closed");

    match error {
        CloudError::SyncError(message) => {
            assert!(message.contains("not available in this build"));
            assert!(message.contains("worker SDK runtime"));
        }
        other => panic!("unexpected error: {other}"),
    }
}
