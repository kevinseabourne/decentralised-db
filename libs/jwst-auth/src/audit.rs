use std::sync::Arc;

use chrono::Utc;

use crate::{
    error::Result,
    storage::{StorageProvider, VaultStorage},
    types::{AuditEventType, AuditLogEntry, DeviceId, IdentityId, SessionId},
};

pub(crate) fn default_audit_storage() -> Arc<dyn StorageProvider> {
    let base_path = dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".decentralisedDB");
    Arc::new(VaultStorage::new(base_path))
}

pub(crate) async fn append_audit_event(
    storage: &dyn StorageProvider,
    identity_id: &IdentityId,
    event_type: AuditEventType,
    device_id: Option<DeviceId>,
    session_id: Option<SessionId>,
    details: serde_json::Value,
) -> Result<()> {
    storage
        .append_audit_log(
            identity_id,
            &AuditLogEntry {
                identity_id: identity_id.clone(),
                timestamp: Utc::now(),
                event_type,
                device_id,
                session_id,
                details,
            },
        )
        .await
}
