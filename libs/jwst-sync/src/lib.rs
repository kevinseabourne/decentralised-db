//! Multi-device sync engine for DecentralisedDB
//!
//! Provides seamless synchronization across all platforms:
//! - Peer-to-peer device sync
//! - Cloud backup for public data
//! - Automatic conflict resolution with CRDTs
//! - Works offline with sync queue

pub mod config;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod notification;
pub mod protocol;
pub mod queue;
pub mod resilience;
pub mod transport;

pub use config::TransportType;
pub use config::{SyncConfig, SyncMode};
pub use discovery::{DeviceDiscovery, DiscoveryMethod};
pub use engine::{SyncEngine, SyncStatus};
pub use error::{SyncError, SyncResult};
pub use protocol::{SyncMessage, SyncProtocol};
pub use queue::{SyncOperation, SyncQueue};
pub use transport::Transport;

use jwst_auth::IdentityId;
use std::sync::Arc;

/// Initialize sync engine for a user
pub async fn init(identity_id: IdentityId, config: SyncConfig) -> SyncResult<Arc<SyncEngine>> {
    let engine = SyncEngine::new(identity_id, config).await?;
    Ok(Arc::new(engine))
}

/// Sync statistics
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SyncStats {
    pub total_synced: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub conflicts_resolved: u64,
    pub last_sync: chrono::DateTime<chrono::Utc>,
    pub connected_devices: Vec<DeviceInfo>,
}

/// Device information
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub platform: Platform,
    pub last_seen: chrono::DateTime<chrono::Utc>,
    pub sync_status: SyncStatus,
}

/// Platform types
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum Platform {
    IOS,
    Android,
    MacOS,
    Windows,
    Linux,
    Web,
    Unknown,
}

impl Platform {
    pub fn current() -> Self {
        #[cfg(target_os = "ios")]
        return Platform::IOS;

        #[cfg(target_os = "android")]
        return Platform::Android;

        #[cfg(target_os = "macos")]
        return Platform::MacOS;

        #[cfg(target_os = "windows")]
        return Platform::Windows;

        #[cfg(target_os = "linux")]
        return Platform::Linux;

        #[cfg(target_arch = "wasm32")]
        return Platform::Web;

        #[cfg(not(any(
            target_os = "ios",
            target_os = "android",
            target_os = "macos",
            target_os = "windows",
            target_os = "linux",
            target_arch = "wasm32"
        )))]
        return Platform::Unknown;
    }
}
