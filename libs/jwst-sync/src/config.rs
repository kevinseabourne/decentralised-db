use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    pub mode: SyncMode,
    pub transport: Vec<TransportConfig>,
    pub discovery: DiscoveryConfig,
    pub security: SecurityConfig,
    pub performance: PerformanceConfig,
    pub battery: BatteryPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncMode {
    Realtime,
    Batch { interval: Duration },
    Manual,
    OnChange,
    OnNetwork,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportConfig {
    pub enabled: bool,
    pub transport_type: TransportType,
    pub priority: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransportType {
    WebSocket { url: String },
    WebRTC { stun_servers: Vec<String> },
    Quic { port: u16 },
    Bluetooth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    pub mdns_enabled: bool,
    pub cloud_relay: Option<String>,
    pub known_peers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub encrypt_private_data: bool,
    pub verify_signatures: bool,
    pub use_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    pub max_batch_size: usize,
    pub compression: bool,
    pub cache_size_mb: usize,
    pub max_connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatteryPolicy {
    /// Below this percent, only small or urgent syncs proceed
    pub low_percent: u8, // e.g., 15
    /// Below this percent, only tiny or urgent syncs proceed
    pub critical_percent: u8, // e.g., 5
    /// Max payload bytes allowed below critical threshold
    pub small_sync_bytes: u64, // e.g., 512 * 1024 (512 KB)
    /// Max payload bytes allowed below low threshold
    pub medium_sync_bytes: u64, // e.g., 5 * 1024 * 1024 (5 MB)
    /// Notify the user when sync is paused due to battery
    pub notify_on_pause: bool,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            mode: SyncMode::OnChange,
            transport: vec![TransportConfig {
                enabled: true,
                transport_type: TransportType::WebSocket {
                    url: "wss://sync.decentralisedDB.local".to_string(),
                },
                priority: 1,
            }],
            discovery: DiscoveryConfig {
                mdns_enabled: true,
                cloud_relay: None,
                known_peers: vec![],
            },
            security: SecurityConfig {
                encrypt_private_data: true,
                verify_signatures: true,
                use_tls: true,
            },
            performance: PerformanceConfig {
                max_batch_size: 1000,
                compression: true,
                cache_size_mb: 100,
                max_connections: 10,
            },
            battery: BatteryPolicy::default(),
        }
    }
}

impl Default for BatteryPolicy {
    fn default() -> Self {
        Self {
            low_percent: 15,                    // below 15% be conservative
            critical_percent: 5,                // below 5% only tiny or urgent
            small_sync_bytes: 512 * 1024,       // 512 KB
            medium_sync_bytes: 5 * 1024 * 1024, // 5 MB
            notify_on_pause: true,
        }
    }
}
