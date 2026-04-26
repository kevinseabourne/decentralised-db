//! User notifications for sync events

use serde::{Deserialize, Serialize};
use std::fmt;

/// Notification levels
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum NotificationLevel {
    Info,
    Warning,
    Error,
    Success,
}

impl fmt::Display for NotificationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => write!(f, "INFO"),
            Self::Warning => write!(f, "WARN"),
            Self::Error => write!(f, "ERROR"),
            Self::Success => write!(f, "SUCCESS"),
        }
    }
}

/// Sync-related notifications
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncNotification {
    /// Sync paused due to low battery
    BatteryLowSyncPaused {
        battery_percent: u8,
        pending_size_mb: f64,
        message: String,
    },

    /// Small urgent sync proceeding despite low battery
    BatteryLowSyncProceeding {
        battery_percent: u8,
        size_mb: f64,
        reason: String,
    },

    /// Sync interrupted
    SyncInterrupted {
        progress_percent: u8,
        will_resume: bool,
        reason: String,
    },

    /// Sync resumed
    SyncResumed {
        from_percent: u8,
        estimated_time: Option<String>,
    },

    /// Network changed
    NetworkChanged {
        from: NetworkType,
        to: NetworkType,
        action: String,
    },

    /// Storage low
    StorageLow {
        available_mb: f64,
        required_mb: f64,
        action_taken: String,
    },

    /// Sync complete
    SyncComplete {
        items_synced: u64,
        duration_secs: u64,
        next_sync: Option<String>,
    },

    /// Conflict resolved
    ConflictResolved { file_name: String, resolution: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkType {
    WiFi,
    Cellular,
    Ethernet,
    None,
}

impl SyncNotification {
    pub fn level(&self) -> NotificationLevel {
        match self {
            Self::BatteryLowSyncPaused { battery_percent, .. } => {
                if *battery_percent <= 5 {
                    NotificationLevel::Error
                } else {
                    NotificationLevel::Warning
                }
            }
            Self::BatteryLowSyncProceeding { .. } => NotificationLevel::Info,
            Self::SyncInterrupted { .. } => NotificationLevel::Warning,
            Self::SyncResumed { .. } => NotificationLevel::Info,
            Self::NetworkChanged { to, .. } => {
                if matches!(to, NetworkType::None) {
                    NotificationLevel::Warning
                } else {
                    NotificationLevel::Info
                }
            }
            Self::StorageLow { .. } => NotificationLevel::Warning,
            Self::SyncComplete { .. } => NotificationLevel::Success,
            Self::ConflictResolved { .. } => NotificationLevel::Info,
        }
    }

    pub fn title(&self) -> &str {
        match self {
            Self::BatteryLowSyncPaused { .. } => "Sync Paused - Low Battery",
            Self::BatteryLowSyncProceeding { .. } => "Syncing Important Data",
            Self::SyncInterrupted { .. } => "Sync Interrupted",
            Self::SyncResumed { .. } => "Sync Resumed",
            Self::NetworkChanged { .. } => "Network Changed",
            Self::StorageLow { .. } => "Storage Low",
            Self::SyncComplete { .. } => "Sync Complete",
            Self::ConflictResolved { .. } => "Conflict Resolved",
        }
    }
}

impl fmt::Display for SyncNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BatteryLowSyncPaused {
                battery_percent,
                pending_size_mb,
                message,
            } => {
                write!(
                    f,
                    "Sync paused at {}% battery. {:.1} MB pending. {}",
                    battery_percent, pending_size_mb, message
                )
            }
            Self::BatteryLowSyncProceeding {
                battery_percent,
                size_mb,
                reason,
            } => {
                write!(
                    f,
                    "Syncing {:.1} MB at {}% battery: {}",
                    size_mb, battery_percent, reason
                )
            }
            Self::SyncInterrupted {
                progress_percent,
                will_resume,
                reason,
            } => {
                write!(
                    f,
                    "Sync interrupted at {}% - {}. {}",
                    progress_percent,
                    reason,
                    if *will_resume {
                        "Will resume automatically"
                    } else {
                        "Manual resume required"
                    }
                )
            }
            Self::SyncResumed {
                from_percent,
                estimated_time,
            } => {
                write!(
                    f,
                    "Resuming sync from {}%{}",
                    from_percent,
                    estimated_time
                        .as_ref()
                        .map(|t| format!(" - estimated {}", t))
                        .unwrap_or_default()
                )
            }
            Self::NetworkChanged { from, to, action } => {
                write!(f, "Network changed from {:?} to {:?}. {}", from, to, action)
            }
            Self::StorageLow {
                available_mb,
                required_mb,
                action_taken,
            } => {
                write!(
                    f,
                    "Only {:.1} MB available, need {:.1} MB. {}",
                    available_mb, required_mb, action_taken
                )
            }
            Self::SyncComplete {
                items_synced,
                duration_secs,
                next_sync,
            } => {
                write!(
                    f,
                    "Synced {} items in {}s{}",
                    items_synced,
                    duration_secs,
                    next_sync
                        .as_ref()
                        .map(|t| format!(". Next sync: {}", t))
                        .unwrap_or_default()
                )
            }
            Self::ConflictResolved { file_name, resolution } => {
                write!(f, "Resolved conflict in '{}': {}", file_name, resolution)
            }
        }
    }
}

/// Notification handler trait for platform-specific implementations
pub trait NotificationHandler: Send + Sync {
    /// Show a notification to the user
    fn notify(&self, notification: &SyncNotification);

    /// Update an existing notification (if supported)
    fn update(&self, id: &str, notification: &SyncNotification);

    /// Clear a notification
    fn clear(&self, id: &str);
}

/// Example notification messages for better UX
pub struct NotificationMessages;

impl NotificationMessages {
    pub fn battery_low_sync_paused(battery: u8, size_mb: f64) -> SyncNotification {
        let message = if battery <= 5 {
            "Critical battery! Only urgent data will sync.".to_string()
        } else if size_mb > 10.0 {
            format!(
                "Large sync ({:.1} MB) paused to preserve battery. Plug in to continue.",
                size_mb
            )
        } else {
            "Sync paused to preserve battery. Will resume when charging.".to_string()
        };

        SyncNotification::BatteryLowSyncPaused {
            battery_percent: battery,
            pending_size_mb: size_mb,
            message,
        }
    }

    pub fn battery_low_but_syncing(battery: u8, size_mb: f64, urgent: bool) -> SyncNotification {
        let reason = if urgent {
            "You opened this content, syncing now".to_string()
        } else if size_mb < 0.5 {
            "Small update, syncing anyway".to_string()
        } else {
            "Important data, syncing despite low battery".to_string()
        };

        SyncNotification::BatteryLowSyncProceeding {
            battery_percent: battery,
            size_mb,
            reason,
        }
    }
}

#[cfg(target_os = "ios")]
pub mod ios {
    use super::*;

    pub struct IOSNotificationHandler;

    impl NotificationHandler for IOSNotificationHandler {
        fn notify(&self, notification: &SyncNotification) {
            // Use UserNotifications framework
            // UNUserNotificationCenter.current().add(request)
        }

        fn update(&self, _id: &str, _notification: &SyncNotification) {
            // Update existing notification
        }

        fn clear(&self, _id: &str) {
            // Remove notification
        }
    }
}

#[cfg(target_os = "android")]
pub mod android {
    use super::*;

    pub struct AndroidNotificationHandler;

    impl NotificationHandler for AndroidNotificationHandler {
        fn notify(&self, notification: &SyncNotification) {
            // Use NotificationManager
            // NotificationCompat.Builder
        }

        fn update(&self, _id: &str, _notification: &SyncNotification) {
            // Update existing notification
        }

        fn clear(&self, _id: &str) {
            // Remove notification
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub mod web {
    use super::*;

    pub struct WebNotificationHandler;

    impl NotificationHandler for WebNotificationHandler {
        fn notify(&self, notification: &SyncNotification) {
            // Use Notification API
            // new Notification(title, { body: message })
        }

        fn update(&self, _id: &str, _notification: &SyncNotification) {
            // Web notifications can't be updated
        }

        fn clear(&self, _id: &str) {
            // notification.close()
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "android", target_arch = "wasm32")))]
pub mod desktop {
    use super::*;

    pub struct DesktopNotificationHandler;

    impl NotificationHandler for DesktopNotificationHandler {
        fn notify(&self, notification: &SyncNotification) {
            // Use notify-rust or similar
            println!("[{}] {}: {}", notification.level(), notification.title(), notification);
        }

        fn update(&self, _id: &str, notification: &SyncNotification) {
            println!("[UPDATE] {}", notification);
        }

        fn clear(&self, _id: &str) {
            // Clear notification
        }
    }
}
