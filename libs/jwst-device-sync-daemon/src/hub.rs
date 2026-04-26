/*!
 * Hub - Broadcast Coordination
 *
 * Central hub that manages connected apps and broadcasts messages within
 * workspaces. Provides per-workspace isolation and broadcast channels.
 *
 * Features:
 * - Multi-workspace isolation
 * - App registry with metadata
 * - Broadcast channels per workspace
 * - Replay buffer integration
 * - Thread-safe (DashMap)
 */

use crate::replay_buffer::ReplayBuffer;
use crate::signing::verify_envelope_signature;
use crate::types::{
    AppInfo, AppListResponsePayload, AppType, ErrorPayload, MessageEnvelope, MessageType, PongPayload,
    RegisterAckPayload, RegisterPayload, PROTOCOL_VERSION,
};
use dashmap::{mapref::entry::Entry, DashMap};
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

/// Maximum broadcast channel capacity per workspace
const BROADCAST_CHANNEL_CAPACITY: usize = 1000;

/// Maximum age accepted for signed state-changing app messages.
const MAX_APP_MESSAGE_AGE_MS: i64 = 10 * 60 * 1000;

/// Maximum clock skew accepted for signed state-changing app messages.
const MAX_APP_MESSAGE_CLOCK_SKEW_MS: i64 = 60 * 1000;

/// Retain per-app replay state while signatures could still be fresh.
const MAX_APP_MESSAGE_REPLAY_STATE_TTL_MS: i64 = MAX_APP_MESSAGE_AGE_MS;

#[derive(Debug, Clone)]
struct AppMessageState {
    public_key: String,
    last_seq: u64,
    last_timestamp: i64,
}

/// Connected app metadata
#[derive(Debug, Clone)]
pub struct ConnectedApp {
    pub app_id: String,
    pub user_id: String,
    pub workspace_id: String,
    pub app_type: AppType,
    pub platform: String,
    pub version: String,
    pub public_key: String,
    pub connected_at: i64,
    pub last_seen: i64,
}

impl ConnectedApp {
    pub fn from_register(payload: RegisterPayload) -> Self {
        let now = chrono::Utc::now().timestamp_millis();
        Self {
            app_id: payload.app_id,
            user_id: payload.user_id,
            workspace_id: payload.workspace_id,
            app_type: payload.app_type,
            platform: payload.platform,
            version: payload.version,
            public_key: payload.public_key,
            connected_at: now,
            last_seen: now,
        }
    }

    pub fn to_app_info(&self) -> AppInfo {
        AppInfo {
            app_id: self.app_id.clone(),
            app_type: self.app_type,
            platform: self.platform.clone(),
            connected_at: self.connected_at,
            last_seen: self.last_seen,
        }
    }
}

/// Workspace hub - manages apps and messages for one workspace
#[derive(Debug)]
pub struct WorkspaceHub {
    pub workspace_id: String,
    pub broadcast_tx: broadcast::Sender<MessageEnvelope>,
    pub replay_buffer: ReplayBuffer,
}

impl WorkspaceHub {
    pub fn new(workspace_id: String, replay_buffer_size: usize) -> Self {
        let (broadcast_tx, _) = broadcast::channel(BROADCAST_CHANNEL_CAPACITY);
        let replay_buffer = ReplayBuffer::new(replay_buffer_size);

        Self {
            workspace_id,
            broadcast_tx,
            replay_buffer,
        }
    }

    /// Subscribe to workspace broadcasts
    pub fn subscribe(&self) -> broadcast::Receiver<MessageEnvelope> {
        self.broadcast_tx.subscribe()
    }

    /// Broadcast message to all apps in workspace
    pub async fn broadcast(&self, message: MessageEnvelope) -> usize {
        // Store in replay buffer (skip control messages)
        match message.msg_type {
            MessageType::Write | MessageType::Batch | MessageType::Delete => {
                self.replay_buffer.push(message.clone()).await;
            }
            _ => {}
        }

        // Broadcast to all connected apps
        // Returns number of receivers
        self.broadcast_tx.send(message).unwrap_or(0)
    }
}

/// Main hub - manages all workspaces and connected apps
#[derive(Debug, Clone)]
pub struct Hub {
    /// Connected apps by app_id
    apps: Arc<DashMap<String, ConnectedApp>>,

    /// Workspace hubs by workspace_id
    workspaces: Arc<DashMap<String, Arc<WorkspaceHub>>>,

    /// Replay buffer size
    replay_buffer_size: usize,

    /// Last accepted state-changing signed message per app id.
    message_states: Arc<DashMap<String, AppMessageState>>,

    /// Last accepted signed registration per app id.
    register_states: Arc<DashMap<String, AppMessageState>>,
}

impl Hub {
    pub fn new(replay_buffer_size: usize) -> Self {
        Self {
            apps: Arc::new(DashMap::new()),
            workspaces: Arc::new(DashMap::new()),
            replay_buffer_size,
            message_states: Arc::new(DashMap::new()),
            register_states: Arc::new(DashMap::new()),
        }
    }

    /// Register a new app
    pub async fn register_app(&self, payload: RegisterPayload) -> Result<RegisterAckPayload, String> {
        let app_id = payload.app_id.clone();
        let workspace_id = payload.workspace_id.clone();

        info!("📝 Registering app: {} (workspace: {})", app_id, workspace_id);

        // Check if app already registered
        if self.apps.contains_key(&app_id) {
            warn!(
                "⚠️  App {} already registered, rejecting duplicate registration",
                app_id
            );
            return Err(format!("App already registered: {}", app_id));
        }

        // Create app metadata
        let app = ConnectedApp::from_register(payload);
        let public_key = app.public_key.clone();

        // Get or create workspace hub
        let workspace_hub = self.get_or_create_workspace(&workspace_id);

        // Get list of other connected apps in same workspace
        let connected_apps = self
            .get_workspace_apps(&workspace_id)
            .into_iter()
            .filter(|id| id != &app_id)
            .collect();

        // Check if replay buffer has messages
        let replay_available = workspace_hub.replay_buffer.has_messages().await;

        // Register app
        self.apps.insert(app_id.clone(), app);
        self.reset_stale_message_state(&app_id, &public_key);

        debug!("✅ App registered: {}", app_id);

        Ok(RegisterAckPayload {
            daemon_version: PROTOCOL_VERSION.to_string(),
            connected_apps,
            replay_available,
        })
    }

    /// Unregister an app
    pub fn unregister_app(&self, app_id: &str) {
        if let Some((_, app)) = self.apps.remove(app_id) {
            info!("👋 App disconnected: {} (workspace: {})", app_id, app.workspace_id);

            // Check if workspace is now empty
            let workspace_apps = self.get_workspace_apps(&app.workspace_id);
            if workspace_apps.is_empty() {
                debug!("🗑️  Workspace {} is now empty, cleaning up...", app.workspace_id);
                // Note: Keep workspace hub for replay buffer
            }
        }
    }

    /// Update app last seen timestamp
    pub fn update_last_seen(&self, app_id: &str) {
        if let Some(mut app) = self.apps.get_mut(app_id) {
            app.last_seen = chrono::Utc::now().timestamp_millis();
        }
    }

    /// Get or create workspace hub
    pub fn get_or_create_workspace(&self, workspace_id: &str) -> Arc<WorkspaceHub> {
        self.workspaces
            .entry(workspace_id.to_string())
            .or_insert_with(|| {
                debug!("🆕 Creating workspace hub: {}", workspace_id);
                Arc::new(WorkspaceHub::new(workspace_id.to_string(), self.replay_buffer_size))
            })
            .clone()
    }

    /// Get workspace hub (if exists)
    pub fn get_workspace(&self, workspace_id: &str) -> Option<Arc<WorkspaceHub>> {
        self.workspaces.get(workspace_id).map(|hub| hub.clone())
    }

    /// Get all apps in a workspace
    pub fn get_workspace_apps(&self, workspace_id: &str) -> Vec<String> {
        self.apps
            .iter()
            .filter(|entry| entry.value().workspace_id == workspace_id)
            .map(|entry| entry.key().clone())
            .collect()
    }

    /// Get app metadata
    pub fn get_app(&self, app_id: &str) -> Option<ConnectedApp> {
        self.apps.get(app_id).map(|app| app.clone())
    }

    /// Verify that a message came from the registered app key.
    pub fn verify_message_signature(&self, app_id: &str, message: &MessageEnvelope) -> Result<(), String> {
        let app = self
            .get_app(app_id)
            .ok_or_else(|| format!("App not registered: {}", app_id))?;
        verify_envelope_signature(&app.public_key, message).map_err(|e| format!("Invalid message signature: {}", e))?;
        self.record_message_progress(app_id, &app.public_key, message)
    }

    /// Verify a signed registration before binding a connection to an app id.
    pub fn verify_register_signature(
        &self,
        payload: &RegisterPayload,
        message: &MessageEnvelope,
    ) -> Result<(), String> {
        if message.msg_type != MessageType::Register {
            return Err("Expected register message".to_string());
        }
        if payload.app_id != message.source {
            return Err("Register source does not match app id".to_string());
        }
        verify_envelope_signature(&payload.public_key, message)
            .map_err(|e| format!("Invalid register signature: {}", e))?;
        self.record_register_progress(&payload.app_id, &payload.public_key, message)
    }

    fn reset_stale_message_state(&self, app_id: &str, public_key: &str) {
        let now = chrono::Utc::now().timestamp_millis();
        let should_remove = self
            .message_states
            .get(app_id)
            .map(|state| {
                state.public_key != public_key
                    || now.saturating_sub(state.last_timestamp) > MAX_APP_MESSAGE_REPLAY_STATE_TTL_MS
            })
            .unwrap_or(false);
        if should_remove {
            self.message_states.remove(app_id);
        }
    }

    fn record_register_progress(
        &self,
        app_id: &str,
        public_key: &str,
        message: &MessageEnvelope,
    ) -> Result<(), String> {
        let now = chrono::Utc::now().timestamp_millis();
        if message.timestamp > now + MAX_APP_MESSAGE_CLOCK_SKEW_MS {
            return Err(format!(
                "Signed register message timestamp is too far in the future for app: {}",
                app_id
            ));
        }
        if now.saturating_sub(message.timestamp) > MAX_APP_MESSAGE_AGE_MS {
            return Err(format!("Stale signed register message for app: {}", app_id));
        }

        match self.register_states.entry(app_id.to_string()) {
            Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let stale_state = now.saturating_sub(state.last_timestamp) > MAX_APP_MESSAGE_REPLAY_STATE_TTL_MS;
                if state.public_key != public_key {
                    if !stale_state {
                        return Err(format!(
                            "Register public key changed within replay window for app: {}",
                            app_id
                        ));
                    }
                    *state = AppMessageState {
                        public_key: public_key.to_string(),
                        last_seq: message.seq,
                        last_timestamp: message.timestamp,
                    };
                    return Ok(());
                }
                if message.seq <= state.last_seq {
                    return Err(format!(
                        "Replay or out-of-order signed register message for app: {} (seq {} <= {})",
                        app_id, message.seq, state.last_seq
                    ));
                }
                if message.timestamp < state.last_timestamp {
                    return Err(format!("Out-of-order signed register timestamp for app: {}", app_id));
                }
                state.last_seq = message.seq;
                state.last_timestamp = message.timestamp;
                Ok(())
            }
            Entry::Vacant(entry) => {
                entry.insert(AppMessageState {
                    public_key: public_key.to_string(),
                    last_seq: message.seq,
                    last_timestamp: message.timestamp,
                });
                Ok(())
            }
        }
    }

    fn record_message_progress(&self, app_id: &str, public_key: &str, message: &MessageEnvelope) -> Result<(), String> {
        if !matches!(
            message.msg_type,
            MessageType::Write | MessageType::Batch | MessageType::Delete
        ) {
            return Ok(());
        }

        let now = chrono::Utc::now().timestamp_millis();
        if message.timestamp > now + MAX_APP_MESSAGE_CLOCK_SKEW_MS {
            return Err(format!(
                "Signed app message timestamp is too far in the future for app: {}",
                app_id
            ));
        }
        if now.saturating_sub(message.timestamp) > MAX_APP_MESSAGE_AGE_MS {
            return Err(format!("Stale signed app message for app: {}", app_id));
        }

        match self.message_states.entry(app_id.to_string()) {
            Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                if state.public_key != public_key {
                    *state = AppMessageState {
                        public_key: public_key.to_string(),
                        last_seq: message.seq,
                        last_timestamp: message.timestamp,
                    };
                    return Ok(());
                }
                if message.seq <= state.last_seq {
                    return Err(format!(
                        "Replay or out-of-order signed app message for app: {} (seq {} <= {})",
                        app_id, message.seq, state.last_seq
                    ));
                }
                if message.timestamp < state.last_timestamp {
                    return Err(format!("Out-of-order signed app message timestamp for app: {}", app_id));
                }
                state.last_seq = message.seq;
                state.last_timestamp = message.timestamp;
                Ok(())
            }
            Entry::Vacant(entry) => {
                entry.insert(AppMessageState {
                    public_key: public_key.to_string(),
                    last_seq: message.seq,
                    last_timestamp: message.timestamp,
                });
                Ok(())
            }
        }
    }

    /// Broadcast message to workspace
    pub async fn broadcast(&self, app_id: &str, message: MessageEnvelope) -> Result<usize, String> {
        // Get app to find workspace
        let app = self
            .get_app(app_id)
            .ok_or_else(|| format!("App not registered: {}", app_id))?;

        // Update last seen
        self.update_last_seen(app_id);

        // Get workspace hub
        let workspace = self
            .get_workspace(&app.workspace_id)
            .ok_or_else(|| format!("Workspace not found: {}", app.workspace_id))?;

        // Broadcast message
        let count = workspace.broadcast(message).await;

        debug!("📡 Broadcast from {} to {} apps", app_id, count);

        Ok(count)
    }

    /// Handle ping - return pong
    pub fn handle_ping(&self, app_id: &str, ping_id: String) -> MessageEnvelope {
        self.update_last_seen(app_id);

        let payload = PongPayload {
            ping_id,
            server_time: chrono::Utc::now().timestamp_millis(),
        };

        MessageEnvelope::daemon(MessageType::Pong, serde_json::to_value(payload).unwrap())
            .with_target(app_id.to_string())
    }

    /// Handle app list request
    pub fn handle_app_list(&self, app_id: &str) -> Result<MessageEnvelope, String> {
        self.update_last_seen(app_id);

        // Get app to find workspace
        let app = self
            .get_app(app_id)
            .ok_or_else(|| format!("App not registered: {}", app_id))?;

        // Get all apps in same workspace
        let apps: Vec<AppInfo> = self
            .apps
            .iter()
            .filter(|entry| entry.value().workspace_id == app.workspace_id)
            .map(|entry| entry.value().to_app_info())
            .collect();

        let payload = AppListResponsePayload { apps };

        Ok(
            MessageEnvelope::daemon(MessageType::AppListResponse, serde_json::to_value(payload).unwrap())
                .with_target(app_id.to_string()),
        )
    }

    /// Create error message
    pub fn error_message(app_id: &str, code: &str, message: String) -> MessageEnvelope {
        let payload = ErrorPayload {
            code: code.to_string(),
            message,
            details: None,
        };

        MessageEnvelope::daemon(MessageType::Error, serde_json::to_value(payload).unwrap())
            .with_target(app_id.to_string())
    }

    /// Get statistics
    pub fn stats(&self) -> HubStats {
        HubStats {
            total_apps: self.apps.len(),
            total_workspaces: self.workspaces.len(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HubStats {
    pub total_apps: usize,
    pub total_workspaces: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::{sign_envelope, SigningContext};

    fn sign_test_envelope(context: &SigningContext, mut envelope: MessageEnvelope) -> MessageEnvelope {
        let signature = sign_envelope(context, &envelope).expect("sign envelope");
        envelope.signature = Some(signature);
        envelope
    }

    #[tokio::test]
    async fn test_hub_register_app() {
        let hub = Hub::new(100);

        let payload = RegisterPayload {
            app_id: "app1".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Browser,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: "test-public-key".to_string(),
        };

        let result = hub.register_app(payload).await;
        assert!(result.is_ok());

        let ack = result.unwrap();
        assert_eq!(ack.daemon_version, PROTOCOL_VERSION);
        assert_eq!(ack.connected_apps.len(), 0);
    }

    #[tokio::test]
    async fn test_hub_multiple_apps() {
        let hub = Hub::new(100);

        // Register first app
        let payload1 = RegisterPayload {
            app_id: "app1".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Browser,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: "test-public-key".to_string(),
        };
        hub.register_app(payload1).await.unwrap();

        // Register second app in same workspace
        let payload2 = RegisterPayload {
            app_id: "app2".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Desktop,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: "test-public-key".to_string(),
        };
        let ack2 = hub.register_app(payload2).await.unwrap();

        // Second app should see first app in connected_apps
        assert_eq!(ack2.connected_apps.len(), 1);
        assert_eq!(ack2.connected_apps[0], "app1");
    }

    #[tokio::test]
    async fn test_hub_rejects_duplicate_app_id() {
        let hub = Hub::new(100);

        let payload = RegisterPayload {
            app_id: "app1".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Browser,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: "test-public-key".to_string(),
        };

        hub.register_app(payload.clone()).await.unwrap();

        let error = hub.register_app(payload).await.unwrap_err();
        assert!(error.contains("already registered"));
    }

    #[tokio::test]
    async fn test_hub_rejects_replayed_signed_register() {
        let hub = Hub::new(100);
        let context = SigningContext::new("app1", "ws1", "user1").expect("signing context");
        let payload = RegisterPayload {
            app_id: "app1".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Browser,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: context.verifying_key_base64(),
        };
        let register = sign_test_envelope(
            &context,
            MessageEnvelope::new(
                MessageType::Register,
                "app1".to_string(),
                1,
                serde_json::to_value(payload.clone()).expect("register payload"),
            ),
        );

        hub.verify_register_signature(&payload, &register)
            .expect("first signed register should pass");
        hub.register_app(payload.clone()).await.expect("register app");

        let write = sign_test_envelope(
            &context,
            MessageEnvelope::new(
                MessageType::Write,
                "app1".to_string(),
                1,
                serde_json::json!({"docId": "doc1", "vectorClock": {"app1": 1}}),
            ),
        );
        hub.verify_message_signature("app1", &write)
            .expect("app message sequence is tracked separately from register sequence");

        hub.unregister_app("app1");
        let replay = hub.verify_register_signature(&payload, &register).unwrap_err();
        assert!(replay.contains("Replay or out-of-order signed register"));
    }

    #[tokio::test]
    async fn test_hub_broadcast() {
        let hub = Hub::new(100);

        // Register two apps
        let payload1 = RegisterPayload {
            app_id: "app1".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Browser,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: "test-public-key".to_string(),
        };
        hub.register_app(payload1).await.unwrap();

        let payload2 = RegisterPayload {
            app_id: "app2".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Desktop,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: "test-public-key".to_string(),
        };
        hub.register_app(payload2).await.unwrap();

        // Subscribe app2 to broadcasts
        let workspace = hub.get_workspace("ws1").unwrap();
        let mut rx = workspace.subscribe();

        // Broadcast from app1
        let message = MessageEnvelope::new(
            MessageType::Write,
            "app1".to_string(),
            1,
            serde_json::json!({"docId": "doc1", "data": "test"}),
        );

        let count = hub.broadcast("app1", message.clone()).await.unwrap();
        assert!(count > 0);

        // App2 should receive message
        let received = rx.recv().await.unwrap();
        assert_eq!(received.source, "app1");
        assert_eq!(received.seq, 1);
    }

    #[tokio::test]
    async fn test_hub_rejects_replayed_signed_app_message() {
        let hub = Hub::new(100);
        let context = SigningContext::new("app1", "ws1", "user1").expect("signing context");

        hub.register_app(RegisterPayload {
            app_id: "app1".to_string(),
            user_id: "user1".to_string(),
            workspace_id: "ws1".to_string(),
            app_type: AppType::Browser,
            platform: "darwin".to_string(),
            version: "1.0.0".to_string(),
            public_key: context.verifying_key_base64(),
        })
        .await
        .expect("register app");

        let first = sign_test_envelope(
            &context,
            MessageEnvelope::new(
                MessageType::Write,
                "app1".to_string(),
                1,
                serde_json::json!({"docId": "doc1", "vectorClock": {"app1": 1}}),
            ),
        );
        hub.verify_message_signature("app1", &first)
            .expect("first signed message should pass");

        let replay = hub.verify_message_signature("app1", &first).unwrap_err();
        assert!(replay.contains("Replay or out-of-order"));

        let second = sign_test_envelope(
            &context,
            MessageEnvelope::new(
                MessageType::Write,
                "app1".to_string(),
                2,
                serde_json::json!({"docId": "doc2", "vectorClock": {"app1": 2}}),
            ),
        );
        hub.verify_message_signature("app1", &second)
            .expect("higher sequence should pass");
    }
}
