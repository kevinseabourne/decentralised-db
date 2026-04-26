//! Unix Domain Socket Bridge
//!
//! Provides ultra-low latency IPC for native desktop apps on macOS/Linux.
//!
//! Performance:
//! - WebSocket: ~5ms latency
//! - Unix Domain Socket: <1ms latency (5x faster!)
//!
//! Architecture:
//! ```text
//! Desktop App → UDS → Bridge → Hub → WebSocket Apps
//!                ↑
//!            < 1ms latency
//! ```
//!
//! Socket Location (macOS):
//! ~/Library/Application Support/DecentralisedDB/device-sync.sock

use crate::hub::Hub;
use crate::types::{
    ensure_source_matches_registered_app, validate_message_envelope, validate_raw_message_size, MessageEnvelope,
};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;
use tracing::{debug, error, info};

#[cfg(unix)]
fn authorize_local_peer(stream: &UnixStream) -> io::Result<()> {
    let peer_cred = stream.peer_cred()?;
    let daemon_uid = unsafe { libc::geteuid() };

    if peer_cred.uid() != daemon_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "socket peer uid {} does not match daemon uid {}",
                peer_cred.uid(),
                daemon_uid
            ),
        ));
    }

    Ok(())
}

/// Unix Domain Socket bridge configuration
#[derive(Debug, Clone)]
pub struct UdsConfig {
    /// Socket file path
    pub socket_path: PathBuf,

    /// Enable UDS bridge
    pub enabled: bool,
}

impl Default for UdsConfig {
    fn default() -> Self {
        Self {
            socket_path: Self::default_socket_path(),
            enabled: true,
        }
    }
}

impl UdsConfig {
    /// Get default socket path for the platform
    pub fn default_socket_path() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(format!(
                "{}/Library/Application Support/DecentralisedDB/device-sync.sock",
                home
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(format!("{}/.local/share/DecentralisedDB/device-sync.sock", home))
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            PathBuf::from("/tmp/device-sync.sock")
        }
    }
}

/// Unix Domain Socket bridge
pub struct UdsBridge {
    pub config: UdsConfig,
    hub: Arc<Hub>,
    shutdown_tx: broadcast::Sender<()>,
}

impl UdsBridge {
    pub fn new(config: UdsConfig, hub: Arc<Hub>) -> Self {
        let (shutdown_tx, _) = broadcast::channel(1);

        Self {
            config,
            hub,
            shutdown_tx,
        }
    }

    /// Start the UDS bridge
    pub async fn start(self: Arc<Self>) -> Result<(), std::io::Error> {
        if !self.config.enabled {
            info!("Unix Domain Socket bridge disabled");
            return Ok(());
        }

        // Ensure parent directory exists
        if let Some(parent) = self.config.socket_path.parent() {
            let parent_existed = parent.exists();
            tokio::fs::create_dir_all(parent).await?;

            if !parent_existed {
                use std::os::unix::fs::PermissionsExt;
                let perms = std::fs::Permissions::from_mode(0o700);
                std::fs::set_permissions(parent, perms)?;
            }
        }

        // Remove old socket if exists
        if self.config.socket_path.exists() {
            tokio::fs::remove_file(&self.config.socket_path).await?;
        }

        // Create Unix listener
        let listener = UnixListener::bind(&self.config.socket_path)?;

        info!(
            "🚀 Unix Domain Socket bridge listening on: {:?}",
            self.config.socket_path
        );

        // Set socket permissions (user only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&self.config.socket_path, perms)?;
        }

        let mut shutdown_rx = self.shutdown_tx.subscribe();

        // Accept connections
        loop {
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok((stream, addr)) => {
                            if let Err(e) = authorize_local_peer(&stream) {
                                error!("UDS peer rejected from {:?}: {}", addr, e);
                                continue;
                            }

                            debug!("📱 UDS connection from: {:?}", addr);

                            let bridge = self.clone();
                            tokio::spawn(async move {
                                if let Err(e) = bridge.handle_connection(stream).await {
                                    error!("UDS connection error: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            error!("UDS accept error: {}", e);
                        }
                    }
                }

                _ = shutdown_rx.recv() => {
                    info!("UDS bridge shutting down");
                    break;
                }
            }
        }

        // Cleanup socket file
        let _ = tokio::fs::remove_file(&self.config.socket_path).await;

        Ok(())
    }

    /// Handle a single UDS connection
    async fn handle_connection(&self, stream: UnixStream) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        let mut app_id: Option<String> = None;
        let mut workspace_rx: Option<broadcast::Receiver<MessageEnvelope>> = None;

        loop {
            let has_workspace_rx = workspace_rx.is_some();
            tokio::select! {
                // Read from client (newline-delimited JSON)
                result = read_capped_line(&mut reader, crate::types::MAX_MESSAGE_BYTES) => {
                    match result {
                        Ok(Some(line)) => {
                            // Process message
                            let line = line.trim();
                            if !line.is_empty() {
                                match self.process_message(line, &mut app_id, &mut workspace_rx).await {
                                    Ok(Some(response)) => {
                                        // Send response
                                        writer.write_all(response.as_bytes()).await?;
                                        writer.write_all(b"\n").await?;
                                        writer.flush().await?;
                                    }
                                    Ok(None) => {
                                        // No response needed
                                    }
                                    Err(e) => {
                                        error!("Error processing UDS message: {}", e);

                                        // Send error response
                                        let error_msg = serde_json::json!({
                                            "version": "1.0.0",
                                            "type": "error",
                                            "payload": {
                                                "code": "PROCESSING_ERROR",
                                                "message": e.to_string()
                                            }
                                        });

                                        writer.write_all(error_msg.to_string().as_bytes()).await?;
                                        writer.write_all(b"\n").await?;
                                        writer.flush().await?;
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            // Connection closed
                            debug!("UDS client disconnected");
                            break;
                        }
                        Err(e) => {
                            error!("UDS read error: {}", e);
                            break;
                        }
                    }
                }

                // Broadcast from workspace
                msg = async {
                    workspace_rx
                        .as_mut()
                        .expect("workspace receiver is checked before polling")
                        .recv()
                        .await
                        .ok()
                }, if has_workspace_rx => {
                    if let Some(broadcast_msg) = msg {
                        // Don't echo back to sender
                        if let Some(ref current_app_id) = app_id {
                            if broadcast_msg.source == *current_app_id {
                                continue;
                            }
                        }

                        // Send to client
                        let json = serde_json::to_string(&broadcast_msg)?;
                        writer.write_all(json.as_bytes()).await?;
                        writer.write_all(b"\n").await?;
                        writer.flush().await?;
                    }
                }
            }
        }

        // Cleanup
        if let Some(app_id) = app_id {
            self.hub.unregister_app(&app_id);
        }

        Ok(())
    }

    /// Process a message from the UDS client
    async fn process_message(
        &self,
        json_str: &str,
        app_id: &mut Option<String>,
        workspace_rx: &mut Option<broadcast::Receiver<MessageEnvelope>>,
    ) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
        validate_raw_message_size(json_str)?;

        // Parse message envelope
        let envelope: MessageEnvelope = serde_json::from_str(json_str)?;
        validate_message_envelope(&envelope)?;

        match envelope.msg_type {
            crate::types::MessageType::Register => {
                if app_id.is_some() {
                    return Err("Connection is already registered".into());
                }

                let payload: crate::types::RegisterPayload = serde_json::from_value(envelope.payload.clone())?;
                if payload.app_id != envelope.source {
                    return Err("Register source does not match app id".into());
                }
                self.hub.verify_register_signature(&payload, &envelope)?;

                // Register with hub
                let ack = self
                    .hub
                    .register_app(payload.clone())
                    .await
                    .map_err(|e| format!("Registration failed: {}", e))?;

                // Store app_id
                *app_id = Some(payload.app_id.clone());

                // Subscribe to workspace
                let workspace = self.hub.get_or_create_workspace(&payload.workspace_id);
                *workspace_rx = Some(workspace.subscribe());

                // Send ACK
                let response =
                    MessageEnvelope::daemon(crate::types::MessageType::RegisterAck, serde_json::to_value(ack)?)
                        .with_target(payload.app_id);

                Ok(Some(serde_json::to_string(&response)?))
            }

            crate::types::MessageType::Write | crate::types::MessageType::Batch | crate::types::MessageType::Delete => {
                let current_app_id = app_id.as_ref().ok_or("App not registered")?;
                ensure_source_matches_registered_app(&envelope, current_app_id)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                self.hub
                    .verify_message_signature(current_app_id, &envelope)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;

                // Broadcast via hub
                let count = self
                    .hub
                    .broadcast(current_app_id, envelope.clone())
                    .await
                    .map_err(|e| format!("Broadcast failed: {}", e))?;

                // Send ACK
                let ack = crate::types::AckPayload {
                    ack_seq: envelope.seq,
                    broadcast_count: count,
                };

                let response = MessageEnvelope::daemon(crate::types::MessageType::Ack, serde_json::to_value(ack)?)
                    .with_target(current_app_id.clone());

                Ok(Some(serde_json::to_string(&response)?))
            }

            crate::types::MessageType::Ping => {
                let current_app_id = app_id.as_ref().ok_or("App not registered")?;
                ensure_source_matches_registered_app(&envelope, current_app_id)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                self.hub
                    .verify_message_signature(current_app_id, &envelope)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;

                let ping_payload: crate::types::PingPayload = serde_json::from_value(envelope.payload)?;

                let pong = self.hub.handle_ping(current_app_id, ping_payload.ping_id);

                Ok(Some(serde_json::to_string(&pong)?))
            }

            crate::types::MessageType::AppList => {
                let current_app_id = app_id.as_ref().ok_or("App not registered")?;
                ensure_source_matches_registered_app(&envelope, current_app_id)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
                self.hub
                    .verify_message_signature(current_app_id, &envelope)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;

                let response = self
                    .hub
                    .handle_app_list(current_app_id)
                    .map_err(|e| format!("Failed to get app list: {}", e))?;

                Ok(Some(serde_json::to_string(&response)?))
            }

            _ => Err(format!("Unsupported message type: {:?}", envelope.msg_type).into()),
        }
    }

    /// Shutdown the bridge
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }
}

async fn read_capped_line<R>(reader: &mut R, max_bytes: usize) -> io::Result<Option<String>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut buffer = Vec::new();

    loop {
        let available = reader.fill_buf().await?;

        if available.is_empty() {
            return if buffer.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unterminated line before EOF",
                ))
            };
        }

        let newline_offset = available.iter().position(|byte| *byte == b'\n');
        let bytes_to_consume = newline_offset.map_or(available.len(), |offset| offset + 1);
        let bytes_to_copy = newline_offset.unwrap_or(bytes_to_consume);

        if buffer.len() + bytes_to_copy > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("line exceeds {} byte limit", max_bytes),
            ));
        }

        buffer.extend_from_slice(&available[..bytes_to_copy]);
        reader.consume(bytes_to_consume);

        if newline_offset.is_some() {
            break;
        }
    }

    String::from_utf8(buffer)
        .map(Some)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8 line: {error}")))
}

impl Drop for UdsBridge {
    fn drop(&mut self) {
        // Cleanup socket file
        let _ = std::fs::remove_file(&self.config.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::{sign_envelope, SigningContext};
    use crate::{AppType, Hub, MessageType, RegisterPayload};
    use tokio::io::{duplex, AsyncWriteExt, BufReader};

    fn signed_envelope(context: &SigningContext, mut envelope: MessageEnvelope) -> MessageEnvelope {
        let signature = sign_envelope(context, &envelope).expect("sign envelope");
        envelope.signature = Some(signature);
        envelope
    }

    fn register_envelope(app_id: &str, workspace_id: &str, context: &SigningContext) -> MessageEnvelope {
        let payload = RegisterPayload {
            app_id: app_id.to_string(),
            user_id: "test-user".to_string(),
            workspace_id: workspace_id.to_string(),
            app_type: AppType::Desktop,
            platform: "test".to_string(),
            version: "1.0.0".to_string(),
            public_key: context.verifying_key_base64(),
        };
        signed_envelope(
            context,
            MessageEnvelope::new(
                MessageType::Register,
                app_id.to_string(),
                1,
                serde_json::to_value(payload).expect("register payload"),
            ),
        )
    }

    #[tokio::test]
    async fn test_read_capped_line_accepts_exact_limit() {
        let (mut writer, reader) = duplex(16);
        let mut reader = BufReader::new(reader);

        let writer_task = tokio::spawn(async move {
            writer.write_all(b"abcd\n").await.unwrap();
            writer.shutdown().await.unwrap();
        });

        let line = read_capped_line(&mut reader, 4).await.unwrap().unwrap();
        assert_eq!(line, "abcd");
        assert!(read_capped_line(&mut reader, 4).await.unwrap().is_none());

        writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_capped_line_rejects_oversized_line() {
        let (mut writer, reader) = duplex(16);
        let mut reader = BufReader::new(reader);

        let writer_task = tokio::spawn(async move {
            writer.write_all(b"abcde").await.unwrap();
            writer.shutdown().await.unwrap();
        });

        let error = read_capped_line(&mut reader, 4)
            .await
            .expect_err("oversized line should fail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_capped_line_rejects_unterminated_line() {
        let (mut writer, reader) = duplex(16);
        let mut reader = BufReader::new(reader);

        let writer_task = tokio::spawn(async move {
            writer.write_all(b"abcd").await.unwrap();
            writer.shutdown().await.unwrap();
        });

        let error = read_capped_line(&mut reader, 4)
            .await
            .expect_err("unterminated line should fail");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

        writer_task.await.unwrap();
    }

    #[test]
    fn test_default_socket_path_macos() {
        #[cfg(target_os = "macos")]
        {
            let path = UdsConfig::default_socket_path();
            assert!(path.to_string_lossy().contains("Library/Application Support"));
            assert!(path.to_string_lossy().contains("device-sync.sock"));
        }
    }

    #[test]
    fn test_uds_config_default() {
        let config = UdsConfig::default();
        assert!(config.enabled);
        assert!(config.socket_path.to_string_lossy().contains("device-sync.sock"));
    }

    #[tokio::test]
    async fn test_process_message_rejects_re_register_on_same_connection() {
        let bridge = UdsBridge::new(UdsConfig::default(), Arc::new(Hub::new(100)));
        let mut app_id = None;
        let mut workspace_rx = None;

        let app_one_context = SigningContext::new("app-one", "ws-1", "test-user").expect("signing context");
        let app_one_register = register_envelope("app-one", "ws-1", &app_one_context);
        bridge
            .process_message(
                &serde_json::to_string(&app_one_register).expect("register json"),
                &mut app_id,
                &mut workspace_rx,
            )
            .await
            .expect("first register should succeed");

        let app_two_context = SigningContext::new("app-two", "ws-1", "test-user").expect("signing context");
        let mut app_two_register = register_envelope("app-two", "ws-1", &app_two_context);
        app_two_register.seq = 2;
        app_two_register = signed_envelope(&app_two_context, app_two_register);
        let error = bridge
            .process_message(
                &serde_json::to_string(&app_two_register).expect("register json"),
                &mut app_id,
                &mut workspace_rx,
            )
            .await
            .expect_err("second register should fail");

        assert!(error.to_string().contains("already registered"));
    }

    #[tokio::test]
    async fn test_process_message_rejects_spoofed_source_after_registration() {
        let bridge = UdsBridge::new(UdsConfig::default(), Arc::new(Hub::new(100)));
        let mut app_id = None;
        let mut workspace_rx = None;

        let app_one_context = SigningContext::new("app-one", "ws-1", "test-user").expect("signing context");
        let app_one_register = register_envelope("app-one", "ws-1", &app_one_context);
        bridge
            .process_message(
                &serde_json::to_string(&app_one_register).expect("register json"),
                &mut app_id,
                &mut workspace_rx,
            )
            .await
            .expect("register should succeed");

        let spoofed_write = signed_envelope(
            &app_one_context,
            MessageEnvelope::new(
                MessageType::Write,
                "app-two".to_string(),
                2,
                serde_json::json!({
                    "docId": "doc-1",
                    "data": {"spoof": true},
                    "vectorClock": {"app-one": 1},
                    "checksum": "abc123"
                }),
            ),
        );
        let error = bridge
            .process_message(
                &serde_json::to_string(&spoofed_write).expect("write json"),
                &mut app_id,
                &mut workspace_rx,
            )
            .await
            .expect_err("spoofed write should fail");

        assert!(error.to_string().contains("does not match registered app"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_authorize_local_peer_accepts_same_uid() {
        let (stream_a, _stream_b) = UnixStream::pair().expect("create unix pair");
        authorize_local_peer(&stream_a).expect("same-user peer should be accepted");
    }
}
