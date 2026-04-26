//! Named Pipe Bridge for Windows
//!
//! Provides ultra-low latency IPC for native desktop apps on Windows.
//!
//! Performance:
//! - WebSocket: ~5ms latency
//! - Named Pipe: <2ms latency (2.5x faster!)
//!
//! Architecture:
//! ```text
//! Desktop App → Named Pipe → Bridge → Hub → WebSocket Apps
//!                    ↑
//!                < 2ms latency
//! ```
//!
//! Pipe Name:
//! \\.\pipe\DecentralisedDB\device-sync

#[cfg(target_os = "windows")]
use crate::hub::Hub;
#[cfg(target_os = "windows")]
use crate::types::{ensure_source_matches_registered_app, MessageEnvelope};
#[cfg(target_os = "windows")]
use std::io;
#[cfg(target_os = "windows")]
use std::os::windows::io::AsRawHandle;
#[cfg(target_os = "windows")]
use std::sync::Arc;
#[cfg(target_os = "windows")]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(target_os = "windows")]
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
#[cfg(target_os = "windows")]
use tokio::sync::broadcast;
#[cfg(target_os = "windows")]
use tracing::{debug, error, info};

#[cfg(target_os = "windows")]
const PIPE_NAME: &str = r"\\.\pipe\DecentralisedDB\device-sync";

#[cfg(target_os = "windows")]
type Handle = *mut core::ffi::c_void;
#[cfg(target_os = "windows")]
type Bool = i32;
#[cfg(target_os = "windows")]
type Dword = u32;
#[cfg(target_os = "windows")]
type Psid = *mut core::ffi::c_void;

#[cfg(target_os = "windows")]
const TOKEN_QUERY: Dword = 0x0008;
#[cfg(target_os = "windows")]
const TOKEN_USER_INFORMATION_CLASS: i32 = 1;

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SidAndAttributes {
    sid: Psid,
    attributes: u32,
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Clone, Copy)]
struct TokenUser {
    user: SidAndAttributes,
}

#[cfg(target_os = "windows")]
#[link(name = "advapi32")]
extern "system" {
    fn ImpersonateNamedPipeClient(hnamedpipe: Handle) -> Bool;
    fn OpenProcessToken(processhandle: Handle, desiredaccess: Dword, tokenhandle: *mut Handle) -> Bool;
    fn OpenThreadToken(threadhandle: Handle, desiredaccess: Dword, openasself: Bool, tokenhandle: *mut Handle) -> Bool;
    fn GetTokenInformation(
        tokenhandle: Handle,
        tokeninformationclass: i32,
        tokeninformation: *mut core::ffi::c_void,
        tokeninformationlength: Dword,
        returnlength: *mut Dword,
    ) -> Bool;
    fn RevertToSelf() -> Bool;
    fn EqualSid(psid1: Psid, psid2: Psid) -> Bool;
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(hobject: Handle) -> Bool;
    fn GetCurrentProcess() -> Handle;
    fn GetCurrentThread() -> Handle;
}

#[cfg(target_os = "windows")]
#[derive(Debug)]
struct OwnedHandle(Handle);

#[cfg(target_os = "windows")]
impl OwnedHandle {
    fn new(handle: Handle) -> Self {
        Self(handle)
    }

    fn raw(&self) -> Handle {
        self.0
    }
}

#[cfg(target_os = "windows")]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
#[derive(Debug)]
struct OwnedTokenUser {
    _buffer: Vec<u8>,
    sid: Psid,
}

#[cfg(target_os = "windows")]
impl OwnedTokenUser {
    fn sid(&self) -> Psid {
        self.sid
    }
}

#[cfg(target_os = "windows")]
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

#[cfg(target_os = "windows")]
fn read_token_user(token_handle: Handle) -> io::Result<OwnedTokenUser> {
    unsafe {
        let mut required_length: Dword = 0;
        let _ = GetTokenInformation(
            token_handle,
            TOKEN_USER_INFORMATION_CLASS,
            core::ptr::null_mut(),
            0,
            &mut required_length,
        );

        if required_length == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut buffer = vec![0u8; required_length as usize];
        if GetTokenInformation(
            token_handle,
            TOKEN_USER_INFORMATION_CLASS,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            required_length,
            &mut required_length,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }

        let token_user = core::ptr::read_unaligned(buffer.as_ptr() as *const TokenUser);
        Ok(OwnedTokenUser {
            _buffer: buffer,
            sid: token_user.user.sid,
        })
    }
}

#[cfg(target_os = "windows")]
fn read_current_process_user() -> io::Result<OwnedTokenUser> {
    unsafe {
        let mut token_handle: Handle = core::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) == 0 {
            return Err(io::Error::last_os_error());
        }

        let token_handle = OwnedHandle::new(token_handle);
        read_token_user(token_handle.raw())
    }
}

#[cfg(target_os = "windows")]
fn read_pipe_client_user(pipe: &tokio::net::windows::named_pipe::NamedPipeServer) -> io::Result<OwnedTokenUser> {
    unsafe {
        if ImpersonateNamedPipeClient(pipe.as_raw_handle() as Handle) == 0 {
            return Err(io::Error::last_os_error());
        }

        struct RevertGuard;

        impl Drop for RevertGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = RevertToSelf();
                }
            }
        }

        let _revert_guard = RevertGuard;

        let mut token_handle: Handle = core::ptr::null_mut();
        if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 0, &mut token_handle) == 0 {
            return Err(io::Error::last_os_error());
        }

        let token_handle = OwnedHandle::new(token_handle);
        read_token_user(token_handle.raw())
    }
}

#[cfg(target_os = "windows")]
fn verify_same_user_client(pipe: &tokio::net::windows::named_pipe::NamedPipeServer) -> io::Result<()> {
    let client_user = read_pipe_client_user(pipe)?;
    let process_user = read_current_process_user()?;

    unsafe {
        if EqualSid(client_user.sid(), process_user.sid()) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "named pipe client rejected: caller is not the same Windows user",
            ));
        }
    }

    Ok(())
}

/// Named Pipe bridge configuration
#[cfg(target_os = "windows")]
#[derive(Debug, Clone)]
pub struct NamedPipeConfig {
    /// Pipe name (default: \\.\pipe\DecentralisedDB\device-sync)
    pub pipe_name: String,

    /// Enable Named Pipe bridge
    pub enabled: bool,
}

#[cfg(target_os = "windows")]
impl Default for NamedPipeConfig {
    fn default() -> Self {
        Self {
            pipe_name: PIPE_NAME.to_string(),
            enabled: true,
        }
    }
}

/// Named Pipe bridge for Windows
#[cfg(target_os = "windows")]
pub struct NamedPipeBridge {
    pub config: NamedPipeConfig,
    hub: Arc<Hub>,
    shutdown_tx: broadcast::Sender<()>,
}

#[cfg(target_os = "windows")]
impl NamedPipeBridge {
    pub fn new(config: NamedPipeConfig, hub: Arc<Hub>) -> Self {
        let (shutdown_tx, _) = broadcast::channel(1);

        Self {
            config,
            hub,
            shutdown_tx,
        }
    }

    /// Start the Named Pipe bridge
    pub async fn start(self: Arc<Self>) -> Result<(), std::io::Error> {
        if !self.config.enabled {
            info!("Named Pipe bridge disabled");
            return Ok(());
        }

        info!("🚀 Named Pipe bridge starting: {}", self.config.pipe_name);

        let mut shutdown_rx = self.shutdown_tx.subscribe();

        loop {
            // Create server pipe instance
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true) // Security: local only
                .create(&self.config.pipe_name)?;

            info!("🎧 Named Pipe listening: {}", self.config.pipe_name);

            tokio::select! {
                result = server.connect() => {
                    match result {
                        Ok(()) => {
                            debug!("📱 Named Pipe connection accepted");

                            let bridge = self.clone();
                            tokio::spawn(async move {
                                if let Err(e) = bridge.handle_connection(server).await {
                                    error!("Named Pipe connection error: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            error!("Named Pipe connect error: {}", e);
                        }
                    }
                }

                _ = shutdown_rx.recv() => {
                    info!("Named Pipe bridge shutting down");
                    break;
                }
            }
        }

        Ok(())
    }

    /// Handle a single Named Pipe connection
    async fn handle_connection(
        &self,
        pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        verify_same_user_client(&pipe)?;

        let (reader, writer) = tokio::io::split(pipe);
        let mut reader = BufReader::new(reader);
        let mut writer = writer;

        let mut app_id: Option<String> = None;
        let mut workspace_rx: Option<broadcast::Receiver<MessageEnvelope>> = None;

        loop {
            let has_workspace_rx = workspace_rx.is_some();
            tokio::select! {
                // Read from client (newline-delimited JSON)
                result = read_capped_line(&mut reader, crate::types::MAX_MESSAGE_BYTES) => {
                    match result {
                        Ok(None) => {
                            // Connection closed
                            debug!("Named Pipe client disconnected");
                            break;
                        }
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
                                        error!("Error processing Named Pipe message: {}", e);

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
                        Err(e) => {
                            error!("Named Pipe read error: {}", e);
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

    /// Process a message from the Named Pipe client
    async fn process_message(
        &self,
        json_str: &str,
        app_id: &mut Option<String>,
        workspace_rx: &mut Option<broadcast::Receiver<MessageEnvelope>>,
    ) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
        crate::types::validate_raw_message_size(json_str)?;

        // Parse message envelope
        let envelope: MessageEnvelope = serde_json::from_str(json_str)?;
        crate::types::validate_message_envelope(&envelope)?;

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

// Stub implementations for non-Windows platforms
#[cfg(not(target_os = "windows"))]
#[derive(Debug, Clone, Default)]
pub struct NamedPipeConfig {
    #[allow(dead_code)]
    pub pipe_name: String,
    #[allow(dead_code)]
    pub enabled: bool,
}

#[cfg(not(target_os = "windows"))]
pub struct NamedPipeBridge;

#[cfg(not(target_os = "windows"))]
impl NamedPipeBridge {
    pub fn new(_config: NamedPipeConfig, _hub: std::sync::Arc<crate::hub::Hub>) -> Self {
        Self
    }

    pub async fn start(self: std::sync::Arc<Self>) -> Result<(), std::io::Error> {
        tracing::info!("Named Pipe bridge not available on this platform");
        Ok(())
    }

    pub fn shutdown(&self) {}
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncWriteExt, BufReader};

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
    fn test_pipe_name_format() {
        let config = NamedPipeConfig::default();
        assert!(config.pipe_name.starts_with(r"\\.\pipe\"));
    }

    #[test]
    fn test_config_enabled_by_default() {
        let config = NamedPipeConfig::default();
        assert!(config.enabled);
    }
}
