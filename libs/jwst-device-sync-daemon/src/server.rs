/*!
 * Device Sync Server
 *
 * Axum HTTP server with WebSocket endpoint for device-level sync.
 *
 * Endpoints:
 * - GET /health - Health check
 * - GET /ws - WebSocket upgrade for sync protocol
 */

use crate::hub::Hub;
use crate::types::{
    ensure_source_matches_registered_app, error_codes, validate_message_envelope, validate_raw_message_size,
    AckPayload, MessageEnvelope, MessageType, PingPayload, RegisterPayload, MAX_MESSAGE_BYTES, PROTOCOL_VERSION,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Json, Response},
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use tokio::sync::broadcast;
use tower_http::trace::TraceLayer;
use tracing::{debug, error, info, warn};

#[derive(Clone, Debug, Default)]
pub struct WebSocketAccessPolicy {
    auth_token: Option<String>,
}

impl WebSocketAccessPolicy {
    pub fn new(auth_token: Option<String>) -> Self {
        Self { auth_token }
    }

    fn authorize(&self, remote_ip: IpAddr, headers: &HeaderMap, _query: &WsAuthQuery) -> Result<(), &'static str> {
        if !has_allowed_browser_origin(headers) {
            return Err("websocket origin not allowed");
        }

        match self.auth_token.as_deref() {
            Some(expected_token) => {
                let provided_token = bearer_token_from_headers(headers);
                if provided_token == Some(expected_token) {
                    Ok(())
                } else {
                    Err("websocket auth token missing or invalid")
                }
            }
            None if is_loopback_ip(remote_ip) => Ok(()),
            None => Err("remote websocket connections require a configured auth token"),
        }
    }
}

#[derive(Debug)]
struct ClientMessageError {
    code: &'static str,
    message: String,
}

impl ClientMessageError {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            code: error_codes::INVALID_MESSAGE,
            message: message.into(),
        }
    }

    fn auth(message: impl Into<String>) -> Self {
        Self {
            code: error_codes::AUTH_FAILED,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ClientMessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ClientMessageError {}

#[derive(Clone, Debug, Default, Deserialize)]
struct WsAuthQuery {}

fn bearer_token_from_headers(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?;
    let value = value.to_str().ok()?;
    value.strip_prefix("Bearer ")
}

fn has_allowed_browser_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    let origin = origin.trim_end_matches('/');

    [
        "http://localhost",
        "https://localhost",
        "http://127.0.0.1",
        "https://127.0.0.1",
        "http://[::1]",
        "https://[::1]",
        "tauri://localhost",
        "capacitor://localhost",
    ]
    .iter()
    .any(|allowed_origin| {
        origin == *allowed_origin
            || origin
                .strip_prefix(allowed_origin)
                .is_some_and(|suffix| suffix.starts_with(':'))
    })
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|mapped| mapped.is_loopback()),
    }
}

/// Server state shared across handlers
#[derive(Clone)]
pub struct ServerState {
    pub hub: Hub,
    pub ws_access: WebSocketAccessPolicy,
}

/// Device sync server
pub struct DeviceSyncServer {
    port: u16,
    bind: String,
    state: ServerState,
}

impl DeviceSyncServer {
    pub fn new(port: u16, bind: String, replay_buffer_size: usize) -> Self {
        Self::new_with_auth(port, bind, replay_buffer_size, None)
    }

    pub fn new_with_auth(port: u16, bind: String, replay_buffer_size: usize, auth_token: Option<String>) -> Self {
        let hub = Hub::new(replay_buffer_size);

        Self {
            port,
            bind,
            state: ServerState {
                hub,
                ws_access: WebSocketAccessPolicy::new(auth_token),
            },
        }
    }

    /// Get reference to the hub (for UDS bridge)
    pub fn hub(&self) -> std::sync::Arc<Hub> {
        std::sync::Arc::new(self.state.hub.clone())
    }

    /// Run server
    pub async fn run(self) -> anyhow::Result<()> {
        let app = Router::new()
            .route("/health", get(health_handler))
            .route("/ws", get(ws_handler))
            .layer(TraceLayer::new_for_http())
            .with_state(self.state);

        let addr = format!("{}:{}", self.bind, self.port);
        let listener = tokio::net::TcpListener::bind(&addr).await?;

        info!("🎧 Listening on {}", addr);

        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;

        Ok(())
    }
}

/// Health check endpoint
async fn health_handler() -> Json<serde_json::Value> {
    Json(json!({
        "status": "healthy",
        "version": PROTOCOL_VERSION,
    }))
}

/// WebSocket upgrade handler
async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    Query(auth_query): Query<WsAuthQuery>,
    headers: HeaderMap,
    State(state): State<ServerState>,
) -> Response {
    if let Err(reason) = state.ws_access.authorize(remote_addr.ip(), &headers, &auth_query) {
        warn!("Rejected websocket upgrade from {}: {}", remote_addr, reason);
        return (StatusCode::UNAUTHORIZED, reason).into_response();
    }

    ws.max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(|socket| handle_websocket(socket, state))
}

/// Handle WebSocket connection
async fn handle_websocket(socket: WebSocket, state: ServerState) {
    let (mut sender, mut receiver) = socket.split();

    // Connection state
    let mut app_id: Option<String> = None;
    let mut workspace_rx: Option<broadcast::Receiver<MessageEnvelope>> = None;

    // Process incoming messages
    loop {
        let has_workspace_rx = workspace_rx.is_some();
        tokio::select! {
            // Handle incoming client messages
            incoming = receiver.next() => {
                let Some(incoming) = incoming else {
                    debug!("Client websocket stream ended");
                    break;
                };

                let msg = match incoming {
                    Ok(msg) => msg,
                    Err(e) => {
                        warn!("Websocket read error: {}", e);
                        break;
                    }
                };

                match msg {
                    Message::Text(text) => {
                        match handle_client_message(&text, &state, &mut app_id, &mut workspace_rx).await {
                            Ok(Some(response)) => {
                                if let Err(e) = sender.send(Message::Text(response)).await {
                                    error!("Failed to send response: {}", e);
                                    break;
                                }
                            }
                            Ok(None) => {
                                // No response needed
                            }
                            Err(e) => {
                                error!("Error handling message: {}", e);
                                let error_msg = Hub::error_message(
                                    app_id.as_deref().unwrap_or("unknown"),
                                    e.code,
                                    e.message,
                                );
                                if let Ok(json) = serde_json::to_string(&error_msg) {
                                    let _ = sender.send(Message::Text(json)).await;
                                }
                            }
                        }
                    }
                    Message::Binary(_) => {
                        warn!("Received binary message, ignoring");
                    }
                    Message::Ping(data) => {
                        let _ = sender.send(Message::Pong(data)).await;
                    }
                    Message::Pong(_) => {
                        // Ignore pongs
                    }
                    Message::Close(_) => {
                        debug!("Client closed connection");
                        break;
                    }
                }
            }

            // Handle workspace broadcasts
            Ok(broadcast_msg) = async {
                workspace_rx
                    .as_mut()
                    .expect("workspace receiver is checked before polling")
                    .recv()
                    .await
            }, if has_workspace_rx => {
                // Don't echo messages back to sender
                if let Some(ref current_app_id) = app_id {
                    if broadcast_msg.source == *current_app_id {
                        continue;
                    }
                }

                // Send broadcast to client
                match serde_json::to_string(&broadcast_msg) {
                    Ok(json) => {
                        if let Err(e) = sender.send(Message::Text(json)).await {
                            error!("Failed to send broadcast: {}", e);
                            break;
                        }
                    }
                    Err(e) => {
                        error!("Failed to serialize broadcast: {}", e);
                    }
                }
            }

            else => {
                break;
            }
        }
    }

    // Cleanup on disconnect
    if let Some(app_id) = app_id {
        state.hub.unregister_app(&app_id);
    }
}

/// Handle client message
async fn handle_client_message(
    text: &str,
    state: &ServerState,
    app_id: &mut Option<String>,
    workspace_rx: &mut Option<broadcast::Receiver<MessageEnvelope>>,
) -> Result<Option<String>, ClientMessageError> {
    validate_raw_message_size(text).map_err(ClientMessageError::invalid)?;

    // Parse message envelope
    let envelope: MessageEnvelope =
        serde_json::from_str(text).map_err(|e| ClientMessageError::invalid(format!("Invalid JSON: {}", e)))?;
    validate_message_envelope(&envelope).map_err(ClientMessageError::invalid)?;

    match envelope.msg_type {
        MessageType::Register => {
            if app_id.is_some() {
                return Err(ClientMessageError::auth("Connection is already registered"));
            }

            // Parse registration payload
            let payload: RegisterPayload = serde_json::from_value(envelope.payload.clone())
                .map_err(|e| ClientMessageError::invalid(format!("Invalid register payload: {}", e)))?;

            if envelope.source != payload.app_id {
                return Err(ClientMessageError::auth(format!(
                    "Register source '{}' does not match payload app_id '{}'",
                    envelope.source, payload.app_id
                )));
            }
            state
                .hub
                .verify_register_signature(&payload, &envelope)
                .map_err(ClientMessageError::auth)?;

            // Register app
            let ack = state
                .hub
                .register_app(payload.clone())
                .await
                .map_err(|e| ClientMessageError::auth(format!("Registration failed: {}", e)))?;

            // Store app_id for this connection
            *app_id = Some(payload.app_id.clone());

            // Subscribe to workspace broadcasts
            let workspace = state.hub.get_or_create_workspace(&payload.workspace_id);
            *workspace_rx = Some(workspace.subscribe());

            // Send registration ACK
            let response = MessageEnvelope::daemon(MessageType::RegisterAck, serde_json::to_value(ack).unwrap())
                .with_target(payload.app_id);

            Ok(Some(serde_json::to_string(&response).unwrap()))
        }

        MessageType::Write | MessageType::Batch | MessageType::Delete => {
            // Verify app is registered
            let current_app_id = app_id
                .as_ref()
                .ok_or_else(|| ClientMessageError::auth("App not registered"))?;
            ensure_source_matches_registered_app(&envelope, current_app_id).map_err(ClientMessageError::auth)?;
            state
                .hub
                .verify_message_signature(current_app_id, &envelope)
                .map_err(ClientMessageError::auth)?;

            // Broadcast message to workspace
            let count = state
                .hub
                .broadcast(current_app_id, envelope.clone())
                .await
                .map_err(|e| ClientMessageError::invalid(format!("Broadcast failed: {}", e)))?;

            // Send ACK
            let ack = AckPayload {
                ack_seq: envelope.seq,
                broadcast_count: count,
            };

            let response = MessageEnvelope::daemon(MessageType::Ack, serde_json::to_value(ack).unwrap())
                .with_target(current_app_id.clone());

            Ok(Some(serde_json::to_string(&response).unwrap()))
        }

        MessageType::Ping => {
            let current_app_id = app_id
                .as_ref()
                .ok_or_else(|| ClientMessageError::auth("App not registered"))?;
            ensure_source_matches_registered_app(&envelope, current_app_id).map_err(ClientMessageError::auth)?;
            state
                .hub
                .verify_message_signature(current_app_id, &envelope)
                .map_err(ClientMessageError::auth)?;

            let ping_payload: PingPayload = serde_json::from_value(envelope.payload.clone())
                .map_err(|e| ClientMessageError::invalid(format!("Invalid ping payload: {}", e)))?;

            let pong = state.hub.handle_ping(current_app_id, ping_payload.ping_id);

            Ok(Some(serde_json::to_string(&pong).unwrap()))
        }

        MessageType::AppList => {
            let current_app_id = app_id
                .as_ref()
                .ok_or_else(|| ClientMessageError::auth("App not registered"))?;
            ensure_source_matches_registered_app(&envelope, current_app_id).map_err(ClientMessageError::auth)?;
            state
                .hub
                .verify_message_signature(current_app_id, &envelope)
                .map_err(ClientMessageError::auth)?;

            let response = state
                .hub
                .handle_app_list(current_app_id)
                .map_err(|e| ClientMessageError::invalid(format!("Failed to get app list: {}", e)))?;

            Ok(Some(serde_json::to_string(&response).unwrap()))
        }

        _ => Err(ClientMessageError::invalid(format!(
            "Unsupported message type: {:?}",
            envelope.msg_type
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::{sign_envelope, SigningContext};
    use futures_util::{SinkExt, StreamExt};
    use tokio::time::{sleep, timeout, Duration};
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{client::IntoClientRequest, http::HeaderValue, Error as TungsteniteError, Message},
    };

    fn allocate_test_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral port")
            .local_addr()
            .expect("read local addr")
            .port()
    }

    async fn wait_for_health(port: u16) {
        let url = format!("http://127.0.0.1:{port}/health");
        for _ in 0..20 {
            if reqwest::get(&url).await.is_ok() {
                return;
            }
            sleep(Duration::from_millis(25)).await;
        }

        panic!("Timed out waiting for test server on port {port}");
    }

    async fn spawn_test_server(auth_token: Option<&str>) -> (u16, tokio::task::JoinHandle<()>) {
        let port = allocate_test_port();
        let server =
            DeviceSyncServer::new_with_auth(port, "127.0.0.1".to_string(), 100, auth_token.map(str::to_string));

        let handle = tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_health(port).await;
        (port, handle)
    }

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
            app_type: crate::types::AppType::Browser,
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

    async fn register_socket(
        url: &str,
        app_id: &str,
        workspace_id: &str,
    ) -> (
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        SigningContext,
    ) {
        let (mut socket, _) = connect_async(url).await.expect("connect websocket");
        let context = SigningContext::new(app_id, workspace_id, "test-user").expect("signing context");
        let register_msg = register_envelope(app_id, workspace_id, &context);

        socket
            .send(Message::Text(
                serde_json::to_string(&register_msg).expect("register json"),
            ))
            .await
            .expect("send register");

        let ack = socket.next().await.expect("register ack").expect("read register ack");
        let ack_json: serde_json::Value = serde_json::from_str(ack.to_text().expect("ack text")).expect("ack json");
        assert_eq!(ack_json["type"], "register_ack");
        (socket, context)
    }

    #[test]
    fn test_ws_access_policy_rejects_remote_without_token() {
        let policy = WebSocketAccessPolicy::default();
        let err = policy
            .authorize(
                "10.10.10.10".parse().expect("parse ip"),
                &HeaderMap::new(),
                &WsAuthQuery::default(),
            )
            .expect_err("remote ip should be rejected without auth");

        assert_eq!(err, "remote websocket connections require a configured auth token");
    }

    #[test]
    fn test_ws_access_policy_accepts_matching_bearer_token() {
        let policy = WebSocketAccessPolicy::new(Some("secret-token".to_string()));
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer secret-token"));

        assert!(policy
            .authorize(
                "10.10.10.10".parse().expect("parse ip"),
                &headers,
                &WsAuthQuery::default(),
            )
            .is_ok());
    }

    #[test]
    fn test_ws_access_policy_rejects_non_local_origin() {
        let policy = WebSocketAccessPolicy::default();
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));

        let err = policy
            .authorize(
                "127.0.0.1".parse().expect("parse ip"),
                &headers,
                &WsAuthQuery::default(),
            )
            .expect_err("cross-site browser origin should be rejected");

        assert_eq!(err, "websocket origin not allowed");
    }

    #[test]
    fn test_ws_access_policy_rejects_lookalike_localhost_origin() {
        let policy = WebSocketAccessPolicy::default();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost.attacker.tld"),
        );

        let err = policy
            .authorize(
                "127.0.0.1".parse().expect("parse ip"),
                &headers,
                &WsAuthQuery::default(),
            )
            .expect_err("lookalike localhost origin should be rejected");

        assert_eq!(err, "websocket origin not allowed");
    }

    #[tokio::test]
    async fn test_server_state_creation() {
        let hub = Hub::new(100);
        let state = ServerState {
            hub,
            ws_access: WebSocketAccessPolicy::default(),
        };

        let stats = state.hub.stats();
        assert_eq!(stats.total_apps, 0);
        assert_eq!(stats.total_workspaces, 0);
    }

    #[tokio::test]
    async fn test_ws_upgrade_requires_auth_token_when_configured() {
        let (port, handle) = spawn_test_server(Some("integration-secret")).await;
        let missing_token_url = format!("ws://127.0.0.1:{port}/ws");

        for url in [
            missing_token_url,
            format!("ws://127.0.0.1:{port}/ws?access_token=wrong"),
        ] {
            let err = connect_async(url).await.expect_err("upgrade should fail");
            match err {
                TungsteniteError::Http(response) => assert_eq!(response.status(), StatusCode::UNAUTHORIZED),
                other => panic!("expected http auth failure, got {other:?}"),
            }
        }

        let valid_token_url = format!("ws://127.0.0.1:{port}/ws");
        let mut request = valid_token_url.into_client_request().expect("client request");
        request.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer integration-secret"),
        );
        let (mut socket, _) = connect_async(request).await.expect("connect websocket");
        let context = SigningContext::new("secure-app", "secure-workspace", "test-user").expect("signing context");
        let register_msg = register_envelope("secure-app", "secure-workspace", &context);
        socket
            .send(Message::Text(
                serde_json::to_string(&register_msg).expect("register json"),
            ))
            .await
            .expect("send register");
        let ack = socket.next().await.expect("register ack").expect("read register ack");
        let ack_json: serde_json::Value = serde_json::from_str(ack.to_text().expect("ack text")).expect("ack json");
        assert_eq!(ack_json["type"], "register_ack");
        socket.close(None).await.expect("close secure socket");
        handle.abort();
    }

    #[tokio::test]
    async fn test_ws_upgrade_rejects_cross_site_browser_origin() {
        let (port, handle) = spawn_test_server(None).await;
        let url = format!("ws://127.0.0.1:{port}/ws");
        let mut request = url.into_client_request().expect("client request");
        request
            .headers_mut()
            .insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));

        let err = connect_async(request).await.expect_err("upgrade should fail");
        match err {
            TungsteniteError::Http(response) => assert_eq!(response.status(), StatusCode::UNAUTHORIZED),
            other => panic!("expected http auth failure, got {other:?}"),
        }

        handle.abort();
    }

    #[tokio::test]
    async fn test_ws_closes_oversized_frame_before_handler() {
        let (port, handle) = spawn_test_server(None).await;
        let url = format!("ws://127.0.0.1:{port}/ws");
        let (mut socket, _) = connect_async(url).await.expect("connect websocket");

        socket
            .send(Message::Text("x".repeat(MAX_MESSAGE_BYTES + 1)))
            .await
            .expect("send oversized frame");

        let close = timeout(Duration::from_secs(1), socket.next())
            .await
            .expect("server should close oversized websocket frame");
        match close {
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {}
            Some(Ok(other)) => panic!("expected websocket close or protocol error, got {other:?}"),
        }

        handle.abort();
    }

    #[tokio::test]
    async fn test_connection_cannot_re_register_as_new_app() {
        let state = ServerState {
            hub: Hub::new(100),
            ws_access: WebSocketAccessPolicy::default(),
        };
        let mut app_id = None;
        let mut workspace_rx = None;

        let app_one_context = SigningContext::new("app-one", "ws-1", "test-user").expect("signing context");
        let app_one_register = register_envelope("app-one", "ws-1", &app_one_context);
        handle_client_message(
            &serde_json::to_string(&app_one_register).expect("register json"),
            &state,
            &mut app_id,
            &mut workspace_rx,
        )
        .await
        .expect("first register should succeed");

        let app_two_context = SigningContext::new("app-two", "ws-1", "test-user").expect("signing context");
        let mut app_two_register = register_envelope("app-two", "ws-1", &app_two_context);
        app_two_register.seq = 2;
        app_two_register = signed_envelope(&app_two_context, app_two_register);
        let error = handle_client_message(
            &serde_json::to_string(&app_two_register).expect("register json"),
            &state,
            &mut app_id,
            &mut workspace_rx,
        )
        .await
        .expect_err("second register on same connection should fail");

        assert_eq!(error.code, error_codes::AUTH_FAILED);
        assert_eq!(error.message, "Connection is already registered");
    }

    #[tokio::test]
    async fn test_registered_client_cannot_spoof_source_app_id() {
        let (port, handle) = spawn_test_server(None).await;
        let url = format!("ws://127.0.0.1:{port}/ws");
        let (mut app_one, app_one_context) = register_socket(&url, "app-one", "shared-workspace").await;
        let (mut app_two, _app_two_context) = register_socket(&url, "app-two", "shared-workspace").await;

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

        app_one
            .send(Message::Text(
                serde_json::to_string(&spoofed_write).expect("write json"),
            ))
            .await
            .expect("send spoofed write");

        let error_msg = app_one.next().await.expect("error response").expect("read error");
        let error_json: serde_json::Value =
            serde_json::from_str(error_msg.to_text().expect("error text")).expect("error json");
        assert_eq!(error_json["type"], "error");
        assert_eq!(error_json["payload"]["code"], error_codes::AUTH_FAILED);
        assert!(error_json["payload"]["message"]
            .as_str()
            .expect("auth error message")
            .contains("does not match registered app"));

        let no_broadcast = timeout(Duration::from_millis(200), app_two.next()).await;
        assert!(no_broadcast.is_err(), "spoofed write should not reach other clients");

        app_one.close(None).await.expect("close app one");
        app_two.close(None).await.expect("close app two");
        handle.abort();
    }

    #[tokio::test]
    async fn test_handle_client_message_rejects_oversized_payloads() {
        let state = ServerState {
            hub: Hub::new(100),
            ws_access: WebSocketAccessPolicy::default(),
        };
        let mut app_id = None;
        let mut workspace_rx = None;
        let oversized_data = "x".repeat(crate::types::MAX_MESSAGE_BYTES);
        let payload = serde_json::json!({
            "version": "1.0.0",
            "type": "write",
            "seq": 2,
            "timestamp": chrono::Utc::now().timestamp_millis(),
            "source": "app-one",
            "payload": {
                "docId": "doc-1",
                "data": { "content": oversized_data },
                "vectorClock": { "app-one": 1 },
                "checksum": "abc123"
            }
        })
        .to_string();

        let error = handle_client_message(&payload, &state, &mut app_id, &mut workspace_rx)
            .await
            .expect_err("oversized message should fail");

        assert_eq!(error.code, error_codes::INVALID_MESSAGE);
        assert!(error.message.contains("byte limit"));
    }
}
