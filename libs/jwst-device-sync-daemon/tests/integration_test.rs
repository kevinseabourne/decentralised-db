/*!
 * Integration Tests for Device Sync Daemon
 *
 * Tests the full daemon lifecycle including:
 * - Registration
 * - Broadcasting
 * - Replay buffer
 * - Multiple apps
 */

use futures_util::{SinkExt, StreamExt};
use jwst_device_sync_daemon::signing::{sign_envelope, SigningContext};
use jwst_device_sync_daemon::{DeviceSyncServer, MessageEnvelope, MessageType, RegisterPayload};
use serde_json::json;
use tokio::time::{sleep, Duration};
use tokio_tungstenite::{connect_async, tungstenite::Message};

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

async fn start_test_daemon() -> (String, String, tokio::task::JoinHandle<()>) {
    let port = allocate_test_port();
    let server = DeviceSyncServer::new(port, "127.0.0.1".to_string(), 1000);
    let handle = tokio::spawn(async move {
        let _ = server.run().await;
    });
    wait_for_health(port).await;

    (
        format!("http://127.0.0.1:{port}"),
        format!("ws://127.0.0.1:{port}/ws"),
        handle,
    )
}

fn signed_envelope(context: &SigningContext, mut envelope: MessageEnvelope) -> MessageEnvelope {
    let signature = sign_envelope(context, &envelope).expect("sign envelope");
    envelope.signature = Some(signature);
    envelope
}

fn register_envelope(app_id: &str, workspace_id: &str, context: &SigningContext) -> MessageEnvelope {
    let payload = RegisterPayload {
        app_id: app_id.to_string(),
        user_id: "test_user".to_string(),
        workspace_id: workspace_id.to_string(),
        app_type: jwst_device_sync_daemon::AppType::Browser,
        platform: "darwin".to_string(),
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

/// Helper to connect and register an app
async fn register_app(
    daemon_url: &str,
    app_id: &str,
    workspace_id: &str,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        serde_json::Value,
        SigningContext,
    ),
    Box<dyn std::error::Error>,
> {
    let (ws_stream, _) = connect_async(daemon_url).await?;
    let (mut write, mut read) = ws_stream.split();
    let context = SigningContext::new(app_id, workspace_id, "test_user")?;
    let register_msg = register_envelope(app_id, workspace_id, &context);

    write.send(Message::Text(serde_json::to_string(&register_msg)?)).await?;

    // Receive registration ACK
    let ack_msg = read.next().await.ok_or("No response")??;
    let ack: serde_json::Value = serde_json::from_str(ack_msg.to_text().unwrap())?;

    // Reunite the stream
    let ws_stream = write.reunite(read).map_err(|_| "Failed to reunite stream")?;

    Ok((ws_stream, ack, context))
}

#[tokio::test]
async fn test_daemon_health() {
    let (http_url, _ws_url, daemon) = start_test_daemon().await;

    // Test health endpoint
    let response = reqwest::get(format!("{http_url}/health"))
        .await
        .expect("Failed to connect to daemon");

    assert_eq!(response.status(), 200);

    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["status"], "healthy");
    assert_eq!(body["version"], "1.0.0");

    daemon.abort();
}

#[tokio::test]
async fn test_register_single_app() {
    let (_http_url, ws_url, daemon) = start_test_daemon().await;
    let (_ws, ack, _ctx) = register_app(&ws_url, "test_app_1", "test_workspace")
        .await
        .expect("Failed to register app");

    assert_eq!(ack["type"], "register_ack");
    assert_eq!(ack["payload"]["daemonVersion"], "1.0.0");

    // First app should see no other connected apps
    let connected_apps = ack["payload"]["connectedApps"].as_array().unwrap();
    assert_eq!(connected_apps.len(), 0);

    daemon.abort();
}

#[tokio::test]
async fn test_register_multiple_apps() {
    let (_http_url, ws_url, daemon) = start_test_daemon().await;

    // Register first app
    let (_ws1, ack1, _ctx1) = register_app(&ws_url, "test_app_multi_1", "test_workspace_multi")
        .await
        .expect("Failed to register app 1");

    assert_eq!(ack1["payload"]["connectedApps"].as_array().unwrap().len(), 0);

    // Register second app
    let (_ws2, ack2, _ctx2) = register_app(&ws_url, "test_app_multi_2", "test_workspace_multi")
        .await
        .expect("Failed to register app 2");

    // Second app should see first app
    let connected_apps = ack2["payload"]["connectedApps"].as_array().unwrap();
    assert_eq!(connected_apps.len(), 1);
    assert_eq!(connected_apps[0], "test_app_multi_1");

    daemon.abort();
}

#[tokio::test]
async fn test_broadcast_between_apps() {
    let (_http_url, ws_url, daemon) = start_test_daemon().await;

    // Register two apps
    let (ws1, _, ctx1) = register_app(&ws_url, "broadcast_app_1", "broadcast_workspace")
        .await
        .expect("Failed to register app 1");

    let (ws2, _, _ctx2) = register_app(&ws_url, "broadcast_app_2", "broadcast_workspace")
        .await
        .expect("Failed to register app 2");

    let (mut write1, mut read1) = ws1.split();
    let (_write2, mut read2) = ws2.split();

    // App1 sends a write message
    let write_msg = signed_envelope(
        &ctx1,
        MessageEnvelope::new(
            MessageType::Write,
            "broadcast_app_1".to_string(),
            10,
            json!({
                "docId": "test_doc",
                "data": {"title": "Test Document"},
                "vectorClock": {"broadcast_app_1": 10},
                "checksum": "abc123"
            }),
        ),
    );

    write1
        .send(Message::Text(serde_json::to_string(&write_msg).unwrap()))
        .await
        .unwrap();

    // App1 should receive ACK
    let ack = read1.next().await.unwrap().unwrap();
    let ack_json: serde_json::Value = serde_json::from_str(ack.to_text().unwrap()).unwrap();
    assert_eq!(ack_json["type"], "ack");
    assert_eq!(ack_json["payload"]["ackSeq"], 10);

    // App2 should receive the broadcast
    let broadcast = read2.next().await.unwrap().unwrap();
    let broadcast_json: serde_json::Value = serde_json::from_str(broadcast.to_text().unwrap()).unwrap();

    assert_eq!(broadcast_json["type"], "write");
    assert_eq!(broadcast_json["source"], "broadcast_app_1");
    assert_eq!(broadcast_json["payload"]["docId"], "test_doc");

    daemon.abort();
}

#[tokio::test]
async fn test_ping_pong() {
    let (_http_url, ws_url, daemon) = start_test_daemon().await;
    let (ws, _, ctx) = register_app(&ws_url, "ping_app", "ping_workspace")
        .await
        .expect("Failed to register app");

    let (mut write, mut read) = ws.split();

    // Send ping
    let ping_msg = signed_envelope(
        &ctx,
        MessageEnvelope::new(
            MessageType::Ping,
            "ping_app".to_string(),
            100,
            json!({ "pingId": "ping_12345" }),
        ),
    );

    write
        .send(Message::Text(serde_json::to_string(&ping_msg).unwrap()))
        .await
        .unwrap();

    // Receive pong
    let pong = read.next().await.unwrap().unwrap();
    let pong_json: serde_json::Value = serde_json::from_str(pong.to_text().unwrap()).unwrap();

    assert_eq!(pong_json["type"], "pong");
    assert_eq!(pong_json["payload"]["pingId"], "ping_12345");
    assert!(pong_json["payload"]["serverTime"].is_number());

    daemon.abort();
}

#[tokio::test]
async fn test_app_list() {
    let (_http_url, ws_url, daemon) = start_test_daemon().await;

    // Register two apps
    let (ws1, _, ctx1) = register_app(&ws_url, "list_app_1", "list_workspace")
        .await
        .expect("Failed to register app 1");

    let (_ws2, _, _ctx2) = register_app(&ws_url, "list_app_2", "list_workspace")
        .await
        .expect("Failed to register app 2");

    let (mut write1, mut read1) = ws1.split();

    // Request app list from app1
    let list_msg = signed_envelope(
        &ctx1,
        MessageEnvelope::new(MessageType::AppList, "list_app_1".to_string(), 200, json!({})),
    );

    write1
        .send(Message::Text(serde_json::to_string(&list_msg).unwrap()))
        .await
        .unwrap();

    // Receive app list response
    let response = read1.next().await.unwrap().unwrap();
    let response_json: serde_json::Value = serde_json::from_str(response.to_text().unwrap()).unwrap();

    assert_eq!(response_json["type"], "app_list_response");

    let apps = response_json["payload"]["apps"].as_array().unwrap();
    assert_eq!(apps.len(), 2); // Both apps should be in the list

    // Check app IDs
    let app_ids: Vec<String> = apps
        .iter()
        .map(|app| app["appId"].as_str().unwrap().to_string())
        .collect();

    assert!(app_ids.contains(&"list_app_1".to_string()));
    assert!(app_ids.contains(&"list_app_2".to_string()));

    daemon.abort();
}
