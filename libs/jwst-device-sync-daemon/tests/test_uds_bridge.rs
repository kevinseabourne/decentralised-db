//! Unix Domain Socket Bridge Integration Tests
//!
//! Tests ultra-low latency desktop app sync via Unix Domain Socket.

use jwst_device_sync_daemon::signing::{sign_envelope, SigningContext};
use jwst_device_sync_daemon::{AppType, Hub, MessageEnvelope, MessageType, RegisterPayload, UdsBridge, UdsConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::Instant;

fn signed_envelope(context: &SigningContext, mut envelope: MessageEnvelope) -> MessageEnvelope {
    let signature = sign_envelope(context, &envelope).expect("sign envelope");
    envelope.signature = Some(signature);
    envelope
}

fn register_payload(app_id: &str, user_id: &str, workspace_id: &str) -> (SigningContext, serde_json::Value) {
    let context = SigningContext::new(app_id, workspace_id, user_id).expect("signing context");
    let payload = RegisterPayload {
        app_id: app_id.to_string(),
        user_id: user_id.to_string(),
        workspace_id: workspace_id.to_string(),
        app_type: AppType::Desktop,
        platform: "macos".to_string(),
        version: "1.0.0".to_string(),
        public_key: context.verifying_key_base64(),
    };
    (context, serde_json::to_value(payload).unwrap())
}

#[cfg(unix)]
#[tokio::test]
async fn test_uds_registration() {
    let socket_path = std::env::temp_dir().join(format!("test-uds-{}.sock", uuid::Uuid::new_v4()));

    // Create hub and bridge
    let hub = Arc::new(Hub::new(100));
    let config = UdsConfig {
        socket_path: socket_path.clone(),
        enabled: true,
    };

    let bridge = Arc::new(UdsBridge::new(config, hub.clone()));
    let bridge_clone = bridge.clone();

    // Start bridge
    let handle = tokio::spawn(async move { bridge_clone.start().await });

    // Give bridge time to start
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Connect via UDS
    let stream = UnixStream::connect(&socket_path).await.expect("Failed to connect");
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    // Send registration
    let (context, payload) = register_payload("test-app-1", "user-1", "ws-1");
    let register_msg = signed_envelope(
        &context,
        MessageEnvelope::new(MessageType::Register, "test-app-1".to_string(), 1, payload),
    );

    let msg_json = serde_json::to_string(&register_msg).unwrap();
    writer.write_all(msg_json.as_bytes()).await.unwrap();
    writer.write_all(b"\n").await.unwrap();
    writer.flush().await.unwrap();

    // Read response
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    let response: MessageEnvelope = serde_json::from_str(&line).unwrap();
    assert_eq!(response.msg_type, MessageType::RegisterAck);

    // Cleanup
    writer.shutdown().await.unwrap();
    drop(reader);
    handle.abort();
    let _ = handle.await;
    let _ = tokio::fs::remove_file(&socket_path).await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_uds_sync_latency() {
    let socket_path = std::env::temp_dir().join(format!("test-uds-{}.sock", uuid::Uuid::new_v4()));

    // Create hub and bridge
    let hub = Arc::new(Hub::new(100));
    let config = UdsConfig {
        socket_path: socket_path.clone(),
        enabled: true,
    };

    let bridge = Arc::new(UdsBridge::new(config, hub.clone()));
    let bridge_clone = bridge.clone();

    // Start bridge
    let handle = tokio::spawn(async move { bridge_clone.start().await });

    tokio::time::sleep(Duration::from_millis(100)).await;

    // Connect two apps
    let (app1_rx, app1_tx, app1_context) = create_uds_client(&socket_path, "app-1", "user-1", "ws-1").await;
    let (mut app2_rx, app2_tx, _app2_context) = create_uds_client(&socket_path, "app-2", "user-1", "ws-1").await;

    // App 1 sends write
    let write_msg = signed_envelope(
        &app1_context,
        MessageEnvelope::new(
            MessageType::Write,
            "app-1".to_string(),
            2,
            serde_json::json!({
                "docId": "doc-1",
                "data": {"counter": 42},
                "vectorClock": {"app-1": 1},
                "checksum": "abc123"
            }),
        ),
    );

    let start = Instant::now();

    app1_tx.send(serde_json::to_string(&write_msg).unwrap()).await.unwrap();

    // App 2 receives broadcast
    let received = app2_rx.recv().await.unwrap();
    let latency = start.elapsed();

    let msg: MessageEnvelope = serde_json::from_str(&received).unwrap();
    assert_eq!(msg.msg_type, MessageType::Write);
    assert_eq!(msg.source, "app-1");

    // Keep this as a responsiveness regression, not a scheduler benchmark.
    println!("📊 UDS Latency: {:?}", latency);
    assert!(
        latency < Duration::from_millis(50),
        "UDS latency should stay responsive"
    );

    // Cleanup
    drop(app1_rx);
    drop(app1_tx);
    drop(app2_tx);
    drop(app2_rx);
    handle.abort();
    let _ = handle.await;
    let _ = tokio::fs::remove_file(&socket_path).await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_uds_multi_app_broadcast() {
    let socket_path = std::env::temp_dir().join(format!("test-uds-{}.sock", uuid::Uuid::new_v4()));

    // Create hub and bridge
    let hub = Arc::new(Hub::new(100));
    let config = UdsConfig {
        socket_path: socket_path.clone(),
        enabled: true,
    };

    let bridge = Arc::new(UdsBridge::new(config, hub.clone()));
    let bridge_clone = bridge.clone();

    // Start bridge
    let handle = tokio::spawn(async move { bridge_clone.start().await });

    tokio::time::sleep(Duration::from_millis(100)).await;

    // Connect 3 apps
    let (mut app1_rx, app1_tx, app1_context) = create_uds_client(&socket_path, "app-1", "user-1", "ws-1").await;
    let (mut app2_rx, app2_tx, _app2_context) = create_uds_client(&socket_path, "app-2", "user-1", "ws-1").await;
    let (mut app3_rx, app3_tx, _app3_context) = create_uds_client(&socket_path, "app-3", "user-1", "ws-1").await;

    // App 1 sends write
    let write_msg = signed_envelope(
        &app1_context,
        MessageEnvelope::new(
            MessageType::Write,
            "app-1".to_string(),
            2,
            serde_json::json!({
                "docId": "doc-1",
                "data": {"value": "shared"},
                "vectorClock": {"app-1": 1},
                "checksum": "xyz789"
            }),
        ),
    );

    app1_tx.send(serde_json::to_string(&write_msg).unwrap()).await.unwrap();

    let ack: MessageEnvelope = serde_json::from_str(&app1_rx.recv().await.unwrap()).unwrap();
    assert_eq!(ack.msg_type, MessageType::Ack);

    // Both app2 and app3 should receive
    let msg2: MessageEnvelope = serde_json::from_str(&app2_rx.recv().await.unwrap()).unwrap();
    let msg3: MessageEnvelope = serde_json::from_str(&app3_rx.recv().await.unwrap()).unwrap();

    assert_eq!(msg2.msg_type, MessageType::Write);
    assert_eq!(msg2.source, "app-1");
    assert_eq!(msg3.msg_type, MessageType::Write);
    assert_eq!(msg3.source, "app-1");

    // App 1 should NOT receive its own message
    tokio::time::timeout(Duration::from_millis(100), app1_rx.recv())
        .await
        .unwrap_err();

    // Cleanup
    drop(app1_tx);
    drop(app1_rx);
    drop(app2_tx);
    drop(app2_rx);
    drop(app3_tx);
    drop(app3_rx);
    handle.abort();
    let _ = handle.await;
    let _ = tokio::fs::remove_file(&socket_path).await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_uds_workspace_isolation() {
    let socket_path = std::env::temp_dir().join(format!("test-uds-{}.sock", uuid::Uuid::new_v4()));

    // Create hub and bridge
    let hub = Arc::new(Hub::new(100));
    let config = UdsConfig {
        socket_path: socket_path.clone(),
        enabled: true,
    };

    let bridge = Arc::new(UdsBridge::new(config, hub.clone()));
    let bridge_clone = bridge.clone();

    // Start bridge
    let handle = tokio::spawn(async move { bridge_clone.start().await });

    tokio::time::sleep(Duration::from_millis(100)).await;

    // Connect apps in different workspaces
    let (mut app1_rx, app1_tx, app1_context) = create_uds_client(&socket_path, "app-1", "user-1", "ws-1").await;
    let (mut app2_rx, app2_tx, _app2_context) = create_uds_client(&socket_path, "app-2", "user-1", "ws-2").await;

    // App 1 sends write
    let write_msg = signed_envelope(
        &app1_context,
        MessageEnvelope::new(
            MessageType::Write,
            "app-1".to_string(),
            2,
            serde_json::json!({
                "docId": "doc-1",
                "data": {"secret": "ws1"},
                "vectorClock": {"app-1": 1},
                "checksum": "abc"
            }),
        ),
    );

    app1_tx.send(serde_json::to_string(&write_msg).unwrap()).await.unwrap();

    let ack: MessageEnvelope = serde_json::from_str(&app1_rx.recv().await.unwrap()).unwrap();
    assert_eq!(ack.msg_type, MessageType::Ack);

    // App 2 should NOT receive (different workspace)
    tokio::time::timeout(Duration::from_millis(100), app2_rx.recv())
        .await
        .unwrap_err();

    // App 1 should NOT receive its own message
    tokio::time::timeout(Duration::from_millis(100), app1_rx.recv())
        .await
        .unwrap_err();

    // Cleanup
    drop(app1_tx);
    drop(app1_rx);
    drop(app2_tx);
    drop(app2_rx);
    handle.abort();
    let _ = handle.await;
    let _ = tokio::fs::remove_file(&socket_path).await;
}

// Helper: Create and register a UDS client
#[cfg(unix)]
async fn create_uds_client(
    socket_path: &std::path::Path,
    app_id: &str,
    user_id: &str,
    workspace_id: &str,
) -> (
    tokio::sync::mpsc::Receiver<String>,
    tokio::sync::mpsc::Sender<String>,
    SigningContext,
) {
    let stream = UnixStream::connect(socket_path).await.expect("Failed to connect");
    let (reader, writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    let (tx_to_daemon, mut rx_from_app) = tokio::sync::mpsc::channel::<String>(100);
    let (tx_to_app, mut rx_to_app) = tokio::sync::mpsc::channel::<String>(100);

    // Spawn reader task
    tokio::spawn(async move {
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(_) => {
                    let _ = tx_to_app.send(line.trim().to_string()).await;
                }
                Err(_) => break,
            }
        }
    });

    // Spawn writer task
    let mut writer = writer;
    tokio::spawn(async move {
        while let Some(msg) = rx_from_app.recv().await {
            if writer.write_all(msg.as_bytes()).await.is_err() {
                break;
            }
            if writer.write_all(b"\n").await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }

        let _ = writer.shutdown().await;
    });

    // Send registration
    let (context, payload) = register_payload(app_id, user_id, workspace_id);
    let register_msg = signed_envelope(
        &context,
        MessageEnvelope::new(MessageType::Register, app_id.to_string(), 1, payload),
    );

    tx_to_daemon
        .send(serde_json::to_string(&register_msg).unwrap())
        .await
        .unwrap();

    let ack = tokio::time::timeout(Duration::from_secs(1), rx_to_app.recv())
        .await
        .expect("registration ack should arrive")
        .expect("registration ack channel should stay open");
    let ack_msg: MessageEnvelope = serde_json::from_str(&ack).expect("registration ack should be valid json");
    assert_eq!(ack_msg.msg_type, MessageType::RegisterAck);

    (rx_to_app, tx_to_daemon, context)
}
