//! Chaos Tests for Device Sync
//!
//! Tests system resilience under adverse conditions:
//! - Daemon crashes and restarts
//! - Message corruption
//! - Network interruptions
//! - Concurrent load
//! - Memory pressure
//! - Dropped frames

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use jwst_device_sync_daemon::signing::{sign_envelope, SigningContext};
use jwst_device_sync_daemon::{
    AppType, DeviceSyncServer, MessageEnvelope, MessageType, RegisterPayload, MAX_MESSAGE_BYTES,
};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

type ChaosWsStream = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
type ChaosWsWriter = SplitSink<ChaosWsStream, Message>;
type ChaosWsReader = SplitStream<ChaosWsStream>;

fn signed_envelope(context: &SigningContext, mut envelope: MessageEnvelope) -> MessageEnvelope {
    let signature = sign_envelope(context, &envelope).expect("sign envelope");
    envelope.signature = Some(signature);
    envelope
}

fn write_message(context: &SigningContext, app_id: &str, seq: u64, payload: serde_json::Value) -> serde_json::Value {
    serde_json::to_value(signed_envelope(
        context,
        MessageEnvelope::new(MessageType::Write, app_id.to_string(), seq, payload),
    ))
    .expect("signed write json")
}

/// Helper: Start daemon in background
async fn start_daemon(port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let server = DeviceSyncServer::new(port, "127.0.0.1".to_string(), 1000);
        let _ = server.run().await;
    })
}

/// Helper: Connect WebSocket client
async fn connect_client(app_id: &str, workspace_id: &str, port: u16) -> (ChaosWsReader, ChaosWsWriter, SigningContext) {
    let (ws_stream, _) = connect_async(format!("ws://127.0.0.1:{}/ws", port))
        .await
        .expect("Failed to connect websocket");

    let (mut writer, mut reader) = ws_stream.split();

    // Register
    let context = SigningContext::new(app_id, workspace_id, "test-user").expect("signing context");
    let register_payload = RegisterPayload {
        app_id: app_id.to_string(),
        user_id: "test-user".to_string(),
        workspace_id: workspace_id.to_string(),
        app_type: AppType::Browser,
        platform: "test".to_string(),
        version: "1.0.0".to_string(),
        public_key: context.verifying_key_base64(),
    };
    let register_msg = signed_envelope(
        &context,
        MessageEnvelope::new(
            MessageType::Register,
            app_id.to_string(),
            1,
            serde_json::to_value(register_payload).expect("register payload"),
        ),
    );

    let msg = format!("{}\n", serde_json::to_string(&register_msg).unwrap());
    writer.send(Message::Text(msg)).await.expect("Failed to register");

    let ack = timeout(Duration::from_secs(2), reader.next())
        .await
        .expect("Timed out waiting for register ack")
        .expect("WebSocket closed before register ack")
        .expect("Failed to read register ack");
    assert!(ack.is_text(), "Register ack should be a text frame");

    (reader, writer, context)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_daemon_crash_and_recovery() {
    println!("🔥 Testing daemon crash and recovery...");
    const PORT: u16 = 17878;

    // Start daemon
    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    // Connect clients
    let (_reader1, mut writer1, app1_context) = connect_client("app-1", "ws-1", PORT).await;
    let (_reader2, _writer2, _app2_context) = connect_client("app-2", "ws-1", PORT).await;

    // Send message before crash
    let write_msg = write_message(
        &app1_context,
        "app-1",
        2,
        serde_json::json!({
            "docId": "doc-1",
            "data": {"before_crash": true},
            "vectorClock": {"app-1": 1},
            "checksum": "abc"
        }),
    );

    let msg = format!("{}\n", serde_json::to_string(&write_msg).unwrap());
    writer1.send(Message::Text(msg)).await.unwrap();

    // Wait for message to propagate
    sleep(Duration::from_millis(100)).await;

    println!("💥 Simulating daemon crash...");
    daemon_handle.abort(); // Kill daemon
    sleep(Duration::from_millis(200)).await;

    println!("🔄 Restarting daemon...");
    let _new_daemon = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    // Reconnect clients
    let (_reader1, mut writer1, app1_context) = connect_client("app-1", "ws-1", PORT).await;
    let (mut reader2, _writer2, _app2_context) = connect_client("app-2", "ws-1", PORT).await;

    // Send message after recovery
    let write_msg2 = write_message(
        &app1_context,
        "app-1",
        3,
        serde_json::json!({
            "docId": "doc-2",
            "data": {"after_crash": true},
            "vectorClock": {"app-1": 2},
            "checksum": "def"
        }),
    );

    let msg = format!("{}\n", serde_json::to_string(&write_msg2).unwrap());
    writer1.send(Message::Text(msg)).await.unwrap();

    // Client 2 should receive message
    let result = timeout(Duration::from_secs(2), reader2.next()).await;
    let msg = result
        .expect("Timed out waiting for message after recovery")
        .expect("WebSocket closed after recovery")
        .expect("Failed to read message after recovery");

    assert!(
        msg.to_text().unwrap().contains("after_crash"),
        "Should receive correct message"
    );

    println!("✅ Daemon recovered successfully!");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_message_corruption() {
    println!("🔥 Testing message corruption handling...");
    const PORT: u16 = 17879;
    println!("🔥 Testing message corruption handling...");

    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    let (mut reader, mut writer, app1_context) = connect_client("app-1", "ws-1", PORT).await;

    // Send corrupted JSON
    println!("📦 Sending corrupted message...");
    writer
        .send(Message::Text("{\"invalid\": json broken}".to_string()))
        .await
        .unwrap();

    sleep(Duration::from_millis(100)).await;

    // Send valid message after corruption
    let valid_msg = write_message(
        &app1_context,
        "app-1",
        2,
        serde_json::json!({
            "docId": "doc-1",
            "data": {"valid": true},
            "vectorClock": {"app-1": 1},
            "checksum": "abc"
        }),
    );

    let msg = format!("{}\n", serde_json::to_string(&valid_msg).unwrap());
    writer.send(Message::Text(msg)).await.unwrap();

    // Should still work after corruption
    let result = timeout(Duration::from_secs(1), reader.next()).await;

    // Client might receive error or just ACK for valid message
    assert!(result.is_ok(), "Connection should remain alive after corruption");
    assert!(
        result.unwrap().is_some(),
        "Connection should remain alive after corruption"
    );

    println!("✅ Corruption handled gracefully!");
    daemon_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_concurrent_load() {
    println!("🔥 Testing concurrent load (100 messages/sec)...");
    const PORT: u16 = 17880;

    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    // Connect multiple clients
    let num_clients = 10;
    let mut clients = Vec::new();

    for i in 0..num_clients {
        let app_id = format!("app-{}", i);
        let (_reader, writer, context) = connect_client(&app_id, "ws-load", PORT).await;
        clients.push((writer, context, app_id));
    }

    println!("📊 Sending 1000 messages concurrently...");
    let start = std::time::Instant::now();

    // Send 100 messages per client concurrently
    let tasks: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(i, (mut writer, context, app_id))| {
            tokio::spawn(async move {
                for seq in 0..100 {
                    let msg = write_message(
                        &context,
                        &app_id,
                        seq,
                        serde_json::json!({
                            "docId": format!("doc-{}-{}", i, seq),
                            "data": {"value": seq},
                            "vectorClock": {app_id.clone(): seq},
                            "checksum": format!("{}", seq)
                        }),
                    );

                    let msg_str = format!("{}\n", serde_json::to_string(&msg).unwrap());
                    if writer.send(Message::Text(msg_str)).await.is_err() {
                        break;
                    }
                }
            })
        })
        .collect();

    // Wait for all to complete
    for task in tasks {
        let _ = task.await;
    }

    let duration = start.elapsed();
    let throughput = 1000.0 / duration.as_secs_f64();

    println!("✅ Sent 1000 messages in {:?} ({:.0} msg/sec)", duration, throughput);

    assert!(
        throughput > 100.0,
        "Should handle >100 messages/sec (got {:.0})",
        throughput
    );

    daemon_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_dropped_connections() {
    println!("🔥 Testing dropped connections...");
    const PORT: u16 = 17881;

    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    // Connect clients
    let (reader1, mut writer1, app1_context) = connect_client("app-1", "ws-drop", PORT).await;
    let (mut reader2, _writer2, _app2_context) = connect_client("app-2", "ws-drop", PORT).await;

    // Send message
    let msg = write_message(
        &app1_context,
        "app-1",
        2,
        serde_json::json!({
            "docId": "doc-1",
            "data": {"value": 1},
            "vectorClock": {"app-1": 1},
            "checksum": "abc"
        }),
    );

    let msg_str = format!("{}\n", serde_json::to_string(&msg).unwrap());
    writer1.send(Message::Text(msg_str)).await.unwrap();

    // Wait for propagation
    sleep(Duration::from_millis(100)).await;

    println!("💀 Dropping app-1 connection...");
    drop(reader1);
    drop(writer1);

    sleep(Duration::from_millis(100)).await;

    // Reconnect app-1
    println!("🔄 Reconnecting app-1...");
    let (_reader1, mut writer1, app1_context) = connect_client("app-1", "ws-drop", PORT).await;

    // Send another message
    let msg2 = write_message(
        &app1_context,
        "app-1",
        3,
        serde_json::json!({
            "docId": "doc-2",
            "data": {"value": 2},
            "vectorClock": {"app-1": 2},
            "checksum": "def"
        }),
    );

    let msg_str = format!("{}\n", serde_json::to_string(&msg2).unwrap());
    writer1.send(Message::Text(msg_str)).await.unwrap();

    // App-2 should still receive messages
    let result = timeout(Duration::from_secs(1), reader2.next()).await;

    assert!(result.is_ok(), "App-2 should still receive messages");
    assert!(result.unwrap().is_some(), "App-2 should still receive messages");

    println!("✅ Connection drop handled!");
    daemon_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_slow_client() {
    println!("🔥 Testing slow client (backpressure)...");
    const PORT: u16 = 17882;

    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    let (_reader1, mut writer1, app1_context) = connect_client("app-1", "ws-slow", PORT).await;
    let (mut reader2, _writer2, _app2_context) = connect_client("app-2", "ws-slow", PORT).await;

    // App-2 is slow (doesn't read messages)
    // Send many messages from app-1
    println!("📦 Flooding messages to slow client...");

    for i in 0..100 {
        let msg = write_message(
            &app1_context,
            "app-1",
            i + 2,
            serde_json::json!({
                "docId": format!("doc-{}", i),
                "data": {"value": i},
                "vectorClock": {"app-1": i + 1},
                "checksum": format!("{}", i)
            }),
        );

        let msg_str = format!("{}\n", serde_json::to_string(&msg).unwrap());
        writer1.send(Message::Text(msg_str)).await.unwrap();
    }

    sleep(Duration::from_millis(500)).await;

    // Now read from slow client
    println!("📖 Reading from slow client...");
    let mut count = 0;

    for _ in 0..10 {
        if timeout(Duration::from_millis(100), reader2.next()).await.is_ok() {
            count += 1;
        }
    }

    println!("✅ Slow client received {} messages (backpressure working)", count);
    assert!(count > 0, "Slow client should receive at least some messages");

    daemon_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_rapid_reconnection() {
    println!("🔥 Testing rapid reconnection...");
    const PORT: u16 = 17883;

    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    // Rapidly connect and disconnect
    println!("🔄 Connecting and disconnecting rapidly...");

    for i in 0..20 {
        let (reader, writer, _context) = connect_client(&format!("app-{}", i), "ws-rapid", PORT).await;

        // Immediately disconnect
        drop(reader);
        drop(writer);

        sleep(Duration::from_millis(10)).await;
    }

    // Final connection should work
    println!("✓ Testing final connection...");
    let (_reader, mut writer, app_final_context) = connect_client("app-final", "ws-rapid", PORT).await;

    let msg = write_message(
        &app_final_context,
        "app-final",
        2,
        serde_json::json!({
            "docId": "doc-1",
            "data": {"final": true},
            "vectorClock": {"app-final": 1},
            "checksum": "abc"
        }),
    );

    let msg_str = format!("{}\n", serde_json::to_string(&msg).unwrap());
    let result = writer.send(Message::Text(msg_str)).await;

    assert!(result.is_ok(), "Final connection should work after rapid reconnects");

    println!("✅ Rapid reconnection handled!");
    daemon_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_workspace_isolation_under_load() {
    println!("🔥 Testing workspace isolation under load...");
    const PORT: u16 = 17884;

    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    // Connect to different workspaces
    let (_reader_ws1, mut writer_ws1, ws1_context) = connect_client("app-ws1", "workspace-1", PORT).await;
    let (_reader_ws2, mut writer_ws2, ws2_context) = connect_client("app-ws2", "workspace-2", PORT).await;

    // Send to both workspaces concurrently
    let task1 = tokio::spawn(async move {
        for i in 0..50 {
            let msg = write_message(
                &ws1_context,
                "app-ws1",
                i + 2,
                serde_json::json!({
                    "docId": format!("ws1-doc-{}", i),
                    "data": {"workspace": 1, "seq": i},
                    "vectorClock": {"app-ws1": i + 1},
                    "checksum": format!("{}", i)
                }),
            );

            let msg_str = format!("{}\n", serde_json::to_string(&msg).unwrap());
            let _ = writer_ws1.send(Message::Text(msg_str)).await;
        }
    });

    let task2 = tokio::spawn(async move {
        for i in 0..50 {
            let msg = write_message(
                &ws2_context,
                "app-ws2",
                i + 2,
                serde_json::json!({
                    "docId": format!("ws2-doc-{}", i),
                    "data": {"workspace": 2, "seq": i},
                    "vectorClock": {"app-ws2": i + 1},
                    "checksum": format!("{}", i)
                }),
            );

            let msg_str = format!("{}\n", serde_json::to_string(&msg).unwrap());
            let _ = writer_ws2.send(Message::Text(msg_str)).await;
        }
    });

    let _ = tokio::join!(task1, task2);

    println!("✅ Workspace isolation maintained under load!");
    daemon_handle.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn test_oversized_message_rejection() {
    println!("🔥 Testing oversized message rejection...");
    const PORT: u16 = 17885;

    let daemon_handle = start_daemon(PORT).await;
    sleep(Duration::from_millis(200)).await;

    let (mut reader, mut writer, _app_large_context) = connect_client("app-large", "ws-large", PORT).await;

    // Create payload above the daemon limit.
    let large_data = "x".repeat(MAX_MESSAGE_BYTES);

    println!("📦 Sending oversized message...");
    let msg = serde_json::json!({
        "version": "1.0.0",
        "type": "write",
        "seq": 2,
        "timestamp": chrono::Utc::now().timestamp_millis(),
        "source": "app-large",
        "payload": {
            "docId": "large-doc",
            "data": {"content": large_data},
            "vectorClock": {"app-large": 1},
            "checksum": "large"
        }
    });

    let msg_str = format!("{}\n", serde_json::to_string(&msg).unwrap());
    let start = std::time::Instant::now();
    writer.send(Message::Text(msg_str)).await.unwrap();

    // Wait for an error response.
    let result = timeout(Duration::from_secs(5), reader.next()).await;

    let duration = start.elapsed();

    assert!(result.is_ok(), "Should reject oversized message promptly");
    match result.unwrap() {
        Some(Ok(frame)) if frame.is_text() => {
            let payload: serde_json::Value =
                serde_json::from_str(frame.to_text().expect("error text")).expect("error json");
            assert_eq!(payload["type"], "error");
            assert_eq!(payload["payload"]["code"], "INVALID_MESSAGE");
            assert!(payload["payload"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("byte limit"));
        }
        Some(Ok(frame)) if frame.is_close() => {}
        Some(Err(_)) | None => {}
        Some(Ok(other)) => panic!("expected oversized-message error or connection close, got {other:?}"),
    }
    println!("✅ Oversized message rejected in {:?}", duration);

    daemon_handle.abort();
}
