/*!
 * Device Sync Protocol Types
 *
 * Message structures following the protocol specification in:
 * docs/ipc/device-sync-protocol.md
 */

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const PROTOCOL_VERSION: &str = "1.0.0";
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_APP_ID_LENGTH: usize = 128;
const MAX_USER_ID_LENGTH: usize = 128;
const MAX_WORKSPACE_ID_LENGTH: usize = 128;
const MAX_DOC_ID_LENGTH: usize = 256;
const MAX_PLATFORM_LENGTH: usize = 64;
const MAX_VERSION_LENGTH: usize = 32;
const MAX_PING_ID_LENGTH: usize = 128;
const MAX_CHECKSUM_LENGTH: usize = 256;
const MAX_SIGNATURE_LENGTH: usize = 1024;
const MAX_PUBLIC_KEY_LENGTH: usize = 256;
const MAX_BATCH_OPERATIONS: usize = 256;
const MAX_VECTOR_CLOCK_ENTRIES: usize = 256;

/// Message envelope - all messages use this wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageEnvelope {
    /// Protocol version
    pub version: String,

    /// Message type
    #[serde(rename = "type")]
    pub msg_type: MessageType,

    /// Sequence number (client-generated, monotonic)
    pub seq: u64,

    /// Timestamp (milliseconds since epoch)
    pub timestamp: i64,

    /// Source app identifier
    pub source: String,

    /// Target (optional, for unicast)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,

    /// Message payload
    pub payload: serde_json::Value,

    /// Ed25519 signature over this envelope with `signature` omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl MessageEnvelope {
    /// Create new message envelope
    pub fn new(msg_type: MessageType, source: String, seq: u64, payload: serde_json::Value) -> Self {
        Self {
            version: PROTOCOL_VERSION.to_string(),
            msg_type,
            seq,
            timestamp: chrono::Utc::now().timestamp_millis(),
            source,
            target: None,
            payload,
            signature: None,
        }
    }

    /// Create daemon message (seq = 0, source = "daemon")
    pub fn daemon(msg_type: MessageType, payload: serde_json::Value) -> Self {
        Self::new(msg_type, "daemon".to_string(), 0, payload)
    }

    /// Set target for unicast
    pub fn with_target(mut self, target: String) -> Self {
        self.target = Some(target);
        self
    }

    /// Set detached message signature.
    pub fn with_signature(mut self, signature: String) -> Self {
        self.signature = Some(signature);
        self
    }
}

/// Message types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    Register,
    RegisterAck,
    Write,
    Batch,
    Delete,
    Ack,
    Ping,
    Pong,
    AppList,
    AppListResponse,
    SnapshotRequest,
    SnapshotResponse,
    Error,
}

/// Registration payload (client → daemon)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterPayload {
    pub app_id: String,
    pub user_id: String,
    pub workspace_id: String,
    pub app_type: AppType,
    pub platform: String,
    pub version: String,
    pub public_key: String,
}

/// App type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppType {
    Browser,
    Desktop,
    Mobile,
}

/// Registration ACK payload (daemon → client)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAckPayload {
    pub daemon_version: String,
    pub connected_apps: Vec<String>,
    pub replay_available: bool,
}

/// Write operation payload (client → daemon)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WritePayload {
    pub doc_id: String,
    pub data: serde_json::Value,
    pub vector_clock: HashMap<String, u64>,
    pub checksum: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<WriteMetadata>,
}

/// Write metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
}

/// Batch operation
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchOperation {
    #[serde(rename = "type")]
    pub op_type: BatchOpType,
    pub doc_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    pub vector_clock: HashMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
}

/// Batch operation type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BatchOpType {
    Write,
    Delete,
}

/// Batch payload (client → daemon)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchPayload {
    pub operations: Vec<BatchOperation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
}

/// Delete operation payload (client → daemon)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletePayload {
    pub doc_id: String,
    pub vector_clock: HashMap<String, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tombstone: Option<bool>,
}

/// Acknowledgment payload (daemon → client)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AckPayload {
    pub ack_seq: u64,
    pub broadcast_count: usize,
}

/// Ping payload
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingPayload {
    pub ping_id: String,
}

/// Pong payload (daemon → client)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PongPayload {
    pub ping_id: String,
    pub server_time: i64,
}

/// App list request payload (empty)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppListPayload {}

/// App info
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub app_id: String,
    pub app_type: AppType,
    pub platform: String,
    pub connected_at: i64,
    pub last_seen: i64,
}

/// App list response payload (daemon → client)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppListResponsePayload {
    pub apps: Vec<AppInfo>,
}

/// Error payload (daemon → client)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorPayload {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Error codes
pub mod error_codes {
    pub const INVALID_MESSAGE: &str = "INVALID_MESSAGE";
    pub const AUTH_FAILED: &str = "AUTH_FAILED";
    pub const RATE_LIMIT: &str = "RATE_LIMIT";
    pub const WORKSPACE_NOT_FOUND: &str = "WORKSPACE_NOT_FOUND";
    pub const DAEMON_OVERLOAD: &str = "DAEMON_OVERLOAD";
    pub const VERSION_MISMATCH: &str = "VERSION_MISMATCH";
}

pub fn validate_raw_message_size(message: &str) -> Result<(), String> {
    let byte_len = message.len();
    if byte_len > MAX_MESSAGE_BYTES {
        return Err(format!("Message exceeds {} byte limit", MAX_MESSAGE_BYTES));
    }

    Ok(())
}

pub fn validate_message_envelope(envelope: &MessageEnvelope) -> Result<(), String> {
    if envelope.version != PROTOCOL_VERSION {
        return Err(format!("Unsupported protocol version '{}'", envelope.version));
    }

    validate_identifier("source", &envelope.source, MAX_APP_ID_LENGTH)?;

    if let Some(target) = &envelope.target {
        validate_identifier("target", target, MAX_APP_ID_LENGTH)?;
    }

    if let Some(signature) = &envelope.signature {
        validate_bounded_text("signature", signature, MAX_SIGNATURE_LENGTH)?;
    }

    match envelope.msg_type {
        MessageType::Register => {
            let payload: RegisterPayload = serde_json::from_value(envelope.payload.clone())
                .map_err(|error| format!("Invalid register payload: {error}"))?;
            validate_register_payload(&payload)?;
            if payload.app_id != envelope.source {
                return Err("Register source must match payload appId".to_string());
            }
        }
        MessageType::Write => {
            let payload: WritePayload = serde_json::from_value(envelope.payload.clone())
                .map_err(|error| format!("Invalid write payload: {error}"))?;
            validate_write_payload(&payload)?;
        }
        MessageType::Batch => {
            let payload: BatchPayload = serde_json::from_value(envelope.payload.clone())
                .map_err(|error| format!("Invalid batch payload: {error}"))?;
            validate_batch_payload(&payload)?;
        }
        MessageType::Delete => {
            let payload: DeletePayload = serde_json::from_value(envelope.payload.clone())
                .map_err(|error| format!("Invalid delete payload: {error}"))?;
            validate_delete_payload(&payload)?;
        }
        MessageType::Ping => {
            let payload: PingPayload = serde_json::from_value(envelope.payload.clone())
                .map_err(|error| format!("Invalid ping payload: {error}"))?;
            validate_identifier("pingId", &payload.ping_id, MAX_PING_ID_LENGTH)?;
        }
        MessageType::AppList => {}
        MessageType::RegisterAck
        | MessageType::Ack
        | MessageType::Pong
        | MessageType::AppListResponse
        | MessageType::SnapshotRequest
        | MessageType::SnapshotResponse
        | MessageType::Error => {}
    }

    Ok(())
}

pub fn ensure_source_matches_registered_app(envelope: &MessageEnvelope, registered_app_id: &str) -> Result<(), String> {
    if envelope.source == registered_app_id {
        Ok(())
    } else {
        Err(format!(
            "Envelope source '{}' does not match registered app '{}'",
            envelope.source, registered_app_id
        ))
    }
}

fn validate_register_payload(payload: &RegisterPayload) -> Result<(), String> {
    validate_identifier("appId", &payload.app_id, MAX_APP_ID_LENGTH)?;
    validate_identifier("userId", &payload.user_id, MAX_USER_ID_LENGTH)?;
    validate_identifier("workspaceId", &payload.workspace_id, MAX_WORKSPACE_ID_LENGTH)?;
    validate_bounded_text("platform", &payload.platform, MAX_PLATFORM_LENGTH)?;
    validate_bounded_text("version", &payload.version, MAX_VERSION_LENGTH)?;
    validate_bounded_text("publicKey", &payload.public_key, MAX_PUBLIC_KEY_LENGTH)?;
    Ok(())
}

fn validate_write_payload(payload: &WritePayload) -> Result<(), String> {
    validate_identifier("docId", &payload.doc_id, MAX_DOC_ID_LENGTH)?;
    validate_vector_clock(&payload.vector_clock)?;
    validate_bounded_text("checksum", &payload.checksum, MAX_CHECKSUM_LENGTH)?;
    Ok(())
}

fn validate_batch_payload(payload: &BatchPayload) -> Result<(), String> {
    if payload.operations.is_empty() {
        return Err("Batch must contain at least one operation".to_string());
    }

    if payload.operations.len() > MAX_BATCH_OPERATIONS {
        return Err(format!("Batch exceeds {} operations", MAX_BATCH_OPERATIONS));
    }

    if let Some(transaction_id) = &payload.transaction_id {
        validate_identifier("transactionId", transaction_id, MAX_DOC_ID_LENGTH)?;
    }

    for operation in &payload.operations {
        validate_identifier("docId", &operation.doc_id, MAX_DOC_ID_LENGTH)?;
        validate_vector_clock(&operation.vector_clock)?;
        if let Some(checksum) = &operation.checksum {
            validate_bounded_text("checksum", checksum, MAX_CHECKSUM_LENGTH)?;
        }
    }

    Ok(())
}

fn validate_delete_payload(payload: &DeletePayload) -> Result<(), String> {
    validate_identifier("docId", &payload.doc_id, MAX_DOC_ID_LENGTH)?;
    validate_vector_clock(&payload.vector_clock)?;
    Ok(())
}

fn validate_vector_clock(clock: &HashMap<String, u64>) -> Result<(), String> {
    if clock.len() > MAX_VECTOR_CLOCK_ENTRIES {
        return Err(format!("vectorClock exceeds {} entries", MAX_VECTOR_CLOCK_ENTRIES));
    }

    for key in clock.keys() {
        validate_identifier("vectorClock key", key, MAX_APP_ID_LENGTH)?;
    }

    Ok(())
}

fn validate_identifier(label: &str, value: &str, max_length: usize) -> Result<(), String> {
    validate_bounded_text(label, value, max_length)?;
    if value.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    Ok(())
}

fn validate_bounded_text(label: &str, value: &str, max_length: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{label} must not be empty"));
    }

    if value.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }

    if value.len() > max_length {
        return Err(format!("{label} exceeds {max_length} characters"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_envelope_serialization() {
        let payload = serde_json::json!({
            "appId": "test-app",
            "userId": "user-123",
            "workspaceId": "ws-456",
            "appType": "browser",
            "platform": "darwin",
            "version": "1.0.0",
            "publicKey": "test-public-key"
        });

        let envelope = MessageEnvelope::new(MessageType::Register, "test-app".to_string(), 1, payload);

        let json = serde_json::to_string(&envelope).unwrap();
        let parsed: MessageEnvelope = serde_json::from_str(&json).unwrap();

        assert_eq!(envelope.version, parsed.version);
        assert_eq!(envelope.msg_type, parsed.msg_type);
        assert_eq!(envelope.seq, parsed.seq);
        assert_eq!(envelope.source, parsed.source);
    }

    #[test]
    fn test_register_payload_deserialization() {
        let json = r#"{
            "appId": "chrome-12345",
            "userId": "user_abc123",
            "workspaceId": "ws_xyz789",
            "appType": "browser",
            "platform": "darwin",
            "version": "1.0.0",
            "publicKey": "test-public-key"
        }"#;

        let payload: RegisterPayload = serde_json::from_str(json).unwrap();

        assert_eq!(payload.app_id, "chrome-12345");
        assert_eq!(payload.app_type, AppType::Browser);
        assert_eq!(payload.platform, "darwin");
    }

    #[test]
    fn test_validate_raw_message_size_rejects_oversized_payloads() {
        let oversized = "x".repeat(MAX_MESSAGE_BYTES + 1);
        let error = validate_raw_message_size(&oversized).expect_err("oversized payload should fail");
        assert!(error.contains("byte limit"));
    }

    #[test]
    fn test_validate_message_envelope_rejects_oversized_identifiers() {
        let envelope = MessageEnvelope::new(
            MessageType::Register,
            "a".repeat(MAX_APP_ID_LENGTH + 1),
            1,
            serde_json::json!({
                "appId": "a".repeat(MAX_APP_ID_LENGTH + 1),
                "userId": "user-1",
                "workspaceId": "workspace-1",
                "appType": "browser",
                "platform": "darwin",
                "version": "1.0.0",
                "publicKey": "test-public-key"
            }),
        );

        let error = validate_message_envelope(&envelope).expect_err("oversized app id should fail");
        assert!(error.contains("source exceeds"));
    }

    #[test]
    fn test_validate_message_envelope_rejects_large_batch() {
        let operations: Vec<serde_json::Value> = (0..=MAX_BATCH_OPERATIONS)
            .map(|index| {
                serde_json::json!({
                    "type": "write",
                    "docId": format!("doc-{index}"),
                    "data": { "value": index },
                    "vectorClock": { "app-1": index + 1 },
                    "checksum": format!("checksum-{index}")
                })
            })
            .collect();

        let envelope = MessageEnvelope::new(
            MessageType::Batch,
            "app-1".to_string(),
            1,
            serde_json::json!({ "operations": operations }),
        );

        let error = validate_message_envelope(&envelope).expect_err("oversized batch should fail");
        assert!(error.contains("Batch exceeds"));
    }
}
