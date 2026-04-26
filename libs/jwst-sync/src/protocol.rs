use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncMessage {
    pub id: String,
    pub timestamp: i64,
    pub payload: SyncPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncPayload {
    Hello { device_id: String },
    StateVector { vector: Vec<u8> },
    Update { data: Vec<u8> },
    Ack { message_id: String },
}

pub struct SyncProtocol;

impl SyncProtocol {
    pub fn encode(message: &SyncMessage) -> Vec<u8> {
        rmp_serde::to_vec(message).unwrap_or_default()
    }

    pub fn decode(data: &[u8]) -> Option<SyncMessage> {
        rmp_serde::from_slice(data).ok()
    }
}
