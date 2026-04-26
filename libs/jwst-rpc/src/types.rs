use thiserror::Error;
#[cfg(feature = "websocket")]
use tokio_tungstenite::tungstenite;

#[derive(Debug, Error)]
pub enum JwstRpcError {
    #[cfg(feature = "websocket")]
    #[error("failed to connect websocket: {0}")]
    WebsocketConnect(#[from] tungstenite::Error),

    #[error("jwst error")]
    Jwst(#[from] jwst_core::JwstError),

    #[allow(dead_code)]
    #[error("failed to encode sync message")]
    ProtocolEncode(std::io::Error),

    #[cfg(feature = "websocket")]
    #[error("failed to parse url")]
    UrlParse(#[from] url::ParseError),

    /// Reserved for future channel error handling (mpsc/broadcast failures)
    /// Used in high-concurrency scenarios when message queues are full
    #[allow(dead_code)]
    #[error("channel send failed")]
    ChannelSend,

    #[allow(dead_code)]
    #[error("webrtc error: {0}")]
    WebRTC(String),

    #[allow(dead_code)]
    #[error("webrtc peer connection error: {0}")]
    WebRTCPeerConnection(String),

    /// Reserved for mutex/RwLock poison error handling
    /// IBM DB2 pattern: explicit error for lock corruption detection
    #[allow(dead_code)]
    #[error("lock poisoned")]
    LockPoisoned,
}

pub type JwstRpcResult<T> = Result<T, JwstRpcError>;
