#[forbid(unsafe_code)]
mod broadcast;
pub mod circuit_breaker;
mod client;
pub mod config;
mod connector;
mod context;
mod handler;
pub mod request_id; // W3C Trace Context for distributed tracing
mod types;
mod utils;

use std::{collections::hash_map::Entry, sync::Arc, time::Instant};

pub use broadcast::{BroadcastChannels, BroadcastType};
#[cfg(feature = "websocket")]
pub use client::start_websocket_client_sync;
pub use client::CachedLastSynced;
pub use connector::memory_connector;
#[cfg(feature = "websocket")]
pub use connector::{axum_socket_connector, tungstenite_socket_connector};
pub use context::RpcContextImpl;
pub use handler::handle_connector;
use jwst_core::{debug, error, info, trace, warn};
use tokio::{
    sync::mpsc::{Receiver, Sender},
    time::{sleep, Duration},
};
pub use utils::{connect_memory_workspace, MinimumServerContext};
use utils::{decode_update_with_guid, encode_update_with_guid};

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum SyncState {
    #[default]
    Offline,
    Connected,
    Finished,
    Error(String),
}

#[derive(Debug)]
pub enum Message {
    Binary(Vec<u8>),
    Close,
    Ping,
}
