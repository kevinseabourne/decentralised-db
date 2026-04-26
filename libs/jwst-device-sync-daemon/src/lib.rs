//! Device Sync Daemon Library
//!
//! Core modules for the device-level sync daemon.

pub mod hub;
pub mod named_pipe_bridge;
pub mod replay_buffer;
pub mod server;
pub mod signing;
pub mod types;
pub mod uds_bridge;

pub use hub::{Hub, WorkspaceHub};
pub use named_pipe_bridge::{NamedPipeBridge, NamedPipeConfig};
pub use replay_buffer::ReplayBuffer;
pub use server::{DeviceSyncServer, ServerState};
pub use signing::{KeyRegistry, SigningContext, SigningError, SigningResult};
pub use types::*;
pub use uds_bridge::{UdsBridge, UdsConfig};
