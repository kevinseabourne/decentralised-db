/*!
 * Device Sync Daemon
 *
 * A lightweight daemon that enables instant synchronization across all applications
 * on the same device (browsers, desktop apps) using OS-level IPC.
 *
 * Features:
 * - WebSocket endpoint for browsers (ws://127.0.0.1:7878/ws)
 * - Unix domain socket for desktop apps (macOS/Linux)
 * - Named Pipe for desktop apps (Windows)
 * - Sub-10ms latency for typical operations
 * - Replay buffer for resilience during disconnects
 * - Multi-workspace isolation
 *
 * Usage:
 *   device-sync-daemon --port 7878 --log-level info
 */

use anyhow::Result;
use clap::Parser;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use jwst_device_sync_daemon::server::DeviceSyncServer;
#[cfg(target_os = "windows")]
use jwst_device_sync_daemon::{NamedPipeBridge, NamedPipeConfig};
#[cfg(unix)]
use jwst_device_sync_daemon::{UdsBridge, UdsConfig};

/// Command-line arguments
#[derive(Parser, Debug)]
#[command(name = "device-sync-daemon")]
#[command(about = "Device-level sync daemon for DecentralisedDB")]
#[command(version)]
struct Args {
    /// WebSocket port
    #[arg(short, long, default_value = "7878")]
    port: u16,

    /// Bind address (localhost only for security)
    #[arg(short, long, default_value = "127.0.0.1")]
    bind: String,

    /// Log level (trace, debug, info, warn, error)
    #[arg(short, long, default_value = "info")]
    log_level: String,

    /// Unix domain socket path (macOS/Linux)
    #[cfg(unix)]
    #[arg(short, long)]
    unix_socket: Option<String>,

    /// Replay buffer size (messages per workspace)
    #[arg(short, long, default_value = "1000")]
    replay_buffer_size: usize,

    /// Shared token required for WebSocket upgrades. Falls back to DEVICE_SYNC_AUTH_TOKEN.
    #[arg(long)]
    auth_token: Option<String>,

    /// Enable the Windows named-pipe bridge. Keep disabled unless explicitly required.
    #[cfg(target_os = "windows")]
    #[arg(long, default_value_t = false)]
    enable_named_pipe: bool,
}

#[cfg(target_os = "windows")]
fn env_flag_enabled(name: &str) -> bool {
    matches!(
        std::env::var(name),
        Ok(value) if matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    // Parse CLI arguments
    let args = Args::parse();

    // Initialize tracing
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&args.log_level));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_thread_ids(false)
        .with_file(false)
        .init();

    info!("🚀 Starting Device Sync Daemon");
    info!("   Version: {}", env!("CARGO_PKG_VERSION"));
    info!("   Port: {}", args.port);
    info!("   Bind: {}", args.bind);
    info!("   Replay buffer: {} messages/workspace", args.replay_buffer_size);
    let auth_token = args
        .auth_token
        .clone()
        .or_else(|| std::env::var("DEVICE_SYNC_AUTH_TOKEN").ok())
        .filter(|value| !value.is_empty());

    if auth_token.is_some() {
        info!("   WebSocket auth: shared token enabled");
    } else {
        info!("   WebSocket auth: loopback-only");
    }

    #[cfg(target_os = "windows")]
    let named_pipe_enabled = args.enable_named_pipe || env_flag_enabled("DEVICE_SYNC_ENABLE_NAMED_PIPE");

    #[cfg(target_os = "windows")]
    if named_pipe_enabled {
        warn!("⚠️  Windows named-pipe bridge is operator-enabled; keep it disabled unless local clients explicitly require it.");
    } else {
        info!("   Named Pipe: disabled by default");
    }

    // Security check: only bind to localhost
    if args.bind != "127.0.0.1" && args.bind != "localhost" {
        warn!("⚠️  WARNING: Binding to non-localhost address is insecure!");
        if auth_token.is_some() {
            warn!("⚠️  Remote WebSocket clients must present the configured auth token.");
        } else {
            warn!("⚠️  Remote WebSocket clients will be rejected until an auth token is configured.");
        }
    }

    // Create server
    let server = DeviceSyncServer::new_with_auth(args.port, args.bind.clone(), args.replay_buffer_size, auth_token);

    // Create UDS bridge (macOS/Linux)
    #[cfg(unix)]
    let uds_bridge = {
        let mut config = UdsConfig::default();

        if let Some(ref socket_path) = args.unix_socket {
            config.socket_path = std::path::PathBuf::from(socket_path);
        }

        Some(std::sync::Arc::new(UdsBridge::new(config, server.hub())))
    };

    // Create Named Pipe bridge (Windows)
    #[cfg(target_os = "windows")]
    let named_pipe_bridge = {
        if named_pipe_enabled {
            let config = NamedPipeConfig::default();
            Some(std::sync::Arc::new(NamedPipeBridge::new(config, server.hub())))
        } else {
            None
        }
    };

    // Register shutdown handler
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.expect("Failed to listen for Ctrl+C");
        info!("📡 Received Ctrl+C, shutting down gracefully...");
        let _ = shutdown_tx.send(());
    });

    // Start server
    info!("✅ Device Sync Daemon ready");
    info!("   WebSocket: ws://{}:{}/ws", args.bind, args.port);
    info!("   Health: http://{}:{}/health", args.bind, args.port);

    // Start UDS bridge
    #[cfg(unix)]
    let _uds_handle = if let Some(bridge) = uds_bridge {
        info!("   Unix Socket: {:?}", bridge.config.socket_path);
        let bridge_clone = bridge.clone();
        Some(tokio::spawn(async move {
            if let Err(e) = bridge_clone.start().await {
                error!("UDS bridge error: {}", e);
            }
        }))
    } else {
        None
    };

    // Start Named Pipe bridge
    #[cfg(target_os = "windows")]
    let _named_pipe_handle = if let Some(bridge) = named_pipe_bridge {
        info!("   Named Pipe: {}", bridge.config.pipe_name);
        let bridge_clone = bridge.clone();
        Some(tokio::spawn(async move {
            if let Err(e) = bridge_clone.start().await {
                error!("Named Pipe bridge error: {}", e);
            }
        }))
    } else {
        None
    };

    // Run server until shutdown
    tokio::select! {
        result = server.run() => {
            if let Err(e) = result {
                error!("❌ Server error: {}", e);
                std::process::exit(1);
            }
        }
        _ = shutdown_rx => {
            info!("👋 Daemon stopped");
        }
    }

    Ok(())
}
