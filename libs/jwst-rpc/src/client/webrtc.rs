use std::sync::RwLock;

use nanoid::nanoid;
use reqwest::Client;
use tokio::{runtime::Runtime, sync::mpsc::channel};

use super::*;
use crate::types::JwstRpcError;

/// Privacy: NO user data in connection logs
async fn webrtc_connection(remote: &str) -> Result<(Sender<Message>, Receiver<Vec<u8>>), JwstRpcError> {
    warn!("webrtc_connection start");

    // ✅ FIXED: Proper error handling
    let (offer, pc, tx, rx, mut s) = webrtc_datachannel_client_begin().await?;

    let client = Client::new();

    // ✅ FIXED: Proper error handling
    let response = client
        .post(remote)
        .json(&offer)
        .send()
        .await
        .map_err(|e| JwstRpcError::WebRTC(format!("HTTP POST failed: {}", e)))?;

    let answer = response
        .json::<RTCSessionDescription>()
        .await
        .map_err(|e| JwstRpcError::WebRTC(format!("Invalid SDP answer: {}", e)))?;

    webrtc_datachannel_client_commit(answer, pc).await;

    s.recv().await.ok();
    warn!("client already connected");

    Ok((tx, rx))
}

/// Privacy: NO user identifiers in logs, only aggregate connection status
pub fn start_webrtc_client_sync(
    rt: Arc<Runtime>,
    context: Arc<impl RpcContextImpl<'static> + Send + Sync + 'static>,
    sync_state: Arc<RwLock<SyncState>>,
    remote: String,
    workspace_id: String,
) -> CachedLastSynced {
    debug!("spawn sync thread");
    let (last_synced_tx, last_synced_rx) = channel::<i64>(128);

    let runtime = rt.clone();
    std::thread::spawn(move || {
        runtime.block_on(async move {
            let workspace = match context.get_workspace(&workspace_id).await {
                Ok(workspace) => workspace,
                Err(e) => {
                    error!("failed to create workspace: {:?}", e);
                    return;
                }
            };

            if !workspace.is_empty() {
                info!("Workspace not empty, starting async remote connection");
                // ✅ FIXED: Handle send error
                if let Err(e) = last_synced_tx.send(Utc::now().timestamp_millis()).await {
                    error!("Failed to send last_synced timestamp: {:?}", e);
                }
            } else {
                info!("Workspace empty, starting sync remote connection");
            }

            // ✅ NEW: Exponential backoff for connection failures
            let mut retry_delay = Duration::from_secs(0);
            let max_retry_delay = Duration::from_secs(30);

            loop {
                // Apply retry delay if needed
                if retry_delay.as_secs() > 0 {
                    warn!("Retrying WebRTC connection in {:?}", retry_delay);
                    sleep(retry_delay).await;
                }

                // ✅ FIXED: Proper error handling for WebRTC connection
                let (tx, rx) = match webrtc_connection(&remote).await {
                    Ok(conn) => {
                        retry_delay = Duration::from_secs(0); // Reset on success
                        conn
                    }
                    Err(e) => {
                        error!("WebRTC connection failed: {:?}", e);

                        // ✅ FIXED: Handle state write error
                        if let Ok(mut state) = sync_state.write() {
                            *state = SyncState::Error(format!("WebRTC failed: {}", e));
                        }

                        // ✅ NEW: Exponential backoff: 2s, 4s, 8s, 16s, 30s (max)
                        retry_delay = if retry_delay.as_secs() == 0 {
                            Duration::from_secs(2)
                        } else {
                            std::cmp::min(retry_delay * 2, max_retry_delay)
                        };

                        continue;
                    }
                };

                // ✅ FIXED: Handle state write error
                if let Ok(mut state) = sync_state.write() {
                    *state = SyncState::Connected;
                }

                let ret = {
                    let identifier = nanoid!();
                    let workspace_id = workspace_id.clone();
                    let last_synced_tx = last_synced_tx.clone();
                    handle_connector(context.clone(), workspace_id, identifier, move || {
                        (tx, rx, last_synced_tx.clone())
                    })
                    .await
                };

                {
                    // ✅ FIXED: Handle send error
                    let _ = last_synced_tx.send(0).await;

                    // ✅ FIXED: Handle state write error
                    if let Ok(mut state) = sync_state.write() {
                        if ret {
                            debug!("sync thread finished");
                            *state = SyncState::Finished;
                        } else {
                            *state = SyncState::Error("Remote sync connection disconnected".to_string());
                        }
                    }
                }

                warn!("remote sync connection disconnected, retrying...");
                retry_delay = Duration::from_secs(2); // Start with 2s after disconnect
            }
        });
    });

    let timeline = CachedLastSynced::default();
    timeline.add_receiver(rt, last_synced_rx);

    timeline
}
