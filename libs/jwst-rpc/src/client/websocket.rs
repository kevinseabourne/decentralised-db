use std::sync::RwLock;

use super::{types::JwstRpcResult, *};
use nanoid::nanoid;
use tokio::{net::TcpStream, runtime::Runtime, sync::mpsc::channel};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig},
    MaybeTlsStream, WebSocketStream,
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
const MAX_INBOUND_SYNC_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_INBOUND_SYNC_FRAME_BYTES: usize = 512 * 1024;

fn inbound_websocket_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(MAX_INBOUND_SYNC_MESSAGE_BYTES),
        max_frame_size: Some(MAX_INBOUND_SYNC_FRAME_BYTES),
        ..WebSocketConfig::default()
    }
}

async fn prepare_connection(remote: &str) -> JwstRpcResult<Socket> {
    debug!("generate remote config");
    url::Url::parse(remote)?;

    let mut req = remote.into_client_request()?;
    req.headers_mut()
        .append("Sec-WebSocket-Protocol", HeaderValue::from_static("AFFiNE"));

    debug!("connect to remote: {}", req.uri());
    Ok(connect_async_with_config(req, Some(inbound_websocket_config()), false)
        .await?
        .0)
}

pub fn start_websocket_client_sync(
    rt: Arc<Runtime>,
    context: Arc<impl RpcContextImpl<'static> + Send + Sync + 'static>,
    sync_state: Arc<RwLock<SyncState>>,
    remote: String,
    workspace_id: String,
) -> CachedLastSynced {
    debug!("spawn sync thread");
    let (last_synced_tx, last_synced_rx) = channel::<i64>(128);

    let runtime = rt.clone();
    runtime.spawn(async move {
        debug!("start sync thread");
        let mut workspace = match context.get_workspace(&workspace_id).await {
            Ok(workspace) => workspace,
            Err(e) => {
                warn!("failed to create workspace: {:?}", e);
                return;
            }
        };
        if !workspace.is_empty() {
            info!("Workspace not empty, starting async remote connection");
            let identifier = nanoid!();
            context
                .join_broadcast(&mut workspace, identifier, last_synced_tx.clone())
                .await;
            last_synced_tx.send(Utc::now().timestamp_millis()).await.unwrap();
        } else {
            info!("Workspace empty, starting sync remote connection");
        }

        loop {
            let socket = match prepare_connection(&remote).await {
                Ok(socket) => socket,
                Err(e) => {
                    warn!("failed to connect to remote, try again in 2 seconds: {}", e);
                    sleep(Duration::from_secs(2)).await;
                    continue;
                }
            };
            *sync_state.write().unwrap() = SyncState::Connected;

            let ret = {
                let identifier = nanoid!();
                let workspace_id = workspace_id.clone();
                let last_synced_tx = last_synced_tx.clone();
                handle_connector(context.clone(), workspace_id.clone(), identifier, move || {
                    let (tx, rx) = tungstenite_socket_connector(socket, &workspace_id);
                    (tx, rx, last_synced_tx)
                })
                .await
            };

            {
                last_synced_tx.send(0).await.unwrap();
                let mut state = sync_state.write().unwrap();
                if ret {
                    debug!("sync thread finished");
                    *state = SyncState::Finished;
                } else {
                    *state = SyncState::Error("remote sync connection disconnected".to_string());
                }
            }

            warn!("Remote sync connection disconnected, try again in 2 seconds");
            sleep(Duration::from_secs(2)).await;
        }
    });

    let timeline = CachedLastSynced::default();
    timeline.add_receiver_wait_first_update(rt, last_synced_rx);

    timeline
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_websocket_config_sets_explicit_message_limits() {
        let config = inbound_websocket_config();

        assert_eq!(config.max_message_size, Some(MAX_INBOUND_SYNC_MESSAGE_BYTES));
        assert_eq!(config.max_frame_size, Some(MAX_INBOUND_SYNC_FRAME_BYTES));
    }
}
