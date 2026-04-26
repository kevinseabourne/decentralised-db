use std::collections::HashMap;

use async_trait::async_trait;
use chrono::Utc;
use jwst_codec::{CrdtReader, RawDecoder};
use jwst_core::{DocStorage, Workspace};
use jwst_storage::{JwstStorage, JwstStorageResult};
use tokio::{
    sync::{
        broadcast::{channel as broadcast, error::RecvError, Receiver as BroadcastReceiver, Sender as BroadcastSender},
        mpsc::{Receiver as MpscReceiver, Sender as MpscSender},
    },
    task::spawn_blocking,
};

use super::{
    broadcast::{subscribe, BroadcastChannels, BroadcastType},
    *,
};

const MAX_PENDING_PERSIST_UPDATE_COUNT: usize = 256;
const MAX_PENDING_PERSIST_UPDATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PENDING_APPLY_UPDATE_COUNT: usize = 128;
const MAX_PENDING_APPLY_UPDATE_BYTES: usize = 4 * 1024 * 1024;

fn exceeds_pending_budget(pending_count: usize, pending_bytes: usize, max_count: usize, max_bytes: usize) -> bool {
    pending_count >= max_count || pending_bytes >= max_bytes
}

fn is_empty_remote_update(binary: &[u8]) -> bool {
    binary == [0, 2, 2, 0, 0] || binary == [1, 1, 0]
}

async fn flush_remote_update_batch(
    workspace: &Workspace,
    updates: &mut Vec<Vec<u8>>,
    pending_bytes: &mut usize,
    local_tx: &MpscSender<Message>,
    identifier: &str,
    id: &str,
    last_synced: &Sender<i64>,
) {
    if updates.is_empty() {
        return;
    }

    let updates = std::mem::take(updates);
    *pending_bytes = 0;
    let updates_len = updates.len();
    let ts = Instant::now();
    let message = {
        let mut workspace = workspace.clone();
        match spawn_blocking(move || workspace.sync_messages(updates)).await {
            Ok(message) => message,
            Err(error) => {
                error!("apply_change spawn_blocking failed for {id}-{identifier}: {error}");
                return;
            }
        }
    };

    if ts.elapsed().as_micros() > 50 {
        debug!("apply {updates_len} remote update cost: {}ms", ts.elapsed().as_micros(),);
    }

    for reply in message {
        trace!("send pipeline message by {identifier:?}: {}", reply.len());
        if local_tx.send(Message::Binary(reply.clone())).await.is_err() {
            break;
        }
    }

    if last_synced.send(Utc::now().timestamp_millis()).await.is_err() {
        debug!("apply_change last_synced receiver closed for {id}-{identifier}");
    }
}

#[async_trait]
pub trait RpcContextImpl<'a> {
    fn get_storage(&self) -> &JwstStorage;
    fn get_channel(&self) -> &BroadcastChannels;

    async fn get_workspace(&self, id: &str) -> JwstStorageResult<Workspace> {
        self.get_storage().create_workspace(id).await
    }

    async fn join_server_broadcast(&self, id: &str) -> BroadcastReceiver<Vec<u8>> {
        let id = id.into();
        match self.get_storage().docs().remote().write().await.entry(id) {
            Entry::Occupied(tx) => tx.get().subscribe(),
            Entry::Vacant(v) => {
                let (tx, rx) = broadcast(100);
                v.insert(tx);
                rx
            }
        }
    }

    async fn join_broadcast(
        &self,
        workspace: &mut Workspace,
        identifier: String,
        last_synced: Sender<i64>,
    ) -> BroadcastSender<BroadcastType> {
        let id = workspace.id();
        info!("join_broadcast, {:?}", workspace.id());
        // broadcast channel
        let (broadcast_tx, should_initialize) = {
            let mut channels = self.get_channel().write().await;
            match channels.entry(id.clone()) {
                Entry::Occupied(tx) => (tx.get().clone(), false),
                Entry::Vacant(v) => {
                    let (tx, _) = broadcast(10240);
                    v.insert(tx.clone());
                    (tx, true)
                }
            }
        };

        if should_initialize {
            // Shared workspace observers and the persistence loop must be initialized once
            // per workspace to avoid duplicate fanout and duplicate writes per collaborator.
            subscribe(workspace, identifier, broadcast_tx.clone()).await;
            self.save_update(&id, broadcast_tx.subscribe(), last_synced).await;
        }

        // returns the 'broadcast_tx' which can be subscribed later, to receive local
        // workspace changes
        broadcast_tx
    }

    async fn save_update(&self, id: &str, mut broadcast: BroadcastReceiver<BroadcastType>, last_synced: Sender<i64>) {
        let docs = self.get_storage().docs().clone();
        let id = id.to_string();

        tokio::spawn(async move {
            trace!("save update thread {id} started");
            let mut updates = HashMap::<String, Vec<Vec<u8>>>::new();
            let mut pending_update_count = 0usize;
            let mut pending_update_bytes = 0usize;
            let mut flush_interval = tokio::time::interval(Duration::from_secs(1));
            flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    update = broadcast.recv() => {
                        match update {
                            Ok(BroadcastType::BroadcastRawContent(update)) => {
                                trace!("receive raw update: {}", update.len());
                                let mut decoder = RawDecoder::new(&update);
                                if let Ok(guid) = decoder.read_var_string() {
                                    let update: Vec<u8> = decoder.drain().into();
                                    pending_update_bytes = pending_update_bytes.saturating_add(update.len());
                                    pending_update_count = pending_update_count.saturating_add(1);
                                    updates.entry(guid).or_default().push(update);

                                    if exceeds_pending_budget(
                                        pending_update_count,
                                        pending_update_bytes,
                                        MAX_PENDING_PERSIST_UPDATE_COUNT,
                                        MAX_PENDING_PERSIST_UPDATE_BYTES,
                                    ) {
                                        for (guid, guid_updates) in updates.drain() {
                                            debug!("save {} updates from {guid}", guid_updates.len());

                                            for update in guid_updates {
                                                if let Err(error) = docs.update_doc(id.clone(), guid.clone(), &update).await {
                                                    error!("failed to save update of {}: {:?}", id, error);
                                                }
                                            }
                                        }
                                        pending_update_count = 0;
                                        pending_update_bytes = 0;
                                        if last_synced.send(Utc::now().timestamp_millis()).await.is_err() {
                                            debug!("save_update last_synced receiver closed for {id}");
                                        }
                                    }
                                }
                            }
                            Ok(BroadcastType::CloseAll) => {
                                if !updates.is_empty() {
                                    for (guid, guid_updates) in updates.drain() {
                                        debug!("save {} updates from {guid}", guid_updates.len());

                                        for update in guid_updates {
                                            if let Err(error) = docs.update_doc(id.clone(), guid.clone(), &update).await {
                                                error!("failed to save update of {}: {:?}", id, error);
                                            }
                                        }
                                    }
                                    if last_synced.send(Utc::now().timestamp_millis()).await.is_err() {
                                        debug!("save_update last_synced receiver closed for {id}");
                                    }
                                }
                                trace!("save update thread {id} finished");
                                break;
                            }
                            Ok(_) => {}
                            Err(RecvError::Lagged(num)) => {
                                debug!("save update thread {id} lagged: {num}");
                            }
                            Err(RecvError::Closed) => {
                                debug!("save update thread {id} closed");
                                if !updates.is_empty() {
                                    for (guid, guid_updates) in updates.drain() {
                                        debug!("save {} updates from {guid}", guid_updates.len());

                                        for update in guid_updates {
                                            if let Err(error) = docs.update_doc(id.clone(), guid.clone(), &update).await {
                                                error!("failed to save update of {}: {:?}", id, error);
                                            }
                                        }
                                    }
                                    if last_synced.send(Utc::now().timestamp_millis()).await.is_err() {
                                        debug!("save_update last_synced receiver closed for {id}");
                                    }
                                }
                                break;
                            }
                        }
                    }
                    _ = flush_interval.tick() => {
                        if !updates.is_empty() {
                            for (guid, guid_updates) in updates.drain() {
                                debug!("save {} updates from {guid}", guid_updates.len());

                                for update in guid_updates {
                                    if let Err(error) = docs.update_doc(id.clone(), guid.clone(), &update).await {
                                        error!("failed to save update of {}: {:?}", id, error);
                                    }
                                }
                            }
                            pending_update_count = 0;
                            pending_update_bytes = 0;
                            if last_synced.send(Utc::now().timestamp_millis()).await.is_err() {
                                debug!("save_update last_synced receiver closed for {id}");
                            }
                        }
                    }
                }
            }
        });
    }

    async fn apply_change(
        &self,
        id: &str,
        identifier: &str,
        local_tx: MpscSender<Message>,
        mut remote_rx: MpscReceiver<Vec<u8>>,
        last_synced: Sender<i64>,
    ) {
        // collect messages from remote
        let identifier = identifier.to_owned();
        let id = id.to_string();
        let workspace = match self.get_storage().get_workspace(&id).await {
            Ok(workspace) => workspace,
            Err(error) => {
                error!("apply_change failed to load workspace {id}-{identifier}: {error}");
                return;
            }
        };
        tokio::spawn(async move {
            trace!("apply update thread {id}-{identifier} started");
            let mut updates = Vec::<Vec<u8>>::new();
            let mut pending_update_bytes = 0usize;
            let mut flush_interval = tokio::time::interval(Duration::from_millis(100));
            flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    binary = remote_rx.recv() => {
                        if let Some(binary) = binary {
                            if is_empty_remote_update(&binary) {
                                // skip empty update
                                continue;
                            }
                            debug!("apply_change: recv binary: {:?}", binary.len());
                            pending_update_bytes = pending_update_bytes.saturating_add(binary.len());
                            updates.push(binary);
                            if exceeds_pending_budget(
                                updates.len(),
                                pending_update_bytes,
                                MAX_PENDING_APPLY_UPDATE_COUNT,
                                MAX_PENDING_APPLY_UPDATE_BYTES,
                            ) {
                                debug!(
                                    "apply_change flushing early for {id}-{identifier} after {} updates / {} bytes",
                                    updates.len(),
                                    pending_update_bytes,
                                );
                                flush_remote_update_batch(
                                    &workspace,
                                    &mut updates,
                                    &mut pending_update_bytes,
                                    &local_tx,
                                    &identifier,
                                    &id,
                                    &last_synced,
                                )
                                .await;
                            }
                        } else {
                            flush_remote_update_batch(
                                &workspace,
                                &mut updates,
                                &mut pending_update_bytes,
                                &local_tx,
                                &identifier,
                                &id,
                                &last_synced,
                            )
                            .await;
                            break;
                        }
                    },
                     _ = flush_interval.tick() => {
                        flush_remote_update_batch(
                            &workspace,
                            &mut updates,
                            &mut pending_update_bytes,
                            &local_tx,
                            &identifier,
                            &id,
                            &last_synced,
                        )
                        .await;
                     }
                }
            }
        });
    }
}

#[cfg(test)]
mod test {
    use tokio::sync::mpsc::channel;

    use super::super::MinimumServerContext;
    use super::*;

    #[tokio::test]
    async fn join_broadcast_initializes_workspace_subscriptions_once() {
        let workspace_id = format!("join-broadcast-{}", rand::random::<u64>());
        let (server, mut workspace, _) = MinimumServerContext::new_with_workspace(&workspace_id).await;
        let (last_synced_tx, _last_synced_rx) = channel::<i64>(8);

        let _ = server
            .join_broadcast(&mut workspace, "user-a".into(), last_synced_tx.clone())
            .await;
        let first_subscription_count = workspace.subscribe_count();

        let _ = server
            .join_broadcast(&mut workspace, "user-b".into(), last_synced_tx)
            .await;

        assert_eq!(first_subscription_count, 1);
        assert_eq!(workspace.subscribe_count(), 1);
    }

    #[test]
    fn pending_budget_trips_on_count_or_bytes() {
        assert!(!exceeds_pending_budget(1, 1, 2, 2));
        assert!(exceeds_pending_budget(2, 1, 2, 2));
        assert!(exceeds_pending_budget(1, 2, 2, 2));
    }
}
