/*!
 * Replay Buffer
 *
 * Circular buffer that stores recent messages per workspace to handle
 * brief disconnections without data loss.
 *
 * Features:
 * - Fixed-size circular buffer (default: 1000 messages)
 * - Per-workspace isolation
 * - Thread-safe (Arc + RwLock)
 * - O(1) append, O(n) replay
 */

use crate::types::MessageEnvelope;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Replay buffer for a single workspace
#[derive(Debug, Clone)]
pub struct ReplayBuffer {
    /// Circular buffer of messages
    buffer: Arc<RwLock<VecDeque<MessageEnvelope>>>,

    /// Maximum buffer size
    max_size: usize,
}

impl ReplayBuffer {
    /// Create new replay buffer
    pub fn new(max_size: usize) -> Self {
        Self {
            buffer: Arc::new(RwLock::new(VecDeque::with_capacity(max_size))),
            max_size,
        }
    }

    /// Push message to buffer
    pub async fn push(&self, message: MessageEnvelope) {
        let mut buffer = self.buffer.write().await;

        // If buffer is full, remove oldest message
        if buffer.len() >= self.max_size {
            buffer.pop_front();
        }

        buffer.push_back(message);
    }

    /// Get all messages in buffer (for replay on reconnect)
    pub async fn get_all(&self) -> Vec<MessageEnvelope> {
        let buffer = self.buffer.read().await;
        buffer.iter().cloned().collect()
    }

    /// Get messages after a specific sequence number
    /// Returns messages where (source, seq) > (after_source, after_seq)
    pub async fn get_after(&self, after_source: &str, after_seq: u64) -> Vec<MessageEnvelope> {
        let buffer = self.buffer.read().await;

        buffer
            .iter()
            .filter(|msg| {
                // Return messages that are newer
                if msg.source == after_source {
                    msg.seq > after_seq
                } else {
                    // Different source, include all
                    true
                }
            })
            .cloned()
            .collect()
    }

    /// Check if buffer has any messages
    pub async fn has_messages(&self) -> bool {
        let buffer = self.buffer.read().await;
        !buffer.is_empty()
    }

    /// Get buffer size
    pub async fn len(&self) -> usize {
        let buffer = self.buffer.read().await;
        buffer.len()
    }

    /// Check if buffer is empty
    pub async fn is_empty(&self) -> bool {
        let buffer = self.buffer.read().await;
        buffer.is_empty()
    }

    /// Clear buffer
    pub async fn clear(&self) {
        let mut buffer = self.buffer.write().await;
        buffer.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{MessageEnvelope, MessageType};

    #[tokio::test]
    async fn test_replay_buffer_push_and_get() {
        let buffer = ReplayBuffer::new(3);

        // Push 3 messages
        for i in 1..=3 {
            let msg = MessageEnvelope::new(
                MessageType::Write,
                "app1".to_string(),
                i,
                serde_json::json!({"data": format!("message {}", i)}),
            );
            buffer.push(msg).await;
        }

        assert_eq!(buffer.len().await, 3);

        let messages = buffer.get_all().await;
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0].seq, 1);
        assert_eq!(messages[2].seq, 3);
    }

    #[tokio::test]
    async fn test_replay_buffer_circular() {
        let buffer = ReplayBuffer::new(3);

        // Push 5 messages (should evict oldest 2)
        for i in 1..=5 {
            let msg = MessageEnvelope::new(
                MessageType::Write,
                "app1".to_string(),
                i,
                serde_json::json!({"data": format!("message {}", i)}),
            );
            buffer.push(msg).await;
        }

        assert_eq!(buffer.len().await, 3);

        let messages = buffer.get_all().await;
        assert_eq!(messages.len(), 3);
        // Should have messages 3, 4, 5 (oldest 1, 2 evicted)
        assert_eq!(messages[0].seq, 3);
        assert_eq!(messages[1].seq, 4);
        assert_eq!(messages[2].seq, 5);
    }

    #[tokio::test]
    async fn test_replay_buffer_get_after() {
        let buffer = ReplayBuffer::new(10);

        // Push messages from different sources
        for i in 1..=5 {
            let msg = MessageEnvelope::new(
                MessageType::Write,
                "app1".to_string(),
                i,
                serde_json::json!({"data": format!("app1 message {}", i)}),
            );
            buffer.push(msg).await;
        }

        for i in 1..=3 {
            let msg = MessageEnvelope::new(
                MessageType::Write,
                "app2".to_string(),
                i,
                serde_json::json!({"data": format!("app2 message {}", i)}),
            );
            buffer.push(msg).await;
        }

        // Get messages after app1:3
        let messages = buffer.get_after("app1", 3).await;

        // Should include:
        // - app1 messages 4, 5 (after seq 3)
        // - all app2 messages (different source)
        assert_eq!(messages.len(), 5);

        let app1_messages: Vec<_> = messages.iter().filter(|m| m.source == "app1").collect();
        assert_eq!(app1_messages.len(), 2);
        assert_eq!(app1_messages[0].seq, 4);
        assert_eq!(app1_messages[1].seq, 5);
    }
}
