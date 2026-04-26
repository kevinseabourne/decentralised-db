use crate::error::*;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOperation {
    pub id: Uuid,
    pub operation_type: OperationType,
    pub payload: Vec<u8>,
    pub retry_count: u32,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OperationType {
    Create,
    Update,
    Delete,
    Merge,
}

pub struct SyncQueue {
    pending: VecDeque<SyncOperation>,
    max_size: usize,
}

impl Default for SyncQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncQueue {
    pub fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            max_size: 10000,
        }
    }

    pub fn push(&mut self, op: SyncOperation) -> SyncResult<()> {
        if self.pending.len() >= self.max_size {
            return Err(SyncError::QueueOverflow);
        }
        self.pending.push_back(op);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<SyncOperation> {
        self.pending.pop_front()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}
