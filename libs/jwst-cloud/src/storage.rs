//! Storage type definitions for cloud data
//! 
//! This module provides the common type definitions used across the cloud storage system.
//! For actual storage operations, use:
//! - `storage_encrypted::EncryptedCloudStorage` for zero-knowledge encrypted storage
//! - `astra::AstraClient` for direct DataStax operations

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use uuid::Uuid;

// Re-export types from the API for consistency
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenericContent {
    pub id: Uuid,
    pub user_id: String,
    pub content_type: String,
    pub title: Option<String>,
    pub body: JsonValue,
    pub metadata: JsonValue,
    pub tags: Vec<String>,
    pub visibility: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenericInteraction {
    pub id: Uuid,
    pub user_id: String,
    pub target_type: String,
    pub target_id: Uuid,
    pub interaction_type: String,
    pub content: JsonValue,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenericRelation {
    pub source_id: Uuid,
    pub target_id: Uuid,
    pub relation_type: String,
    pub metadata: JsonValue,
}

// Note: The deprecated CloudStorage implementation has been removed.
// Use storage_encrypted::EncryptedCloudStorage or astra::AstraClient for actual storage operations.
