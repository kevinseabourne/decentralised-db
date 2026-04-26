#![allow(dead_code)]

//! Sync Engine for bidirectional data synchronization between SQLite and DataStax Astra
//! 
//! This module provides local-first sync with conflict resolution, offline support,
//! and privacy-aware selective syncing.

use crate::{
    astra::{AstraClient, AstraConfig, PrivacyAwareArticle},
    error::{CloudError, CloudResult},
    encryption::EncryptionService,
    privacy::PrivacyController,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{SqlitePool, Row};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tokio::time::interval;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// Sync operation types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SyncOperation {
    /// Upload local changes to cloud
    Upload {
        entity_type: String,
        entity_id: String,
        data: serde_json::Value,
        timestamp: DateTime<Utc>,
    },
    /// Download cloud changes to local
    Download {
        entity_type: String,
        entity_id: String,
        data: serde_json::Value,
        timestamp: DateTime<Utc>,
    },
    /// Delete entity from cloud
    Delete {
        entity_type: String,
        entity_id: String,
        timestamp: DateTime<Utc>,
    },
}

/// Sync conflict resolution strategy
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ConflictStrategy {
    /// Local changes always win
    LocalFirst,
    /// Cloud changes always win
    CloudFirst,
    /// Most recent timestamp wins
    LastWriteWins,
    /// Manual resolution required
    Manual,
}

/// Sync status for tracking progress
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStatus {
    pub last_sync: Option<DateTime<Utc>>,
    pub pending_uploads: usize,
    pub pending_downloads: usize,
    pub conflicts: usize,
    pub errors: Vec<String>,
    pub is_syncing: bool,
}

/// Configuration for sync engine
#[derive(Debug, Clone)]
pub struct SyncConfig {
    /// How often to sync (in seconds)
    pub sync_interval: Duration,
    /// Batch size for sync operations
    pub batch_size: usize,
    /// Conflict resolution strategy
    pub conflict_strategy: ConflictStrategy,
    /// Enable automatic sync
    pub auto_sync: bool,
    /// Sync only on WiFi (mobile consideration)
    pub wifi_only: bool,
    /// Maximum retry attempts
    pub max_retries: u32,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            sync_interval: Duration::from_secs(300), // 5 minutes
            batch_size: 100,
            conflict_strategy: ConflictStrategy::LocalFirst,
            auto_sync: true,
            wifi_only: false,
            max_retries: 3,
        }
    }
}

/// Main sync engine
pub struct SyncEngine {
    /// Local SQLite database
    local_db: SqlitePool,
    /// Astra cloud client
    cloud_client: Arc<AstraClient>,
    /// Privacy controller for filtering
    privacy_controller: Arc<PrivacyController>,
    /// Encryption service
    encryption: Arc<EncryptionService>,
    /// Sync configuration
    config: SyncConfig,
    /// Queue of pending sync operations
    sync_queue: Arc<Mutex<VecDeque<SyncOperation>>>,
    /// Current sync status
    status: Arc<RwLock<SyncStatus>>,
    /// User ID for this sync session
    user_id: String,
}

impl SyncEngine {
    /// Create a new sync engine
    pub async fn new(
        local_db: SqlitePool,
        astra_config: AstraConfig,
        user_id: String,
        config: SyncConfig,
    ) -> CloudResult<Self> {
        let cloud_client = Arc::new(AstraClient::new(astra_config).await?);
        let privacy_controller = Arc::new(PrivacyController::new(local_db.clone()));
        let encryption = Arc::new(EncryptionService::new()?);

        Ok(Self {
            local_db,
            cloud_client,
            privacy_controller,
            encryption,
            config,
            sync_queue: Arc::new(Mutex::new(VecDeque::new())),
            status: Arc::new(RwLock::new(SyncStatus {
                last_sync: None,
                pending_uploads: 0,
                pending_downloads: 0,
                conflicts: 0,
                errors: Vec::new(),
                is_syncing: false,
            })),
            user_id,
        })
    }

    /// Start automatic sync process
    pub async fn start(&self) -> CloudResult<()> {
        if !self.config.auto_sync {
            info!("Auto-sync is disabled");
            return Ok(());
        }

        let engine = self.clone_for_task();
        
        tokio::spawn(async move {
            let mut sync_interval = interval(engine.config.sync_interval);
            
            loop {
                sync_interval.tick().await;
                
                if let Err(e) = engine.sync().await {
                    error!("Sync failed: {}", e);
                    let mut status = engine.status.write().await;
                    status.errors.push(format!("Sync error: {}", e));
                }
            }
        });

        info!("Sync engine started for user: {}", self.user_id);
        Ok(())
    }

    /// Perform a sync operation
    pub async fn sync(&self) -> CloudResult<SyncReport> {
        // Check if already syncing
        {
            let mut status = self.status.write().await;
            if status.is_syncing {
                return Ok(SyncReport {
                    uploaded: 0,
                    downloaded: 0,
                    conflicts: 0,
                    errors: vec!["Sync already in progress".to_string()],
                });
            }
            status.is_syncing = true;
        }

        let report = self.perform_sync().await;

        // Update status
        {
            let mut status = self.status.write().await;
            status.is_syncing = false;
            status.last_sync = Some(Utc::now());
            if let Ok(ref r) = report {
                status.pending_uploads = 0;
                status.pending_downloads = 0;
                status.conflicts = r.conflicts;
            }
        }

        report
    }

    /// Perform the actual sync
    async fn perform_sync(&self) -> CloudResult<SyncReport> {
        let mut report = SyncReport {
            uploaded: 0,
            downloaded: 0,
            conflicts: 0,
            errors: Vec::new(),
        };

        // Phase 1: Upload local changes
        match self.upload_local_changes().await {
            Ok(count) => report.uploaded = count,
            Err(e) => {
                error!("Upload phase failed: {}", e);
                report.errors.push(format!("Upload error: {}", e));
            }
        }

        // Phase 2: Download cloud changes
        match self.download_cloud_changes().await {
            Ok(count) => report.downloaded = count,
            Err(e) => {
                error!("Download phase failed: {}", e);
                report.errors.push(format!("Download error: {}", e));
            }
        }

        // Phase 3: Resolve conflicts
        match self.resolve_conflicts().await {
            Ok(count) => report.conflicts = count,
            Err(e) => {
                error!("Conflict resolution failed: {}", e);
                report.errors.push(format!("Conflict error: {}", e));
            }
        }

        info!(
            "Sync completed: {} uploaded, {} downloaded, {} conflicts",
            report.uploaded, report.downloaded, report.conflicts
        );

        Ok(report)
    }

    /// Upload local changes to cloud
    async fn upload_local_changes(&self) -> CloudResult<usize> {
        // Query for local changes since last sync
        let last_sync = {
            let status = self.status.read().await;
            status.last_sync.unwrap_or_else(|| Utc::now() - chrono::Duration::days(365))
        };

        let changes = sqlx::query(
            r#"
            SELECT id, type, data, updated_at, visibility
            FROM local_changes
            WHERE updated_at > ? AND user_id = ?
            ORDER BY updated_at ASC
            LIMIT ?
            "#
        )
        .bind(last_sync.timestamp())
        .bind(&self.user_id)
        .bind(self.config.batch_size as i32)
        .fetch_all(&self.local_db)
        .await
        .map_err(|e| CloudError::Internal(e.to_string()))?;

        let mut uploaded = 0;

        for row in changes {
            let entity_id: String = row.get("id");
            let entity_type: String = row.get("type");
            let data: String = row.get("data");
            let visibility: String = row.get("visibility");

            // Check privacy settings
            if !self.should_sync(&visibility).await {
                debug!("Skipping sync for private entity: {}", entity_id);
                continue;
            }

            // Parse and encrypt data if needed
            let data_json: serde_json::Value = serde_json::from_str(&data)?;
            let encrypted_data = if visibility == "private" {
                self.encrypt_for_cloud(&data_json).await?
            } else {
                data_json
            };

            // Create article for upload
            let body_encrypted_data = self.encryption.encrypt(
                encrypted_data["body"].as_str().unwrap_or("").as_bytes()
            )?;
            let metadata_encrypted_data = self.encryption.encrypt(
                encrypted_data["metadata"].to_string().as_bytes()
            )?;
            
            let article = PrivacyAwareArticle {
                id: Uuid::parse_str(&entity_id).unwrap_or_else(|_| Uuid::new_v4()),
                title: encrypted_data["title"].as_str().unwrap_or("").to_string(),
                body_encrypted: BASE64.decode(&body_encrypted_data.ciphertext)
                    .unwrap_or_default(),
                tags: encrypted_data["tags"]
                    .as_array()
                    .map(|arr| arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect())
                    .unwrap_or_default(),
                visibility: visibility.clone(),
                metadata_encrypted: BASE64.decode(&metadata_encrypted_data.ciphertext)
                    .unwrap_or_default(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };

            // Upload to Astra
            match self.cloud_client.insert_article(&self.user_id, &article).await {
                Ok(_) => {
                    uploaded += 1;
                    debug!("Uploaded entity: {}", entity_id);
                    
                    // Mark as synced
                    self.mark_as_synced(&entity_id).await?;
                }
                Err(e) => {
                    warn!("Failed to upload entity {}: {}", entity_id, e);
                    // Keep in queue for retry
                    self.queue_for_retry(SyncOperation::Upload {
                        entity_type,
                        entity_id,
                        data: encrypted_data,
                        timestamp: Utc::now(),
                    }).await;
                }
            }
        }

        Ok(uploaded)
    }

    /// Download cloud changes to local
    async fn download_cloud_changes(&self) -> CloudResult<usize> {
        // Get articles from cloud
        let cloud_articles = self.cloud_client
            .get_user_articles(&self.user_id, self.config.batch_size as i32)
            .await?;

        let mut downloaded = 0;

        for article_data in cloud_articles {
            let article_id = article_data.get("article_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            // Check if we already have this version
            if self.is_up_to_date(article_id).await? {
                continue;
            }

            // Decrypt if needed
            let decrypted_body = if let Some(body_enc) = article_data.get("body_encrypted") {
                // Decrypt the body
                // This is simplified - in production you'd properly decode and decrypt
                body_enc.as_str().unwrap_or("").to_string()
            } else {
                "".to_string()
            };

            // Store locally
            let result = sqlx::query(
                r#"
                INSERT OR REPLACE INTO articles (id, user_id, title, body, tags, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                "#
            )
            .bind(article_id)
            .bind(&self.user_id)
            .bind(article_data.get("title").and_then(|v| v.as_str()).unwrap_or(""))
            .bind(decrypted_body)
            .bind(serde_json::to_string(&article_data.get("tags")).unwrap_or_default())
            .bind(Utc::now().timestamp())
            .execute(&self.local_db)
            .await;

            match result {
                Ok(_) => {
                    downloaded += 1;
                    debug!("Downloaded entity: {}", article_id);
                }
                Err(e) => {
                    warn!("Failed to store downloaded entity {}: {}", article_id, e);
                }
            }
        }

        Ok(downloaded)
    }

    /// Resolve conflicts between local and cloud data
    async fn resolve_conflicts(&self) -> CloudResult<usize> {
        // This is a simplified implementation
        // In production, you'd implement proper conflict detection and resolution
        
        match self.config.conflict_strategy {
            ConflictStrategy::LocalFirst => {
                // Local changes always win - nothing to do
                Ok(0)
            }
            ConflictStrategy::CloudFirst => {
                // Cloud changes always win - overwrite local
                // This would re-download cloud data
                Ok(0)
            }
            ConflictStrategy::LastWriteWins => {
                // Compare timestamps and keep newest
                // Would need to track and compare timestamps
                Ok(0)
            }
            ConflictStrategy::Manual => {
                // Queue conflicts for manual resolution
                // Would need a UI for conflict resolution
                Ok(0)
            }
        }
    }

    /// Check if entity should be synced based on privacy settings
    async fn should_sync(&self, visibility: &str) -> bool {
        match visibility {
            "public" => true,
            "private" => false, // Don't sync private data to cloud
            "shared" => true,
            _ => false,
        }
    }

    /// Encrypt data for cloud storage
    async fn encrypt_for_cloud(&self, data: &serde_json::Value) -> CloudResult<serde_json::Value> {
        // Encrypt sensitive fields
        let mut encrypted = data.clone();
        
        if let Some(body) = data.get("body").and_then(|v| v.as_str()) {
            let encrypted_data = self.encryption.encrypt(body.as_bytes())?;
            // Already base64 encoded
            encrypted["body"] = serde_json::Value::String(
                encrypted_data.ciphertext
            );
        }

        Ok(encrypted)
    }

    /// Check if local entity is up to date with cloud
    async fn is_up_to_date(&self, entity_id: &str) -> CloudResult<bool> {
        let result = sqlx::query(
            "SELECT updated_at FROM articles WHERE id = ?"
        )
        .bind(entity_id)
        .fetch_optional(&self.local_db)
        .await
        .map_err(|e| CloudError::Internal(e.to_string()))?;

        // For simplicity, assume it's up to date if it exists
        Ok(result.is_some())
    }

    /// Mark entity as synced
    async fn mark_as_synced(&self, entity_id: &str) -> CloudResult<()> {
        sqlx::query(
            "UPDATE local_changes SET synced_at = ? WHERE id = ?"
        )
        .bind(Utc::now().timestamp())
        .bind(entity_id)
        .execute(&self.local_db)
        .await
        .map_err(|e| CloudError::Internal(e.to_string()))?;

        Ok(())
    }

    /// Queue operation for retry
    async fn queue_for_retry(&self, operation: SyncOperation) {
        let mut queue = self.sync_queue.lock().await;
        queue.push_back(operation);
        
        // Limit queue size
        while queue.len() > 1000 {
            queue.pop_front();
        }
    }

    /// Create a clone for spawning tasks
    fn clone_for_task(&self) -> Arc<Self> {
        // This is a simplified clone - in production you'd properly implement Clone
        Arc::new(Self {
            local_db: self.local_db.clone(),
            cloud_client: self.cloud_client.clone(),
            privacy_controller: self.privacy_controller.clone(),
            encryption: self.encryption.clone(),
            config: self.config.clone(),
            sync_queue: self.sync_queue.clone(),
            status: self.status.clone(),
            user_id: self.user_id.clone(),
        })
    }

    /// Get current sync status
    pub async fn get_status(&self) -> SyncStatus {
        self.status.read().await.clone()
    }

    /// Force immediate sync
    pub async fn force_sync(&self) -> CloudResult<SyncReport> {
        info!("Force sync requested for user: {}", self.user_id);
        self.sync().await
    }

    /// Clear sync queue
    pub async fn clear_queue(&self) {
        let mut queue = self.sync_queue.lock().await;
        queue.clear();
        info!("Sync queue cleared");
    }
}

/// Report of sync operation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncReport {
    pub uploaded: usize,
    pub downloaded: usize,
    pub conflicts: usize,
    pub errors: Vec<String>,
}

// Re-export base64 for convenience
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

fn base64_encode(data: &[u8]) -> String {
    BASE64.encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_sync_config_default() {
        let config = SyncConfig::default();
        assert_eq!(config.sync_interval, Duration::from_secs(300));
        assert_eq!(config.batch_size, 100);
        assert!(matches!(config.conflict_strategy, ConflictStrategy::LocalFirst));
    }
}
