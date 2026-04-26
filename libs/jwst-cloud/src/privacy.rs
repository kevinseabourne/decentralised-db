//! Privacy controller for managing user data privacy settings
//!
//! This module controls what data gets synced to the cloud

use crate::{
    error::{CloudError, CloudResult},
    models::PrivacySettings,
};
use jwst_auth::IdentityId;
use sqlx::{Row, SqlitePool};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;

/// Controls privacy settings and data flow between local and cloud
pub struct PrivacyController {
    local_db: SqlitePool,
    settings_cache: Arc<RwLock<std::collections::HashMap<IdentityId, PrivacySettings>>>,
}

impl PrivacyController {
    pub fn new(local_db: SqlitePool) -> Self {
        Self {
            local_db,
            settings_cache: Arc::new(RwLock::new(std::collections::HashMap::new())),
        }
    }

    /// Check if user has given consent for cloud operations
    pub async fn has_consent(&self, user_id: &IdentityId) -> CloudResult<bool> {
        let settings = self.get_settings(user_id).await?;
        Ok(settings.enable_cloud_sync)
    }

    /// Get user's privacy settings
    pub async fn get_settings(&self, user_id: &IdentityId) -> CloudResult<PrivacySettings> {
        // Check cache first
        {
            let cache = self.settings_cache.read().await;
            if let Some(settings) = cache.get(user_id) {
                return Ok(settings.clone());
            }
        }

        // Load from local database
        let result = sqlx::query("SELECT settings_json FROM privacy_settings WHERE user_id = ?")
            .bind(user_id.to_string())
            .fetch_optional(&self.local_db)
            .await
            .map_err(|e| CloudError::Internal(e.to_string()))?;

        if let Some(row) = result {
            let settings_json: String = row
                .try_get("settings_json")
                .map_err(|e| CloudError::Internal(e.to_string()))?;
            let settings: PrivacySettings = serde_json::from_str(&settings_json)?;

            // Update cache
            let mut cache = self.settings_cache.write().await;
            cache.insert(user_id.clone(), settings.clone());

            return Ok(settings);
        }

        // Return default if not found
        Ok(PrivacySettings::default())
    }

    /// Update user's privacy settings
    pub async fn update_settings(&self, user_id: &IdentityId, settings: PrivacySettings) -> CloudResult<()> {
        // Check for privacy violations
        if settings.auto_publish && !settings.enable_cloud_sync {
            return Err(CloudError::PrivacyError(
                "Cannot enable auto-publish without cloud sync consent".to_string(),
            ));
        }

        let settings_json = serde_json::to_string(&settings)?;

        sqlx::query("INSERT OR REPLACE INTO privacy_settings (user_id, settings_json, updated_at) VALUES (?, ?, ?)")
            .bind(user_id.to_string())
            .bind(settings_json)
            .bind(chrono::Utc::now().timestamp())
            .execute(&self.local_db)
            .await
            .map_err(|e| CloudError::Internal(e.to_string()))?;

        // Update cache
        let mut cache = self.settings_cache.write().await;
        cache.insert(user_id.clone(), settings);

        info!("Updated privacy settings");
        Ok(())
    }

    /// Check if content should be synced based on privacy settings
    pub async fn should_sync_content(
        &self,
        user_id: &IdentityId,
        _content_type: &str,
        visibility: &str,
    ) -> CloudResult<bool> {
        let settings = self.get_settings(user_id).await?;

        if !settings.enable_cloud_sync {
            return Ok(false);
        }

        // Check visibility
        match visibility {
            "private" => Ok(false), // Never sync private content
            "public" => Ok(true),
            "shared" => Ok(settings.allow_collaboration),
            _ => Ok(false),
        }
    }

    /// Clear all privacy settings for a user
    pub async fn clear_settings(&self, user_id: &IdentityId) -> CloudResult<()> {
        sqlx::query("DELETE FROM privacy_settings WHERE user_id = ?")
            .bind(user_id.to_string())
            .execute(&self.local_db)
            .await
            .map_err(|e| CloudError::Internal(e.to_string()))?;

        // Clear cache
        let mut cache = self.settings_cache.write().await;
        cache.remove(user_id);

        info!("Cleared privacy settings");
        Ok(())
    }
}
