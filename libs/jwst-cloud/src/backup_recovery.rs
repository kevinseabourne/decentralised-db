//! Privacy-Preserving Backup & Disaster Recovery
//! 
//! This module implements encrypted backups that maintain zero-knowledge properties.
//! Even backups cannot be read by administrators - only users with their keys can restore.

use crate::{
    error::{CloudError, CloudResult},
    zero_knowledge::{ZeroKnowledgeBlob, ZeroKnowledgeEncryption},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::PathBuf, sync::Arc};
use tokio::fs;
use tracing::{info, instrument, warn};
use uuid::Uuid;

/// Encrypted backup manifest
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupManifest {
    pub user_id: Uuid,
    pub backup_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub version: String,
    pub backup_type: BackupType,
    pub encryption_proof: String,
    pub chunks: Vec<BackupChunk>,
    pub total_size: usize,
    pub checksum: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum BackupType {
    Full,
    Incremental,
    Differential,
}

/// Individual backup chunk (for large backups)
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupChunk {
    pub chunk_id: Uuid,
    pub sequence: u32,
    pub encrypted_data: ZeroKnowledgeBlob,
    pub size: usize,
}

/// Privacy-preserving backup service
pub struct PrivacyBackupService {
    zero_knowledge: Arc<ZeroKnowledgeEncryption>,
    backup_location: PathBuf,
}

impl PrivacyBackupService {
    pub async fn new(backup_location: PathBuf) -> CloudResult<Self> {
        // Create backup directory if it doesn't exist
        fs::create_dir_all(&backup_location).await?;
        
        Ok(Self {
            zero_knowledge: Arc::new(ZeroKnowledgeEncryption::new().await?),
            backup_location,
        })
    }
    
    /// Create an encrypted backup of user data
    #[instrument(skip(self, user_id, passphrase, data))]
    pub async fn create_backup(
        &self,
        user_id: Uuid,
        passphrase: &str,
        data: &[u8],
    ) -> CloudResult<BackupManifest> {
        info!("Creating encrypted backup for user (zero-knowledge)");
        
        // Derive user's encryption key
        let user_key = ZeroKnowledgeEncryption::derive_user_key(passphrase, user_id)?;
        
        // Split data into chunks if large (1MB chunks)
        const CHUNK_SIZE: usize = 1024 * 1024;
        let chunks = data.chunks(CHUNK_SIZE);
        let mut backup_chunks = Vec::new();
        
        for (i, chunk_data) in chunks.enumerate() {
            // Encrypt each chunk with zero-knowledge
            let encrypted_blob = self.zero_knowledge.encrypt_for_cloud(chunk_data, &user_key)?;
            
            let chunk = BackupChunk {
                chunk_id: Uuid::new_v4(),
                sequence: i as u32,
                encrypted_data: encrypted_blob,
                size: chunk_data.len(),
            };
            
            backup_chunks.push(chunk);
        }
        
        // Create manifest
        let manifest = BackupManifest {
            user_id,
            backup_id: Uuid::new_v4(),
            created_at: Utc::now(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            backup_type: BackupType::Full,
            encryption_proof: "zero-knowledge-encrypted".to_string(),
            total_size: data.len(),
            chunks: backup_chunks,
            checksum: self.calculate_checksum(data),
        };
        
        // Save manifest (encrypted)
        self.save_manifest(&manifest, &user_key).await?;
        
        info!(
            backup_id = %manifest.backup_id,
            chunks = manifest.chunks.len(),
            "Backup created successfully"
        );
        
        Ok(manifest)
    }
    
    /// Restore data from an encrypted backup
    #[instrument(skip(self, passphrase))]
    pub async fn restore_backup(
        &self,
        user_id: Uuid,
        backup_id: Uuid,
        passphrase: &str,
    ) -> CloudResult<Vec<u8>> {
        info!("Restoring encrypted backup");
        
        // Derive user's encryption key
        let user_key = ZeroKnowledgeEncryption::derive_user_key(passphrase, user_id)?;

        // Load manifest
        let manifest = self.load_manifest(user_id, backup_id, &user_key).await?;
        
        // Restore chunks in order
        let mut restored_data = Vec::with_capacity(manifest.total_size);
        let mut chunks = manifest.chunks;
        chunks.sort_by_key(|c| c.sequence);
        
        for chunk in chunks {
            let decrypted = self.zero_knowledge.decrypt_from_cloud(
                &chunk.encrypted_data,
                &user_key,
            )?;
            restored_data.extend_from_slice(&decrypted);
        }
        
        // Verify checksum
        let checksum = self.calculate_checksum(&restored_data);
        if checksum != manifest.checksum {
            return Err(CloudError::Internal(
                "Backup integrity check failed".to_string()
            ));
        }
        
        info!("Backup restored successfully");
        Ok(restored_data)
    }
    
    /// List available backups for a user (metadata only, no content)
    pub async fn list_backups(&self, user_id: Uuid) -> CloudResult<Vec<BackupMetadata>> {
        let mut backups = Vec::new();
        let mut entries = fs::read_dir(&self.backup_location).await?;

        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };

            let Some((file_user_id, backup_id)) = parse_backup_manifest_name(file_name) else {
                continue;
            };

            if file_user_id != user_id {
                continue;
            }

            let metadata = entry.metadata().await?;
            let created_at = metadata
                .modified()
                .ok()
                .and_then(|time| DateTime::<Utc>::from_timestamp_millis(system_time_to_millis(time)))
                .unwrap_or_else(Utc::now);

            backups.push(BackupMetadata {
                user_id: file_user_id,
                backup_id,
                created_at,
                backup_type: BackupType::Full,
                size_bytes: metadata.len() as usize,
            });
        }

        backups.sort_by_key(|backup| backup.created_at);
        Ok(backups)
    }
    
    /// Delete old backups (GDPR compliance)
    #[instrument(skip(self))]
    pub async fn cleanup_old_backups(
        &self,
        retention_days: u32,
    ) -> CloudResult<u32> {
        let cutoff = Utc::now() - chrono::Duration::days(retention_days as i64);
        warn!("Cleaning up backups older than {}", cutoff);
        
        // Delete old backup files
        // Implementation would scan backup directory and remove old files
        
        Ok(0) // Return count of deleted backups
    }
    
    /// Save encrypted manifest
    async fn save_manifest(
        &self,
        manifest: &BackupManifest,
        user_key: &crate::key_vault::DerivedKey,
    ) -> CloudResult<()> {
        let manifest_data = serde_json::to_vec(manifest)?;
        let encrypted_manifest = self.zero_knowledge.encrypt_for_cloud(&manifest_data, user_key)?;
        
        let manifest_path = self.manifest_path(manifest.user_id, manifest.backup_id);
        let encrypted_json = serde_json::to_vec(&encrypted_manifest)?;
        
        fs::write(manifest_path, encrypted_json).await?;
        Ok(())
    }
    
    /// Load encrypted manifest
    async fn load_manifest(
        &self,
        user_id: Uuid,
        backup_id: Uuid,
        user_key: &crate::key_vault::DerivedKey,
    ) -> CloudResult<BackupManifest> {
        let manifest_path = self.manifest_path(user_id, backup_id);
        let encrypted_json = fs::read(manifest_path).await?;
        let encrypted_manifest: ZeroKnowledgeBlob = serde_json::from_slice(&encrypted_json)?;
        
        let manifest_data = self.zero_knowledge.decrypt_from_cloud(&encrypted_manifest, user_key)?;
        let manifest: BackupManifest = serde_json::from_slice(&manifest_data)?;
        
        Ok(manifest)
    }
    
    fn calculate_checksum(&self, data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(data);
        format!("{:x}", hasher.finalize())
    }

    fn manifest_path(&self, user_id: Uuid, backup_id: Uuid) -> PathBuf {
        self.backup_location
            .join(format!("{}__{}.manifest", user_id, backup_id))
    }
}

/// Backup metadata (public info only)
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub user_id: Uuid,
    pub backup_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub backup_type: BackupType,
    pub size_bytes: usize,
}

/// Disaster recovery coordinator
pub struct DisasterRecovery {
    backup_service: Arc<PrivacyBackupService>,
    recovery_points: HashMap<Uuid, RecoveryPoint>,
}

/// Recovery point in time
#[derive(Debug, Clone)]
pub struct RecoveryPoint {
    pub point_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub backup_id: Uuid,
    pub description: String,
}

impl DisasterRecovery {
    pub fn new(backup_service: Arc<PrivacyBackupService>) -> Self {
        Self {
            backup_service,
            recovery_points: HashMap::new(),
        }
    }
    
    /// Create a recovery point
    pub async fn create_recovery_point(
        &mut self,
        backup_id: Uuid,
        description: String,
    ) -> CloudResult<Uuid> {
        let point = RecoveryPoint {
            point_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            backup_id,
            description,
        };
        
        let point_id = point.point_id;
        self.recovery_points.insert(point_id, point);
        
        info!("Recovery point created: {}", point_id);
        Ok(point_id)
    }
    
    /// Perform disaster recovery to a specific point
    pub async fn recover_to_point(
        &self,
        user_id: Uuid,
        point_id: Uuid,
        passphrase: &str,
    ) -> CloudResult<Vec<u8>> {
        let recovery_point = self.recovery_points.get(&point_id)
            .ok_or_else(|| CloudError::NotFound)?;
        
        info!(
            "Starting disaster recovery to point: {} ({})",
            recovery_point.timestamp,
            recovery_point.description
        );
        
        self.backup_service.restore_backup(
            user_id,
            recovery_point.backup_id,
            passphrase,
        ).await
    }
}

/// Automated backup scheduler
pub struct BackupScheduler {
    _backup_service: Arc<PrivacyBackupService>,
}

impl BackupScheduler {
    pub fn new(backup_service: Arc<PrivacyBackupService>) -> Self {
        Self { _backup_service: backup_service }
    }
    
    /// Schedule automated backups (would use tokio::time::interval in production)
    pub async fn start_scheduled_backups(&self) {
        info!("Starting automated backup scheduler");
        // Implementation would use tokio intervals to trigger backups
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    
    #[tokio::test]
    async fn test_backup_restore() {
        let temp_dir = TempDir::new().unwrap();
        let backup_service = PrivacyBackupService::new(temp_dir.path().to_path_buf())
            .await
            .unwrap();
        
        let user_id = Uuid::new_v4();
        let passphrase = "test-passphrase";
        let test_data = b"This is sensitive user data";
        
        // Create backup
        let manifest = backup_service
            .create_backup(user_id, passphrase, test_data)
            .await
            .unwrap();
        
        // Restore backup
        let restored = backup_service
            .restore_backup(user_id, manifest.backup_id, passphrase)
            .await
            .unwrap();
        
        assert_eq!(test_data.to_vec(), restored);
    }
    
    #[tokio::test]
    async fn test_wrong_passphrase_fails() {
        let temp_dir = TempDir::new().unwrap();
        let backup_service = PrivacyBackupService::new(temp_dir.path().to_path_buf())
            .await
            .unwrap();
        
        let user_id = Uuid::new_v4();
        let test_data = b"Secret data";
        
        // Create backup with one passphrase
        let manifest = backup_service
            .create_backup(user_id, "correct-pass", test_data)
            .await
            .unwrap();
        
        // Try to restore with wrong passphrase
        let result = backup_service
            .restore_backup(user_id, manifest.backup_id, "wrong-pass")
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_list_backups_is_scoped_by_user_id() {
        let temp_dir = TempDir::new().unwrap();
        let backup_service = PrivacyBackupService::new(temp_dir.path().to_path_buf())
            .await
            .unwrap();

        let user_one = Uuid::new_v4();
        let user_two = Uuid::new_v4();

        let first_backup = backup_service
            .create_backup(user_one, "pass-one", b"user-one-data")
            .await
            .unwrap();
        let second_backup = backup_service
            .create_backup(user_two, "pass-two", b"user-two-data")
            .await
            .unwrap();

        let user_one_backups = backup_service.list_backups(user_one).await.unwrap();
        let user_two_backups = backup_service.list_backups(user_two).await.unwrap();

        assert_eq!(user_one_backups.len(), 1);
        assert_eq!(user_two_backups.len(), 1);
        assert_eq!(user_one_backups[0].user_id, user_one);
        assert_eq!(user_two_backups[0].user_id, user_two);
        assert_eq!(user_one_backups[0].backup_id, first_backup.backup_id);
        assert_eq!(user_two_backups[0].backup_id, second_backup.backup_id);
        assert_ne!(user_one_backups[0].backup_id, user_two_backups[0].backup_id);
    }
}

fn parse_backup_manifest_name(file_name: &str) -> Option<(Uuid, Uuid)> {
    let backup_name = file_name.strip_suffix(".manifest")?;
    let (user_id, backup_id) = backup_name.split_once("__")?;

    Some((Uuid::parse_str(user_id).ok()?, Uuid::parse_str(backup_id).ok()?))
}

fn system_time_to_millis(time: std::time::SystemTime) -> i64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}
