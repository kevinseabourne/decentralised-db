// Chunked blob storage with encryption and resume capability
// Supports large file uploads/downloads with deduplication

use super::*;
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use sha2::{Sha256, Digest};
use std::collections::HashMap;
use std::io::{Read, Write, Seek, SeekFrom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use serde::{Deserialize, Serialize};

const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4MB chunks
const MAX_MEMORY_CHUNKS: usize = 10; // Keep max 10 chunks in memory

/// Metadata for a chunked blob
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkedBlobMetadata {
    pub blob_id: String,
    pub total_size: u64,
    pub chunk_size: usize,
    pub chunk_count: usize,
    pub chunks: Vec<ChunkInfo>,
    pub content_hash: String, // SHA256 of entire content
    pub encrypted: bool,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

/// Information about a single chunk
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkInfo {
    pub index: usize,
    pub offset: u64,
    pub size: usize,
    pub hash: String, // SHA256 of chunk for deduplication
    pub encrypted_nonce: Option<Vec<u8>>, // Nonce if encrypted
    pub stored: bool, // Whether chunk is stored
}

/// Upload session for resumable uploads
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadSession {
    pub session_id: String,
    pub workspace: Option<String>,
    pub blob_id: String,
    pub metadata: ChunkedBlobMetadata,
    pub uploaded_chunks: Vec<usize>,
    pub expires_at: DateTime<Utc>,
}

/// Chunked blob storage manager
pub struct ChunkedBlobStorage {
    storage: Arc<dyn BlobStorage<JwstStorageError>>,
    encryption_key: Option<[u8; 32]>,
    sessions: Arc<RwLock<HashMap<String, UploadSession>>>,
    dedup_index: Arc<RwLock<HashMap<String, String>>>, // hash -> blob_id for deduplication
}

impl ChunkedBlobStorage {
    pub fn new(storage: Arc<dyn BlobStorage<JwstStorageError>>, encryption_key: Option<[u8; 32]>) -> Self {
        Self {
            storage,
            encryption_key,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            dedup_index: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Calculate SHA256 hash of data
    fn calculate_hash(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        format!("{:x}", hasher.finalize())
    }

    /// Encrypt chunk data
    fn encrypt_chunk(&self, data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), JwstStorageError> {
        if let Some(key) = &self.encryption_key {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce = XChaCha20Poly1305::generate_nonce(&mut rand::thread_rng());
            
            let encrypted = cipher
                .encrypt(&nonce, data)
                .map_err(|_| JwstStorageError::EncryptionError("Failed to encrypt chunk".into()))?;
            
            Ok((encrypted, nonce.to_vec()))
        } else {
            Ok((data.to_vec(), vec![]))
        }
    }

    /// Decrypt chunk data
    fn decrypt_chunk(&self, data: &[u8], nonce: &[u8]) -> Result<Vec<u8>, JwstStorageError> {
        if let Some(key) = &self.encryption_key {
            let cipher = XChaCha20Poly1305::new(key.into());
            let nonce = XNonce::from_slice(nonce);
            
            let decrypted = cipher
                .decrypt(nonce, data)
                .map_err(|_| JwstStorageError::DecryptionError("Failed to decrypt chunk".into()))?;
            
            Ok(decrypted)
        } else {
            Ok(data.to_vec())
        }
    }

    /// Start a new upload session
    pub async fn start_upload(
        &self,
        workspace: Option<String>,
        blob_id: String,
        total_size: u64,
    ) -> Result<UploadSession, JwstStorageError> {
        let chunk_count = ((total_size as usize + CHUNK_SIZE - 1) / CHUNK_SIZE);
        
        let mut chunks = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            let offset = i as u64 * CHUNK_SIZE as u64;
            let size = if i == chunk_count - 1 {
                (total_size - offset) as usize
            } else {
                CHUNK_SIZE
            };
            
            chunks.push(ChunkInfo {
                index: i,
                offset,
                size,
                hash: String::new(),
                encrypted_nonce: None,
                stored: false,
            });
        }
        
        let metadata = ChunkedBlobMetadata {
            blob_id: blob_id.clone(),
            total_size,
            chunk_size: CHUNK_SIZE,
            chunk_count,
            chunks,
            content_hash: String::new(),
            encrypted: self.encryption_key.is_some(),
            created_at: Utc::now(),
            modified_at: Utc::now(),
        };
        
        let session = UploadSession {
            session_id: uuid::Uuid::new_v4().to_string(),
            workspace: workspace.clone(),
            blob_id,
            metadata,
            uploaded_chunks: Vec::new(),
            expires_at: Utc::now() + chrono::Duration::hours(24),
        };
        
        // Store session
        let mut sessions = self.sessions.write().await;
        sessions.insert(session.session_id.clone(), session.clone());
        
        Ok(session)
    }

    /// Upload a chunk
    pub async fn upload_chunk(
        &self,
        workspace: Option<String>,
        session_id: String,
        chunk_index: usize,
        data: Vec<u8>,
    ) -> Result<(), JwstStorageError> {
        // Get session
        let mut sessions = self.sessions.write().await;
        let session = sessions.get_mut(&session_id)
            .ok_or_else(|| JwstStorageError::NotFound("Upload session not found".into()))?;

        if session.workspace != workspace {
            return Err(JwstStorageError::WorkspaceNotFound(
                workspace.as_deref().unwrap_or("__default__").to_string(),
            ));
        }
        
        // Check if session expired
        if session.expires_at < Utc::now() {
            sessions.remove(&session_id);
            return Err(JwstStorageError::SessionExpired("Upload session expired".into()));
        }
        
        // Validate chunk index
        if chunk_index >= session.metadata.chunk_count {
            return Err(JwstStorageError::InvalidInput("Invalid chunk index".into()));
        }
        
        // Check if already uploaded
        if session.uploaded_chunks.contains(&chunk_index) {
            return Ok(()); // Already uploaded, skip
        }
        
        // Calculate hash for deduplication
        let hash = Self::calculate_hash(&data);
        
        // Check dedup index
        let dedup_index = self.dedup_index.read().await;
        if let Some(existing_blob_id) = dedup_index.get(&hash) {
            // Chunk already exists, just mark as uploaded
            session.metadata.chunks[chunk_index].hash = hash;
            session.metadata.chunks[chunk_index].stored = true;
            session.uploaded_chunks.push(chunk_index);
            return Ok(());
        }
        drop(dedup_index);
        
        // Encrypt if needed
        let (chunk_data, nonce) = self.encrypt_chunk(&data)?;
        
        // Store chunk
        let chunk_id = format!("{}_chunk_{}", session.blob_id, chunk_index);
        self.storage.put_blob(workspace.clone(), chunk_id, chunk_data).await?;
        
        // Update metadata
        session.metadata.chunks[chunk_index].hash = hash.clone();
        session.metadata.chunks[chunk_index].encrypted_nonce = if nonce.is_empty() { None } else { Some(nonce) };
        session.metadata.chunks[chunk_index].stored = true;
        session.uploaded_chunks.push(chunk_index);
        
        // Update dedup index
        let mut dedup_index = self.dedup_index.write().await;
        dedup_index.insert(hash, session.blob_id.clone());
        
        // Check if upload complete
        if session.uploaded_chunks.len() == session.metadata.chunk_count {
            // Calculate final content hash
            let mut hasher = Sha256::new();
            for chunk in &session.metadata.chunks {
                hasher.update(&chunk.hash);
            }
            session.metadata.content_hash = format!("{:x}", hasher.finalize());
            
            // Store metadata
            let metadata_json = serde_json::to_vec(&session.metadata)?;
            let metadata_id = format!("{}_metadata", session.blob_id);
            self.storage.put_blob(workspace, metadata_id, metadata_json).await?;
        }
        
        Ok(())
    }

    /// Resume an upload session
    pub async fn resume_upload(
        &self,
        workspace: Option<String>,
        session_id: String,
    ) -> Result<UploadSession, JwstStorageError> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&session_id)
            .ok_or_else(|| JwstStorageError::NotFound("Upload session not found".into()))?;

        if session.workspace != workspace {
            return Err(JwstStorageError::WorkspaceNotFound(
                workspace.as_deref().unwrap_or("__default__").to_string(),
            ));
        }
        
        // Check if expired
        if session.expires_at < Utc::now() {
            return Err(JwstStorageError::SessionExpired("Upload session expired".into()));
        }
        
        Ok(session.clone())
    }

    /// Download entire blob
    pub async fn download_blob(
        &self,
        workspace: Option<String>,
        blob_id: String,
    ) -> Result<Vec<u8>, JwstStorageError> {
        // Get metadata
        let metadata_id = format!("{}_metadata", blob_id);
        let metadata_data = self.storage.get_blob(workspace.clone(), metadata_id, None).await?;
        let metadata: ChunkedBlobMetadata = serde_json::from_slice(&metadata_data)?;
        
        // Download all chunks
        let mut result = Vec::with_capacity(metadata.total_size as usize);
        
        for chunk_info in &metadata.chunks {
            let chunk_id = format!("{}_chunk_{}", blob_id, chunk_info.index);
            let chunk_data = self.storage.get_blob(workspace.clone(), chunk_id, None).await?;
            
            // Decrypt if needed
            let decrypted = if let Some(nonce) = &chunk_info.encrypted_nonce {
                self.decrypt_chunk(&chunk_data, nonce)?
            } else {
                chunk_data
            };
            
            result.extend_from_slice(&decrypted);
        }
        
        Ok(result)
    }

    /// Download specific chunks (for partial/range downloads)
    pub async fn download_chunks(
        &self,
        workspace: Option<String>,
        blob_id: String,
        chunk_indices: Vec<usize>,
    ) -> Result<Vec<(usize, Vec<u8>)>, JwstStorageError> {
        // Get metadata
        let metadata_id = format!("{}_metadata", blob_id);
        let metadata_data = self.storage.get_blob(workspace.clone(), metadata_id, None).await?;
        let metadata: ChunkedBlobMetadata = serde_json::from_slice(&metadata_data)?;
        
        let mut results = Vec::new();
        
        for index in chunk_indices {
            if index >= metadata.chunk_count {
                continue;
            }
            
            let chunk_info = &metadata.chunks[index];
            let chunk_id = format!("{}_chunk_{}", blob_id, index);
            let chunk_data = self.storage.get_blob(workspace.clone(), chunk_id, None).await?;
            
            // Decrypt if needed
            let decrypted = if let Some(nonce) = &chunk_info.encrypted_nonce {
                self.decrypt_chunk(&chunk_data, nonce)?
            } else {
                chunk_data
            };
            
            results.push((index, decrypted));
        }
        
        Ok(results)
    }

    /// Get upload progress
    pub async fn get_upload_progress(
        &self,
        workspace: Option<String>,
        session_id: String,
    ) -> Result<(usize, usize), JwstStorageError> {
        let sessions = self.sessions.read().await;
        let session = sessions.get(&session_id)
            .ok_or_else(|| JwstStorageError::NotFound("Upload session not found".into()))?;

        if session.workspace != workspace {
            return Err(JwstStorageError::WorkspaceNotFound(
                workspace.as_deref().unwrap_or("__default__").to_string(),
            ));
        }
        
        Ok((session.uploaded_chunks.len(), session.metadata.chunk_count))
    }

    /// Clean up expired sessions
    pub async fn cleanup_expired_sessions(&self) {
        let mut sessions = self.sessions.write().await;
        let now = Utc::now();
        
        sessions.retain(|_, session| session.expires_at > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_chunked_upload_download() {
        // Create in-memory storage
        let storage = Arc::new(InMemoryBlobStorage::new());
        let chunked = ChunkedBlobStorage::new(storage, None);
        
        // Test data (10MB)
        let test_data = vec![42u8; 10 * 1024 * 1024];
        let blob_id = "test_blob".to_string();
        
        // Start upload
        let session = chunked.start_upload(None, blob_id.clone(), test_data.len() as u64).await.unwrap();
        assert_eq!(session.workspace, None);
        assert_eq!(session.metadata.chunk_count, 3); // 10MB / 4MB = 3 chunks
        
        // Upload chunks
        for i in 0..session.metadata.chunk_count {
            let start = i * CHUNK_SIZE;
            let end = ((i + 1) * CHUNK_SIZE).min(test_data.len());
            let chunk_data = test_data[start..end].to_vec();
            
            chunked.upload_chunk(None, session.session_id.clone(), i, chunk_data).await.unwrap();
        }
        
        // Download and verify
        let downloaded = chunked.download_blob(None, blob_id).await.unwrap();
        assert_eq!(downloaded, test_data);
    }

    #[tokio::test]
    async fn test_encrypted_chunks() {
        // Create storage with encryption
        let storage = Arc::new(InMemoryBlobStorage::new());
        let key = [0u8; 32]; // Test key
        let chunked = ChunkedBlobStorage::new(storage, Some(key));
        
        // Test data
        let test_data = b"Secret data that needs encryption".to_vec();
        let blob_id = "encrypted_blob".to_string();
        
        // Upload
        let session = chunked.start_upload(None, blob_id.clone(), test_data.len() as u64).await.unwrap();
        chunked.upload_chunk(None, session.session_id, 0, test_data.clone()).await.unwrap();
        
        // Download and verify
        let downloaded = chunked.download_blob(None, blob_id).await.unwrap();
        assert_eq!(downloaded, test_data);
    }

    #[tokio::test]
    async fn test_resume_upload() {
        let storage = Arc::new(InMemoryBlobStorage::new());
        let chunked = ChunkedBlobStorage::new(storage, None);
        
        let test_data = vec![1u8; 8 * 1024 * 1024]; // 8MB
        let blob_id = "resume_blob".to_string();
        
        // Start upload
        let session = chunked.start_upload(None, blob_id.clone(), test_data.len() as u64).await.unwrap();
        
        // Upload first chunk
        let chunk1 = test_data[0..CHUNK_SIZE].to_vec();
        chunked.upload_chunk(None, session.session_id.clone(), 0, chunk1).await.unwrap();
        
        // Resume upload
        let resumed = chunked.resume_upload(None, session.session_id.clone()).await.unwrap();
        assert_eq!(resumed.uploaded_chunks.len(), 1);
        
        // Upload second chunk
        let chunk2 = test_data[CHUNK_SIZE..].to_vec();
        chunked.upload_chunk(None, session.session_id, 1, chunk2).await.unwrap();
        
        // Verify complete upload
        let downloaded = chunked.download_blob(None, blob_id).await.unwrap();
        assert_eq!(downloaded, test_data);
    }

    #[tokio::test]
    async fn test_upload_session_is_scoped_by_workspace() {
        let storage = Arc::new(InMemoryBlobStorage::new());
        let chunked = ChunkedBlobStorage::new(storage, None);

        let blob_id = "scoped_blob".to_string();
        let workspace_a = Some("workspace-a".to_string());
        let workspace_b = Some("workspace-b".to_string());

        let session = chunked.start_upload(workspace_a.clone(), blob_id.clone(), 4).await.unwrap();

        let upload_err = chunked
            .upload_chunk(workspace_b.clone(), session.session_id.clone(), 0, vec![1, 2, 3, 4])
            .await
            .unwrap_err();
        assert!(matches!(upload_err, JwstStorageError::WorkspaceNotFound(_)));

        let resume_err = chunked
            .resume_upload(workspace_b.clone(), session.session_id.clone())
            .await
            .unwrap_err();
        assert!(matches!(resume_err, JwstStorageError::WorkspaceNotFound(_)));

        let progress_err = chunked
            .get_upload_progress(workspace_b, session.session_id)
            .await
            .unwrap_err();
        assert!(matches!(progress_err, JwstStorageError::WorkspaceNotFound(_)));
    }
}
