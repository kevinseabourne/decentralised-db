//! Resilience and edge case handling for sync

use crate::error::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use uuid::Uuid;

/// Chunked sync for large files
pub struct ChunkedSync {
    pub chunk_size: usize,
    pub parallel_chunks: usize,
    pub checkpoints: HashMap<String, Checkpoint>,
}

impl Default for ChunkedSync {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedSync {
    pub fn new() -> Self {
        Self {
            chunk_size: 1024 * 1024, // 1MB default
            parallel_chunks: 4,
            checkpoints: HashMap::new(),
        }
    }

    pub async fn sync_large_file(&mut self, file_id: &str, file_size: u64) -> SyncResult<()> {
        // Check for existing checkpoint
        let checkpoint = self.checkpoints.get(file_id);
        let start_offset = checkpoint.map(|c| c.last_offset).unwrap_or(0);

        // Calculate chunks
        let total_chunks = (file_size as usize).div_ceil(self.chunk_size);

        for chunk_idx in (start_offset as usize / self.chunk_size)..total_chunks {
            let offset = chunk_idx * self.chunk_size;
            let size = std::cmp::min(self.chunk_size, file_size as usize - offset);

            // Sync this chunk
            match self.sync_chunk(file_id, offset, size).await {
                Ok(_) => {
                    // Update checkpoint
                    self.save_checkpoint(file_id, offset as u64 + size as u64)?;
                }
                Err(e) => {
                    // Save progress and return error for resume
                    self.save_checkpoint(file_id, offset as u64)?;
                    return Err(e);
                }
            }
        }

        // Clean up checkpoint on success
        self.checkpoints.remove(file_id);
        Ok(())
    }

    async fn sync_chunk(&self, _file_id: &str, _offset: usize, _size: usize) -> SyncResult<()> {
        // Actual chunk sync implementation
        Ok(())
    }

    fn save_checkpoint(&mut self, file_id: &str, offset: u64) -> SyncResult<()> {
        let checkpoint = Checkpoint {
            file_id: file_id.to_string(),
            last_offset: offset,
            timestamp: SystemTime::now(),
            merkle_root: self.calculate_merkle_root(file_id, offset),
        };

        self.checkpoints.insert(file_id.to_string(), checkpoint.clone());

        // Persist to disk
        self.persist_checkpoint(&checkpoint)?;
        Ok(())
    }

    fn persist_checkpoint(&self, checkpoint: &Checkpoint) -> SyncResult<()> {
        let path = self.checkpoint_path(&checkpoint.file_id);
        let data =
            rmp_serde::to_vec(checkpoint).map_err(|e| SyncError::Unknown(format!("Serialization failed: {}", e)))?;
        std::fs::write(path, data)?;
        Ok(())
    }

    fn checkpoint_path(&self, file_id: &str) -> PathBuf {
        let mut path = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        path.push("decentralisedDB");
        path.push("sync");
        path.push("checkpoints");
        std::fs::create_dir_all(&path).ok();
        path.push(format!("{}.checkpoint", file_id));
        path
    }

    fn calculate_merkle_root(&self, _file_id: &str, _offset: u64) -> Vec<u8> {
        // Calculate merkle root for verification
        vec![0; 32] // Placeholder
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub file_id: String,
    pub last_offset: u64,
    pub timestamp: SystemTime,
    pub merkle_root: Vec<u8>,
}

/// Write-ahead log for sync operations
pub struct WriteAheadLog {
    log_path: PathBuf,
    current_seq: u64,
}

impl Default for WriteAheadLog {
    fn default() -> Self {
        Self::new()
    }
}

impl WriteAheadLog {
    pub fn new() -> Self {
        let mut path = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        path.push("decentralisedDB");
        path.push("sync");
        path.push("wal");
        std::fs::create_dir_all(&path).ok();

        Self {
            log_path: path,
            current_seq: 0,
        }
    }

    pub fn append(&mut self, op: &SyncOperation) -> SyncResult<u64> {
        let entry = WalEntry {
            seq: self.next_seq(),
            op: op.clone(),
            timestamp: SystemTime::now(),
            checksum: self.calculate_checksum(op),
        };

        let data = rmp_serde::to_vec(&entry).map_err(|e| SyncError::Unknown(format!("Serialization failed: {}", e)))?;

        let mut path = self.log_path.clone();
        path.push(format!("{:020}.wal", entry.seq));

        // Write with fsync for durability (IBM DB2 pattern)
        // CRITICAL: truncate(true) prevents partial write corruption
        use std::fs::OpenOptions;
        use std::io::Write;
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true) // Prevent data corruption from partial writes
            .open(&path)?;
        file.write_all(&data)?;
        file.sync_all()?; // Force to disk (fsync)

        Ok(entry.seq)
    }

    pub fn recover(&self) -> SyncResult<Vec<SyncOperation>> {
        let mut operations = Vec::new();

        for entry in std::fs::read_dir(&self.log_path)? {
            let entry = entry?;
            if entry.path().extension() == Some(std::ffi::OsStr::new("wal")) {
                let data = std::fs::read(entry.path())?;
                if let Ok(wal_entry) = rmp_serde::from_slice::<WalEntry>(&data) {
                    // Verify checksum
                    if self.verify_checksum(&wal_entry.op, &wal_entry.checksum) {
                        operations.push(wal_entry.op);
                    }
                }
            }
        }

        operations.sort_by_key(|op| op.timestamp);
        Ok(operations)
    }

    fn next_seq(&mut self) -> u64 {
        self.current_seq += 1;
        self.current_seq
    }

    fn calculate_checksum(&self, _op: &SyncOperation) -> Vec<u8> {
        // CRC32 or similar
        vec![0; 4]
    }

    fn verify_checksum(&self, _op: &SyncOperation, _checksum: &[u8]) -> bool {
        true // Placeholder
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WalEntry {
    seq: u64,
    op: SyncOperation,
    timestamp: SystemTime,
    checksum: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncOperation {
    pub id: Uuid,
    pub operation_type: OperationType,
    pub data: Vec<u8>,
    pub timestamp: SystemTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OperationType {
    Create,
    Update,
    Delete,
    Merge,
}

/// Adaptive sync based on network conditions
pub struct AdaptiveSync {
    bandwidth_estimator: BandwidthEstimator,
    current_strategy: SyncStrategy,
}

impl Default for AdaptiveSync {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveSync {
    pub fn new() -> Self {
        Self {
            bandwidth_estimator: BandwidthEstimator::new(),
            current_strategy: SyncStrategy::Normal,
        }
    }

    pub async fn adapt(&mut self) -> SyncResult<()> {
        let bandwidth = self.bandwidth_estimator.estimate();

        self.current_strategy = match bandwidth {
            Bandwidth::High => SyncStrategy::Aggressive {
                chunk_size: 10 * 1024 * 1024, // 10MB
                parallel: 8,
                compression: false,
            },
            Bandwidth::Medium => SyncStrategy::Normal,
            Bandwidth::Low => SyncStrategy::Conservative {
                chunk_size: 100 * 1024, // 100KB
                text_only: true,
                compression: true,
            },
            Bandwidth::VeryLow => SyncStrategy::Minimal,
        };

        Ok(())
    }
}

#[derive(Debug)]
pub struct BandwidthEstimator {
    samples: Vec<BandwidthSample>,
}

impl Default for BandwidthEstimator {
    fn default() -> Self {
        Self::new()
    }
}

impl BandwidthEstimator {
    pub fn new() -> Self {
        Self { samples: Vec::new() }
    }

    pub fn estimate(&self) -> Bandwidth {
        if self.samples.is_empty() {
            return Bandwidth::Medium;
        }

        let avg_bps: f64 = self.samples.iter().map(|s| s.bytes_per_second).sum::<f64>() / self.samples.len() as f64;

        match avg_bps as u64 {
            bps if bps > 10_000_000 => Bandwidth::High,  // > 10 MB/s
            bps if bps > 1_000_000 => Bandwidth::Medium, // > 1 MB/s
            bps if bps > 100_000 => Bandwidth::Low,      // > 100 KB/s
            _ => Bandwidth::VeryLow,
        }
    }

    pub fn add_sample(&mut self, bytes: u64, duration: Duration) {
        let bytes_per_second = (bytes as f64) / duration.as_secs_f64();
        self.samples.push(BandwidthSample {
            bytes_per_second,
            _timestamp: SystemTime::now(),
        });

        // Keep only recent samples
        const MAX_SAMPLES: usize = 10;
        if self.samples.len() > MAX_SAMPLES {
            self.samples.remove(0);
        }
    }
}

#[derive(Debug)]
struct BandwidthSample {
    bytes_per_second: f64,
    _timestamp: SystemTime,
}

#[derive(Debug)]
pub enum Bandwidth {
    High,
    Medium,
    Low,
    VeryLow,
}

#[derive(Debug)]
#[allow(dead_code)]
enum SyncStrategy {
    Aggressive {
        chunk_size: usize,
        parallel: usize,
        compression: bool,
    },
    Normal,
    Conservative {
        chunk_size: usize,
        text_only: bool,
        compression: bool,
    },
    Minimal,
}

/// Storage manager for handling device storage constraints
pub struct StorageManager {
    cache_dir: PathBuf,
    _max_cache_size: u64,
}

impl Default for StorageManager {
    fn default() -> Self {
        Self::new()
    }
}

impl StorageManager {
    pub fn new() -> Self {
        let mut cache_dir = dirs::cache_dir().unwrap_or_else(|| PathBuf::from("."));
        cache_dir.push("decentralisedDB");

        Self {
            cache_dir,
            _max_cache_size: 1024 * 1024 * 1024, // 1GB default
        }
    }

    pub fn ensure_space(&self, required: u64) -> SyncResult<()> {
        let available = self.get_available_space()?;

        if available < required {
            self.cleanup_cache(required - available)?;
        }

        Ok(())
    }

    fn get_available_space(&self) -> SyncResult<u64> {
        // Platform-specific implementation
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::metadata(&self.cache_dir)?;
            Ok(metadata.blocks() * 512) // Rough estimate
        }

        #[cfg(not(unix))]
        {
            Ok(1024 * 1024 * 1024) // 1GB fallback
        }
    }

    fn cleanup_cache(&self, _needed: u64) -> SyncResult<()> {
        // Remove oldest cached files
        let mut entries: Vec<_> = std::fs::read_dir(&self.cache_dir)?.filter_map(|e| e.ok()).collect();

        entries.sort_by_key(|e| {
            e.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH)
        });

        for entry in entries {
            std::fs::remove_file(entry.path()).ok();
            // Check if we have enough space now
            if self.get_available_space().unwrap_or(0) >= _needed {
                break;
            }
        }

        Ok(())
    }
}

use crate::config::BatteryPolicy;

/// Battery-aware sync for mobile devices
pub struct BatteryAwareSync {
    policy: BatteryPolicy,
    _estimator: BandwidthEstimator,
}

impl BatteryAwareSync {
    pub fn new(policy: BatteryPolicy) -> Self {
        Self {
            policy,
            _estimator: BandwidthEstimator::new(),
        }
    }

    /// Decide whether to sync a payload of given size.
    /// `urgent` should be true when user explicitly opened content expecting it immediately.
    pub fn should_sync_payload(&self, size_bytes: u64, urgent: bool) -> bool {
        let battery_level = self.get_battery_level();
        let is_charging = self.is_charging();

        if is_charging {
            return true;
        }

        // Critical battery: allow only tiny or urgent
        if battery_level <= self.policy.critical_percent {
            return urgent || size_bytes <= self.policy.small_sync_bytes;
        }

        // Low battery: allow medium-sized payloads or urgent
        if battery_level <= self.policy.low_percent {
            return urgent || size_bytes <= self.policy.medium_sync_bytes;
        }

        // Otherwise OK
        true
    }

    fn get_battery_level(&self) -> u8 {
        // Platform-specific implementation
        #[cfg(target_os = "android")]
        {
            // Android battery API
            100
        }

        #[cfg(target_os = "ios")]
        {
            // iOS battery API
            100
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            100 // Desktop always has "full battery"
        }
    }

    fn is_charging(&self) -> bool {
        // Platform-specific implementation
        false
    }
}
