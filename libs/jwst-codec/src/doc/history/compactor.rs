use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::doc::{Doc, StateVector, Update};
use crate::{JwstCodecError, JwstCodecResult};

use super::snapshot::Snapshot;

/// Configuration for history compaction
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CompactionStrategy {
    /// Maximum size of uncompacted history in bytes
    pub max_history_size: usize,

    /// How long to retain history
    pub retention_period: Duration,

    /// Create snapshot after this many operations
    pub snapshot_interval: u64,

    /// Compression level (1-22, higher = better compression but slower)
    pub compression_level: i32,

    /// Enable merkle tree proofs for verifiability
    pub enable_merkle_proofs: bool,
}

impl Default for CompactionStrategy {
    fn default() -> Self {
        Self {
            max_history_size: 10 * 1024 * 1024,                       // 10MB
            retention_period: Duration::from_secs(30 * 24 * 60 * 60), // 30 days
            snapshot_interval: 1000,
            compression_level: 3, // Balanced speed/compression
            enable_merkle_proofs: true,
        }
    }
}

/// Report of what was accomplished during compaction
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CompactionReport {
    pub operations_compacted: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub compression_ratio: f64,
    pub snapshots_created: usize,
    pub time_taken: Duration,
    pub merkle_root: Option<Vec<u8>>,
}

/// Metrics for monitoring compaction
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct CompactionMetrics {
    pub total_compactions: u64,
    pub total_bytes_saved: u64,
    pub total_time_spent: Duration,
    pub last_compaction: Option<Instant>,
}

/// Main compactor for CRDT history
#[allow(dead_code)]
pub struct HistoryCompactor {
    strategy: CompactionStrategy,
    metrics: CompactionMetrics,
    pending_updates: VecDeque<Update>,
    compressed_history: Vec<CompressedSegment>,
}

/// A compressed segment of history
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct CompressedSegment {
    start_version: u64,
    end_version: u64,
    compressed_data: Vec<u8>,
    original_size: usize,
    merkle_proof: Option<Vec<u8>>,
}

#[allow(dead_code)]
impl HistoryCompactor {
    pub fn new(strategy: CompactionStrategy) -> Self {
        Self {
            strategy,
            metrics: CompactionMetrics::default(),
            pending_updates: VecDeque::new(),
            compressed_history: Vec::new(),
        }
    }

    /// Main compaction method
    pub async fn compact(&mut self, doc: &mut Doc) -> JwstCodecResult<CompactionReport> {
        let start_time = Instant::now();
        let mut report = CompactionReport {
            operations_compacted: 0,
            bytes_before: 0,
            bytes_after: 0,
            compression_ratio: 0.0,
            snapshots_created: 0,
            time_taken: Duration::default(),
            merkle_root: None,
        };

        // 1. Identify compactable ranges
        let ranges = self.find_compactable_ranges(doc)?;
        if ranges.is_empty() {
            report.time_taken = start_time.elapsed();
            return Ok(report);
        }

        // 2. Create snapshot at stable point
        let _snapshot = self.create_snapshot(doc, ranges[0].0)?;
        report.snapshots_created = 1;

        // 3. Compress historical operations
        for (start, end) in ranges {
            let segment = self.compress_range(doc, start, end)?;
            report.bytes_before += segment.original_size;
            report.bytes_after += segment.compressed_data.len();
            report.operations_compacted += (end - start) as usize;

            self.compressed_history.push(segment);
        }

        // 4. Generate merkle proof if enabled
        if self.strategy.enable_merkle_proofs {
            report.merkle_root = Some(self.generate_merkle_root());
        }

        // 5. Calculate compression ratio
        if report.bytes_before > 0 {
            report.compression_ratio = 1.0 - (report.bytes_after as f64 / report.bytes_before as f64);
        }

        // 6. Update metrics
        self.metrics.total_compactions += 1;
        self.metrics.total_bytes_saved += (report.bytes_before - report.bytes_after) as u64;
        report.time_taken = start_time.elapsed();
        self.metrics.total_time_spent += report.time_taken;
        self.metrics.last_compaction = Some(Instant::now());

        Ok(report)
    }

    /// Find ranges of operations that can be compacted
    fn find_compactable_ranges(&self, doc: &Doc) -> JwstCodecResult<Vec<(u64, u64)>> {
        let mut ranges = Vec::new();

        // For now, just return a simple range based on document size
        // In production, this would analyze the actual history
        let state = doc.get_state_vector();
        for (_client, clock) in state.iter() {
            if *clock > self.strategy.snapshot_interval {
                ranges.push((0, *clock - self.strategy.snapshot_interval));
            }
        }

        Ok(ranges)
    }

    /// Create a snapshot at a specific version
    fn create_snapshot(&self, doc: &Doc, version: u64) -> JwstCodecResult<Snapshot> {
        let state_vector = doc.get_state_vector();
        let snapshot_data = doc.encode_state_as_update_v1(&StateVector::default())?;

        Ok(Snapshot {
            version,
            state_vector,
            data: snapshot_data,
            created_at: Instant::now(),
        })
    }

    /// Compress a range of operations
    fn compress_range(&self, doc: &Doc, start: u64, end: u64) -> JwstCodecResult<CompressedSegment> {
        // Get the updates in this range
        // For now, we'll compress the entire state as an example
        let update_data = doc.encode_state_as_update_v1(&StateVector::default())?;
        let original_size = update_data.len();

        // Compress with zstd
        let compressed = self.compress_data(&update_data)?;

        // Generate merkle proof if enabled
        let merkle_proof = if self.strategy.enable_merkle_proofs {
            Some(self.calculate_merkle_proof(&update_data))
        } else {
            None
        };

        Ok(CompressedSegment {
            start_version: start,
            end_version: end,
            compressed_data: compressed,
            original_size,
            merkle_proof,
        })
    }

    /// Compress data using zstd
    fn compress_data(&self, data: &[u8]) -> JwstCodecResult<Vec<u8>> {
        zstd::encode_all(data, self.strategy.compression_level)
            .map_err(|_| JwstCodecError::UnexpectedType("compression"))
    }

    /// Decompress data
    pub fn decompress_data(&self, compressed: &[u8], _original_size: usize) -> JwstCodecResult<Vec<u8>> {
        zstd::decode_all(compressed).map_err(|_| JwstCodecError::UnexpectedType("decompression"))
    }

    /// Calculate merkle proof for data
    fn calculate_merkle_proof(&self, data: &[u8]) -> Vec<u8> {
        // Simplified merkle proof - in production use a proper merkle tree library
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        data.hash(&mut hasher);
        hasher.finish().to_le_bytes().to_vec()
    }

    /// Generate merkle root from all compressed segments
    fn generate_merkle_root(&self) -> Vec<u8> {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut root_hasher = DefaultHasher::new();
        for segment in &self.compressed_history {
            if let Some(proof) = &segment.merkle_proof {
                proof.hash(&mut root_hasher);
            }
        }
        root_hasher.finish().to_le_bytes().to_vec()
    }

    /// Add an update to be compacted later
    pub fn add_update(&mut self, update: Update) {
        self.pending_updates.push_back(update);

        // Check if we should trigger compaction
        let total_size: usize = self
            .pending_updates
            .iter()
            .map(|u| u.encode_v1().unwrap_or_default().len())
            .sum();

        if total_size > self.strategy.max_history_size {
            // In production, this would trigger async compaction
            // For now, we just clear old updates
            while self.pending_updates.len() > 100 {
                self.pending_updates.pop_front();
            }
        }
    }

    /// Get metrics for monitoring
    pub fn metrics(&self) -> &CompactionMetrics {
        &self.metrics
    }

    /// Load a compressed segment back into memory
    pub fn load_segment(&self, segment: &CompressedSegment) -> JwstCodecResult<Update> {
        let decompressed = self.decompress_data(&segment.compressed_data, segment.original_size)?;
        Update::decode_v1(&decompressed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compression() {
        let compactor = HistoryCompactor::new(CompactionStrategy::default());

        let data = b"Hello, World! ".repeat(1000);
        let compressed = compactor.compress_data(&data).unwrap();

        assert!(compressed.len() < data.len());

        let decompressed = compactor.decompress_data(&compressed, data.len()).unwrap();
        assert_eq!(decompressed, data);
    }

    #[test]
    fn test_compaction_strategy() {
        let strategy = CompactionStrategy::default();
        assert_eq!(strategy.compression_level, 3);
        assert_eq!(strategy.snapshot_interval, 1000);
    }
}
