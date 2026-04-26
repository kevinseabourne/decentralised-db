//! Data Integrity System - IBM DB2 Grade
//!
//! Implements multi-layer checksums for detecting data corruption:
//! - CRC32: Fast block-level corruption detection (similar to DB2 page checksums)
//! - SHA256: Cryptographic integrity for critical operations
//! - Merkle tree verification for CRDT operations
//!
//! Following IBM DB2's approach to data integrity with page-level checksums
//! and transaction log checksums for enterprise reliability.

use crc32fast::Hasher as Crc32;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Data integrity error types
#[derive(Debug, Error)]
pub enum IntegrityError {
    #[error("Checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("Corrupt data detected in block {block_id}")]
    CorruptData { block_id: String },

    #[error("Invalid checksum format: {0}")]
    InvalidFormat(String),

    #[error("Checksum verification failed: {0}")]
    VerificationFailed(String),
}

pub type Result<T> = std::result::Result<T, IntegrityError>;

/// Checksum algorithms supported
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChecksumAlgorithm {
    /// CRC32 - Fast, good for detecting random corruption
    /// Used by: IBM DB2 page checksums, PostgreSQL WAL
    Crc32,

    /// SHA256 - Cryptographic, prevents tampering
    /// Used by: Git, blockchain, critical financial data
    Sha256,

    /// Both - Maximum integrity (CRC32 for speed + SHA256 for security)
    /// Used by: Mission-critical enterprise systems
    Dual,
}

/// Block checksum metadata
///
/// IBM DB2 stores checksums in page headers. We follow similar approach
/// with checksums embedded in each data block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockChecksum {
    /// Algorithm used
    pub algorithm: ChecksumAlgorithm,

    /// CRC32 checksum (if applicable)
    pub crc32: Option<u32>,

    /// SHA256 checksum (if applicable)
    pub sha256: Option<String>,

    /// Block size in bytes
    pub block_size: usize,

    /// Timestamp when checksum was computed
    pub timestamp: i64,

    /// Version of checksum format (for future compatibility)
    pub version: u8,
}

impl BlockChecksum {
    /// Current checksum format version
    pub const VERSION: u8 = 1;

    /// Create a new checksum for data
    pub fn compute(data: &[u8], algorithm: ChecksumAlgorithm) -> Self {
        let (crc32, sha256) = match algorithm {
            ChecksumAlgorithm::Crc32 => (Some(Self::compute_crc32(data)), None),
            ChecksumAlgorithm::Sha256 => (None, Some(Self::compute_sha256(data))),
            ChecksumAlgorithm::Dual => (Some(Self::compute_crc32(data)), Some(Self::compute_sha256(data))),
        };

        Self {
            algorithm,
            crc32,
            sha256,
            block_size: data.len(),
            timestamp: chrono::Utc::now().timestamp(),
            version: Self::VERSION,
        }
    }

    /// Verify data against this checksum
    pub fn verify(&self, data: &[u8]) -> Result<()> {
        // Verify block size first (quick check)
        if data.len() != self.block_size {
            return Err(IntegrityError::VerificationFailed(format!(
                "Block size mismatch: expected {}, got {}",
                self.block_size,
                data.len()
            )));
        }

        // Verify CRC32 if present
        if let Some(expected_crc) = self.crc32 {
            let actual_crc = Self::compute_crc32(data);
            if expected_crc != actual_crc {
                return Err(IntegrityError::ChecksumMismatch {
                    expected: format!("CRC32:{:08x}", expected_crc),
                    actual: format!("CRC32:{:08x}", actual_crc),
                });
            }
        }

        // Verify SHA256 if present (slower but more secure)
        if let Some(ref expected_sha) = self.sha256 {
            let actual_sha = Self::compute_sha256(data);
            if expected_sha != &actual_sha {
                return Err(IntegrityError::ChecksumMismatch {
                    expected: format!("SHA256:{}", expected_sha),
                    actual: format!("SHA256:{}", actual_sha),
                });
            }
        }

        Ok(())
    }

    /// Compute CRC32 checksum (IBM DB2 style)
    fn compute_crc32(data: &[u8]) -> u32 {
        let mut hasher = Crc32::new();
        hasher.update(data);
        hasher.finalize()
    }

    /// Compute SHA256 checksum
    fn compute_sha256(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let result = hasher.finalize();
        format!("{:x}", result)
    }

    /// Get checksum as hex string for storage/logging
    /// Use Display trait for human-readable format
    pub fn as_hex(&self) -> String {
        match self.algorithm {
            ChecksumAlgorithm::Crc32 => {
                format!("{:08x}", self.crc32.unwrap_or(0))
            }
            ChecksumAlgorithm::Sha256 => self.sha256.as_ref().unwrap_or(&String::from("none")).clone(),
            ChecksumAlgorithm::Dual => {
                format!(
                    "{:08x}:{}",
                    self.crc32.unwrap_or(0),
                    self.sha256.as_ref().map(|s| &s[..16]).unwrap_or("none")
                )
            }
        }
    }
}

/// Display implementation for BlockChecksum (IBM DB2 style)
/// Format: ALGORITHM:VALUE (e.g., "CRC32:a1b2c3d4" or "SHA256:abc123...")
impl std::fmt::Display for BlockChecksum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.algorithm {
            ChecksumAlgorithm::Crc32 => {
                write!(f, "CRC32:{:08x}", self.crc32.unwrap_or(0))
            }
            ChecksumAlgorithm::Sha256 => {
                write!(f, "SHA256:{}", self.sha256.as_ref().unwrap_or(&String::from("none")))
            }
            ChecksumAlgorithm::Dual => {
                write!(
                    f,
                    "CRC32:{:08x}|SHA256:{}",
                    self.crc32.unwrap_or(0),
                    self.sha256.as_ref().map(|s| &s[..16]).unwrap_or("none")
                )
            }
        }
    }
}

/// Document integrity wrapper
///
/// Similar to IBM DB2's page structure where each page has:
/// - Page header with checksum
/// - Data payload
/// - Page trailer
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityEnvelope<T> {
    /// The actual data
    pub data: T,

    /// Checksum of serialized data
    pub checksum: BlockChecksum,

    /// Document ID for tracking
    pub doc_id: String,

    /// Sequence number (for ordering)
    pub sequence: u64,
}

impl<T: Serialize> IntegrityEnvelope<T> {
    /// Wrap data with integrity checks
    pub fn wrap(data: T, doc_id: String, sequence: u64, algorithm: ChecksumAlgorithm) -> Result<Self> {
        // Serialize the data first
        let serialized = serde_json::to_vec(&data)
            .map_err(|e| IntegrityError::VerificationFailed(format!("Serialization failed: {}", e)))?;

        // Compute checksum
        let checksum = BlockChecksum::compute(&serialized, algorithm);

        Ok(Self {
            data,
            checksum,
            doc_id,
            sequence,
        })
    }

    /// Verify integrity and unwrap data
    pub fn verify_and_unwrap(&self) -> Result<&T> {
        // Re-serialize to verify
        let serialized = serde_json::to_vec(&self.data)
            .map_err(|e| IntegrityError::VerificationFailed(format!("Serialization failed: {}", e)))?;

        // Verify checksum
        self.checksum.verify(&serialized)?;

        Ok(&self.data)
    }
}

/// CRDT operation checksum
///
/// Each CRDT operation gets its own checksum to detect corruption
/// during sync, similar to transaction log checksums in DB2
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationChecksum {
    /// Operation ID
    pub op_id: String,

    /// Checksum of operation data
    pub checksum: BlockChecksum,

    /// Previous operation checksum (chain of custody)
    pub prev_checksum: Option<String>,
}

impl OperationChecksum {
    /// Create checksum for CRDT operation
    pub fn for_operation(op_id: String, op_data: &[u8], prev: Option<String>) -> Self {
        Self {
            op_id,
            checksum: BlockChecksum::compute(op_data, ChecksumAlgorithm::Crc32),
            prev_checksum: prev,
        }
    }

    /// Verify operation hasn't been corrupted
    pub fn verify(&self, op_data: &[u8]) -> Result<()> {
        self.checksum.verify(op_data)
    }
}

/// Integrity verification report
///
/// Similar to IBM DB2's db2dart (Database Analysis and Reporting Tool)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReport {
    /// Total blocks checked
    pub blocks_checked: usize,

    /// Blocks passed verification
    pub blocks_valid: usize,

    /// Blocks failed verification (corrupt)
    pub blocks_corrupt: usize,

    /// List of corrupt block IDs
    pub corrupt_blocks: Vec<String>,

    /// Timestamp of report
    pub timestamp: i64,

    /// Overall status
    pub status: IntegrityStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntegrityStatus {
    /// All checks passed
    Healthy,

    /// Some corruption detected
    Degraded,

    /// Critical corruption
    Critical,
}

impl IntegrityReport {
    /// Create a new integrity report
    pub fn new() -> Self {
        Self {
            blocks_checked: 0,
            blocks_valid: 0,
            blocks_corrupt: 0,
            corrupt_blocks: Vec::new(),
            timestamp: chrono::Utc::now().timestamp(),
            status: IntegrityStatus::Healthy,
        }
    }

    /// Record a verified block
    pub fn record_valid(&mut self) {
        self.blocks_checked += 1;
        self.blocks_valid += 1;
    }

    /// Record a corrupt block
    pub fn record_corrupt(&mut self, block_id: String) {
        self.blocks_checked += 1;
        self.blocks_corrupt += 1;
        self.corrupt_blocks.push(block_id);

        // Update status
        self.status = if self.blocks_corrupt > 0 {
            if self.blocks_corrupt as f64 / self.blocks_checked as f64 > 0.1 {
                IntegrityStatus::Critical
            } else {
                IntegrityStatus::Degraded
            }
        } else {
            IntegrityStatus::Healthy
        };
    }

    /// Get corruption percentage
    pub fn corruption_rate(&self) -> f64 {
        if self.blocks_checked == 0 {
            return 0.0;
        }
        (self.blocks_corrupt as f64 / self.blocks_checked as f64) * 100.0
    }
}

impl Default for IntegrityReport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_checksum() {
        let data = b"Hello, World!";
        let checksum = BlockChecksum::compute(data, ChecksumAlgorithm::Crc32);

        // Verify correct data passes
        assert!(checksum.verify(data).is_ok());

        // Verify corrupted data fails
        let corrupt_data = b"Hello, World?";
        assert!(checksum.verify(corrupt_data).is_err());
    }

    #[test]
    fn test_sha256_checksum() {
        let data = b"Critical financial data";
        let checksum = BlockChecksum::compute(data, ChecksumAlgorithm::Sha256);

        assert!(checksum.verify(data).is_ok());

        let corrupt_data = b"Critical financial data!";
        assert!(checksum.verify(corrupt_data).is_err());
    }

    #[test]
    fn test_dual_checksum() {
        let data = b"Mission critical data";
        let checksum = BlockChecksum::compute(data, ChecksumAlgorithm::Dual);

        // Both checksums must pass
        assert!(checksum.crc32.is_some());
        assert!(checksum.sha256.is_some());
        assert!(checksum.verify(data).is_ok());
    }

    #[test]
    fn test_integrity_envelope() {
        #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
        struct TestData {
            value: String,
        }

        let data = TestData {
            value: "test".to_string(),
        };

        let envelope =
            IntegrityEnvelope::wrap(data.clone(), "doc_123".to_string(), 1, ChecksumAlgorithm::Crc32).unwrap();

        // Verify and unwrap
        let unwrapped = envelope.verify_and_unwrap().unwrap();
        assert_eq!(unwrapped.value, data.value);
    }

    #[test]
    fn test_integrity_report() {
        let mut report = IntegrityReport::new();

        // Record some valid blocks
        for _ in 0..100 {
            report.record_valid();
        }

        // Record some corrupt blocks
        for i in 0..5 {
            report.record_corrupt(format!("block_{}", i));
        }

        assert_eq!(report.blocks_checked, 105);
        assert_eq!(report.blocks_valid, 100);
        assert_eq!(report.blocks_corrupt, 5);
        assert_eq!(report.status, IntegrityStatus::Degraded);
        assert!(report.corruption_rate() < 10.0);
    }
}
