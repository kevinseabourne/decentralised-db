//! Privacy Mode Migration System
//!
//! Provides safe, atomic migrations between privacy modes with:
//! - Two-phase commit protocol
//! - Automatic rollback on failure
//! - Checkpoint system for recovery
//! - Offline operation queue
//! - Data classification-aware routing

pub mod checkpoint;
pub mod error;
pub mod manager;
pub mod operations;
pub mod pending;
pub mod report;
pub mod strategy;

pub use error::{MigrationError, Result};
pub use manager::MigrationManager;
pub use operations::{MigrationOperation, OperationType};
pub use pending::PendingMigration;
pub use report::MigrationReport;
pub use strategy::MigrationStrategy;
