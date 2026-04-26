//! Schema validation and management system
//!
//! This module provides a comprehensive schema validation system that supports:
//! - JSON Schema Draft 7 validation
//! - Schema versioning and evolution
//! - Automatic data migrations
//! - Cross-environment portability (local P2P ↔ cloud)
//! - Indexing and querying
//!
//! The system is designed to be:
//! - **Domain agnostic**: Works for any use case (finance, education, e-commerce, etc.)
//! - **Non-breaking**: Completely optional, doesn't affect existing functionality
//! - **Type-safe**: Prevents data corruption through validation
//! - **Evolvable**: Schemas can change over time with automatic migrations

pub mod definition;
pub mod errors;
pub mod index;
pub mod integration;
pub mod migration;
pub mod portability;
pub mod query;
pub mod registry;
pub mod validator;

// Re-export main types
pub use definition::SchemaDefinition;
pub use errors::{FieldError, SchemaError, ValidationError};
pub use index::{Index, IndexDefinition, IndexManager, IndexType};
pub use integration::{QueryBuilder, SchemaDocumentStore};
pub use migration::{Migration, MigrationChain, MigrationComplexity, MigrationStrategy, TransformFn};
pub use portability::{ImportResult, MergeStrategy, PackageMetadata, SchemaConflict, SchemaDiff, SchemaPackage};
pub use query::{Filter, Query as JsonQuery, SortField, SortOrder};
pub use registry::{SchemaInfo, SchemaRegistry, SchemaVersions, VersionChange};
pub use validator::SchemaValidator;

/// Current timestamp in seconds since UNIX epoch
pub(crate) fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(test)]
mod tests;
