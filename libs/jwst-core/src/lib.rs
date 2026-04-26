mod block;
mod space;
mod types;
mod utils;
mod workspaces;

pub mod constants;

// Phase 1: User Identity Layer (Opt-In, Non-Breaking)
// This module provides user authentication and identity management.
// It is completely optional and does not affect existing functionality.
pub mod identity;

// Schema Validation System (Opt-In, Non-Breaking)
// This module provides JSON Schema validation, versioning, and migrations.
// It is completely optional and does not affect existing functionality.
pub mod schema;

pub use block::Block;
pub use jwst_codec::{AHashMap, Any, HashMapExt, History, HistoryOptions};
pub use space::Space;
pub use tracing::{debug, error, info, log::LevelFilter, trace, warn};
pub use types::{
    BlobMetadata, BlobStorage, BucketBlobStorage, DataClassification, DocStorage, JwstError, JwstResult,
    MigrationAction, MigrationPolicy, PrivacyMode, PrivacyTier, StorageStrategy,
};
pub use utils::{Base64DecodeError, Base64Engine, STANDARD_ENGINE, URL_SAFE_ENGINE};
pub use workspaces::{Workspace, WorkspaceMetadata};
