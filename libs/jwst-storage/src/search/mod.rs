// Search module for DecentralisedDB - Tantivy-powered full-text search with productivity features

#[cfg(feature = "search")]
pub mod analyzer;
#[cfg(feature = "search")]
pub mod api;
#[cfg(feature = "search")]
pub mod config;
// TODO: Fix compilation errors in crdt_integration
// #[cfg(feature = "search")]
// pub mod crdt_integration;
#[cfg(feature = "search")]
pub mod engine;
#[cfg(feature = "search")]
pub mod indexer;
#[cfg(feature = "search")]
pub mod integration;
#[cfg(feature = "search")]
pub mod productivity;
#[cfg(feature = "search")]
pub mod query;
#[cfg(feature = "search")]
pub mod schema;

#[cfg(feature = "search")]
pub use api::{
    handle_init_search, handle_reindex, handle_search, handle_status, ApiSearchResponse, InitSearchRequest,
    InitSearchResponse, SearchRequest, SearchStatus,
};
#[cfg(feature = "search")]
pub use config::SearchConfig;
// TODO: Fix compilation errors in crdt_integration
// #[cfg(feature = "search")]
// pub use crdt_integration::{CRDTSearchIntegration, SearchUpdateHook, init_search_integration};
#[cfg(feature = "search")]
pub use engine::SearchEngine;
#[cfg(feature = "search")]
pub use indexer::{IncrementalIndexer, IndexOp};
#[cfg(feature = "search")]
pub use integration::{get_search_engine, init_search, is_search_enabled, SearchIntegration};
#[cfg(feature = "search")]
pub use productivity::{Collection, ProductivityMetadata, Tag};
#[cfg(feature = "search")]
pub use query::{SearchHit, SearchQuery, SearchResponse};

use thiserror::Error;

#[derive(Error, Debug)]
pub enum SearchError {
    #[error("Index error: {0}")]
    IndexError(String),

    #[error("Query error: {0}")]
    QueryError(String),

    #[error("Schema error: {0}")]
    SchemaError(String),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[cfg(feature = "search")]
    #[error("Tantivy error: {0}")]
    TantivyError(#[from] tantivy::TantivyError),
}

pub type SearchOutcome<T> = Result<T, SearchError>;
