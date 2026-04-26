pub mod incremental_indexer;
pub mod search_engine;
pub mod query_builder;
pub mod language_analyzer;

pub use incremental_indexer::{IncrementalIndexer, IndexConfig};
pub use search_engine::{SearchEngine, SearchResult, SearchOptions};
pub use query_builder::{QueryBuilder, QueryType};
pub use language_analyzer::{LanguageAnalyzer, Language};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SearchError {
    #[error("Index not found: {0}")]
    IndexNotFound(String),
    
    #[error("Query parse error: {0}")]
    QueryParseError(String),
    
    #[error("Indexing error: {0}")]
    IndexingError(String),
    
    #[error("Tantivy error: {0}")]
    TantivyError(#[from] tantivy::TantivyError),
    
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}

pub type SearchResult<T> = Result<T, SearchError>;
