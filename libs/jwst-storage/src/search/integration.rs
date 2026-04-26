use super::{schema::DocumentMetadata, IncrementalIndexer, IndexOp, SearchConfig, SearchEngine, SearchError};
use jwst_codec::Doc;
use jwst_logger::{info, warn};
use once_cell::sync::Lazy;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::RwLock;

/// Search integration manager that connects CRDT updates to the search index
pub struct SearchIntegration {
    indexer: Option<Arc<IncrementalIndexer>>,
    engine: Option<Arc<SearchEngine>>,
    sender: Option<UnboundedSender<IndexOp>>,
    config: SearchConfig,
}

impl SearchIntegration {
    /// Create a new search integration (disabled by default)
    pub fn new() -> Self {
        Self {
            indexer: None,
            engine: None,
            sender: None,
            config: SearchConfig::default(),
        }
    }

    /// Initialize with custom config
    pub fn with_config(config: SearchConfig) -> Self {
        Self {
            indexer: None,
            engine: None,
            sender: None,
            config,
        }
    }

    /// Enable search indexing
    pub fn enable(&mut self) -> Result<(), SearchError> {
        if self.indexer.is_some() {
            return Ok(()); // Already enabled
        }

        info!("Enabling search indexing at: {:?}", self.config.index_path);

        // Create indexer
        let indexer = IncrementalIndexer::new(self.config.clone())?;
        let sender = indexer.sender();

        self.sender = Some(sender);
        self.indexer = Some(Arc::new(indexer));

        // Create search engine for queries
        if self.config.index_path.exists() {
            match SearchEngine::open(self.config.index_path.clone()) {
                Ok(engine) => {
                    self.engine = Some(Arc::new(engine));
                    info!("Search engine initialized");
                }
                Err(e) => {
                    warn!("Failed to open search engine: {}", e);
                }
            }
        }

        Ok(())
    }

    /// Check if search is enabled
    pub fn is_enabled(&self) -> bool {
        self.indexer.is_some()
    }

    /// Get the search engine for queries
    pub fn engine(&self) -> Option<Arc<SearchEngine>> {
        self.engine.clone()
    }

    /// Index a workspace update
    pub fn index_update(&self, workspace_id: &str, doc_id: &str, doc: &Doc, is_workspace: bool) {
        if let Some(sender) = &self.sender {
            // Extract metadata (IBM DB2 pattern: struct expression initialization)
            let metadata = DocumentMetadata {
                workspace_id: workspace_id.to_string(),
                document_id: doc_id.to_string(),
                doc_type: if is_workspace { "workspace" } else { "document" }.to_string(),
                ..Default::default()
            };

            // Extract content from doc (simplified for now)
            let content = extract_text_content(doc);

            // Get timestamps
            let now = chrono::Utc::now().timestamp_millis();

            // Box metadata for memory efficiency (reduces enum size from 296 to 64 bytes)
            let op = IndexOp::Upsert {
                content,
                metadata: Box::new(metadata),
                created_ms: now,
                modified_ms: now,
            };

            if sender.send(op).is_err() {
                warn!("Failed to send index operation for doc: {}", doc_id);
            }
        }
    }

    /// Delete a document from the index
    pub fn delete_document(&self, workspace_id: &str, document_id: &str) {
        if let Some(sender) = &self.sender {
            let op = IndexOp::DeleteByCompositeKey {
                workspace_id: workspace_id.to_string(),
                document_id: document_id.to_string(),
            };

            if sender.send(op).is_err() {
                warn!(
                    "Failed to send delete operation for doc: {}/{}",
                    workspace_id, document_id
                );
            }
        }
    }

    /// Force a commit to persist index changes
    pub fn flush(&self) {
        if let Some(sender) = &self.sender {
            if sender.send(IndexOp::Flush).is_err() {
                warn!("Failed to send flush operation");
            }
        }
    }
}

impl Default for SearchIntegration {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract searchable text content from a CRDT Doc
fn extract_text_content(doc: &Doc) -> String {
    // TODO: Implement proper text extraction from CRDT blocks
    // For now, return a placeholder
    // In production, this would:
    // 1. Traverse the doc's block structure
    // 2. Extract text from text blocks, titles, etc.
    // 3. Skip binary content but index metadata
    // 4. Combine into searchable text

    // Simplified version - just get the doc ID for now
    format!("Document {}", doc.guid())
}

/// Global search integration instance
pub static SEARCH_INTEGRATION: Lazy<Arc<RwLock<SearchIntegration>>> =
    Lazy::new(|| Arc::new(RwLock::new(SearchIntegration::new())));

/// Initialize global search with config
pub async fn init_search(config: SearchConfig) -> Result<(), SearchError> {
    let mut integration = SEARCH_INTEGRATION.write().await;
    *integration = SearchIntegration::with_config(config);
    integration.enable()?;
    Ok(())
}

/// Check if search is enabled globally
pub async fn is_search_enabled() -> bool {
    SEARCH_INTEGRATION.read().await.is_enabled()
}

/// Get the global search engine
pub async fn get_search_engine() -> Option<Arc<SearchEngine>> {
    SEARCH_INTEGRATION.read().await.engine()
}
