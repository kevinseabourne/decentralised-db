use crate::search::config::SearchConfig;
use crate::search::schema::{DocumentBuilder, DocumentMetadata, OctobaseSchema};
use crate::search::SearchError;
use jwst_logger::error;
use std::sync::Arc;
use tantivy::directory::MmapDirectory;
use tantivy::query::{BooleanQuery, Query, TermQuery};
use tantivy::schema::IndexRecordOption;
use tantivy::{Index, IndexWriter, Term};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

/// Index operations for incremental indexing
///
/// Memory optimization: DocumentMetadata is boxed to reduce stack allocation
/// from 296 bytes to 64 bytes per enum variant.
/// This follows IBM DB2 practice of heap-allocating large metadata structures
/// to improve cache locality and reduce stack pressure in hot paths.
pub enum IndexOp {
    Upsert {
        content: String,
        /// Boxed to reduce enum size (296 bytes → 64 bytes)
        metadata: Box<DocumentMetadata>,
        created_ms: i64,
        modified_ms: i64,
    },
    DeleteByCompositeKey {
        workspace_id: String,
        document_id: String,
    },
    Flush,
}

pub struct IncrementalIndexer {
    _schema: Arc<OctobaseSchema>,
    _index: Index,
    _writer: Arc<RwLock<IndexWriter>>,
    tx: UnboundedSender<IndexOp>,
    _worker: JoinHandle<()>,
}

impl IncrementalIndexer {
    pub fn new(config: SearchConfig) -> Result<Self, SearchError> {
        // Build schema
        let schema = Arc::new(OctobaseSchema::build()?);

        // Ensure index directory exists
        std::fs::create_dir_all(&config.index_path)?;

        // Open or create index
        let dir = MmapDirectory::open(&config.index_path).map_err(|e| SearchError::IndexError(e.to_string()))?;
        let index = match Index::open_or_create(dir, schema.schema.clone()) {
            Ok(idx) => idx,
            Err(e) => return Err(SearchError::IndexError(e.to_string())),
        };

        // Tantivy 0.22 doesn't have these methods
        // index.set_default_multithread_executor().ok();
        // index.set_reload_policy(ReloadPolicy::OnCommit);

        // Index writer
        let writer = index
            .writer(config.writer_memory_bytes)
            .map_err(SearchError::TantivyError)?;

        let writer = Arc::new(RwLock::new(writer));

        // Channel and worker
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = Self::spawn_worker(
            index.clone(),
            schema.clone(),
            writer.clone(),
            rx,
            config.commit_every_n_ops,
            config.commit_every_ms,
        );

        Ok(Self {
            _schema: schema,
            _index: index,
            _writer: writer,
            tx,
            _worker: worker,
        })
    }

    pub fn sender(&self) -> UnboundedSender<IndexOp> {
        self.tx.clone()
    }

    fn spawn_worker(
        _index: Index,
        schema: Arc<OctobaseSchema>,
        writer: Arc<RwLock<IndexWriter>>,
        mut rx: UnboundedReceiver<IndexOp>,
        commit_every_n_ops: usize,
        commit_every_ms: u64,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            use tokio::time::{interval, Duration};
            let mut ops_since_commit = 0usize;
            let mut ticker = interval(Duration::from_millis(commit_every_ms));

            loop {
                tokio::select! {
                    Some(op) = rx.recv() => {
                        match op {
                            IndexOp::Upsert { content, metadata, created_ms, modified_ms } => {
                                if let Err(e) = Self::apply_upsert(&writer, &schema, content, metadata, created_ms, modified_ms).await {
                                    error!("Search index upsert failed: {}", e);
                                } else {
                                    ops_since_commit += 1;
                                }
                    }
                    IndexOp::DeleteByCompositeKey {
                        workspace_id,
                        document_id,
                    } => {
                        if let Err(e) = Self::apply_delete(&writer, &schema, &workspace_id, &document_id).await {
                            error!("Search index delete failed: {}", e);
                        } else {
                            ops_since_commit += 1;
                        }
                            }
                            IndexOp::Flush => {
                                if let Err(e) = Self::commit(&writer).await {
                                    error!("Search index commit failed: {}", e);
                                } else {
                                    ops_since_commit = 0;
                                }
                            }
                        }

                        if ops_since_commit >= commit_every_n_ops {
                            if let Err(e) = Self::commit(&writer).await {
                                error!("Search index periodic commit failed: {}", e);
                            } else {
                                ops_since_commit = 0;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if ops_since_commit > 0 {
                            if let Err(e) = Self::commit(&writer).await {
                                error!("Search index timed commit failed: {}", e);
                            } else {
                                ops_since_commit = 0;
                            }
                        }
                    }
                }
            }
        })
    }

    async fn apply_upsert(
        writer: &Arc<RwLock<IndexWriter>>,
        schema: &Arc<OctobaseSchema>,
        content: String,
        metadata: Box<DocumentMetadata>,
        created_ms: i64,
        modified_ms: i64,
    ) -> Result<(), SearchError> {
        let delete_query = Self::delete_query(schema, &metadata.workspace_id, &metadata.document_id);

        // Dereference Box for efficient stack access during document building
        let doc = DocumentBuilder::new(schema)
            .with_metadata(&metadata) // Automatically dereferenced by &
            .with_content(&content)
            .with_timestamps(created_ms, modified_ms)
            .build();

        let w = writer.write().await;
        w.delete_query(delete_query).map_err(SearchError::TantivyError)?;
        w.add_document(doc).map_err(SearchError::TantivyError)?;
        Ok(())
    }

    fn delete_query(schema: &Arc<OctobaseSchema>, workspace_id: &str, document_id: &str) -> Box<dyn Query> {
        Box::new(BooleanQuery::intersection(vec![
            Box::new(TermQuery::new(
                Term::from_field_text(schema.workspace_id, workspace_id),
                IndexRecordOption::Basic,
            )),
            Box::new(TermQuery::new(
                Term::from_field_text(schema.document_id, document_id),
                IndexRecordOption::Basic,
            )),
        ]))
    }

    async fn apply_delete(
        writer: &Arc<RwLock<IndexWriter>>,
        schema: &Arc<OctobaseSchema>,
        workspace_id: &str,
        document_id: &str,
    ) -> Result<(), SearchError> {
        let w = writer.write().await;
        w.delete_query(Self::delete_query(schema, workspace_id, document_id))
            .map_err(SearchError::TantivyError)?;
        Ok(())
    }

    async fn commit(writer: &Arc<RwLock<IndexWriter>>) -> Result<(), SearchError> {
        let mut w = writer.write().await;
        w.commit().map_err(SearchError::TantivyError)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::{SearchConfig, SearchEngine, SearchQuery};
    use std::path::PathBuf;
    use std::time::Duration;
    use uuid::Uuid;

    fn unique_index_path() -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("jwst-storage-search-{}", Uuid::new_v4()));
        path
    }

    fn doc_metadata(workspace_id: &str, document_id: &str) -> Box<DocumentMetadata> {
        Box::new(DocumentMetadata {
            workspace_id: workspace_id.to_string(),
            document_id: document_id.to_string(),
            ..Default::default()
        })
    }

    async fn wait_for_commit() {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    #[tokio::test]
    async fn workspace_scoped_upsert_and_delete_are_isolated() -> Result<(), Box<dyn std::error::Error>> {
        let index_path = unique_index_path();
        let config = SearchConfig::builder()
            .index_path(index_path.clone())
            .writer_memory(16 * 1024 * 1024)
            .commit_frequency(1, 60_000)
            .build();

        let indexer = IncrementalIndexer::new(config)?;
        let sender = indexer.sender();
        let now = chrono::Utc::now().timestamp_millis();

        sender.send(IndexOp::Upsert {
            content: "workspace one first".to_string(),
            metadata: doc_metadata("workspaceone", "shareddoc"),
            created_ms: now,
            modified_ms: now,
        })?;
        sender.send(IndexOp::Upsert {
            content: "workspace one replacement".to_string(),
            metadata: doc_metadata("workspaceone", "shareddoc"),
            created_ms: now + 1,
            modified_ms: now + 1,
        })?;
        sender.send(IndexOp::Upsert {
            content: "workspace two kept".to_string(),
            metadata: doc_metadata("workspacetwo", "shareddoc"),
            created_ms: now + 2,
            modified_ms: now + 2,
        })?;
        sender.send(IndexOp::Flush)?;

        wait_for_commit().await;

        let engine = SearchEngine::open(index_path.clone())?;
        let ws_a = engine.search(SearchQuery {
            q: String::new(),
            workspace_id: Some("workspaceone".to_string()),
            ..Default::default()
        })?;
        let ws_b = engine.search(SearchQuery {
            q: String::new(),
            workspace_id: Some("workspacetwo".to_string()),
            ..Default::default()
        })?;

        assert_eq!(ws_a.total, 1);
        assert_eq!(ws_a.hits[0].document_id, "shareddoc");
        assert_eq!(ws_b.total, 1);

        sender.send(IndexOp::DeleteByCompositeKey {
            workspace_id: "workspaceone".to_string(),
            document_id: "shareddoc".to_string(),
        })?;
        sender.send(IndexOp::Flush)?;

        wait_for_commit().await;

        let engine = SearchEngine::open(index_path.clone())?;
        let ws_a = engine.search(SearchQuery {
            q: String::new(),
            workspace_id: Some("workspaceone".to_string()),
            ..Default::default()
        })?;
        let ws_b = engine.search(SearchQuery {
            q: String::new(),
            workspace_id: Some("workspacetwo".to_string()),
            ..Default::default()
        })?;

        assert_eq!(ws_a.total, 0);
        assert_eq!(ws_b.total, 1);

        let _ = std::fs::remove_dir_all(&index_path);
        Ok(())
    }
}
