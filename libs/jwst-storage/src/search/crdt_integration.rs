// Integration between CRDT updates and Tantivy search indexing
// Automatically indexes documents as they are modified

use super::indexer::{IndexWorker, IndexOperation};
use super::schema::DocumentBuilder;
use crate::JwstStorageResult;
use jwst_codec::{Doc, Update};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{error, info, debug};

/// CRDT-to-Search integration manager
pub struct CRDTSearchIntegration {
    indexer: Arc<IndexWorker>,
    update_receiver: mpsc::UnboundedReceiver<CRDTUpdate>,
    update_sender: mpsc::UnboundedSender<CRDTUpdate>,
}

/// CRDT update event
#[derive(Debug, Clone)]
pub struct CRDTUpdate {
    pub workspace_id: String,
    pub document_id: String,
    pub update: Update,
    pub doc: Option<Doc>,
}

impl CRDTSearchIntegration {
    /// Create new CRDT-Search integration
    pub fn new(indexer: Arc<IndexWorker>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        
        Self {
            indexer,
            update_receiver: rx,
            update_sender: tx,
        }
    }
    
    /// Get sender for CRDT updates
    pub fn get_update_sender(&self) -> mpsc::UnboundedSender<CRDTUpdate> {
        self.update_sender.clone()
    }
    
    /// Start processing CRDT updates
    pub async fn start_processing(mut self) {
        info!("Starting CRDT-Search integration processing");
        
        tokio::spawn(async move {
            while let Some(update) = self.update_receiver.recv().await {
                if let Err(e) = self.process_update(update).await {
                    error!("Failed to process CRDT update for search: {:?}", e);
                }
            }
            
            info!("CRDT-Search integration stopped");
        });
    }
    
    /// Process a single CRDT update
    async fn process_update(&self, update: CRDTUpdate) -> JwstStorageResult<()> {
        debug!(
            "Processing CRDT update for search: workspace={}, doc={}",
            update.workspace_id, update.document_id
        );
        
        // Extract content from CRDT document
        let content = self.extract_content(&update)?;
        
        // Build search document
        let doc_builder = DocumentBuilder::new();
        let search_doc = doc_builder
            .workspace_id(&update.workspace_id)
            .document_id(&update.document_id)
            .content(&content.text)
            .title(&content.title)
            .doc_type(&content.doc_type)
            .author(&content.author)
            .language(&content.language)
            .tags(content.tags)
            .build()?;
        
        // Send to indexer
        self.indexer
            .index_operation(IndexOperation::Upsert {
                workspace_id: update.workspace_id,
                document_id: update.document_id,
                document: search_doc,
            })
            .await?;
        
        Ok(())
    }
    
    /// Extract searchable content from CRDT document
    fn extract_content(&self, update: &CRDTUpdate) -> JwstStorageResult<ExtractedContent> {
        let doc = update.doc.as_ref()
            .ok_or_else(|| crate::JwstStorageError::InvalidInput("No document in update".into()))?;
        
        // Extract text content from CRDT blocks
        let mut text_content = Vec::new();
        let mut title = String::new();
        let mut tags = Vec::new();
        
        // Walk through document structure
        if let Some(blocks) = doc.get_blocks() {
            for block in blocks {
                // Extract text from different block types
                match block.get_type() {
                    "text" | "paragraph" => {
                        if let Some(text) = block.get_text() {
                            text_content.push(text);
                        }
                    }
                    "heading" | "title" => {
                        if let Some(text) = block.get_text() {
                            if title.is_empty() {
                                title = text.clone();
                            }
                            text_content.push(text);
                        }
                    }
                    "tag" => {
                        if let Some(tag) = block.get_text() {
                            tags.push(tag);
                        }
                    }
                    _ => {
                        // Other block types - extract any text
                        if let Some(text) = block.get_text() {
                            text_content.push(text);
                        }
                    }
                }
            }
        }
        
        // Get metadata
        let author = doc.get_metadata("author")
            .unwrap_or_else(|| "unknown".to_string());
        let doc_type = doc.get_metadata("type")
            .unwrap_or_else(|| "document".to_string());
        let language = self.detect_language(&text_content.join(" "));
        
        Ok(ExtractedContent {
            text: text_content.join("\n"),
            title,
            tags,
            author,
            doc_type,
            language,
        })
    }
    
    /// Simple language detection based on content
    fn detect_language(&self, text: &str) -> String {
        // Simple heuristic - check for CJK characters
        for ch in text.chars().take(100) {
            if is_cjk_char(ch) {
                if is_japanese_char(ch) {
                    return "ja".to_string();
                } else if is_korean_char(ch) {
                    return "ko".to_string();
                } else {
                    return "zh".to_string();
                }
            }
        }
        
        // Default to English
        "en".to_string()
    }
}

/// Extracted content from CRDT document
struct ExtractedContent {
    text: String,
    title: String,
    tags: Vec<String>,
    author: String,
    doc_type: String,
    language: String,
}

/// Hook for CRDT storage to notify search of updates
pub struct SearchUpdateHook {
    sender: mpsc::UnboundedSender<CRDTUpdate>,
}

impl SearchUpdateHook {
    pub fn new(sender: mpsc::UnboundedSender<CRDTUpdate>) -> Self {
        Self { sender }
    }
    
    /// Called when a document is updated
    pub fn on_document_update(
        &self,
        workspace_id: String,
        document_id: String,
        update: Update,
        doc: Doc,
    ) {
        let update = CRDTUpdate {
            workspace_id,
            document_id,
            update,
            doc: Some(doc),
        };
        
        // Send update to search indexer (non-blocking)
        let _ = self.sender.send(update);
    }
    
    /// Called when a document is deleted
    pub fn on_document_delete(&self, workspace_id: String, document_id: String) {
        // Send delete operation to indexer
        let update = CRDTUpdate {
            workspace_id,
            document_id,
            update: Update::default(),
            doc: None,
        };
        
        let _ = self.sender.send(update);
    }
}

// Helper functions for language detection
fn is_cjk_char(ch: char) -> bool {
    matches!(ch as u32, 
        0x4E00..=0x9FFF |  // CJK Unified Ideographs
        0x3400..=0x4DBF |  // CJK Extension A
        0x3040..=0x309F |  // Hiragana
        0x30A0..=0x30FF |  // Katakana
        0xAC00..=0xD7AF    // Hangul
    )
}

fn is_japanese_char(ch: char) -> bool {
    matches!(ch as u32,
        0x3040..=0x309F |  // Hiragana
        0x30A0..=0x30FF    // Katakana
    )
}

fn is_korean_char(ch: char) -> bool {
    matches!(ch as u32, 0xAC00..=0xD7AF)  // Hangul
}

/// Initialize search integration with CRDT storage
pub async fn init_search_integration(
    index_path: &str,
) -> JwstStorageResult<(CRDTSearchIntegration, SearchUpdateHook)> {
    // Create index worker
    let indexer = Arc::new(IndexWorker::new(index_path).await?);
    
    // Create integration
    let integration = CRDTSearchIntegration::new(indexer.clone());
    let sender = integration.get_update_sender();
    
    // Create update hook
    let hook = SearchUpdateHook::new(sender);
    
    // Start processing
    integration.start_processing().await;
    
    Ok((integration, hook))
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_language_detection() {
        let indexer = Arc::new(IndexWorker::new("/tmp/test_index").await.unwrap());
        let integration = CRDTSearchIntegration::new(indexer);
        
        assert_eq!(integration.detect_language("Hello world"), "en");
        assert_eq!(integration.detect_language("こんにちは"), "ja");
        assert_eq!(integration.detect_language("你好世界"), "zh");
        assert_eq!(integration.detect_language("안녕하세요"), "ko");
    }
    
    #[tokio::test]
    async fn test_update_processing() {
        let indexer = Arc::new(IndexWorker::new("/tmp/test_index").await.unwrap());
        let integration = CRDTSearchIntegration::new(indexer.clone());
        let sender = integration.get_update_sender();
        
        // Start processing
        integration.start_processing().await;
        
        // Create test update
        let update = CRDTUpdate {
            workspace_id: "test_workspace".to_string(),
            document_id: "test_doc".to_string(),
            update: Update::default(),
            doc: Some(Doc::new()),
        };
        
        // Send update
        sender.send(update).unwrap();
        
        // Give it time to process
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        
        // Verify document was indexed (would need to query index)
    }
}
