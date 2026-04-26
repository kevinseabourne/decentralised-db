use super::SearchError;
use serde::{Deserialize, Serialize};
use tantivy::schema::TantivyDocument;
use tantivy::schema::*;

/// Document schema for DecentralisedDB search with productivity features
pub struct OctobaseSchema {
    pub schema: Schema,
    // Field references for quick access
    pub workspace_id: Field,
    pub document_id: Field,
    pub block_id: Field,
    pub title: Field,
    pub content: Field,
    pub doc_type: Field,
    pub created_at: Field,
    pub modified_at: Field,
    pub author: Field,
    pub language: Field,
    // Productivity features
    pub is_favorite: Field,
    pub tags: Field,
    pub collections: Field,
    pub custom_metadata: Field,
    // Search optimization
    pub search_text: Field, // Combined searchable text
    pub facets: Field,      // For faceted search
}

impl OctobaseSchema {
    pub fn build() -> Result<Self, SearchError> {
        let mut schema_builder = Schema::builder();

        // Identity fields
        let workspace_id = schema_builder.add_text_field("workspace_id", TEXT | STORED | FAST);

        let document_id = schema_builder.add_text_field("document_id", TEXT | STORED | FAST);

        let block_id = schema_builder.add_text_field("block_id", TEXT | STORED | FAST);

        // Content fields
        let title = schema_builder.add_text_field("title", TEXT | STORED);

        let content = schema_builder.add_text_field("content", TEXT | STORED);

        // Metadata fields
        let doc_type = schema_builder.add_text_field("doc_type", STRING | STORED | FAST);

        let created_at = schema_builder.add_date_field("created_at", INDEXED | STORED | FAST);

        let modified_at = schema_builder.add_date_field("modified_at", INDEXED | STORED | FAST);

        let author = schema_builder.add_text_field("author", TEXT | STORED | FAST);

        let language = schema_builder.add_text_field("language", STRING | STORED);

        // Productivity features
        let is_favorite = schema_builder.add_bool_field("is_favorite", INDEXED | STORED | FAST);

        let tags = schema_builder.add_text_field("tags", TEXT | STORED | FAST);

        let collections = schema_builder.add_text_field("collections", TEXT | STORED | FAST);

        let custom_metadata = schema_builder.add_json_field("custom_metadata", TEXT | STORED);

        // Search optimization fields
        let search_text = schema_builder.add_text_field("search_text", TEXT);

        let facets = schema_builder.add_facet_field("facets", FacetOptions::default());

        let schema = schema_builder.build();

        Ok(OctobaseSchema {
            schema,
            workspace_id,
            document_id,
            block_id,
            title,
            content,
            doc_type,
            created_at,
            modified_at,
            author,
            language,
            is_favorite,
            tags,
            collections,
            custom_metadata,
            search_text,
            facets,
        })
    }

    /// Create a document builder with common fields
    pub fn create_document(&self) -> TantivyDocument {
        TantivyDocument::default()
    }
}

/// Metadata structure for documents
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentMetadata {
    pub workspace_id: String,
    pub document_id: String,
    pub block_id: Option<String>,
    pub title: Option<String>,
    pub doc_type: String,
    pub author: Option<String>,
    pub language: String,
    pub is_favorite: bool,
    pub tags: Vec<String>,
    pub collections: Vec<String>,
    pub custom_metadata: serde_json::Value,
}

impl Default for DocumentMetadata {
    fn default() -> Self {
        Self {
            workspace_id: String::new(),
            document_id: String::new(),
            block_id: None,
            title: None,
            doc_type: "document".to_string(),
            author: None,
            language: "en".to_string(),
            is_favorite: false,
            tags: Vec::new(),
            collections: Vec::new(),
            custom_metadata: serde_json::Value::Object(serde_json::Map::new()),
        }
    }
}

/// Helper to build documents from CRDT blocks
pub struct DocumentBuilder<'a> {
    schema: &'a OctobaseSchema,
    doc: TantivyDocument,
}

impl<'a> DocumentBuilder<'a> {
    pub fn new(schema: &'a OctobaseSchema) -> Self {
        Self {
            schema,
            doc: TantivyDocument::default(),
        }
    }

    pub fn with_metadata(mut self, metadata: &DocumentMetadata) -> Self {
        self.doc
            .add_text(self.schema.workspace_id, metadata.workspace_id.clone());
        self.doc.add_text(self.schema.document_id, metadata.document_id.clone());

        if let Some(block_id) = &metadata.block_id {
            self.doc.add_text(self.schema.block_id, block_id.clone());
        }

        if let Some(title) = &metadata.title {
            self.doc.add_text(self.schema.title, title.clone());
        }

        self.doc.add_text(self.schema.doc_type, metadata.doc_type.clone());

        if let Some(author) = &metadata.author {
            self.doc.add_text(self.schema.author, author.clone());
        }

        self.doc.add_text(self.schema.language, metadata.language.clone());
        self.doc.add_bool(self.schema.is_favorite, metadata.is_favorite);

        // Add tags as space-separated text for full-text search
        if !metadata.tags.is_empty() {
            self.doc.add_text(self.schema.tags, metadata.tags.join(" "));
        }

        // Add collections
        if !metadata.collections.is_empty() {
            self.doc
                .add_text(self.schema.collections, metadata.collections.join(" "));
        }

        // Add custom metadata as JSON
        let owned: OwnedValue = serde_json::from_value(metadata.custom_metadata.clone()).unwrap_or(OwnedValue::Null);
        self.doc.add_field_value(self.schema.custom_metadata, &owned);

        // Add facets for filtering
        for tag in &metadata.tags {
            self.doc
                .add_facet(self.schema.facets, Facet::from(&format!("/tags/{}", tag)));
        }

        for collection in &metadata.collections {
            self.doc
                .add_facet(self.schema.facets, Facet::from(&format!("/collections/{}", collection)));
        }

        if metadata.is_favorite {
            self.doc.add_facet(self.schema.facets, Facet::from("/favorites"));
        }

        self.doc
            .add_facet(self.schema.facets, Facet::from(&format!("/type/{}", metadata.doc_type)));

        self
    }

    pub fn with_content(mut self, content: &str) -> Self {
        self.doc.add_text(self.schema.content, content);
        // Also add to combined search field
        self.doc.add_text(self.schema.search_text, content);
        self
    }

    pub fn with_timestamps(mut self, created: i64, modified: i64) -> Self {
        let created_date = tantivy::DateTime::from_timestamp_millis(created);
        let modified_date = tantivy::DateTime::from_timestamp_millis(modified);

        self.doc.add_date(self.schema.created_at, created_date);
        self.doc.add_date(self.schema.modified_at, modified_date);

        self
    }

    pub fn build(self) -> TantivyDocument {
        self.doc
    }
}
