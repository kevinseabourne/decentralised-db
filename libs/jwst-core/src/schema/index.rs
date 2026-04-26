use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

use super::errors::SchemaError;

/// Index definition for a schema field
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexDefinition {
    /// Index name
    pub name: String,

    /// Schema this index belongs to
    pub schema_name: String,

    /// Field path (e.g., "address.city")
    pub field_path: String,

    /// Index type
    pub index_type: IndexType,

    /// Created timestamp
    pub created_at: u64,
}

/// Type of index
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum IndexType {
    /// Hash index for exact equality lookups (O(1))
    Hash,

    /// BTree index for range queries and sorting (O(log n))
    BTree,

    /// Full-text search index
    FullText,
}

/// Index storage and query execution
pub struct Index {
    definition: IndexDefinition,
    data: IndexData,
}

enum IndexData {
    Hash(HashMap<String, Vec<String>>),     // value → document IDs
    BTree(BTreeMap<String, Vec<String>>),   // sorted value → document IDs
    FullText(HashMap<String, Vec<String>>), // token → document IDs
}

impl Index {
    pub fn new(definition: IndexDefinition) -> Self {
        let data = match definition.index_type {
            IndexType::Hash => IndexData::Hash(HashMap::new()),
            IndexType::BTree => IndexData::BTree(BTreeMap::new()),
            IndexType::FullText => IndexData::FullText(HashMap::new()),
        };

        Self { definition, data }
    }

    /// Insert document into index
    pub fn insert(&mut self, doc_id: String, value: &Value) {
        if doc_id.is_empty() {
            return; // Skip empty doc IDs
        }

        let key = self.extract_key(value);
        if key.is_empty() {
            return; // Skip if field doesn't exist or is empty
        }

        match &mut self.data {
            IndexData::Hash(map) => {
                let docs = map.entry(key).or_insert_with(Vec::new);
                // Avoid duplicates
                if !docs.contains(&doc_id) {
                    docs.push(doc_id);
                }
            }
            IndexData::BTree(map) => {
                let docs = map.entry(key).or_insert_with(Vec::new);
                // Avoid duplicates
                if !docs.contains(&doc_id) {
                    docs.push(doc_id);
                }
            }
            IndexData::FullText(map) => {
                // Tokenize and insert each token (collect first to avoid borrow issues)
                let tokens = Self::tokenize_static(&key);
                for token in tokens {
                    let docs = map.entry(token).or_insert_with(Vec::new);
                    // Avoid duplicates
                    if !docs.contains(&doc_id) {
                        docs.push(doc_id.clone());
                    }
                }
            }
        }
    }

    /// Remove document from index
    pub fn remove(&mut self, doc_id: &str, value: &Value) {
        let key = self.extract_key(value);

        match &mut self.data {
            IndexData::Hash(map) => {
                if let Some(docs) = map.get_mut(&key) {
                    docs.retain(|id| id != doc_id);
                    if docs.is_empty() {
                        map.remove(&key);
                    }
                }
            }
            IndexData::BTree(map) => {
                if let Some(docs) = map.get_mut(&key) {
                    docs.retain(|id| id != doc_id);
                    if docs.is_empty() {
                        map.remove(&key);
                    }
                }
            }
            IndexData::FullText(map) => {
                // Collect tokens first to avoid borrow checker issues
                let tokens = Self::tokenize_static(&key);
                for token in tokens {
                    if let Some(docs) = map.get_mut(&token) {
                        docs.retain(|id| id != doc_id);
                        if docs.is_empty() {
                            map.remove(&token);
                        }
                    }
                }
            }
        }
    }

    /// Lookup exact value
    pub fn lookup(&self, value: &str) -> Vec<String> {
        match &self.data {
            IndexData::Hash(map) => map.get(value).cloned().unwrap_or_default(),
            IndexData::BTree(map) => map.get(value).cloned().unwrap_or_default(),
            IndexData::FullText(map) => {
                // For full-text, find documents containing the token
                map.get(value).cloned().unwrap_or_default()
            }
        }
    }

    /// Range query (only for BTree indexes)
    pub fn range(&self, start: &str, end: &str) -> Vec<String> {
        match &self.data {
            IndexData::BTree(map) => {
                let mut results = Vec::new();
                for docs in map.range(start.to_string()..end.to_string()).map(|(_, v)| v) {
                    results.extend(docs.clone());
                }
                results
            }
            _ => Vec::new(),
        }
    }

    /// Get all indexed values (for debugging)
    pub fn keys(&self) -> Vec<String> {
        match &self.data {
            IndexData::Hash(map) => map.keys().cloned().collect(),
            IndexData::BTree(map) => map.keys().cloned().collect(),
            IndexData::FullText(map) => map.keys().cloned().collect(),
        }
    }

    /// Get index definition
    pub fn definition(&self) -> &IndexDefinition {
        &self.definition
    }

    /// Extract key from document value by following field path
    fn extract_key(&self, value: &Value) -> String {
        let parts: Vec<&str> = self.definition.field_path.split('.').collect();

        let mut current = value;
        for part in parts {
            if part.is_empty() {
                return String::new(); // Invalid path like "field..nested"
            }
            if let Value::Object(map) = current {
                if let Some(v) = map.get(part) {
                    current = v;
                } else {
                    return String::new();
                }
            } else {
                return String::new();
            }
        }

        // Convert to string
        match current {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => "__null__".to_string(), // Special token for null
            Value::Array(_) | Value::Object(_) => String::new(), // Don't index complex types
        }
    }

    /// Simple tokenizer for full-text search (static version to avoid borrow issues)
    fn tokenize_static(text: &str) -> Vec<String> {
        text.to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty() && s.len() >= 2) // Filter out single characters
            .map(|s| s.to_string())
            .collect()
    }
}

/// Index manager for a schema
pub struct IndexManager {
    schema_name: String,
    indexes: HashMap<String, Index>,
}

impl IndexManager {
    pub fn new(schema_name: String) -> Self {
        Self {
            schema_name,
            indexes: HashMap::new(),
        }
    }

    /// Create index on field
    pub fn create_index(
        &mut self,
        index_name: String,
        field_path: String,
        index_type: IndexType,
    ) -> Result<(), SchemaError> {
        // Validate index name
        if index_name.is_empty() {
            return Err(SchemaError::InvalidSchema("Index name cannot be empty".to_string()));
        }

        // Validate field path
        if field_path.is_empty() {
            return Err(SchemaError::InvalidSchema("Field path cannot be empty".to_string()));
        }

        // Check for invalid patterns
        if field_path.starts_with('.') || field_path.ends_with('.') || field_path.contains("..") {
            return Err(SchemaError::InvalidSchema(format!(
                "Invalid field path: '{}'",
                field_path
            )));
        }

        if self.indexes.contains_key(&index_name) {
            return Err(SchemaError::InvalidSchema(format!(
                "Index '{}' already exists",
                index_name
            )));
        }

        let definition = IndexDefinition {
            name: index_name.clone(),
            schema_name: self.schema_name.clone(),
            field_path,
            index_type,
            created_at: super::current_timestamp(),
        };

        let index = Index::new(definition);
        self.indexes.insert(index_name, index);

        Ok(())
    }

    /// Delete index
    pub fn delete_index(&mut self, index_name: &str) -> Result<(), SchemaError> {
        self.indexes
            .remove(index_name)
            .ok_or_else(|| SchemaError::SchemaNotFound(index_name.to_string()))?;
        Ok(())
    }

    /// Get index
    pub fn get_index(&self, index_name: &str) -> Option<&Index> {
        self.indexes.get(index_name)
    }

    /// Get mutable index
    pub fn get_index_mut(&mut self, index_name: &str) -> Option<&mut Index> {
        self.indexes.get_mut(index_name)
    }

    /// List all indexes
    pub fn list_indexes(&self) -> Vec<&IndexDefinition> {
        self.indexes.values().map(|i| i.definition()).collect()
    }

    /// Update all indexes for document
    pub fn update_indexes(&mut self, doc_id: String, data: &Value) {
        for index in self.indexes.values_mut() {
            index.insert(doc_id.clone(), data);
        }
    }

    /// Remove document from all indexes
    pub fn remove_from_indexes(&mut self, doc_id: &str, data: &Value) {
        for index in self.indexes.values_mut() {
            index.remove(doc_id, data);
        }
    }

    /// Update document in all indexes (removes old value, inserts new)
    pub fn update_document(&mut self, doc_id: &str, old_data: &Value, new_data: &Value) {
        // Remove from indexes with old data
        self.remove_from_indexes(doc_id, old_data);
        // Insert with new data
        self.update_indexes(doc_id.to_string(), new_data);
    }

    /// Check if index exists
    pub fn has_index(&self, index_name: &str) -> bool {
        self.indexes.contains_key(index_name)
    }

    /// Get number of indexes
    pub fn count(&self) -> usize {
        self.indexes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_hash_index_creation() {
        let manager = IndexManager::new("test".to_string());
        assert_eq!(manager.count(), 0);
    }

    #[test]
    fn test_create_index() {
        let mut manager = IndexManager::new("users".to_string());

        let result = manager.create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash);

        assert!(result.is_ok());
        assert_eq!(manager.count(), 1);
        assert!(manager.has_index("email_idx"));
    }

    #[test]
    fn test_duplicate_index() {
        let mut manager = IndexManager::new("users".to_string());

        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        let result = manager.create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash);

        assert!(result.is_err());
    }

    #[test]
    fn test_hash_index_insert_lookup() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        let doc1 = json!({ "email": "alice@example.com", "name": "Alice" });
        let doc2 = json!({ "email": "bob@example.com", "name": "Bob" });

        manager.update_indexes("doc1".to_string(), &doc1);
        manager.update_indexes("doc2".to_string(), &doc2);

        let index = manager.get_index("email_idx").unwrap();
        let results = index.lookup("alice@example.com");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0], "doc1");
    }

    #[test]
    fn test_nested_field_extraction() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("city_idx".to_string(), "address.city".to_string(), IndexType::Hash)
            .unwrap();

        let doc = json!({
            "name": "Alice",
            "address": {
                "city": "San Francisco",
                "state": "CA"
            }
        });

        manager.update_indexes("doc1".to_string(), &doc);

        let index = manager.get_index("city_idx").unwrap();
        let results = index.lookup("San Francisco");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0], "doc1");
    }

    #[test]
    fn test_btree_range_query() {
        let mut manager = IndexManager::new("products".to_string());
        manager
            .create_index("price_idx".to_string(), "price".to_string(), IndexType::BTree)
            .unwrap();

        let doc1 = json!({ "price": 10, "name": "Item 1" });
        let doc2 = json!({ "price": 20, "name": "Item 2" });
        let doc3 = json!({ "price": 30, "name": "Item 3" });

        manager.update_indexes("doc1".to_string(), &doc1);
        manager.update_indexes("doc2".to_string(), &doc2);
        manager.update_indexes("doc3".to_string(), &doc3);

        let index = manager.get_index("price_idx").unwrap();
        let results = index.range("15", "25");

        assert_eq!(results.len(), 1);
        assert!(results.contains(&"doc2".to_string()));
    }

    #[test]
    fn test_fulltext_tokenization() {
        let mut manager = IndexManager::new("posts".to_string());
        manager
            .create_index("content_idx".to_string(), "content".to_string(), IndexType::FullText)
            .unwrap();

        let doc = json!({
            "content": "The quick brown fox jumps over the lazy dog"
        });

        manager.update_indexes("doc1".to_string(), &doc);

        let index = manager.get_index("content_idx").unwrap();
        let results = index.lookup("quick");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0], "doc1");
    }

    #[test]
    fn test_remove_from_index() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        let doc = json!({ "email": "test@example.com" });
        manager.update_indexes("doc1".to_string(), &doc);

        let index = manager.get_index("email_idx").unwrap();
        assert_eq!(index.lookup("test@example.com").len(), 1);

        manager.remove_from_indexes("doc1", &doc);

        let index = manager.get_index("email_idx").unwrap();
        assert_eq!(index.lookup("test@example.com").len(), 0);
    }

    #[test]
    fn test_delete_index() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        assert!(manager.has_index("email_idx"));

        manager.delete_index("email_idx").unwrap();

        assert!(!manager.has_index("email_idx"));
        assert_eq!(manager.count(), 0);
    }

    #[test]
    fn test_list_indexes() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();
        manager
            .create_index("age_idx".to_string(), "age".to_string(), IndexType::BTree)
            .unwrap();

        let indexes = manager.list_indexes();
        assert_eq!(indexes.len(), 2);
    }

    #[test]
    fn test_empty_doc_id() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        let doc = json!({ "email": "test@example.com" });
        manager.update_indexes("".to_string(), &doc); // Empty doc ID

        let index = manager.get_index("email_idx").unwrap();
        let results = index.lookup("test@example.com");

        // Should not index documents with empty IDs
        assert_eq!(results.len(), 0);
    }

    #[test]
    fn test_duplicate_doc_id() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        let doc = json!({ "email": "test@example.com" });
        manager.update_indexes("doc1".to_string(), &doc);
        manager.update_indexes("doc1".to_string(), &doc); // Duplicate

        let index = manager.get_index("email_idx").unwrap();
        let results = index.lookup("test@example.com");

        // Should only appear once
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], "doc1");
    }

    #[test]
    fn test_invalid_field_paths() {
        let mut manager = IndexManager::new("users".to_string());

        // Empty path
        let result = manager.create_index("idx1".to_string(), "".to_string(), IndexType::Hash);
        assert!(result.is_err());

        // Path starting with dot
        let result = manager.create_index("idx2".to_string(), ".field".to_string(), IndexType::Hash);
        assert!(result.is_err());

        // Path ending with dot
        let result = manager.create_index("idx3".to_string(), "field.".to_string(), IndexType::Hash);
        assert!(result.is_err());

        // Double dots
        let result = manager.create_index("idx4".to_string(), "field..nested".to_string(), IndexType::Hash);
        assert!(result.is_err());
    }

    #[test]
    fn test_null_value_indexing() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("status_idx".to_string(), "status".to_string(), IndexType::Hash)
            .unwrap();

        let doc = json!({ "status": null });
        manager.update_indexes("doc1".to_string(), &doc);

        let index = manager.get_index("status_idx").unwrap();
        let results = index.lookup("__null__");

        // Null values should be indexed with special token
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], "doc1");
    }

    #[test]
    fn test_array_value_not_indexed() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("tags_idx".to_string(), "tags".to_string(), IndexType::Hash)
            .unwrap();

        let doc = json!({ "tags": ["rust", "database"] });
        manager.update_indexes("doc1".to_string(), &doc);

        let index = manager.get_index("tags_idx").unwrap();
        let keys = index.keys();

        // Arrays should not be indexed
        assert_eq!(keys.len(), 0);
    }

    #[test]
    fn test_object_value_not_indexed() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("meta_idx".to_string(), "metadata".to_string(), IndexType::Hash)
            .unwrap();

        let doc = json!({ "metadata": { "key": "value" } });
        manager.update_indexes("doc1".to_string(), &doc);

        let index = manager.get_index("meta_idx").unwrap();
        let keys = index.keys();

        // Objects should not be indexed
        assert_eq!(keys.len(), 0);
    }

    #[test]
    fn test_document_update() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        let old_doc = json!({ "email": "old@example.com" });
        let new_doc = json!({ "email": "new@example.com" });

        manager.update_indexes("doc1".to_string(), &old_doc);

        // Update document
        manager.update_document("doc1", &old_doc, &new_doc);

        let index = manager.get_index("email_idx").unwrap();

        // Old value should be gone
        assert_eq!(index.lookup("old@example.com").len(), 0);

        // New value should be indexed
        let results = index.lookup("new@example.com");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], "doc1");
    }

    #[test]
    fn test_missing_field_not_indexed() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("email_idx".to_string(), "email".to_string(), IndexType::Hash)
            .unwrap();

        // Document without email field
        let doc = json!({ "name": "Alice" });
        manager.update_indexes("doc1".to_string(), &doc);

        let index = manager.get_index("email_idx").unwrap();
        let keys = index.keys();

        // Missing fields should not create index entries
        assert_eq!(keys.len(), 0);
    }

    #[test]
    fn test_empty_index_name() {
        let mut manager = IndexManager::new("users".to_string());

        let result = manager.create_index("".to_string(), "email".to_string(), IndexType::Hash);
        assert!(result.is_err());
    }

    #[test]
    fn test_multiple_documents_same_value() {
        let mut manager = IndexManager::new("users".to_string());
        manager
            .create_index("city_idx".to_string(), "city".to_string(), IndexType::Hash)
            .unwrap();

        let doc1 = json!({ "city": "San Francisco" });
        let doc2 = json!({ "city": "San Francisco" });
        let doc3 = json!({ "city": "New York" });

        manager.update_indexes("doc1".to_string(), &doc1);
        manager.update_indexes("doc2".to_string(), &doc2);
        manager.update_indexes("doc3".to_string(), &doc3);

        let index = manager.get_index("city_idx").unwrap();
        let results = index.lookup("San Francisco");

        assert_eq!(results.len(), 2);
        assert!(results.contains(&"doc1".to_string()));
        assert!(results.contains(&"doc2".to_string()));
    }
}
