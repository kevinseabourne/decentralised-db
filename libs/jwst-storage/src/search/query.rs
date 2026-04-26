use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchQuery {
    pub q: String,
    pub workspace_id: Option<String>,
    pub doc_type: Option<String>,
    pub tags: Option<Vec<String>>,
    pub collections: Option<Vec<String>>,
    pub favorite: Option<bool>,
    pub date_from_ms: Option<i64>,
    pub date_to_ms: Option<i64>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub highlight: Option<bool>,
    pub facets: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub total: usize,
    pub hits: Vec<SearchHit>,
    pub facets: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub document_id: String,
    pub title: Option<String>,
    pub score: f32,
    pub snippet: Option<String>,
    pub doc_type: String,
    pub is_favorite: bool,
    pub tags: Vec<String>,
    pub collections: Vec<String>,
}
