use super::{get_search_engine, init_search, SearchConfig, SearchHit, SearchQuery};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// API request for search
#[derive(Debug, Clone, Deserialize)]
pub struct SearchRequest {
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

/// API response for search
#[derive(Debug, Clone, Serialize)]
pub struct ApiSearchResponse {
    pub total: usize,
    pub hits: Vec<SearchHit>,
    pub facets: Option<serde_json::Value>,
    pub took_ms: u64,
}

/// API request to initialize/configure search
#[derive(Debug, Clone, Deserialize)]
pub struct InitSearchRequest {
    pub index_path: Option<String>,
    pub writer_memory_mb: Option<usize>,
    pub commit_every_n_ops: Option<usize>,
    pub commit_every_ms: Option<u64>,
    pub enable_highlighting: Option<bool>,
    pub enable_facets: Option<bool>,
}

/// API response for initialization
#[derive(Debug, Clone, Serialize)]
pub struct InitSearchResponse {
    pub success: bool,
    pub message: String,
    pub index_path: String,
}

/// Handle search initialization request
pub async fn handle_init_search(req: InitSearchRequest) -> Result<InitSearchResponse, String> {
    let mut config = SearchConfig::default();

    if let Some(path) = req.index_path {
        config.index_path = PathBuf::from(path);
    }

    if let Some(mb) = req.writer_memory_mb {
        config.writer_memory_bytes = mb * 1024 * 1024;
    }

    if let Some(ops) = req.commit_every_n_ops {
        config.commit_every_n_ops = ops;
    }

    if let Some(ms) = req.commit_every_ms {
        config.commit_every_ms = ms;
    }

    if let Some(highlighting) = req.enable_highlighting {
        config.enable_highlighting = highlighting;
    }

    if let Some(facets) = req.enable_facets {
        config.enable_facets = facets;
    }

    let index_path = config.index_path.clone();

    match init_search(config).await {
        Ok(_) => Ok(InitSearchResponse {
            success: true,
            message: "Search indexing initialized successfully".to_string(),
            index_path: index_path.to_string_lossy().to_string(),
        }),
        Err(e) => Ok(InitSearchResponse {
            success: false,
            message: format!("Failed to initialize search: {}", e),
            index_path: index_path.to_string_lossy().to_string(),
        }),
    }
}

/// Handle search query request
pub async fn handle_search(req: SearchRequest) -> Result<ApiSearchResponse, String> {
    let start = std::time::Instant::now();

    // Get the search engine
    let engine = get_search_engine()
        .await
        .ok_or_else(|| "Search engine not initialized. Call /search/init first.".to_string())?;

    // Convert API request to engine query
    let query = SearchQuery {
        q: req.q,
        workspace_id: req.workspace_id,
        doc_type: req.doc_type,
        tags: req.tags,
        collections: req.collections,
        favorite: req.favorite,
        date_from_ms: req.date_from_ms,
        date_to_ms: req.date_to_ms,
        offset: req.offset,
        limit: req.limit,
        highlight: req.highlight,
        facets: req.facets,
    };

    // Execute search
    let result = engine.search(query).map_err(|e| format!("Search failed: {}", e))?;

    let took_ms = start.elapsed().as_millis() as u64;

    Ok(ApiSearchResponse {
        total: result.total,
        hits: result.hits,
        facets: result.facets,
        took_ms,
    })
}

/// Reindex all documents in a workspace
pub async fn handle_reindex(workspace_id: Option<String>) -> Result<String, String> {
    // TODO: Implement full reindex
    // This would:
    // 1. Clear existing index for workspace (or all if None)
    // 2. Iterate through all docs in storage
    // 3. Re-index each document

    Ok(format!("Reindex not yet implemented for workspace: {:?}", workspace_id))
}

/// Get search status
#[derive(Debug, Clone, Serialize)]
pub struct SearchStatus {
    pub enabled: bool,
    pub index_path: Option<String>,
    pub doc_count: Option<usize>,
}

pub async fn handle_status() -> SearchStatus {
    use super::is_search_enabled;

    let enabled = is_search_enabled().await;

    // TODO: Get actual doc count from index
    SearchStatus {
        enabled,
        index_path: if enabled {
            Some(".jwst/search_index".to_string())
        } else {
            None
        },
        doc_count: None,
    }
}
