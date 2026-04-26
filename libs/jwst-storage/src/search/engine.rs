use crate::search::query::{SearchHit, SearchQuery, SearchResponse};
use crate::search::schema::OctobaseSchema;
use crate::search::SearchError;
use std::path::PathBuf;
use std::sync::Arc;
use tantivy::collector::{Count, TopDocs};
use tantivy::query::{BooleanQuery, QueryParser, TermQuery};
use tantivy::schema::{Field, TantivyDocument, Value};
use tantivy::Index;

pub struct SearchEngine {
    schema: Arc<OctobaseSchema>,
    index: Index,
}

impl SearchEngine {
    pub fn open(index_path: PathBuf) -> Result<Self, SearchError> {
        let schema = Arc::new(OctobaseSchema::build()?);
        let index = Index::open_in_dir(index_path).map_err(|e| SearchError::IndexError(e.to_string()))?;
        // Tantivy 0.22 doesn't have these methods
        // index.set_default_multithread_executor().ok();
        // index.set_reload_policy(ReloadPolicy::OnCommit);
        Ok(Self { schema, index })
    }

    pub fn search(&self, req: SearchQuery) -> Result<SearchResponse, SearchError> {
        let reader = self
            .index
            .reader()
            .map_err(|e| SearchError::IndexError(e.to_string()))?;
        let searcher = reader.searcher();

        // Build query parser over key text fields
        let default_fields = vec![
            self.schema.title,
            self.schema.content,
            self.schema.search_text,
            self.schema.tags,
            self.schema.collections,
        ];
        let parser = QueryParser::for_index(&self.index, default_fields);

        let mut queries = vec![];
        if !req.q.trim().is_empty() {
            match parser.parse_query(&req.q) {
                Ok(q) => queries.push(q),
                Err(e) => return Err(SearchError::QueryError(e.to_string())),
            }
        }

        // Filters
        if let Some(ws) = &req.workspace_id {
            let term = tantivy::Term::from_field_text(self.schema.workspace_id, ws);
            queries.push(Box::new(TermQuery::new(
                term,
                tantivy::schema::IndexRecordOption::Basic,
            )));
        }
        if let Some(dt) = &req.doc_type {
            let term = tantivy::Term::from_field_text(self.schema.doc_type, dt);
            queries.push(Box::new(TermQuery::new(
                term,
                tantivy::schema::IndexRecordOption::Basic,
            )));
        }
        if let Some(fav) = req.favorite {
            let term = tantivy::Term::from_field_bool(self.schema.is_favorite, fav);
            queries.push(Box::new(TermQuery::new(
                term,
                tantivy::schema::IndexRecordOption::Basic,
            )));
        }
        if let Some(tags) = req.tags.clone() {
            for tag in tags {
                let term = tantivy::Term::from_field_text(self.schema.tags, &tag);
                queries.push(Box::new(TermQuery::new(
                    term,
                    tantivy::schema::IndexRecordOption::Basic,
                )));
            }
        }
        if let Some(cols) = req.collections.clone() {
            for col in cols {
                let term = tantivy::Term::from_field_text(self.schema.collections, &col);
                queries.push(Box::new(TermQuery::new(
                    term,
                    tantivy::schema::IndexRecordOption::Basic,
                )));
            }
        }

        // Combine into a BooleanQuery (must match all filters and text query)
        let query: Box<dyn tantivy::query::Query> = if queries.is_empty() {
            Box::new(tantivy::query::AllQuery)
        } else if queries.len() == 1 {
            queries.remove(0)
        } else {
            Box::new(BooleanQuery::intersection(queries))
        };

        // Collectors
        let offset = req.offset.unwrap_or(0);
        let limit = req.limit.unwrap_or(20);
        let top_docs = TopDocs::with_limit(limit).and_offset(offset).order_by_score();
        let (top_docs, total) = {
            let total = searcher.search(&*query, &Count).unwrap_or(0);
            let docs = searcher
                .search(&*query, &top_docs)
                .map_err(|e| SearchError::QueryError(e.to_string()))?;
            (docs, total)
        };

        // Optional facets - simplified for now, proper facet collection would be added
        let facets_json = if req.facets.unwrap_or(false) {
            // TODO: Implement proper facet collection with tantivy facets API
            // For now, return empty facets
            Some(serde_json::json!({
                "tags": {},
                "collections": {},
                "types": {}
            }))
        } else {
            None
        };

        // Build hits
        let mut hits = Vec::new();
        for (score, addr) in top_docs {
            if let Ok(retrieved) = searcher.doc::<TantivyDocument>(addr) {
                let get_text = |doc: &TantivyDocument, field: Field| -> Option<String> {
                    doc.get_first(field)
                        .and_then(|value| value.as_str().map(ToOwned::to_owned))
                };

                let mut hit = SearchHit {
                    document_id: get_text(&retrieved, self.schema.document_id).unwrap_or_default(),
                    title: get_text(&retrieved, self.schema.title),
                    score,
                    snippet: None,
                    doc_type: get_text(&retrieved, self.schema.doc_type).unwrap_or_else(|| "document".to_string()),
                    is_favorite: retrieved
                        .get_first(self.schema.is_favorite)
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                    tags: vec![],
                    collections: vec![],
                };
                // Extract tags and collections
                // Our tags/collections are stored as a single space-separated string. Split here.
                if let Some(tags_str) = get_text(&retrieved, self.schema.tags) {
                    hit.tags = tags_str.split_whitespace().map(|s| s.to_string()).collect();
                }
                if let Some(cols_str) = get_text(&retrieved, self.schema.collections) {
                    hit.collections = cols_str.split_whitespace().map(|s| s.to_string()).collect();
                }
                hits.push(hit);
            }
        }

        Ok(SearchResponse {
            total,
            hits,
            facets: facets_json,
        })
    }
}
