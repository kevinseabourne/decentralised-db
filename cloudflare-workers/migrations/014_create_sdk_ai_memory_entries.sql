-- D1 Migration for SDK AI long-term memory entries.
-- Run with: wrangler d1 execute DB --file=migrations/014_create_sdk_ai_memory_entries.sql

CREATE TABLE IF NOT EXISTS sdk_ai_memory_entries (
    memory_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    assistant_scope TEXT NOT NULL,
    tier TEXT NOT NULL,
    source_transcript_id TEXT,
    source_app_scopes_json TEXT NOT NULL DEFAULT '[]',
    title TEXT NOT NULL,
    content_text TEXT NOT NULL,
    keywords_json TEXT NOT NULL DEFAULT '[]',
    pinned INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_accessed_at INTEGER,
    archived_at INTEGER,
    importance_score REAL NOT NULL DEFAULT 0.5,
    importance_reason TEXT NOT NULL DEFAULT 'recent_context',
    retention_class TEXT NOT NULL DEFAULT 'standard',
    source_count INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_memory_entries_user_updated
    ON sdk_ai_memory_entries(user_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_memory_entries_scope_updated
    ON sdk_ai_memory_entries(assistant_scope, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_memory_entries_transcript
    ON sdk_ai_memory_entries(source_transcript_id, created_at ASC);
