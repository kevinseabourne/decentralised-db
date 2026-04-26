-- D1 Migration for governed training exports.

CREATE TABLE IF NOT EXISTS sdk_ai_training_exports (
    export_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    export_target TEXT NOT NULL,
    anonymization_mode TEXT NOT NULL,
    requested_app_scopes_json TEXT NOT NULL DEFAULT '[]',
    authorized_app_scopes_json TEXT NOT NULL DEFAULT '[]',
    include_transcripts INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    storage_key TEXT,
    record_count INTEGER NOT NULL DEFAULT 0,
    transcript_count INTEGER NOT NULL DEFAULT 0,
    payload_bytes INTEGER,
    error_code TEXT,
    created_at INTEGER NOT NULL,
    completed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_exports_user_scope_created
    ON sdk_ai_training_exports(user_id, assistant_scope, created_at DESC);
