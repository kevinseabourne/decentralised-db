-- D1 Migration for training delivery jobs.

CREATE TABLE IF NOT EXISTS sdk_ai_training_deliveries (
    delivery_id TEXT PRIMARY KEY,
    export_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    export_target TEXT NOT NULL,
    delivery_target TEXT NOT NULL,
    anonymization_mode TEXT NOT NULL,
    adapter_id TEXT,
    status TEXT NOT NULL,
    receipt_storage_key TEXT,
    response_code INTEGER,
    error_code TEXT,
    record_count INTEGER NOT NULL DEFAULT 0,
    transcript_count INTEGER NOT NULL DEFAULT 0,
    payload_bytes INTEGER,
    created_at INTEGER NOT NULL,
    completed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_deliveries_user_scope_created
    ON sdk_ai_training_deliveries(user_id, assistant_scope, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_deliveries_export
    ON sdk_ai_training_deliveries(export_id, created_at DESC);
