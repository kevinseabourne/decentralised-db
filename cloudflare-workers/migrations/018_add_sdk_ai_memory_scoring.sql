-- D1 Migration for richer memory scoring and provenance.

ALTER TABLE sdk_ai_memory_entries ADD COLUMN memory_class TEXT NOT NULL DEFAULT 'assistant_state';
ALTER TABLE sdk_ai_memory_entries ADD COLUMN reason_code TEXT NOT NULL DEFAULT 'create:explicit_message';
ALTER TABLE sdk_ai_memory_entries ADD COLUMN sensitivity TEXT NOT NULL DEFAULT 'standard';
ALTER TABLE sdk_ai_memory_entries ADD COLUMN freshness_score REAL NOT NULL DEFAULT 0.5;
ALTER TABLE sdk_ai_memory_entries ADD COLUMN training_eligible INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sdk_ai_memory_entries ADD COLUMN origin_lane_id TEXT;
ALTER TABLE sdk_ai_memory_entries ADD COLUMN origin_model_alias TEXT;
ALTER TABLE sdk_ai_memory_entries ADD COLUMN citation_ranges_json TEXT NOT NULL DEFAULT '[]';

CREATE INDEX IF NOT EXISTS idx_sdk_ai_memory_entries_user_scope_updated
    ON sdk_ai_memory_entries(user_id, assistant_scope, pinned DESC, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_memory_entries_user_scope_importance
    ON sdk_ai_memory_entries(user_id, assistant_scope, pinned DESC, importance_score DESC, updated_at DESC);
