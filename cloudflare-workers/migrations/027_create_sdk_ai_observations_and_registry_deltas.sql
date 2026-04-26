-- D1 Migration for observational memory and provider registry deltas.

CREATE TABLE IF NOT EXISTS sdk_ai_observations (
    observation_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    assistant_scope TEXT NOT NULL,
    transcript_id TEXT,
    conversation_id TEXT,
    lane_id TEXT NOT NULL,
    memory_mode TEXT NOT NULL,
    observation_kind TEXT NOT NULL,
    summary_text TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    source_app_scopes_json TEXT NOT NULL DEFAULT '[]',
    sensitivity TEXT NOT NULL DEFAULT 'standard',
    freshness_score REAL NOT NULL DEFAULT 0.5,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    reflected_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_observations_user_scope_updated
    ON sdk_ai_observations(user_id, assistant_scope, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_observations_transcript_created
    ON sdk_ai_observations(transcript_id, created_at ASC);
