-- D1 Migration for voice sessions and turns.

CREATE TABLE IF NOT EXISTS sdk_ai_voice_sessions (
    session_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    modality TEXT NOT NULL,
    preferred_provider_id TEXT,
    status TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sdk_ai_voice_turns (
    turn_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    kind TEXT NOT NULL,
    transcript_text TEXT,
    artifact_id TEXT,
    mime_type TEXT,
    duration_ms INTEGER,
    metadata_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_voice_sessions_tenant_user_updated
    ON sdk_ai_voice_sessions(tenant_id, user_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_voice_turns_session_created
    ON sdk_ai_voice_turns(session_id, created_at ASC);
