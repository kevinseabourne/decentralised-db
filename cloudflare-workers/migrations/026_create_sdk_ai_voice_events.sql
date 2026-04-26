-- D1 Migration for voice event audit trail.

CREATE TABLE IF NOT EXISTS sdk_ai_voice_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    role TEXT,
    event_status TEXT,
    transcript_text TEXT,
    artifact_id TEXT,
    mime_type TEXT,
    duration_ms INTEGER,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_voice_events_session_created
    ON sdk_ai_voice_events(session_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_voice_events_tenant_user_created
    ON sdk_ai_voice_events(tenant_id, user_id, created_at DESC);
