-- D1 Migration for AI consent grants and audit log.

CREATE TABLE IF NOT EXISTS sdk_ai_consents (
    user_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    source_app_scope TEXT NOT NULL,
    target_capability TEXT NOT NULL,
    access_mode TEXT NOT NULL,
    confirmation_required INTEGER NOT NULL DEFAULT 1,
    granted_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked_at INTEGER,
    PRIMARY KEY (user_id, assistant_scope, source_app_scope, target_capability)
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_consents_user_active
    ON sdk_ai_consents(user_id, revoked_at, expires_at, updated_at DESC);

CREATE TABLE IF NOT EXISTS sdk_ai_audit_log (
    audit_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    action_type TEXT NOT NULL,
    source_app_scope TEXT,
    target_capability TEXT,
    tool_id TEXT,
    model_alias TEXT,
    status TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_audit_user_created
    ON sdk_ai_audit_log(user_id, created_at DESC);
