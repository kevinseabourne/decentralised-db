-- D1 Migration for SDK AI assistant definitions, scopes, transcript metadata,
-- and training policies.
-- Run with: wrangler d1 execute DB --file=migrations/013_create_sdk_ai_memory_and_training.sql

CREATE TABLE IF NOT EXISTS sdk_ai_assistants (
    assistant_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    assistant_type TEXT NOT NULL,
    app_id TEXT,
    name TEXT,
    domain_manifest TEXT NOT NULL DEFAULT '{}',
    default_memory_enabled INTEGER NOT NULL DEFAULT 0,
    default_cross_app_enabled INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_assistants_user_updated
    ON sdk_ai_assistants(user_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_assistants_user_app
    ON sdk_ai_assistants(user_id, app_id);

CREATE TABLE IF NOT EXISTS sdk_ai_assistant_scopes (
    user_id TEXT NOT NULL,
    assistant_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    granted INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, assistant_id, scope_key)
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_assistant_scopes_user_assistant
    ON sdk_ai_assistant_scopes(user_id, assistant_id, granted);

CREATE TABLE IF NOT EXISTS sdk_ai_training_policies (
    policy_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    assistant_id TEXT NOT NULL,
    app_id TEXT,
    allow_canonical_transcript INTEGER NOT NULL DEFAULT 1,
    allow_long_term_memory INTEGER NOT NULL DEFAULT 0,
    allow_cross_app INTEGER NOT NULL DEFAULT 0,
    allowed_scope_keys TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_policies_user_assistant
    ON sdk_ai_training_policies(user_id, assistant_id);

CREATE TABLE IF NOT EXISTS sdk_ai_transcripts (
    transcript_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    mode TEXT NOT NULL,
    model_alias TEXT NOT NULL,
    storage_key TEXT NOT NULL,
    source_app_scopes_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_message_at INTEGER NOT NULL,
    message_count INTEGER NOT NULL DEFAULT 0,
    tenant_id TEXT NOT NULL DEFAULT 'default'
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_transcripts_user_updated
    ON sdk_ai_transcripts(user_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_transcripts_scope_updated
    ON sdk_ai_transcripts(assistant_scope, updated_at DESC);
