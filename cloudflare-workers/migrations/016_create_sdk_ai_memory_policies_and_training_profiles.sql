-- D1 Migration for lane-aware memory policies and training profiles.

CREATE TABLE IF NOT EXISTS sdk_ai_memory_policies (
    user_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'cloud_opt_in',
    allow_semantic_memory INTEGER NOT NULL DEFAULT 1,
    allow_transcript_memory INTEGER NOT NULL DEFAULT 1,
    allow_cross_app_memory INTEGER NOT NULL DEFAULT 0,
    allowed_app_scopes_json TEXT NOT NULL DEFAULT '[]',
    retention_days INTEGER NOT NULL DEFAULT 30,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, assistant_scope)
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_memory_policies_user_updated
    ON sdk_ai_memory_policies(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS sdk_ai_training_profiles (
    profile_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'off',
    schedule TEXT NOT NULL DEFAULT 'manual',
    allowed_app_scopes_json TEXT NOT NULL DEFAULT '[]',
    anonymization_mode TEXT NOT NULL DEFAULT 'hashed_metrics',
    share_leaderboard_metrics INTEGER NOT NULL DEFAULT 0,
    share_social_feed_metrics INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    last_run_at INTEGER,
    last_error_code TEXT
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_profiles_user_scope_updated
    ON sdk_ai_training_profiles(user_id, assistant_scope, updated_at DESC);
