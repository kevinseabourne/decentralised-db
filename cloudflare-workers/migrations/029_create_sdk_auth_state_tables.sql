-- D1 migration for SDK auth challenges and bearer sessions
-- Run with: wrangler d1 execute DB --file=migrations/029_create_sdk_auth_state_tables.sql

CREATE TABLE IF NOT EXISTS sdk_auth_challenges (
    challenge_id TEXT PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('register', 'verify')),
    user_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    auth_public_key TEXT NOT NULL,
    device_id TEXT NOT NULL,
    challenge TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    CHECK (expires_at > created_at)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_sdk_auth_challenges_expires_at
    ON sdk_auth_challenges(expires_at);

CREATE INDEX IF NOT EXISTS idx_sdk_auth_challenges_user_device
    ON sdk_auth_challenges(user_id, device_id);

CREATE TABLE IF NOT EXISTS sdk_sessions (
    session_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    revoke_reason TEXT,
    CHECK (expires_at > created_at)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_sdk_sessions_user_device
    ON sdk_sessions(user_id, device_id, revoked_at, expires_at);

CREATE INDEX IF NOT EXISTS idx_sdk_sessions_expires_at
    ON sdk_sessions(expires_at);
