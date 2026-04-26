-- D1 Migration for SDK tables
-- Run with: wrangler d1 execute DB --file=migrations/003_create_sdk_tables.sql

-- SDK Users (Web3 identities)
CREATE TABLE IF NOT EXISTS sdk_users (
    user_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    device_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (user_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_sdk_users_device ON sdk_users(device_id);

-- SDK Documents (CRDT storage)
CREATE TABLE IF NOT EXISTS sdk_documents (
    document_id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    vector_clock TEXT NOT NULL DEFAULT '{}',
    encrypted INTEGER NOT NULL DEFAULT 0,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sdk_documents_updated ON sdk_documents(updated_at);
CREATE INDEX IF NOT EXISTS idx_sdk_documents_deleted ON sdk_documents(deleted);
