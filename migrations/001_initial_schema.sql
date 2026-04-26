-- Migration: initial_schema
-- Created: 2024-09-26
-- Description: Initial database schema for DecentralisedDB

-- Up Migration
BEGIN TRANSACTION;

-- User identities table (Web3 authentication)
CREATE TABLE IF NOT EXISTS identities (
    id TEXT PRIMARY KEY,
    did TEXT UNIQUE NOT NULL, -- Decentralized identifier
    public_key TEXT NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- Sessions table
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    device_id TEXT,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_activity INTEGER,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE
);

-- Hardware keys table (YubiKey support)
CREATE TABLE IF NOT EXISTS hardware_keys (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    key_id TEXT NOT NULL, -- YubiKey public ID
    key_type TEXT NOT NULL, -- 'yubikey', 'fido2', etc
    label TEXT NOT NULL,
    counter INTEGER DEFAULT 0,
    registered_at INTEGER NOT NULL,
    last_used_at INTEGER,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE,
    UNIQUE(identity_id, key_id)
);

-- Documents table (main storage)
CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    encrypted_data BLOB NOT NULL,
    encryption_key_id TEXT NOT NULL,
    version INTEGER DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    created_by TEXT,
    UNIQUE(workspace_id, doc_id)
);

-- Workspaces table
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    encrypted_settings TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES identities(id)
);

-- Workspace permissions
CREATE TABLE IF NOT EXISTS workspace_permissions (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    identity_id TEXT NOT NULL,
    permission_type TEXT NOT NULL, -- 'read', 'write', 'admin', 'owner'
    granted_at INTEGER NOT NULL,
    granted_by TEXT NOT NULL,
    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE,
    UNIQUE(workspace_id, identity_id)
);

-- Encryption keys vault
CREATE TABLE IF NOT EXISTS key_vault (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    key_type TEXT NOT NULL, -- 'master', 'document', 'backup'
    encrypted_key TEXT NOT NULL,
    key_metadata TEXT, -- JSON with rotation info, algorithm, etc
    created_at INTEGER NOT NULL,
    rotated_at INTEGER,
    expires_at INTEGER,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE
);

-- Recovery methods
CREATE TABLE IF NOT EXISTS recovery_methods (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    method_type TEXT NOT NULL, -- 'phrase', 'questions', 'guardian', 'hardware'
    encrypted_data TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    used_at INTEGER,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE
);

-- Audit log for security events
CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    identity_id TEXT,
    event_type TEXT NOT NULL,
    event_data TEXT, -- JSON
    ip_address TEXT,
    user_agent TEXT,
    created_at INTEGER NOT NULL
);

-- Privacy settings
CREATE TABLE IF NOT EXISTS privacy_settings (
    identity_id TEXT PRIMARY KEY,
    settings_json TEXT NOT NULL, -- JSON with all privacy preferences
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE
);

-- Sync queue for offline changes
CREATE TABLE IF NOT EXISTS sync_queue (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    operation TEXT NOT NULL, -- 'create', 'update', 'delete'
    encrypted_change BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    synced_at INTEGER,
    retry_count INTEGER DEFAULT 0
);

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_sessions_identity ON sessions(identity_id);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_hardware_keys_identity ON hardware_keys(identity_id);
CREATE INDEX IF NOT EXISTS idx_documents_workspace ON documents(workspace_id);
CREATE INDEX IF NOT EXISTS idx_workspace_permissions_identity ON workspace_permissions(identity_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_identity ON audit_log(identity_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_sync_queue_workspace ON sync_queue(workspace_id);
CREATE INDEX IF NOT EXISTS idx_sync_queue_synced ON sync_queue(synced_at);

COMMIT;

-- Down Migration (for rollback)
BEGIN TRANSACTION;
DROP TABLE IF EXISTS sync_queue;
DROP TABLE IF EXISTS privacy_settings;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS recovery_methods;
DROP TABLE IF EXISTS key_vault;
DROP TABLE IF EXISTS workspace_permissions;
DROP TABLE IF EXISTS workspaces;
DROP TABLE IF EXISTS documents;
DROP TABLE IF EXISTS hardware_keys;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS identities;
COMMIT;