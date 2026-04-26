-- Zero-Knowledge Encrypted Storage Tables for Astra DB
-- These tables store only encrypted data. The server never has access to plaintext or keys.

-- Create keyspace if not exists (adjust replication based on your needs)
CREATE KEYSPACE IF NOT EXISTS decentralisedDB 
WITH replication = {
  'class': 'NetworkTopologyStrategy',
  'us-east-1': 3
};

USE decentralisedDB;

-- Encrypted content storage
-- All content is encrypted client-side before storage
CREATE TABLE IF NOT EXISTS encrypted_content (
    user_id UUID,
    content_id UUID,
    encrypted_data BLOB,           -- AES-256-GCM encrypted content
    nonce BLOB,                    -- Unique nonce for this encryption
    key_version INT,               -- For key rotation tracking
    created_at TIMESTAMP,
    updated_at TIMESTAMP,
    PRIMARY KEY (user_id, content_id)
) WITH CLUSTERING ORDER BY (content_id ASC);

-- Encrypted user interactions
CREATE TABLE IF NOT EXISTS encrypted_interactions (
    user_id UUID,
    interaction_id UUID,
    interaction_type TEXT,         -- 'comment', 'reaction', 'share', etc.
    target_id UUID,                -- What this interaction refers to
    encrypted_data BLOB,           -- Encrypted interaction details
    nonce BLOB,
    created_at TIMESTAMP,
    PRIMARY KEY (user_id, created_at, interaction_id)
) WITH CLUSTERING ORDER BY (created_at DESC, interaction_id ASC);

-- User metadata with selective field encryption
CREATE TABLE IF NOT EXISTS user_metadata (
    user_id UUID PRIMARY KEY,
    metadata TEXT,                 -- JSON with encrypted sensitive fields
    public_profile TEXT,           -- Non-sensitive public data
    encryption_config TEXT,        -- Which fields are encrypted (metadata)
    updated_at TIMESTAMP
);

-- Wrapped encryption keys (zero-knowledge)
-- These keys are wrapped with user's passphrase-derived key
-- Server cannot decrypt without user's passphrase
CREATE TABLE IF NOT EXISTS wrapped_keys (
    user_id UUID,
    key_id TEXT,
    wrapped_key BLOB,              -- Key encrypted with user's derived key
    salt BLOB,                     -- Salt for key derivation (public)
    algorithm TEXT,                -- Algorithm parameters (JSON)
    created_at TIMESTAMP,
    rotated_at TIMESTAMP,
    is_active BOOLEAN,
    PRIMARY KEY (user_id, key_id)
) WITH CLUSTERING ORDER BY (key_id DESC);

-- Sync tokens for conflict resolution
CREATE TABLE IF NOT EXISTS sync_tokens (
    user_id UUID,
    device_id UUID,
    sync_token TEXT,
    last_sync TIMESTAMP,
    pending_changes INT,
    PRIMARY KEY (user_id, device_id)
);

-- Privacy settings (encrypted)
CREATE TABLE IF NOT EXISTS privacy_settings (
    user_id UUID PRIMARY KEY,
    settings_encrypted BLOB,       -- Encrypted privacy preferences
    nonce BLOB,
    consent_given BOOLEAN,         -- GDPR consent flag
    consent_timestamp TIMESTAMP,
    deletion_requested BOOLEAN,
    deletion_timestamp TIMESTAMP
);

-- Audit log for compliance (metadata only, no content)
CREATE TABLE IF NOT EXISTS audit_log (
    user_id UUID,
    event_id TIMEUUID,
    event_type TEXT,               -- 'access', 'modify', 'delete', 'rotate_key'
    metadata TEXT,                 -- JSON with event details (no sensitive data)
    ip_hash TEXT,                  -- Hashed IP for security
    timestamp TIMESTAMP,
    PRIMARY KEY (user_id, event_id)
) WITH CLUSTERING ORDER BY (event_id DESC);

-- Create indexes for efficient queries
CREATE INDEX IF NOT EXISTS idx_wrapped_keys_active 
    ON wrapped_keys (is_active);

CREATE INDEX IF NOT EXISTS idx_privacy_deletion 
    ON privacy_settings (deletion_requested);

CREATE INDEX IF NOT EXISTS idx_audit_event_type 
    ON audit_log (event_type);

-- Create materialized view for active user content counts (privacy-safe aggregates only)
CREATE MATERIALIZED VIEW IF NOT EXISTS user_content_stats AS
    SELECT user_id, COUNT(content_id) as content_count
    FROM encrypted_content
    WHERE user_id IS NOT NULL AND content_id IS NOT NULL
    PRIMARY KEY (user_id);