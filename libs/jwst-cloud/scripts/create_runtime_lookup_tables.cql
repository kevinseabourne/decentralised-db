-- Runtime lookup tables for the reviewed jwst-cloud launch surface.
--
-- Apply these tables in the same keyspace used by jwst-cloud provisioning.
-- They remove ALLOW FILTERING from the active identity and owner lookup paths.
--
-- Existing deployments must backfill these tables before enabling the new read
-- paths in production. Cassandra/Astra does not support INSERT ... SELECT, so
-- perform the backfill with an operator job or migration worker that reads from
-- the old tables and writes the lookup rows explicitly.

USE decentralisedDB;

CREATE TABLE IF NOT EXISTS users_by_identity (
    identity_id TEXT PRIMARY KEY,
    user_id TEXT,
    wallet_address TEXT,
    public_key TEXT,
    encrypted_private_data BLOB,
    created_at BIGINT,
    last_login BIGINT,
    is_active BOOLEAN,
    metadata TEXT
);

CREATE TABLE IF NOT EXISTS documents_by_owner (
    owner_id TEXT,
    document_id TEXT,
    workspace_id TEXT,
    encrypted_metadata TEXT,
    metadata_checksum TEXT,
    created_at BIGINT,
    updated_at BIGINT,
    is_zero_knowledge BOOLEAN,
    PRIMARY KEY (owner_id, document_id)
) WITH CLUSTERING ORDER BY (document_id ASC);

CREATE TABLE IF NOT EXISTS document_content_by_owner (
    owner_id TEXT,
    document_id TEXT,
    encrypted_content TEXT,
    content_checksum TEXT,
    original_size BIGINT,
    encrypted_at BIGINT,
    PRIMARY KEY (owner_id, document_id)
) WITH CLUSTERING ORDER BY (document_id ASC);
