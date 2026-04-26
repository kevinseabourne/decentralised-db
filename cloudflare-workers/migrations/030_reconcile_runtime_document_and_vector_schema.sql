-- Reconcile runtime document and vector metadata tables into the D1 migration chain.
-- Runtime code used to bootstrap these tables lazily; fresh Cloudflare D1 databases
-- must now get the same canonical schema from migrations before launch.
--
-- D1/SQLite does not support `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, so
-- rebuild `documents` into the canonical shape. This is safe for fresh databases
-- and for the current production table, whose `documents` table is empty; any
-- non-empty legacy row keeps common fields and derives owner from encrypted
-- metadata when present.

CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    content TEXT DEFAULT '',
    metadata TEXT DEFAULT '{}',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS documents_reconciled (
    id TEXT PRIMARY KEY,
    owner_user_id TEXT,
    title TEXT DEFAULT '',
    content TEXT DEFAULT '',
    type TEXT DEFAULT 'text',
    metadata TEXT DEFAULT '{}',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO documents_reconciled (
    id,
    owner_user_id,
    title,
    content,
    type,
    metadata,
    created_at,
    updated_at
)
SELECT
    id,
    COALESCE(
        CASE
            WHEN json_valid(metadata) THEN COALESCE(
                json_extract(metadata, '$.userId'),
                json_extract(metadata, '$.ownerUserId')
            )
            ELSE NULL
        END,
        user_id
    ),
    '',
    COALESCE(content, ''),
    CASE
        WHEN json_valid(metadata) THEN COALESCE(json_extract(metadata, '$.type'), 'text')
        ELSE 'text'
    END,
    COALESCE(metadata, '{}'),
    COALESCE(created_at, CURRENT_TIMESTAMP),
    COALESCE(updated_at, CURRENT_TIMESTAMP)
FROM documents;

DROP TABLE documents;
ALTER TABLE documents_reconciled RENAME TO documents;

CREATE INDEX IF NOT EXISTS idx_documents_owner_user_id
    ON documents(owner_user_id);

CREATE TABLE IF NOT EXISTS vector_metadata (
    doc_id TEXT PRIMARY KEY,
    title TEXT,
    content_preview TEXT,
    type TEXT DEFAULT 'text',
    user_id TEXT,
    category TEXT,
    tags TEXT DEFAULT '[]',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_vector_metadata_user_id
    ON vector_metadata(user_id);

CREATE INDEX IF NOT EXISTS idx_vector_metadata_category
    ON vector_metadata(category);

CREATE INDEX IF NOT EXISTS idx_vector_metadata_created_at
    ON vector_metadata(created_at);
