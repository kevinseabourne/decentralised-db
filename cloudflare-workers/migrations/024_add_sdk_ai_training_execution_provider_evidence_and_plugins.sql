-- D1 Migration for provider evidence and plugin registry.

ALTER TABLE sdk_ai_training_executions ADD COLUMN provider_evidence_json TEXT;

CREATE TABLE IF NOT EXISTS sdk_ai_training_provider_evidence (
    provider TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    updated_at INTEGER,
    max_age_ms INTEGER,
    revision TEXT,
    notes_json TEXT NOT NULL,
    metadata_json TEXT,
    source TEXT NOT NULL,
    reported_by TEXT,
    received_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sdk_ai_plugins (
    tenant_id TEXT NOT NULL,
    plugin_id TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    trust_tier TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    validation_json TEXT NOT NULL,
    rollout_state TEXT NOT NULL,
    registered_by_user_id TEXT NOT NULL,
    registered_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, plugin_id)
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_plugins_tenant_category_updated
    ON sdk_ai_plugins(tenant_id, category, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_plugins_tenant_rollout_updated
    ON sdk_ai_plugins(tenant_id, rollout_state, updated_at DESC);
