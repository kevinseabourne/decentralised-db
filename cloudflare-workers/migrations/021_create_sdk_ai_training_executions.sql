-- D1 Migration for training execution lifecycle.

CREATE TABLE IF NOT EXISTS sdk_ai_training_executions (
    execution_id TEXT PRIMARY KEY,
    delivery_id TEXT NOT NULL,
    export_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    profile_id TEXT NOT NULL,
    assistant_scope TEXT NOT NULL,
    adapter_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    target_model_alias TEXT NOT NULL,
    status TEXT NOT NULL,
    rollout_stage TEXT NOT NULL,
    canary_percent INTEGER,
    provider_execution_id TEXT,
    receipt_storage_key TEXT,
    response_code INTEGER,
    error_code TEXT,
    metrics_json TEXT,
    created_at INTEGER NOT NULL,
    completed_at INTEGER,
    promoted_at INTEGER,
    rolled_back_at INTEGER,
    rollback_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_executions_user_scope_created
    ON sdk_ai_training_executions(user_id, assistant_scope, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_executions_delivery
    ON sdk_ai_training_executions(delivery_id, created_at DESC);
