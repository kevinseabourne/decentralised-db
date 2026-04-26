-- D1 Migration for execution retries and rollout policy maintenance.

ALTER TABLE sdk_ai_training_executions ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE sdk_ai_training_executions ADD COLUMN next_retry_at INTEGER;
ALTER TABLE sdk_ai_training_executions ADD COLUMN last_attempt_at INTEGER;
ALTER TABLE sdk_ai_training_executions ADD COLUMN dead_lettered_at INTEGER;
ALTER TABLE sdk_ai_training_executions ADD COLUMN rollout_policy_json TEXT;

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_executions_retry_due
    ON sdk_ai_training_executions(status, next_retry_at, created_at DESC);
