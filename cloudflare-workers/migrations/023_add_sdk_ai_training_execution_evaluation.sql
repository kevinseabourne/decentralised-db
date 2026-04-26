-- D1 Migration for execution evaluation metadata.

ALTER TABLE sdk_ai_training_executions ADD COLUMN evaluation_json TEXT;
ALTER TABLE sdk_ai_training_executions ADD COLUMN last_evaluated_at INTEGER;

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_executions_rollout_status
    ON sdk_ai_training_executions(status, rollout_stage, last_evaluated_at, created_at DESC);
