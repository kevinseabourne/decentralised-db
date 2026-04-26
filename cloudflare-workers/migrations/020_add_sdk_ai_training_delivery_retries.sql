-- D1 Migration for delivery retries and dead-letter handling.

ALTER TABLE sdk_ai_training_deliveries ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE sdk_ai_training_deliveries ADD COLUMN next_retry_at INTEGER;
ALTER TABLE sdk_ai_training_deliveries ADD COLUMN last_attempt_at INTEGER;
ALTER TABLE sdk_ai_training_deliveries ADD COLUMN dead_lettered_at INTEGER;

CREATE INDEX IF NOT EXISTS idx_sdk_ai_training_deliveries_retry_due
    ON sdk_ai_training_deliveries(status, next_retry_at);
