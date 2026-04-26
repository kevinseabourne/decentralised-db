-- D1 Migration for private AI chat usage and entitlements
-- Run with: wrangler d1 execute DB --file=migrations/004_create_ai_chat_tables.sql

CREATE TABLE IF NOT EXISTS ai_entitlements (
    user_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL DEFAULT 'free',
    monthly_interaction_limit INTEGER NOT NULL DEFAULT 100,
    overage_allowed INTEGER NOT NULL DEFAULT 0,
    billing_provider TEXT,
    billing_customer_id TEXT,
    billing_subscription_id TEXT,
    revenuecat_app_user_id TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_usage_monthly (
    user_id TEXT NOT NULL,
    usage_month TEXT NOT NULL,
    interaction_count INTEGER NOT NULL DEFAULT 0,
    input_char_count INTEGER NOT NULL DEFAULT 0,
    output_char_count INTEGER NOT NULL DEFAULT 0,
    last_model TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, usage_month)
);

CREATE INDEX IF NOT EXISTS idx_ai_usage_monthly_updated_at ON ai_usage_monthly(updated_at);
