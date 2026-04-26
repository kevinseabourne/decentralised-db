-- Migration: tenant_auth
-- Created: 2024
-- Description: Add tenant authentication tables (SQLite version)
-- WARNING: Creates NEW tables only - does not modify existing tables

-- Up Migration
BEGIN TRANSACTION;

-- =====================================================
-- TENANTS TABLE
-- =====================================================
CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY,
    company_name TEXT NOT NULL,
    contact_email TEXT NOT NULL,
    status TEXT DEFAULT 'active' CHECK(status IN ('active', 'suspended', 'trial', 'cancelled')),
    plan TEXT DEFAULT 'free' CHECK(plan IN ('free', 'starter', 'pro', 'enterprise')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    trial_ends_at INTEGER,
    stripe_customer_id TEXT,
    stripe_subscription_id TEXT,
    quota_requests INTEGER DEFAULT 1000000,
    quota_storage_gb INTEGER DEFAULT 10,
    quota_bandwidth_gb INTEGER DEFAULT 100,
    features TEXT,              -- JSON array: ["byoc", "priority_support"]
    metadata TEXT               -- JSON object: {"key": "value"}
);

-- =====================================================
-- API KEYS TABLE
-- =====================================================
CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    key_type TEXT DEFAULT 'live' CHECK(key_type IN ('live', 'test')),
    is_active INTEGER DEFAULT 1,
    last_used_at INTEGER,
    name TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    created_by TEXT,
    scopes TEXT,                -- JSON array: ["read", "write", "delete"]
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
);

-- =====================================================
-- USAGE EVENTS TABLE
-- =====================================================
CREATE TABLE IF NOT EXISTS usage_events (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    endpoint TEXT,
    bytes INTEGER DEFAULT 0,
    duration_ms INTEGER,
    status_code INTEGER,
    api_key_id TEXT,
    user_agent TEXT,
    ip_address TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    FOREIGN KEY (api_key_id) REFERENCES api_keys(key_id) ON DELETE SET NULL
);

-- =====================================================
-- DAILY USAGE AGGREGATES
-- =====================================================
CREATE TABLE IF NOT EXISTS usage_daily (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    metric_date TEXT NOT NULL,  -- YYYY-MM-DD
    metric_type TEXT NOT NULL CHECK(metric_type IN ('requests', 'storage', 'bandwidth')),
    count INTEGER DEFAULT 0,
    bytes INTEGER DEFAULT 0,
    UNIQUE(tenant_id, metric_type, metric_date),
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
);

-- =====================================================
-- RATE LIMIT STATE
-- =====================================================
CREATE TABLE IF NOT EXISTS rate_limit_state (
    tenant_id TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    request_count INTEGER DEFAULT 0,
    expires_at INTEGER NOT NULL,  -- For cleanup
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
);

-- =====================================================
-- TENANT AUDIT LOG
-- =====================================================
CREATE TABLE IF NOT EXISTS tenant_audit_log (
    event_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT,
    details TEXT,               -- JSON
    ip_address TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
);

-- =====================================================
-- INDEXES FOR PERFORMANCE
-- =====================================================
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_active ON api_keys(is_active) WHERE is_active = 1;
CREATE INDEX IF NOT EXISTS idx_usage_events_tenant ON usage_events(tenant_id);
CREATE INDEX IF NOT EXISTS idx_usage_events_created ON usage_events(created_at);
CREATE INDEX IF NOT EXISTS idx_usage_events_type ON usage_events(event_type);
CREATE INDEX IF NOT EXISTS idx_usage_daily_lookup ON usage_daily(tenant_id, metric_type, metric_date);
CREATE INDEX IF NOT EXISTS idx_audit_log_tenant ON tenant_audit_log(tenant_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_type ON tenant_audit_log(event_type);
CREATE INDEX IF NOT EXISTS idx_tenants_email ON tenants(contact_email);
CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants(status);

COMMIT;

-- =====================================================
-- Down Migration (for rollback)
-- =====================================================
-- BEGIN TRANSACTION;
-- DROP INDEX IF EXISTS idx_tenants_status;
-- DROP INDEX IF EXISTS idx_tenants_email;
-- DROP INDEX IF EXISTS idx_audit_log_type;
-- DROP INDEX IF EXISTS idx_audit_log_tenant;
-- DROP INDEX IF EXISTS idx_usage_daily_lookup;
-- DROP INDEX IF EXISTS idx_usage_events_type;
-- DROP INDEX IF EXISTS idx_usage_events_created;
-- DROP INDEX IF EXISTS idx_usage_events_tenant;
-- DROP INDEX IF EXISTS idx_api_keys_active;
-- DROP INDEX IF EXISTS idx_api_keys_tenant;
-- DROP INDEX IF EXISTS idx_api_keys_hash;
-- DROP TABLE IF EXISTS tenant_audit_log;
-- DROP TABLE IF EXISTS rate_limit_state;
-- DROP TABLE IF EXISTS usage_daily;
-- DROP TABLE IF EXISTS usage_events;
-- DROP TABLE IF EXISTS api_keys;
-- DROP TABLE IF EXISTS tenants;
-- COMMIT;
