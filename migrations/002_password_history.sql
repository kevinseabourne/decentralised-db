-- Migration: password_history
-- Created: 2024-09-27
-- Description: Add password history tracking for enhanced recovery

-- Up Migration
BEGIN TRANSACTION;

-- Password history table
CREATE TABLE IF NOT EXISTS passphrase_history (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    passphrase_hash TEXT NOT NULL,     -- Argon2id hash
    salt TEXT NOT NULL,                -- Unique salt for this hash
    kdf_params TEXT NOT NULL,          -- JSON with KDF parameters
    created_at INTEGER NOT NULL,
    expired_at INTEGER,                -- When this passphrase was replaced
    rotation_reason TEXT,              -- 'user_change', 'recovery', 'compromised', 'scheduled'
    is_current BOOLEAN DEFAULT 0,      -- Is this the current passphrase
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE
);

-- Recovery sessions for multi-step recovery
CREATE TABLE IF NOT EXISTS recovery_sessions (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    session_token TEXT UNIQUE NOT NULL,
    current_step TEXT NOT NULL,        -- 'password', 'questions', 'phrase', 'complete'
    steps_completed TEXT NOT NULL,     -- JSON array of completed steps
    password_verified BOOLEAN DEFAULT 0,
    questions_passed INTEGER DEFAULT 0, -- How many questions answered correctly
    yubikey_verified BOOLEAN DEFAULT 0,
    passkey_verified BOOLEAN DEFAULT 0,
    attempts INTEGER DEFAULT 0,
    ip_address TEXT,
    user_agent TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    completed_at INTEGER,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE
);

-- Enhanced security questions with more options
CREATE TABLE IF NOT EXISTS security_questions (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    question_number INTEGER NOT NULL,  -- 1-5
    question_text TEXT NOT NULL,
    answer_hash TEXT NOT NULL,         -- Hashed answer
    answer_salt TEXT NOT NULL,         -- Unique salt for this answer
    created_at INTEGER NOT NULL,
    last_verified INTEGER,             -- Last successful verification
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE,
    UNIQUE(identity_id, question_number)
);

-- Recovery attempt tracking for rate limiting
CREATE TABLE IF NOT EXISTS recovery_attempts (
    id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL,
    attempt_type TEXT NOT NULL,        -- 'password', 'questions', 'phrase'
    success BOOLEAN NOT NULL,
    ip_address TEXT,
    error_details TEXT,                -- What went wrong
    timestamp INTEGER NOT NULL,
    FOREIGN KEY (identity_id) REFERENCES identities(id) ON DELETE CASCADE
);

-- Indexes for performance
CREATE INDEX idx_passphrase_history_identity 
    ON passphrase_history(identity_id, is_current DESC, expired_at DESC);
CREATE INDEX idx_passphrase_history_current 
    ON passphrase_history(identity_id, is_current);
CREATE INDEX idx_recovery_sessions_token 
    ON recovery_sessions(session_token);
CREATE INDEX idx_recovery_sessions_identity 
    ON recovery_sessions(identity_id, expires_at DESC);
CREATE INDEX idx_security_questions_identity 
    ON security_questions(identity_id);
CREATE INDEX idx_recovery_attempts_identity 
    ON recovery_attempts(identity_id, timestamp DESC);

-- Trigger to limit password history to 5 entries
CREATE TRIGGER limit_passphrase_history
AFTER INSERT ON passphrase_history
BEGIN
    -- Keep only the 5 most recent passwords
    DELETE FROM passphrase_history
    WHERE identity_id = NEW.identity_id
    AND id NOT IN (
        SELECT id FROM passphrase_history
        WHERE identity_id = NEW.identity_id
        ORDER BY created_at DESC
        LIMIT 5
    );
END;

-- Trigger to mark old passphrase as not current
CREATE TRIGGER update_current_passphrase
BEFORE INSERT ON passphrase_history
WHEN NEW.is_current = 1
BEGIN
    UPDATE passphrase_history
    SET is_current = 0,
        expired_at = strftime('%s', 'now')
    WHERE identity_id = NEW.identity_id
    AND is_current = 1;
END;

-- Trigger to auto-expire recovery sessions
CREATE TRIGGER cleanup_expired_sessions
AFTER INSERT ON recovery_sessions
BEGIN
    DELETE FROM recovery_sessions
    WHERE expires_at < strftime('%s', 'now');
END;

COMMIT;

-- Down Migration
BEGIN TRANSACTION;
DROP TRIGGER IF EXISTS cleanup_expired_sessions;
DROP TRIGGER IF EXISTS update_current_passphrase;
DROP TRIGGER IF EXISTS limit_passphrase_history;
DROP TABLE IF EXISTS recovery_attempts;
DROP TABLE IF EXISTS security_questions;
DROP TABLE IF EXISTS recovery_sessions;
DROP TABLE IF EXISTS passphrase_history;
COMMIT;