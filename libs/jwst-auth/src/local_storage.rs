//! Local Storage for Authentication Data
//!
//! This module handles LOCAL storage of sensitive authentication data
//! including password history. Data is stored in a SQLite database
//! on the user's device at ~/.decentralisedDB/auth.db
//!
//! IMPORTANT: This data NEVER leaves the user's device!

use crate::error::{AuthError, Result};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
    ConnectOptions, Pool, Sqlite, SqlitePool,
};
use std::{path::PathBuf, str::FromStr, time::Duration};
use tracing::info;

/// Local authentication database
pub struct LocalAuthStorage {
    pool: Pool<Sqlite>,
    db_path: PathBuf,
}

impl LocalAuthStorage {
    /// Initialize local auth database at ~/.decentralisedDB/auth.db
    pub async fn init() -> Result<Self> {
        let base_path = dirs::home_dir()
            .ok_or_else(|| AuthError::StorageError("Could not determine home directory".into()))?
            .join(".decentralisedDB");

        Self::init_at(base_path).await
    }

    /// Initialize local auth database at a caller-specified base path.
    pub async fn init_at(base_path: PathBuf) -> Result<Self> {
        // Ensure directory exists
        std::fs::create_dir_all(&base_path)
            .map_err(|e| AuthError::StorageError(format!("Failed to create directory: {}", e)))?;
        Self::set_restrictive_permissions(&base_path, true)?;

        let db_path = base_path.join("auth.db");

        info!("Initializing local auth database");

        let connect_options = SqliteConnectOptions::from_str(&format!("sqlite:{}?mode=rwc", db_path.display()))
            .map_err(|e| AuthError::StorageError(format!("Failed to build local database options: {}", e)))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5))
            .pragma("secure_delete", "ON")
            .pragma("trusted_schema", "OFF")
            .pragma("temp_store", "MEMORY")
            .disable_statement_logging();

        // Create connection pool
        let pool = SqlitePool::connect_with(connect_options)
            .await
            .map_err(|e| AuthError::StorageError(format!("Failed to connect to local database: {}", e)))?;

        let storage = Self { pool, db_path };

        // Run migrations
        storage.run_migrations().await?;
        storage.harden_filesystem_permissions()?;

        Ok(storage)
    }

    /// Get the database pool for use in other modules
    pub fn pool(&self) -> &Pool<Sqlite> {
        &self.pool
    }

    fn set_restrictive_permissions(path: &PathBuf, is_directory: bool) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let metadata = std::fs::metadata(path)
                .map_err(|e| AuthError::StorageError(format!("Failed to inspect path permissions: {}", e)))?;
            let mut permissions = metadata.permissions();
            permissions.set_mode(if is_directory { 0o700 } else { 0o600 });
            std::fs::set_permissions(path, permissions)
                .map_err(|e| AuthError::StorageError(format!("Failed to set path permissions: {}", e)))?;
        }

        #[cfg(not(unix))]
        let _ = (path, is_directory);

        Ok(())
    }

    fn harden_filesystem_permissions(&self) -> Result<()> {
        if let Some(parent) = self.db_path.parent() {
            Self::set_restrictive_permissions(&parent.to_path_buf(), true)?;
        }

        if self.db_path.exists() {
            Self::set_restrictive_permissions(&self.db_path, false)?;
        }

        for suffix in ["-wal", "-shm"] {
            let candidate = PathBuf::from(format!("{}{}", self.db_path.display(), suffix));
            if candidate.exists() {
                Self::set_restrictive_permissions(&candidate, false)?;
            }
        }

        Ok(())
    }

    /// Run all local storage migrations
    async fn run_migrations(&self) -> Result<()> {
        info!("Running local auth storage migrations");

        // Create migrations tracking table
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS migrations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                applied_at INTEGER NOT NULL
            )
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create migrations table: {}", e)))?;

        // Check if password history migration was applied
        let migration_exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM migrations WHERE name = 'password_history'")
                .fetch_one(&self.pool)
                .await
                .unwrap_or(0);

        if migration_exists == 0 {
            self.create_password_history_tables().await?;

            // Record migration
            sqlx::query("INSERT INTO migrations (name, applied_at) VALUES ('password_history', strftime('%s', 'now'))")
                .execute(&self.pool)
                .await
                .map_err(|e| AuthError::StorageError(format!("Failed to record migration: {}", e)))?;

            info!("Password history tables created");
        }

        Ok(())
    }

    /// Create password history and related tables
    async fn create_password_history_tables(&self) -> Result<()> {
        // Password history table
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS passphrase_history (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                passphrase_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                kdf_params TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expired_at INTEGER,
                rotation_reason TEXT,
                is_current INTEGER DEFAULT 0,
                device_id TEXT,
                ip_address TEXT
            )
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create passphrase_history table: {}", e)))?;

        // Recovery sessions table
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS recovery_sessions (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                current_step TEXT NOT NULL,
                steps_completed TEXT NOT NULL,
                password_verified INTEGER DEFAULT 0,
                questions_passed INTEGER DEFAULT 0,
                yubikey_verified INTEGER DEFAULT 0,
                passkey_verified INTEGER DEFAULT 0,
                attempts INTEGER DEFAULT 0,
                ip_address TEXT,
                user_agent TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                completed_at INTEGER
            )
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create recovery_sessions table: {}", e)))?;

        // Security questions table
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS security_questions (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                question_number INTEGER NOT NULL,
                question_text TEXT NOT NULL,
                answer_hash TEXT NOT NULL,
                answer_salt TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_verified INTEGER,
                UNIQUE(identity_id, question_number)
            )
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create security_questions table: {}", e)))?;

        // Recovery attempts table (for rate limiting)
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS recovery_attempts (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                attempt_type TEXT NOT NULL,
                success INTEGER NOT NULL,
                ip_address TEXT,
                error_details TEXT,
                timestamp INTEGER NOT NULL
            )
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create recovery_attempts table: {}", e)))?;

        // Local sessions cache
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS local_sessions (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                device_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                last_activity INTEGER
            )
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create local_sessions table: {}", e)))?;

        // Create indexes for performance
        let indexes = vec![
            "CREATE INDEX IF NOT EXISTS idx_passphrase_history_identity ON passphrase_history(identity_id, is_current DESC, expired_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_passphrase_history_current ON passphrase_history(identity_id, is_current)",
            "CREATE INDEX IF NOT EXISTS idx_recovery_sessions_token ON recovery_sessions(session_token)",
            "CREATE INDEX IF NOT EXISTS idx_recovery_sessions_identity ON recovery_sessions(identity_id, expires_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_security_questions_identity ON security_questions(identity_id)",
            "CREATE INDEX IF NOT EXISTS idx_recovery_attempts_identity ON recovery_attempts(identity_id, timestamp DESC)",
            "CREATE INDEX IF NOT EXISTS idx_local_sessions_identity ON local_sessions(identity_id, expires_at DESC)",
        ];

        for index_sql in indexes {
            sqlx::query(index_sql)
                .execute(&self.pool)
                .await
                .map_err(|e| AuthError::StorageError(format!("Failed to create index: {}", e)))?;
        }

        // Create trigger to limit password history to 5 entries
        sqlx::query(
            r#"
            CREATE TRIGGER IF NOT EXISTS limit_passphrase_history
            AFTER INSERT ON passphrase_history
            BEGIN
                DELETE FROM passphrase_history
                WHERE identity_id = NEW.identity_id
                AND id NOT IN (
                    SELECT id FROM passphrase_history
                    WHERE identity_id = NEW.identity_id
                    ORDER BY created_at DESC
                    LIMIT 5
                );
            END
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create trigger: {}", e)))?;

        // Create trigger to mark old passphrase as not current
        sqlx::query(
            r#"
            CREATE TRIGGER IF NOT EXISTS update_current_passphrase
            BEFORE INSERT ON passphrase_history
            WHEN NEW.is_current = 1
            BEGIN
                UPDATE passphrase_history
                SET is_current = 0,
                    expired_at = strftime('%s', 'now')
                WHERE identity_id = NEW.identity_id
                AND is_current = 1;
            END
            "#,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::StorageError(format!("Failed to create trigger: {}", e)))?;

        Ok(())
    }

    /// Clean up expired sessions and old recovery attempts
    pub async fn cleanup_expired_data(&self) -> Result<()> {
        let now = chrono::Utc::now().timestamp();

        // Delete expired recovery sessions
        sqlx::query("DELETE FROM recovery_sessions WHERE expires_at < ?")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(|e| AuthError::StorageError(format!("Failed to cleanup sessions: {}", e)))?;

        // Delete old recovery attempts (older than 7 days)
        let week_ago = now - (7 * 24 * 60 * 60);
        sqlx::query("DELETE FROM recovery_attempts WHERE timestamp < ?")
            .bind(week_ago)
            .execute(&self.pool)
            .await
            .map_err(|e| AuthError::StorageError(format!("Failed to cleanup attempts: {}", e)))?;

        // Delete old password history (older than 90 days, except current)
        let ninety_days_ago = now - (90 * 24 * 60 * 60);
        sqlx::query("DELETE FROM passphrase_history WHERE created_at < ? AND is_current = 0")
            .bind(ninety_days_ago)
            .execute(&self.pool)
            .await
            .map_err(|e| AuthError::StorageError(format!("Failed to cleanup password history: {}", e)))?;

        Ok(())
    }

    /// Get database path for debugging
    pub fn db_path(&self) -> &PathBuf {
        &self.db_path
    }
}

// For browser/WASM environments (future)
#[cfg(target_arch = "wasm32")]
pub mod browser {
    use wasm_bindgen::prelude::*;
    use web_sys::{window, Storage};

    /// Browser-based local storage using IndexedDB
    pub struct BrowserLocalStorage {
        // Will use IndexedDB for structured data
        // LocalStorage for simple key-value pairs
    }

    impl BrowserLocalStorage {
        pub fn new() -> Result<Self, JsValue> {
            // Implementation for browser-based storage
            // Uses IndexedDB for password history
            // Never syncs to server
            todo!("Browser implementation")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LocalAuthStorage;
    use tempfile::TempDir;

    #[tokio::test]
    async fn init_at_creates_database_file() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LocalAuthStorage::init_at(temp_dir.path().join("local-auth"))
            .await
            .unwrap();

        assert!(storage.db_path().exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn init_at_sets_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let base_path = temp_dir.path().join("local-auth");
        let storage = LocalAuthStorage::init_at(base_path.clone()).await.unwrap();

        let dir_mode = std::fs::metadata(&base_path).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(storage.db_path()).unwrap().permissions().mode() & 0o777;

        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }
}
