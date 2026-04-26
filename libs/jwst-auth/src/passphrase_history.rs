//! Password History Management with Zero-Knowledge
//!
//! This module handles secure storage and verification of password history
//! for enhanced account recovery with multi-factor authentication.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use blake3::Hasher;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row; // For runtime query field access
use std::{collections::HashMap, sync::Arc};
use uuid::Uuid;

use crate::{
    audit::default_audit_storage,
    error::{AuthError, Result},
    local_storage::LocalAuthStorage,
    storage::StorageProvider,
    types::{AuditEventType, AuditLogEntry, IdentityId},
};

/// Password history manager for zero-knowledge password verification
/// Uses LOCAL storage - data never leaves the device
pub struct PassphraseHistory {
    local_storage: std::sync::Arc<LocalAuthStorage>,
    max_history: usize,
}

impl PassphraseHistory {
    pub fn new(local_storage: std::sync::Arc<LocalAuthStorage>) -> Self {
        Self {
            local_storage,
            max_history: 5,
        }
    }

    /// Add a new passphrase to history when user changes password
    pub async fn add_passphrase(&self, identity_id: &str, new_passphrase: &str, reason: RotationReason) -> Result<()> {
        // Generate unique salt
        let salt = SaltString::generate(&mut OsRng);

        // Configure Argon2 with strong parameters
        let argon2 = Argon2::default();

        // Hash the passphrase
        let passphrase_hash = argon2
            .hash_password(new_passphrase.as_bytes(), &salt)
            .map_err(|e| AuthError::EncryptionError(e.to_string()))?
            .to_string();

        let kdf_params = serde_json::json!({
            "algorithm": "argon2id",
            "version": 19,
            "m": 19456,  // Memory: 19MB
            "t": 2,      // Iterations
            "p": 1,      // Parallelism
        });

        let id = format!("ph_{}", Uuid::new_v4());
        let now = Utc::now().timestamp();
        let salt_str = salt.to_string();
        let kdf_params_str = kdf_params.to_string();
        let reason_str = reason.to_string();

        // Insert new passphrase as current
        sqlx::query(
            r#"
            INSERT INTO passphrase_history (
                id, identity_id, passphrase_hash, salt, 
                kdf_params, created_at, rotation_reason, is_current
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            "#,
        )
        .bind(id)
        .bind(identity_id)
        .bind(passphrase_hash)
        .bind(salt_str)
        .bind(kdf_params_str)
        .bind(now)
        .bind(reason_str)
        .execute(self.local_storage.pool())
        .await
        .map_err(|e| AuthError::Database(e.to_string()))?;

        Ok(())
    }

    /// Verify if a passphrase matches any in history
    pub async fn verify_historical_passphrase(
        &self,
        identity_id: &str,
        provided_passphrase: &str,
    ) -> Result<HistoricalMatch> {
        // Get password history
        let max_history = self.max_history as i64;
        let history = sqlx::query(
            r#"
            SELECT passphrase_hash, salt, created_at, expired_at, is_current
            FROM passphrase_history
            WHERE identity_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            "#,
        )
        .bind(identity_id)
        .bind(max_history)
        .fetch_all(self.local_storage.pool())
        .await
        .map_err(|e| AuthError::Database(e.to_string()))?;

        // Check each historical passphrase
        for record in history {
            let passphrase_hash: String = record.get("passphrase_hash");
            let created_at: i64 = record.get("created_at");
            let expired_at: Option<i64> = record.get("expired_at");
            let is_current: bool = record.get("is_current");

            let parsed_hash =
                PasswordHash::new(&passphrase_hash).map_err(|e| AuthError::EncryptionError(e.to_string()))?;

            // Verify without revealing the actual passphrase
            if Argon2::default()
                .verify_password(provided_passphrase.as_bytes(), &parsed_hash)
                .is_ok()
            {
                let age = if is_current {
                    PasswordAge::Current
                } else {
                    let used_from = DateTime::from_timestamp(created_at, 0).unwrap_or_else(Utc::now);
                    let used_until = expired_at
                        .and_then(|ts| DateTime::from_timestamp(ts, 0))
                        .unwrap_or_else(Utc::now);

                    PasswordAge::Previous {
                        used_from,
                        used_until,
                        days_ago: (Utc::now().signed_duration_since(used_until)).num_days() as u32,
                    }
                };

                return Ok(HistoricalMatch::Found(age));
            }
        }

        Ok(HistoricalMatch::NotFound)
    }

    /// Check if identity has any password history
    pub async fn has_history(&self, identity_id: &str) -> Result<bool> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passphrase_history WHERE identity_id = ?")
            .bind(identity_id)
            .fetch_one(self.local_storage.pool())
            .await
            .map_err(|e| AuthError::Database(e.to_string()))?;

        Ok(count > 0)
    }
}

/// Result of password history check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HistoricalMatch {
    Found(PasswordAge),
    NotFound,
}

/// Age of a historical password
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PasswordAge {
    Current,
    Previous {
        used_from: DateTime<Utc>,
        used_until: DateTime<Utc>,
        days_ago: u32,
    },
}

/// Reason for password rotation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RotationReason {
    UserChange,
    Recovery,
    Compromised,
    Scheduled,
    Initial,
}

impl std::fmt::Display for RotationReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::UserChange => "user_change",
            Self::Recovery => "recovery",
            Self::Compromised => "compromised",
            Self::Scheduled => "scheduled",
            Self::Initial => "initial",
        };
        write!(f, "{}", s)
    }
}

/// Multi-step recovery session manager
/// Uses LOCAL storage for all session data
pub struct RecoverySessionManager {
    local_storage: Arc<LocalAuthStorage>,
    session_duration: Duration,
    audit_storage: Option<Arc<dyn StorageProvider>>,
}

impl RecoverySessionManager {
    pub fn new(local_storage: Arc<LocalAuthStorage>) -> Self {
        Self {
            local_storage,
            session_duration: Duration::minutes(30),
            audit_storage: Some(default_audit_storage()),
        }
    }

    fn hash_session_token(token: &str) -> String {
        let mut hasher = Hasher::new();
        hasher.update(b"recovery-session-token");
        hasher.update(token.as_bytes());
        BASE64.encode(hasher.finalize().as_bytes())
    }

    pub fn with_audit_storage(local_storage: Arc<LocalAuthStorage>, audit_storage: Arc<dyn StorageProvider>) -> Self {
        Self {
            local_storage,
            session_duration: Duration::minutes(30),
            audit_storage: Some(audit_storage),
        }
    }

    async fn record_audit_event(
        &self,
        identity_id: &str,
        event_type: AuditEventType,
        details: serde_json::Value,
    ) -> Result<()> {
        let Some(storage) = &self.audit_storage else {
            return Ok(());
        };
        let identity_id = IdentityId::from_string(identity_id)?;
        storage
            .append_audit_log(
                &identity_id,
                &AuditLogEntry {
                    identity_id: identity_id.clone(),
                    timestamp: Utc::now(),
                    event_type,
                    device_id: None,
                    session_id: None,
                    details,
                },
            )
            .await
    }

    /// Start a new recovery session
    pub async fn create_session(
        &self,
        identity_id: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<RecoverySession> {
        let session_id = format!("rs_{}", Uuid::new_v4());
        let session_token = format!("rst_{}", Uuid::new_v4());
        let stored_session_token = Self::hash_session_token(&session_token);
        let now = Utc::now();
        let expires_at = (now + self.session_duration).timestamp();
        let now_timestamp = now.timestamp();

        sqlx::query(
            r#"
            INSERT INTO recovery_sessions (
                id, identity_id, session_token, current_step, 
                steps_completed, ip_address, user_agent, 
                created_at, expires_at
            ) VALUES (?, ?, ?, 'password', '[]', ?, ?, ?, ?)
            "#,
        )
        .bind(&session_id)
        .bind(identity_id)
        .bind(&stored_session_token)
        .bind(ip_address)
        .bind(user_agent)
        .bind(now_timestamp)
        .bind(expires_at)
        .execute(self.local_storage.pool())
        .await
        .map_err(|e| AuthError::Database(e.to_string()))?;

        self.record_audit_event(
            identity_id,
            AuditEventType::RecoveryInitiated,
            serde_json::json!({
                "session_id": session_id,
                "ip_address": ip_address,
                "user_agent": user_agent,
            }),
        )
        .await?;

        Ok(RecoverySession {
            id: session_id,
            token: session_token,
            identity_id: identity_id.to_string(),
            current_step: RecoveryStep::Password,
            steps_completed: vec![],
            password_verified: false,
            questions_passed: 0,
            yubikey_verified: false,
            passkey_verified: false,
            expires_at,
        })
    }

    /// Get session by token
    pub async fn get_session(&self, token: &str) -> Result<RecoverySession> {
        let now_timestamp = Utc::now().timestamp();
        let hashed_token = Self::hash_session_token(token);
        let mut record = sqlx::query(
            r#"
            SELECT * FROM recovery_sessions
            WHERE session_token = ? AND expires_at > ?
            "#,
        )
        .bind(&hashed_token)
        .bind(now_timestamp)
        .fetch_optional(self.local_storage.pool())
        .await
        .map_err(|e| AuthError::Database(e.to_string()))?;

        if record.is_none() {
            record = sqlx::query(
                r#"
                SELECT * FROM recovery_sessions
                WHERE session_token = ? AND expires_at > ?
                "#,
            )
            .bind(token)
            .bind(now_timestamp)
            .fetch_optional(self.local_storage.pool())
            .await
            .map_err(|e| AuthError::Database(e.to_string()))?;

            if record.is_some() {
                sqlx::query(
                    r#"
                    UPDATE recovery_sessions
                    SET session_token = ?
                    WHERE session_token = ?
                    "#,
                )
                .bind(&hashed_token)
                .bind(token)
                .execute(self.local_storage.pool())
                .await
                .map_err(|e| AuthError::Database(e.to_string()))?;
            }
        }

        let record = record.ok_or(AuthError::SessionExpired)?;

        let id: String = record.get("id");
        let identity_id: String = record.get("identity_id");
        let current_step: String = record.get("current_step");
        let steps_completed_str: String = record.get("steps_completed");
        let password_verified: Option<bool> = record.get("password_verified");
        let questions_passed: Option<i64> = record.get("questions_passed");
        let yubikey_verified: Option<bool> = record.get("yubikey_verified");
        let passkey_verified: Option<bool> = record.get("passkey_verified");
        let expires_at: i64 = record.get("expires_at");

        let steps_completed: Vec<String> = serde_json::from_str(&steps_completed_str).unwrap_or_default();

        Ok(RecoverySession {
            id,
            token: token.to_string(),
            identity_id,
            current_step: RecoveryStep::from_str(&current_step),
            steps_completed,
            password_verified: password_verified.unwrap_or(false),
            questions_passed: questions_passed.unwrap_or(0) as u8,
            yubikey_verified: yubikey_verified.unwrap_or(false),
            passkey_verified: passkey_verified.unwrap_or(false),
            expires_at,
        })
    }

    /// Update session progress
    pub async fn update_session(&self, token: &str, update: SessionUpdate) -> Result<()> {
        let hashed_token = Self::hash_session_token(token);
        match update {
            SessionUpdate::PasswordVerified => {
                sqlx::query(
                    r#"
                    UPDATE recovery_sessions
                    SET password_verified = 1,
                        current_step = 'questions',
                        steps_completed = json_insert(steps_completed, '$[#]', 'password')
                    WHERE session_token = ? OR session_token = ?
                    "#,
                )
                .bind(&hashed_token)
                .bind(token)
                .execute(self.local_storage.pool())
                .await?;
            }
            SessionUpdate::QuestionAnswered { correct } => {
                if correct {
                    sqlx::query(
                        r#"
                    UPDATE recovery_sessions
                    SET questions_passed = questions_passed + 1
                    WHERE session_token = ? OR session_token = ?
                        "#,
                    )
                    .bind(&hashed_token)
                    .bind(token)
                    .execute(self.local_storage.pool())
                    .await
                    .map_err(|e| AuthError::Database(e.to_string()))?;

                    // Check if enough questions passed (3 out of 5)
                    let passed: i64 = sqlx::query_scalar(
                        "SELECT questions_passed FROM recovery_sessions WHERE session_token = ? OR session_token = ?",
                    )
                    .bind(&hashed_token)
                    .bind(token)
                    .fetch_one(self.local_storage.pool())
                    .await
                    .map_err(|e| AuthError::Database(e.to_string()))?;

                    if passed >= 3 {
                        sqlx::query(
                            r#"
                            UPDATE recovery_sessions 
                            SET current_step = 'phrase',
                                steps_completed = json_insert(steps_completed, '$[#]', 'questions')
                            WHERE session_token = ? OR session_token = ?
                            "#,
                        )
                        .bind(&hashed_token)
                        .bind(token)
                        .execute(self.local_storage.pool())
                        .await
                        .map_err(|e| AuthError::Database(e.to_string()))?;
                    }
                }
            }
            SessionUpdate::YubiKeyVerified => {
                sqlx::query(
                    r#"
                    UPDATE recovery_sessions 
                        SET yubikey_verified = 1,
                        current_step = 'phrase',  -- Skip questions with YubiKey
                        steps_completed = json_insert(
                            json_insert(steps_completed, '$[#]', 'password'),
                            '$[#]', 'yubikey'
                        )
                    WHERE session_token = ? OR session_token = ?
                    "#,
                )
                .bind(&hashed_token)
                .bind(token)
                .execute(self.local_storage.pool())
                .await
                .map_err(|e| AuthError::Database(e.to_string()))?;
            }
            SessionUpdate::RecoveryPhraseVerified => {
                let now_timestamp = Utc::now().timestamp();
                let session = self.get_session(token).await?;
                sqlx::query(
                    r#"
                    UPDATE recovery_sessions 
                    SET current_step = 'complete',
                        steps_completed = json_insert(steps_completed, '$[#]', 'phrase'),
                        completed_at = ?
                    WHERE session_token = ? OR session_token = ?
                    "#,
                )
                .bind(now_timestamp)
                .bind(&hashed_token)
                .bind(token)
                .execute(self.local_storage.pool())
                .await
                .map_err(|e| AuthError::Database(e.to_string()))?;

                self.record_audit_event(
                    &session.identity_id,
                    AuditEventType::RecoveryCompleted,
                    serde_json::json!({
                        "session_id": session.id,
                        "completed_via": "recovery_phrase",
                    }),
                )
                .await?;
            }
        }

        Ok(())
    }

    /// Check if session can proceed to next step
    pub async fn can_proceed(&self, token: &str) -> Result<bool> {
        let session = self.get_session(token).await?;

        Ok(match session.current_step {
            RecoveryStep::Password => session.password_verified,
            RecoveryStep::Questions => session.questions_passed >= 3,
            RecoveryStep::Phrase => true,    // Can always attempt phrase
            RecoveryStep::Complete => false, // Already done
        })
    }
}

/// Recovery session data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySession {
    pub id: String,
    pub token: String,
    pub identity_id: String,
    pub current_step: RecoveryStep,
    pub steps_completed: Vec<String>,
    pub password_verified: bool,
    pub questions_passed: u8,
    pub yubikey_verified: bool,
    pub passkey_verified: bool,
    pub expires_at: i64,
}

/// Current step in recovery process
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStep {
    Password,
    Questions,
    Phrase,
    Complete,
}

impl RecoveryStep {
    fn from_str(s: &str) -> Self {
        match s {
            "password" => Self::Password,
            "questions" => Self::Questions,
            "phrase" => Self::Phrase,
            "complete" => Self::Complete,
            _ => Self::Password,
        }
    }
}

/// Session update types
pub enum SessionUpdate {
    PasswordVerified,
    QuestionAnswered { correct: bool },
    YubiKeyVerified,
    RecoveryPhraseVerified,
}

/// Security questions manager
/// Stores questions and hashed answers locally only
pub struct SecurityQuestionsManager {
    local_storage: std::sync::Arc<LocalAuthStorage>,
}

impl SecurityQuestionsManager {
    pub fn new(local_storage: std::sync::Arc<LocalAuthStorage>) -> Self {
        Self { local_storage }
    }

    /// Set security questions for an identity
    pub async fn set_questions(&self, identity_id: &str, questions: Vec<(String, String)>) -> Result<()> {
        if questions.len() != 5 {
            return Err(AuthError::InvalidInput(
                "Must provide exactly 5 security questions".to_string(),
            ));
        }

        // Clear existing questions
        sqlx::query("DELETE FROM security_questions WHERE identity_id = ?")
            .bind(identity_id)
            .execute(self.local_storage.pool())
            .await
            .map_err(|e| AuthError::Database(e.to_string()))?;

        // Insert new questions with hashed answers
        for (idx, (question, answer)) in questions.iter().enumerate() {
            let salt = SaltString::generate(&mut OsRng);
            let answer_hash = Argon2::default()
                .hash_password(answer.to_lowercase().as_bytes(), &salt)
                .map_err(|e| AuthError::EncryptionError(e.to_string()))?
                .to_string();

            let id = format!("sq_{}", Uuid::new_v4());
            let salt_str = salt.to_string();
            let now_timestamp = Utc::now().timestamp();
            let question_text = question.as_str();
            let question_number = (idx + 1) as i64;

            sqlx::query(
                r#"
                INSERT INTO security_questions (
                    id, identity_id, question_number, question_text, 
                    answer_hash, answer_salt, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                "#,
            )
            .bind(id)
            .bind(identity_id)
            .bind(question_number)
            .bind(question_text)
            .bind(answer_hash)
            .bind(salt_str)
            .bind(now_timestamp)
            .execute(self.local_storage.pool())
            .await
            .map_err(|e| AuthError::Database(e.to_string()))?;
        }

        Ok(())
    }

    /// Get questions for verification (without answers)
    pub async fn get_questions(&self, identity_id: &str) -> Result<Vec<String>> {
        let questions = sqlx::query(
            r#"
            SELECT question_text 
            FROM security_questions 
            WHERE identity_id = ?
            ORDER BY question_number
            "#,
        )
        .bind(identity_id)
        .fetch_all(self.local_storage.pool())
        .await
        .map_err(|e| AuthError::Database(e.to_string()))?;

        Ok(questions
            .into_iter()
            .map(|q| {
                let question_text: String = q.get("question_text");
                question_text
            })
            .collect())
    }

    /// Verify answers (need 3 out of 5 correct)
    pub async fn verify_answers(&self, identity_id: &str, answers: HashMap<usize, String>) -> Result<u8> {
        let questions = sqlx::query(
            r#"
            SELECT question_number, answer_hash
            FROM security_questions 
            WHERE identity_id = ?
            "#,
        )
        .bind(identity_id)
        .fetch_all(self.local_storage.pool())
        .await
        .map_err(|e| AuthError::Database(e.to_string()))?;

        let mut correct = 0u8;

        for record in questions {
            let question_number: i64 = record.get("question_number");
            let answer_hash: String = record.get("answer_hash");

            if let Some(provided_answer) = answers.get(&(question_number as usize)) {
                let hash = PasswordHash::new(&answer_hash).map_err(|e| AuthError::EncryptionError(e.to_string()))?;

                if Argon2::default()
                    .verify_password(provided_answer.to_lowercase().as_bytes(), &hash)
                    .is_ok()
                {
                    correct += 1;
                }
            }
        }

        Ok(correct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::VaultStorage;
    use tempfile::TempDir;

    #[tokio::test]
    async fn recovery_session_records_durable_audit_events() {
        let temp_dir = TempDir::new().unwrap();
        let local_storage = Arc::new(
            LocalAuthStorage::init_at(temp_dir.path().join("local-auth"))
                .await
                .unwrap(),
        );
        let audit_storage = Arc::new(VaultStorage::new(temp_dir.path().join("vault-storage")));
        let manager = RecoverySessionManager::with_audit_storage(local_storage, audit_storage.clone());
        let identity_id = IdentityId::new();

        let session = manager
            .create_session(&identity_id.0, Some("127.0.0.1"), Some("integration-test"))
            .await
            .unwrap();

        let started_events = audit_storage.load_audit_log(&identity_id).await.unwrap();
        assert_eq!(started_events.len(), 1);
        assert_eq!(started_events[0].event_type, AuditEventType::RecoveryInitiated);
        assert_eq!(started_events[0].details["session_id"], session.id);

        manager
            .update_session(&session.token, SessionUpdate::RecoveryPhraseVerified)
            .await
            .unwrap();

        let completed_events = audit_storage.load_audit_log(&identity_id).await.unwrap();
        assert_eq!(completed_events.len(), 2);
        assert_eq!(completed_events[1].event_type, AuditEventType::RecoveryCompleted);
        assert_eq!(completed_events[1].details["completed_via"], "recovery_phrase");
    }

    #[tokio::test]
    async fn recovery_session_token_is_not_stored_in_plaintext() {
        let temp_dir = TempDir::new().unwrap();
        let local_storage = Arc::new(
            LocalAuthStorage::init_at(temp_dir.path().join("local-auth"))
                .await
                .unwrap(),
        );
        let manager = RecoverySessionManager::new(local_storage.clone());

        let session = manager
            .create_session("did:octo:test", Some("127.0.0.1"), Some("integration-test"))
            .await
            .unwrap();

        let stored: String = sqlx::query_scalar("SELECT session_token FROM recovery_sessions WHERE id = ?")
            .bind(&session.id)
            .fetch_one(local_storage.pool())
            .await
            .unwrap();

        assert_ne!(stored, session.token);
        assert_eq!(stored, RecoverySessionManager::hash_session_token(&session.token));
    }
}
