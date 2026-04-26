#![allow(dead_code)]

//! Synced Authentication Storage
//!
//! Stores password history and recovery data as encrypted workspace documents
//! that sync across all devices in the P2P network. This ensures users can
//! recover their accounts from ANY device.

use crate::error::{AuthError, Result};
use serde::{Deserialize, Serialize};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::Arc;

/// Special workspace ID for auth data (encrypted and synced)
const AUTH_WORKSPACE_ID: &str = "auth_recovery_workspace";
const PASSWORD_HISTORY_DOC: &str = "password_history";
const RECOVERY_SESSIONS_DOC: &str = "recovery_sessions";
const SECURITY_QUESTIONS_DOC: &str = "security_questions";

/// Synced authentication storage that works across all devices
pub struct SyncedAuthStorage {
    // For now, we'll use a simpler in-memory storage
    // In production, this would connect to the actual P2P sync layer
    data: Arc<tokio::sync::RwLock<HashMap<String, Vec<u8>>>>,
    encryption_key: [u8; 32], // Derived from user's master passphrase
}

impl SyncedAuthStorage {
    /// Initialize synced auth storage with user's master key
    pub async fn init(_master_passphrase: &str) -> Result<Self> {
        Err(AuthError::ValidationFailed(
            "SyncedAuthStorage is disabled until an authenticated encrypted sync backend is implemented".to_string(),
        ))
    }

    /// Store password history entry (synced to all devices)
    pub async fn add_password_history(
        &self,
        identity_id: &str,
        passphrase: &str,
        reason: PasswordRotationReason,
    ) -> Result<()> {
        // Get or create password history document
        let mut history = self.get_password_history(identity_id).await?;

        // Hash the passphrase
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let hash = argon2
            .hash_password(passphrase.as_bytes(), &salt)
            .map_err(|e| AuthError::EncryptionError(e.to_string()))?
            .to_string();

        // Add new entry
        let entry = PasswordHistoryEntry {
            id: uuid::Uuid::new_v4().to_string(),
            passphrase_hash: hash,
            salt: salt.to_string(),
            created_at: Utc::now(),
            reason,
            device_id: self.get_device_id(),
            is_current: true,
        };

        // Mark previous entries as not current
        for e in &mut history.entries {
            e.is_current = false;
        }

        history.entries.push(entry);

        // Keep only last 5 entries
        if history.entries.len() > 5 {
            history.entries = history.entries.into_iter().rev().take(5).rev().collect();
        }

        // Encrypt and save
        self.save_encrypted_doc(&format!("{}__{}", PASSWORD_HISTORY_DOC, identity_id), &history)
            .await
    }

    /// Verify password against history (works on any device)
    pub async fn verify_password_history(&self, identity_id: &str, passphrase: &str) -> Result<PasswordHistoryMatch> {
        let history = self.get_password_history(identity_id).await?;

        for entry in history.entries {
            let hash =
                PasswordHash::new(&entry.passphrase_hash).map_err(|e| AuthError::EncryptionError(e.to_string()))?;

            if Argon2::default().verify_password(passphrase.as_bytes(), &hash).is_ok() {
                return Ok(PasswordHistoryMatch::Found {
                    is_current: entry.is_current,
                    created_at: entry.created_at,
                    device_id: entry.device_id,
                });
            }
        }

        Ok(PasswordHistoryMatch::NotFound)
    }

    /// Store security questions (synced)
    pub async fn set_security_questions(&self, identity_id: &str, questions: Vec<(String, String)>) -> Result<()> {
        if questions.len() != 5 {
            return Err(AuthError::InvalidInput(
                "Must provide exactly 5 security questions".to_string(),
            ));
        }

        let mut hashed_questions = Vec::new();

        for (question, answer) in questions {
            let salt = SaltString::generate(&mut OsRng);
            let hash = Argon2::default()
                .hash_password(answer.to_lowercase().as_bytes(), &salt)
                .map_err(|e| AuthError::EncryptionError(e.to_string()))?
                .to_string();

            hashed_questions.push(SecurityQuestion {
                question,
                answer_hash: hash,
                salt: salt.to_string(),
            });
        }

        let questions_doc = SecurityQuestionsDoc {
            identity_id: identity_id.to_string(),
            questions: hashed_questions,
            created_at: Utc::now(),
            last_updated: Utc::now(),
        };

        self.save_encrypted_doc(&format!("{}__{}", SECURITY_QUESTIONS_DOC, identity_id), &questions_doc)
            .await
    }

    /// Get security questions for display
    pub async fn get_security_questions(&self, identity_id: &str) -> Result<Vec<String>> {
        let doc = self
            .load_encrypted_doc::<SecurityQuestionsDoc>(&format!("{}__{}", SECURITY_QUESTIONS_DOC, identity_id))
            .await?;

        Ok(doc.questions.into_iter().map(|q| q.question).collect())
    }

    /// Verify security question answers
    pub async fn verify_security_answers(&self, identity_id: &str, answers: HashMap<usize, String>) -> Result<u8> {
        let doc = self
            .load_encrypted_doc::<SecurityQuestionsDoc>(&format!("{}__{}", SECURITY_QUESTIONS_DOC, identity_id))
            .await?;

        let mut correct = 0u8;

        for (idx, answer) in answers {
            if idx < doc.questions.len() {
                let question = &doc.questions[idx];
                let hash =
                    PasswordHash::new(&question.answer_hash).map_err(|e| AuthError::EncryptionError(e.to_string()))?;

                if Argon2::default()
                    .verify_password(answer.to_lowercase().as_bytes(), &hash)
                    .is_ok()
                {
                    correct += 1;
                }
            }
        }

        Ok(correct)
    }

    /// Create a recovery session (synced across devices)
    pub async fn create_recovery_session(&self, identity_id: &str) -> Result<RecoverySession> {
        let session = RecoverySession {
            id: uuid::Uuid::new_v4().to_string(),
            token: uuid::Uuid::new_v4().to_string(),
            identity_id: identity_id.to_string(),
            current_step: RecoveryStep::VerifyPassword,
            steps_completed: vec![],
            created_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(30),
            device_id: self.get_device_id(),
            password_verified: false,
            questions_passed: 0,
        };

        // Store in synced document
        let mut sessions = self.get_recovery_sessions().await?;
        sessions.sessions.insert(session.token.clone(), session.clone());

        self.save_encrypted_doc(RECOVERY_SESSIONS_DOC, &sessions).await?;

        Ok(session)
    }

    /// Get recovery session by token (from any device)
    pub async fn get_recovery_session(&self, token: &str) -> Result<RecoverySession> {
        let sessions = self.get_recovery_sessions().await?;

        sessions
            .sessions
            .get(token)
            .filter(|s| s.expires_at > Utc::now())
            .cloned()
            .ok_or(AuthError::SessionExpired)
    }

    /// Update recovery session progress
    pub async fn update_recovery_session(&self, token: &str, update: SessionUpdate) -> Result<()> {
        let mut sessions = self.get_recovery_sessions().await?;

        if let Some(session) = sessions.sessions.get_mut(token) {
            match update {
                SessionUpdate::PasswordVerified => {
                    session.password_verified = true;
                    session.steps_completed.push(RecoveryStep::VerifyPassword);
                    session.current_step = RecoveryStep::SecurityQuestions;
                }
                SessionUpdate::QuestionAnswered { correct } => {
                    if correct {
                        session.questions_passed += 1;
                    }
                    if session.questions_passed >= 3 {
                        session.steps_completed.push(RecoveryStep::SecurityQuestions);
                        session.current_step = RecoveryStep::RecoveryPhrase;
                    }
                }
                SessionUpdate::RecoveryPhraseVerified => {
                    session.steps_completed.push(RecoveryStep::RecoveryPhrase);
                    session.current_step = RecoveryStep::Complete;
                }
            }

            self.save_encrypted_doc(RECOVERY_SESSIONS_DOC, &sessions).await?;
        }

        Ok(())
    }

    // === Private helper methods ===

    async fn get_password_history(&self, identity_id: &str) -> Result<PasswordHistoryDoc> {
        self.load_encrypted_doc(&format!("{}__{}", PASSWORD_HISTORY_DOC, identity_id))
            .await
            .or_else(|_| Ok(PasswordHistoryDoc::default(identity_id)))
    }

    async fn get_recovery_sessions(&self) -> Result<RecoverySessionsDoc> {
        self.load_encrypted_doc(RECOVERY_SESSIONS_DOC)
            .await
            .or_else(|_| Ok(RecoverySessionsDoc::default()))
    }

    async fn save_encrypted_doc<T: Serialize>(&self, doc_id: &str, data: &T) -> Result<()> {
        // Serialize to JSON
        let json = serde_json::to_vec(data).map_err(AuthError::SerializationError)?;

        // For now, store unencrypted (encryption would be added in production)
        // Store in our simple HashMap storage
        let mut storage = self.data.write().await;
        storage.insert(doc_id.to_string(), json);

        Ok(())
    }

    async fn load_encrypted_doc<T: for<'de> Deserialize<'de>>(&self, doc_id: &str) -> Result<T> {
        // Load from our simple HashMap storage
        let storage = self.data.read().await;
        let data = storage
            .get(doc_id)
            .ok_or_else(|| AuthError::StorageError("Document not found".to_string()))?;

        // Deserialize
        serde_json::from_slice(data).map_err(AuthError::SerializationError)
    }

    fn get_device_id(&self) -> String {
        // Get unique device identifier
        // This could be from hardware ID, stored UUID, etc.
        whoami::devicename()
    }
}

// === Data structures ===

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasswordHistoryDoc {
    identity_id: String,
    entries: Vec<PasswordHistoryEntry>,
}

impl PasswordHistoryDoc {
    fn default(identity_id: &str) -> Self {
        Self {
            identity_id: identity_id.to_string(),
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasswordHistoryEntry {
    id: String,
    passphrase_hash: String,
    salt: String,
    created_at: DateTime<Utc>,
    reason: PasswordRotationReason,
    device_id: String,
    is_current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PasswordRotationReason {
    Initial,
    UserChange,
    Recovery,
    Scheduled,
    Compromised,
}

#[derive(Debug, Clone)]
pub enum PasswordHistoryMatch {
    Found {
        is_current: bool,
        created_at: DateTime<Utc>,
        device_id: String,
    },
    NotFound,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecurityQuestionsDoc {
    identity_id: String,
    questions: Vec<SecurityQuestion>,
    created_at: DateTime<Utc>,
    last_updated: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecurityQuestion {
    question: String,
    answer_hash: String,
    salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct RecoverySessionsDoc {
    sessions: HashMap<String, RecoverySession>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySession {
    pub id: String,
    pub token: String,
    pub identity_id: String,
    pub current_step: RecoveryStep,
    pub steps_completed: Vec<RecoveryStep>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub device_id: String,
    pub password_verified: bool,
    pub questions_passed: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RecoveryStep {
    VerifyPassword,
    SecurityQuestions,
    RecoveryPhrase,
    Complete,
}

pub enum SessionUpdate {
    PasswordVerified,
    QuestionAnswered { correct: bool },
    RecoveryPhraseVerified,
}

// === Integration with existing auth system ===

/// Enhanced Identity Manager with synced recovery
pub struct EnhancedIdentityManager {
    synced_storage: SyncedAuthStorage,
    local_identity_manager: crate::identity::IdentityManager,
}

impl EnhancedIdentityManager {
    pub async fn new(master_passphrase: &str) -> Result<Self> {
        let synced_storage = SyncedAuthStorage::init(master_passphrase).await?;
        let local_identity_manager = crate::identity::IdentityManager::new().await?;

        Ok(Self {
            synced_storage,
            local_identity_manager,
        })
    }

    /// Register a new identity with recovery setup
    pub async fn register_with_recovery(
        &self,
        email: &str,
        passphrase: &str,
        security_questions: Vec<(String, String)>,
    ) -> Result<String> {
        // Create the identity locally
        let identity = self
            .local_identity_manager
            .create_identity(passphrase, Some(email.to_string()), vec![])
            .await?;
        let identity_id = identity.identity_id;

        // Store initial password in synced history
        self.synced_storage
            .add_password_history(&identity_id.to_string(), passphrase, PasswordRotationReason::Initial)
            .await?;

        // Store security questions (synced)
        self.synced_storage
            .set_security_questions(&identity_id.to_string(), security_questions)
            .await?;

        Ok(identity_id.to_string())
    }

    /// Start account recovery from ANY device
    pub async fn start_recovery(&self, email_or_id: &str) -> Result<RecoverySession> {
        // This can be called from any device - Safari on iPhone, Chrome on desktop, etc.
        // The recovery session will be synced across all devices

        let identity_id = self.local_identity_manager.resolve_identity(email_or_id).await?;
        self.synced_storage
            .create_recovery_session(&identity_id.to_string())
            .await
    }

    /// Complete recovery step (from any device)
    pub async fn complete_recovery_step(&self, token: &str, step_data: RecoveryStepData) -> Result<RecoveryProgress> {
        let session = self.synced_storage.get_recovery_session(token).await?;

        match step_data {
            RecoveryStepData::Password(passphrase) => {
                // Verify against synced password history
                let match_result = self
                    .synced_storage
                    .verify_password_history(&session.identity_id, &passphrase)
                    .await?;

                if matches!(match_result, PasswordHistoryMatch::Found { .. }) {
                    self.synced_storage
                        .update_recovery_session(token, SessionUpdate::PasswordVerified)
                        .await?;

                    Ok(RecoveryProgress::NextStep(RecoveryStep::SecurityQuestions))
                } else {
                    Ok(RecoveryProgress::Failed("Incorrect password".to_string()))
                }
            }
            RecoveryStepData::SecurityAnswers(answers) => {
                let correct = self
                    .synced_storage
                    .verify_security_answers(&session.identity_id, answers)
                    .await?;

                self.synced_storage
                    .update_recovery_session(token, SessionUpdate::QuestionAnswered { correct: correct >= 3 })
                    .await?;

                if correct >= 3 {
                    Ok(RecoveryProgress::NextStep(RecoveryStep::RecoveryPhrase))
                } else {
                    Ok(RecoveryProgress::Failed(format!("Only {} correct answers", correct)))
                }
            }
            RecoveryStepData::RecoveryPhrase(phrase) => {
                // Verify recovery phrase
                let identity_id = crate::types::IdentityId::from_string(&session.identity_id)?;
                if self
                    .local_identity_manager
                    .verify_recovery_phrase(&identity_id, &phrase)
                    .await?
                {
                    self.synced_storage
                        .update_recovery_session(token, SessionUpdate::RecoveryPhraseVerified)
                        .await?;

                    // Recovery complete! Generate new session
                    let new_session = self.local_identity_manager.create_session(&identity_id).await?;
                    Ok(RecoveryProgress::Complete(new_session))
                } else {
                    Ok(RecoveryProgress::Failed("Invalid recovery phrase".to_string()))
                }
            }
        }
    }
}

pub enum RecoveryStepData {
    Password(String),
    SecurityAnswers(HashMap<usize, String>),
    RecoveryPhrase(String),
}

pub enum RecoveryProgress {
    NextStep(RecoveryStep),
    Failed(String),
    Complete(String), // New session token
}
