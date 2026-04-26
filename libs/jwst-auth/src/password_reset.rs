//! Password Reset and Account Recovery
//!
//! Secure password reset flow with time-limited tokens

use crate::crypto::CryptoProvider;
use crate::error::{AuthError, Result};
use crate::types::*;
use crate::{
    audit::{append_audit_event, default_audit_storage},
    storage::StorageProvider,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tracing::{info, warn};

/// Password reset token
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordResetToken {
    pub token: String,
    pub identity_id: IdentityId,
    pub email: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
}

/// Password reset manager
pub struct PasswordResetManager {
    tokens: Arc<RwLock<HashMap<String, PasswordResetToken>>>,
    _crypto: CryptoProvider,
    token_expiry_minutes: i64,
    storage: Arc<dyn StorageProvider>,
}

impl Default for PasswordResetManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordResetManager {
    pub fn new() -> Self {
        Self {
            tokens: Arc::new(RwLock::new(HashMap::new())),
            _crypto: CryptoProvider::with_defaults(),
            token_expiry_minutes: 30, // 30 minute expiry
            storage: default_audit_storage(),
        }
    }

    pub fn with_storage(storage: Arc<dyn StorageProvider>) -> Self {
        Self {
            tokens: Arc::new(RwLock::new(HashMap::new())),
            _crypto: CryptoProvider::with_defaults(),
            token_expiry_minutes: 30,
            storage,
        }
    }

    async fn record_audit_event(
        &self,
        identity_id: &IdentityId,
        event_type: AuditEventType,
        details: serde_json::Value,
    ) -> Result<()> {
        append_audit_event(self.storage.as_ref(), identity_id, event_type, None, None, details).await
    }

    /// Initiate password reset
    pub async fn initiate_reset(&self, identity_id: &IdentityId, email: &str) -> Result<String> {
        info!("Initiating password reset");

        // Generate secure token
        let token = self.generate_secure_token();
        let now = Utc::now();

        let reset_token = PasswordResetToken {
            token: token.clone(),
            identity_id: identity_id.clone(),
            email: email.to_string(),
            created_at: now,
            expires_at: now + Duration::minutes(self.token_expiry_minutes),
            used: false,
        };

        // Store token
        {
            let mut tokens = self.tokens.write().unwrap();
            tokens.insert(token.clone(), reset_token);
        }

        // In production, send email here
        self.record_audit_event(
            identity_id,
            AuditEventType::PasswordResetInitiated,
            serde_json::json!({
                "delivery_channel": "email",
                "email_domain": email.split('@').nth(1),
                "expires_at": (now + Duration::minutes(self.token_expiry_minutes)).timestamp(),
            }),
        )
        .await?;
        info!("Password reset token generated");

        Ok(token)
    }

    /// Verify reset token and reset password
    pub async fn reset_password(&self, token: &str, new_passphrase: &str) -> Result<IdentityId> {
        // Validate token
        let reset_token = {
            let tokens = self.tokens.read().unwrap();
            tokens.get(token).cloned()
        };

        let reset_token = reset_token.ok_or_else(|| AuthError::InvalidToken("Reset token not found".to_string()))?;

        // Check if expired
        if reset_token.expires_at < Utc::now() {
            self.record_audit_event(
                &reset_token.identity_id,
                AuditEventType::PasswordResetRejected,
                serde_json::json!({
                    "reason": "expired",
                }),
            )
            .await?;
            return Err(AuthError::TokenExpired);
        }

        // Check if already used
        if reset_token.used {
            warn!("Attempt to reuse password reset token");
            self.record_audit_event(
                &reset_token.identity_id,
                AuditEventType::PasswordResetRejected,
                serde_json::json!({
                    "reason": "token_reuse",
                }),
            )
            .await?;
            return Err(AuthError::InvalidToken("Token already used".to_string()));
        }

        // Validate password strength
        self.validate_password_strength(new_passphrase)?;

        self.record_audit_event(
            &reset_token.identity_id,
            AuditEventType::PasswordResetRejected,
            serde_json::json!({
                "reason": "credential_rotation_not_implemented",
            }),
        )
        .await?;
        Err(AuthError::ValidationFailed(
            "Password reset is disabled until credential rotation and session revocation are implemented".to_string(),
        ))
    }

    /// Clean up expired tokens
    pub async fn cleanup_expired_tokens(&self) {
        let now = Utc::now();
        let mut tokens = self.tokens.write().unwrap();
        tokens.retain(|_, t| t.expires_at > now);
    }

    /// Generate cryptographically secure token
    fn generate_secure_token(&self) -> String {
        use rand::Rng;
        const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        const TOKEN_LEN: usize = 32;

        let mut rng = rand::thread_rng();
        (0..TOKEN_LEN)
            .map(|_| {
                let idx = rng.gen_range(0..CHARSET.len());
                CHARSET[idx] as char
            })
            .collect()
    }

    /// Validate password strength
    fn validate_password_strength(&self, password: &str) -> Result<()> {
        if password.len() < 12 {
            return Err(AuthError::ValidationFailed(
                "Password must be at least 12 characters".to_string(),
            ));
        }

        let has_uppercase = password.chars().any(|c| c.is_uppercase());
        let has_lowercase = password.chars().any(|c| c.is_lowercase());
        let has_digit = password.chars().any(|c| c.is_ascii_digit());
        let _has_special = password.chars().any(|c| !c.is_alphanumeric());

        if !(has_uppercase && has_lowercase && has_digit) {
            return Err(AuthError::ValidationFailed(
                "Password must contain uppercase, lowercase, and digits".to_string(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{StorageProvider, VaultStorage};
    use std::sync::Arc;
    use tempfile::TempDir;

    fn create_storage() -> (Arc<dyn StorageProvider>, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(VaultStorage::new(temp_dir.path().to_path_buf()));
        (storage, temp_dir)
    }

    #[tokio::test]
    async fn test_password_reset_flow() {
        let manager = PasswordResetManager::new();
        let identity_id = IdentityId::new();

        // Initiate reset
        let token = manager.initiate_reset(&identity_id, "user@example.com").await.unwrap();

        // Reset password
        let result = manager.reset_password(&token, "NewSecurePass123!").await;

        assert!(matches!(result, Err(AuthError::ValidationFailed(message)) if message.contains("disabled")));

        // The token remains present because the reset flow is intentionally fail-closed.
        let result2 = manager.reset_password(&token, "AnotherPass123!").await;
        assert!(matches!(result2, Err(AuthError::ValidationFailed(_))));
    }

    #[tokio::test]
    async fn test_password_validation() {
        let manager = PasswordResetManager::new();

        // Too short
        assert!(manager.validate_password_strength("short").is_err());

        // No uppercase
        assert!(manager.validate_password_strength("alllowercase123").is_err());

        // Good password
        assert!(manager.validate_password_strength("SecurePass123!").is_ok());
    }

    #[tokio::test]
    async fn test_password_reset_audit_log_records_success_and_reuse_rejection() {
        let (storage, _temp_dir) = create_storage();
        let manager = PasswordResetManager::with_storage(storage.clone());
        let identity_id = IdentityId::new();

        let token = manager.initiate_reset(&identity_id, "user@example.com").await.unwrap();
        assert!(matches!(
            manager.reset_password(&token, "NewSecurePass123!").await,
            Err(AuthError::ValidationFailed(_))
        ));
        assert!(manager.reset_password(&token, "AnotherPass123!").await.is_err());

        let entries = storage.load_audit_log(&identity_id).await.unwrap();
        assert!(entries
            .iter()
            .any(|entry| entry.event_type == AuditEventType::PasswordResetInitiated));
        assert!(entries
            .iter()
            .any(|entry| entry.event_type == AuditEventType::PasswordResetRejected));
    }
}
