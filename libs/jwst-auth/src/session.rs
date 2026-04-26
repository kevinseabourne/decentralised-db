use crate::{
    audit::{append_audit_event, default_audit_storage},
    error::{AuthError, Result as AuthResult},
    storage::StorageProvider,
    types::*,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenClaims {
    pub sub: String, // identity_id
    pub session_id: String,
    pub device_id: String,
    pub exp: i64, // expiration timestamp
    pub iat: i64, // issued at timestamp
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_at: i64,
    pub session_id: String,
    pub identity_id: String,
    pub device_id: String,
}

pub struct Session {
    pub session_id: SessionId,
    pub identity_id: IdentityId,
    pub device_id: DeviceId,
    pub created_at: i64,
    pub expires_at: i64,
    pub refresh_token: String,
}

pub struct SessionManager {
    sessions: Arc<RwLock<HashMap<String, Session>>>,
    secret_key: Vec<u8>,
    storage: Arc<dyn StorageProvider>,
}

impl SessionManager {
    pub fn new() -> AuthResult<Self> {
        let secret_key = required_session_secret_from_env()?;
        Self::new_with_secret(secret_key)
    }

    pub fn new_with_secret(secret_key: impl Into<String>) -> AuthResult<Self> {
        Self::new_with_secret_and_storage(secret_key, default_audit_storage())
    }

    pub fn new_with_secret_and_storage(
        secret_key: impl Into<String>,
        storage: Arc<dyn StorageProvider>,
    ) -> AuthResult<Self> {
        let secret_key = validate_session_secret(secret_key.into())?;

        Ok(Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            secret_key,
            storage,
        })
    }

    pub async fn create_session(&self, identity_id: IdentityId, device_id: String) -> AuthResult<SessionInfo> {
        let session_id = SessionId::new();
        let now = Utc::now();
        let expires_at = (now + Duration::hours(1)).timestamp();
        let device_id_value = DeviceId::from_string(&device_id)?;

        // Create access token
        let claims = TokenClaims {
            sub: identity_id.to_string(),
            session_id: session_id.to_string(),
            device_id: device_id.clone(),
            exp: expires_at,
            iat: now.timestamp(),
        };

        let access_token = encode(&Header::default(), &claims, &EncodingKey::from_secret(&self.secret_key))
            .map_err(|e| crate::error::AuthError::TokenGenerationFailed(e.to_string()))?;

        // Create refresh token (longer lived)
        let refresh_token = format!("refresh_{}", uuid::Uuid::new_v4());
        let refresh_expires = (now + Duration::days(30)).timestamp();

        // Store session
        let session = Session {
            session_id: session_id.clone(),
            identity_id: identity_id.clone(),
            device_id: device_id_value.clone(),
            created_at: now.timestamp(),
            expires_at: refresh_expires,
            refresh_token: refresh_token.clone(),
        };

        {
            let mut sessions = self.sessions.write().unwrap();
            sessions.insert(refresh_token.clone(), session);
        }

        if let Err(err) = append_audit_event(
            self.storage.as_ref(),
            &identity_id,
            AuditEventType::SessionCreated,
            Some(device_id_value),
            Some(session_id.clone()),
            serde_json::json!({
                "refresh_expires_at": refresh_expires,
            }),
        )
        .await
        {
            self.sessions.write().unwrap().remove(&refresh_token);
            return Err(err);
        }

        Ok(SessionInfo {
            access_token,
            refresh_token,
            expires_at,
            session_id: session_id.to_string(),
            identity_id: identity_id.to_string(),
            device_id,
        })
    }

    pub async fn verify_token(&self, token: &str) -> AuthResult<TokenClaims> {
        let token_data = decode::<TokenClaims>(
            token,
            &DecodingKey::from_secret(&self.secret_key),
            &Validation::default(),
        )
        .map_err(|e| crate::error::AuthError::InvalidToken(e.to_string()))?;

        let claims = token_data.claims;
        let session_active = {
            let sessions = self.sessions.read().unwrap();
            sessions.values().any(|session| {
                session.session_id.to_string() == claims.session_id
                    && session.identity_id.to_string() == claims.sub
                    && session.device_id.to_string() == claims.device_id
                    && session.expires_at > Utc::now().timestamp()
            })
        };

        if !session_active {
            return Err(crate::error::AuthError::InvalidToken(
                "Session has been revoked or expired".to_string(),
            ));
        }

        Ok(claims)
    }

    pub async fn refresh_token(&self, refresh_token: &str) -> AuthResult<(String, String)> {
        let now = Utc::now();
        let expires_at = (now + Duration::hours(1)).timestamp();
        let new_refresh_token = format!("refresh_{}", uuid::Uuid::new_v4());
        let (previous_session, audit_identity_id, audit_device_id, audit_session_id) = {
            let mut sessions = self.sessions.write().unwrap();
            let session = sessions
                .remove(refresh_token)
                .ok_or(crate::error::AuthError::InvalidToken(
                    "Refresh token not found".to_string(),
                ))?;

            if session.expires_at < now.timestamp() {
                sessions.insert(refresh_token.to_string(), session);
                return Err(crate::error::AuthError::TokenExpired);
            }

            let mut new_session = session.clone();
            new_session.refresh_token = new_refresh_token.clone();
            sessions.insert(new_refresh_token.clone(), new_session);

            (
                session.clone(),
                session.identity_id.clone(),
                session.device_id.clone(),
                session.session_id.clone(),
            )
        };

        let claims = TokenClaims {
            sub: previous_session.identity_id.to_string(),
            session_id: previous_session.session_id.to_string(),
            device_id: previous_session.device_id.to_string(),
            exp: expires_at,
            iat: now.timestamp(),
        };

        let access_token = match encode(&Header::default(), &claims, &EncodingKey::from_secret(&self.secret_key)) {
            Ok(token) => token,
            Err(err) => {
                self.rollback_refresh_rotation(refresh_token, &new_refresh_token, previous_session);
                return Err(crate::error::AuthError::TokenGenerationFailed(err.to_string()));
            }
        };

        if let Err(err) = append_audit_event(
            self.storage.as_ref(),
            &audit_identity_id,
            AuditEventType::SessionRefreshed,
            Some(audit_device_id),
            Some(audit_session_id),
            serde_json::json!({
                "replaced_refresh_token": true,
            }),
        )
        .await
        {
            self.rollback_refresh_rotation(refresh_token, &new_refresh_token, previous_session);
            return Err(err);
        }

        Ok((access_token, new_refresh_token))
    }

    pub async fn invalidate_session(&self, identity_id: &IdentityId) -> AuthResult<()> {
        let revoked_sessions = {
            let mut sessions = self.sessions.write().unwrap();
            let revoked_tokens = sessions
                .iter()
                .filter(|(_, session)| session.identity_id == *identity_id)
                .map(|(token, session)| (token.clone(), session.clone()))
                .collect::<Vec<_>>();
            for (token, _) in &revoked_tokens {
                sessions.remove(token);
            }
            revoked_tokens
        };

        if let Err(err) = append_audit_event(
            self.storage.as_ref(),
            identity_id,
            AuditEventType::SessionRevoked,
            None,
            None,
            serde_json::json!({
                "revoked_count": revoked_sessions.len(),
            }),
        )
        .await
        {
            let mut sessions = self.sessions.write().unwrap();
            for (token, session) in revoked_sessions {
                sessions.insert(token, session);
            }
            return Err(err);
        }
        Ok(())
    }

    pub async fn get_session(&self, identity_id: &IdentityId) -> AuthResult<Option<SessionInfo>> {
        let sessions = self.sessions.read().unwrap();

        for (_, session) in sessions.iter() {
            if session.identity_id == *identity_id {
                let now = Utc::now();
                if session.expires_at > now.timestamp() {
                    // Generate a fresh access token for the response
                    let expires_at = (now + Duration::hours(1)).timestamp();
                    let claims = TokenClaims {
                        sub: session.identity_id.to_string(),
                        session_id: session.session_id.to_string(),
                        device_id: session.device_id.to_string(),
                        exp: expires_at,
                        iat: now.timestamp(),
                    };

                    let access_token = encode(&Header::default(), &claims, &EncodingKey::from_secret(&self.secret_key))
                        .map_err(|e| crate::error::AuthError::TokenGenerationFailed(e.to_string()))?;

                    return Ok(Some(SessionInfo {
                        access_token,
                        refresh_token: session.refresh_token.clone(),
                        expires_at,
                        session_id: session.session_id.to_string(),
                        identity_id: session.identity_id.to_string(),
                        device_id: session.device_id.to_string(),
                    }));
                }
            }
        }

        Ok(None)
    }
}

impl Clone for Session {
    fn clone(&self) -> Self {
        Self {
            session_id: self.session_id.clone(),
            identity_id: self.identity_id.clone(),
            device_id: self.device_id.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            refresh_token: self.refresh_token.clone(),
        }
    }
}

impl SessionManager {
    fn rollback_refresh_rotation(&self, old_refresh_token: &str, new_refresh_token: &str, previous_session: Session) {
        let mut sessions = self.sessions.write().unwrap();
        sessions.remove(new_refresh_token);
        sessions.insert(old_refresh_token.to_string(), previous_session);
    }
}

fn required_session_secret_from_env() -> AuthResult<String> {
    let mut last_error = None;

    for name in ["JWT_SECRET_KEY", "SIGN_KEY"] {
        let Ok(secret) = std::env::var(name) else {
            continue;
        };

        match validate_session_secret(secret.clone()) {
            Ok(_) => return Ok(secret.trim().to_string()),
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        AuthError::InvalidConfiguration("Missing required env var JWT_SECRET_KEY or SIGN_KEY".to_string())
    }))
}

fn validate_session_secret(secret: String) -> AuthResult<Vec<u8>> {
    let trimmed = secret.trim();
    if trimmed.is_empty()
        || trimmed == "development_secret_key_change_in_production"
        || trimmed == "not-configured"
        || trimmed.len() < 32
    {
        return Err(AuthError::InvalidConfiguration(
            "JWT_SECRET_KEY or SIGN_KEY must be set to a non-placeholder value at least 32 characters long".to_string(),
        ));
    }

    Ok(trimmed.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{StorageProvider, VaultStorage};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use tempfile::TempDir;

    fn create_storage() -> (Arc<dyn StorageProvider>, TempDir) {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(VaultStorage::new(temp_dir.path().to_path_buf()));
        (storage, temp_dir)
    }

    fn env_lock() -> &'static Mutex<()> {
        static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        ENV_LOCK.get_or_init(|| Mutex::new(()))
    }

    struct ToggleAuditStorage {
        inner: VaultStorage,
        fail_audit: AtomicBool,
    }

    impl ToggleAuditStorage {
        fn new(base_path: std::path::PathBuf) -> Self {
            Self {
                inner: VaultStorage::new(base_path),
                fail_audit: AtomicBool::new(false),
            }
        }

        fn set_fail_audit(&self, fail: bool) {
            self.fail_audit.store(fail, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl StorageProvider for ToggleAuditStorage {
        async fn load_vault(&self, identity_id: &IdentityId) -> AuthResult<crate::storage::IdentityVault> {
            self.inner.load_vault(identity_id).await
        }

        async fn save_vault(&self, vault: &crate::storage::IdentityVault) -> AuthResult<()> {
            self.inner.save_vault(vault).await
        }

        async fn delete_vault(&self, identity_id: &IdentityId) -> AuthResult<()> {
            self.inner.delete_vault(identity_id).await
        }

        async fn vault_exists(&self, identity_id: &IdentityId) -> AuthResult<bool> {
            self.inner.vault_exists(identity_id).await
        }

        async fn list_vaults(&self) -> AuthResult<Vec<IdentityId>> {
            self.inner.list_vaults().await
        }

        async fn load_config(&self) -> AuthResult<AuthConfig> {
            self.inner.load_config().await
        }

        async fn save_config(&self, config: &AuthConfig) -> AuthResult<()> {
            self.inner.save_config(config).await
        }

        async fn save_device_key(&self, device_id: &DeviceId, key_data: &[u8]) -> AuthResult<()> {
            self.inner.save_device_key(device_id, key_data).await
        }

        async fn save_session(&self, token: &str) -> AuthResult<()> {
            self.inner.save_session(token).await
        }

        async fn load_session(&self) -> AuthResult<Option<String>> {
            self.inner.load_session().await
        }

        async fn clear_session(&self) -> AuthResult<()> {
            self.inner.clear_session().await
        }

        async fn append_audit_log(&self, identity_id: &IdentityId, entry: &AuditLogEntry) -> AuthResult<()> {
            if self.fail_audit.load(Ordering::SeqCst) {
                Err(AuthError::StorageError("simulated audit failure".to_string()))
            } else {
                self.inner.append_audit_log(identity_id, entry).await
            }
        }

        async fn load_audit_log(&self, identity_id: &IdentityId) -> AuthResult<Vec<AuditLogEntry>> {
            self.inner.load_audit_log(identity_id).await
        }
    }

    #[test]
    fn session_manager_requires_explicit_jwt_secret() {
        let _guard = env_lock().lock().unwrap();
        let original = std::env::var("JWT_SECRET_KEY").ok();
        let original_sign_key = std::env::var("SIGN_KEY").ok();
        std::env::remove_var("JWT_SECRET_KEY");
        std::env::remove_var("SIGN_KEY");
        let error = match SessionManager::new() {
            Ok(_) => panic!("expected missing JWT secret to fail"),
            Err(error) => error,
        };
        if let Some(value) = original {
            std::env::set_var("JWT_SECRET_KEY", value);
        } else {
            std::env::remove_var("JWT_SECRET_KEY");
        }
        if let Some(value) = original_sign_key {
            std::env::set_var("SIGN_KEY", value);
        } else {
            std::env::remove_var("SIGN_KEY");
        }
        assert!(
            matches!(error, AuthError::InvalidConfiguration(message) if message.contains("JWT_SECRET_KEY or SIGN_KEY"))
        );
    }

    #[test]
    fn session_manager_accepts_sign_key_fallback() {
        let _guard = env_lock().lock().unwrap();
        let original = std::env::var("JWT_SECRET_KEY").ok();
        let original_sign_key = std::env::var("SIGN_KEY").ok();
        std::env::remove_var("JWT_SECRET_KEY");
        std::env::set_var("SIGN_KEY", "sign-key-value-that-is-at-least-32-bytes");

        let result = SessionManager::new();

        if let Some(value) = original {
            std::env::set_var("JWT_SECRET_KEY", value);
        } else {
            std::env::remove_var("JWT_SECRET_KEY");
        }
        if let Some(value) = original_sign_key {
            std::env::set_var("SIGN_KEY", value);
        } else {
            std::env::remove_var("SIGN_KEY");
        }

        assert!(result.is_ok());
    }

    #[test]
    fn session_manager_uses_valid_sign_key_when_jwt_secret_is_placeholder() {
        let _guard = env_lock().lock().unwrap();
        let original = std::env::var("JWT_SECRET_KEY").ok();
        let original_sign_key = std::env::var("SIGN_KEY").ok();
        std::env::set_var("JWT_SECRET_KEY", "not-configured");
        std::env::set_var("SIGN_KEY", "sign-key-value-that-is-at-least-32-bytes");

        let result = SessionManager::new();

        if let Some(value) = original {
            std::env::set_var("JWT_SECRET_KEY", value);
        } else {
            std::env::remove_var("JWT_SECRET_KEY");
        }
        if let Some(value) = original_sign_key {
            std::env::set_var("SIGN_KEY", value);
        } else {
            std::env::remove_var("SIGN_KEY");
        }

        assert!(
            result.is_ok(),
            "expected valid SIGN_KEY fallback to override placeholder JWT_SECRET_KEY"
        );
    }

    #[tokio::test]
    async fn session_manager_records_durable_audit_events() {
        let (storage, _temp_dir) = create_storage();
        let manager =
            SessionManager::new_with_secret_and_storage("0123456789abcdef0123456789abcdef", storage.clone()).unwrap();
        let identity_id = IdentityId::new();

        let session = manager
            .create_session(identity_id.clone(), "device-1".to_string())
            .await
            .unwrap();
        let (_new_access, _new_refresh) = manager.refresh_token(&session.refresh_token).await.unwrap();
        manager.invalidate_session(&identity_id).await.unwrap();

        let entries = storage.load_audit_log(&identity_id).await.unwrap();
        assert!(entries
            .iter()
            .any(|entry| entry.event_type == AuditEventType::SessionCreated));
        assert!(entries
            .iter()
            .any(|entry| entry.event_type == AuditEventType::SessionRefreshed));
        assert!(entries
            .iter()
            .any(|entry| entry.event_type == AuditEventType::SessionRevoked));
    }

    #[tokio::test]
    async fn create_session_rolls_back_when_audit_write_fails() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(ToggleAuditStorage::new(temp_dir.path().to_path_buf()));
        storage.set_fail_audit(true);
        let manager =
            SessionManager::new_with_secret_and_storage("0123456789abcdef0123456789abcdef", storage.clone()).unwrap();
        let identity_id = IdentityId::new();

        let error = manager
            .create_session(identity_id.clone(), "device-1".to_string())
            .await
            .unwrap_err();
        assert!(matches!(error, AuthError::StorageError(message) if message.contains("simulated audit failure")));
        assert!(manager.get_session(&identity_id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn refresh_rolls_back_when_audit_write_fails() {
        let temp_dir = TempDir::new().unwrap();
        let storage = Arc::new(ToggleAuditStorage::new(temp_dir.path().to_path_buf()));
        let manager =
            SessionManager::new_with_secret_and_storage("0123456789abcdef0123456789abcdef", storage.clone()).unwrap();
        let identity_id = IdentityId::new();

        let session = manager
            .create_session(identity_id.clone(), "device-1".to_string())
            .await
            .unwrap();

        storage.set_fail_audit(true);
        let error = manager.refresh_token(&session.refresh_token).await.unwrap_err();
        assert!(matches!(error, AuthError::StorageError(message) if message.contains("simulated audit failure")));

        storage.set_fail_audit(false);
        assert!(manager.refresh_token(&session.refresh_token).await.is_ok());
    }
}
