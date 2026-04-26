#![allow(dead_code)]

//! User provisioning for DataStax cloud
//!
//! This module intentionally compiles against an injected CQL executor instead
//! of the unfinished Astra transport so the provisioning logic stays under
//! compile/test coverage without pretending the transport layer is production-ready.

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::Utc;
use jwst_auth::IdentityId;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Digest;
use std::sync::Arc;
use tracing::{error, info, instrument};
use uuid::Uuid;

use crate::{
    encryption::EncryptionService,
    error::{CloudError, CloudResult},
};

const PLACEHOLDER_KEYSPACE: &str = "__configure_keyspace__";
const PROVISIONING_MASTER_KEY_ENV: &str = "JWST_CLOUD_PROVISIONING_MASTER_KEY_B64";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CqlQueryResult {
    pub data: Vec<Value>,
}

#[async_trait]
pub trait CqlExecutor: Send + Sync {
    async fn execute_cql(&self, query: &str, params: Option<Vec<Value>>) -> CloudResult<CqlQueryResult>;
}

/// User provisioning service that connects DecentralisedDB auth with DataStax.
pub struct UserProvisioningService<E: CqlExecutor> {
    cql_executor: Arc<E>,
    encryption_service: Arc<EncryptionService>,
    keyspace: String,
}

/// User record stored in DataStax
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudUser {
    pub user_id: Uuid,
    pub identity_id: String,
    pub wallet_address: Option<String>,
    pub public_key: Option<String>,
    pub encrypted_private_data: Option<Vec<u8>>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_login: Option<chrono::DateTime<chrono::Utc>>,
    pub is_active: bool,
    pub metadata: Value,
}

#[derive(Debug, Clone, Copy)]
enum AuditEventType {
    ProvisionUser,
    InitializeEncryptionKey,
    CreateSession,
    DeprovisionUserStarted,
    DeprovisionUserCompleted,
}

impl AuditEventType {
    fn as_str(self) -> &'static str {
        match self {
            Self::ProvisionUser => "provision_user",
            Self::InitializeEncryptionKey => "initialize_encryption_key",
            Self::CreateSession => "create_session",
            Self::DeprovisionUserStarted => "deprovision_user_started",
            Self::DeprovisionUserCompleted => "deprovision_user_completed",
        }
    }
}

impl<E: CqlExecutor> UserProvisioningService<E> {
    pub fn new(cql_executor: Arc<E>) -> CloudResult<Self> {
        let encryption_service = provisioning_encryption_service_from_env()?;
        Ok(Self {
            cql_executor,
            encryption_service: Arc::new(encryption_service),
            keyspace: configured_keyspace()?,
        })
    }

    pub fn with_clients(cql_executor: Arc<E>, encryption_service: Arc<EncryptionService>) -> CloudResult<Self> {
        Ok(Self {
            cql_executor,
            encryption_service,
            keyspace: configured_keyspace()?,
        })
    }

    pub fn with_keyspace(
        cql_executor: Arc<E>,
        encryption_service: Arc<EncryptionService>,
        keyspace: impl Into<String>,
    ) -> Self {
        Self {
            cql_executor,
            encryption_service,
            keyspace: keyspace.into(),
        }
    }

    fn ensure_configured_keyspace(&self) -> CloudResult<()> {
        if self.keyspace.trim().is_empty() || self.keyspace == PLACEHOLDER_KEYSPACE {
            return Err(CloudError::ConfigError(
                "Provisioning keyspace must be set explicitly with with_keyspace or a real env-derived value"
                    .to_string(),
            ));
        }

        Ok(())
    }

    /// Provision a new user in DataStax when they sign up.
    #[instrument(skip(self, wallet_address, public_key))]
    pub async fn provision_user(
        &self,
        identity_id: &IdentityId,
        wallet_address: Option<String>,
        public_key: Option<String>,
    ) -> CloudResult<CloudUser> {
        self.ensure_configured_keyspace()?;
        info!("Provisioning cloud resources for a new identity");

        let user_id = Uuid::new_v4();
        let now = Utc::now();
        let user = CloudUser {
            user_id,
            identity_id: identity_id.to_string(),
            wallet_address,
            public_key,
            encrypted_private_data: None,
            created_at: now,
            last_login: Some(now),
            is_active: true,
            metadata: json!({
                "platform": "decentralisedDB",
                "version": "1.0.0",
                "features": ["encryption", "sync", "collaboration"]
            }),
        };

        self.create_user_in_datastax(&user).await?;
        self.create_default_workspace(&user).await?;
        self.initialize_user_encryption(&user).await?;
        self.create_session(&user).await?;
        self.record_audit_event(
            user.user_id,
            AuditEventType::ProvisionUser,
            json!({
                "identity_id": user.identity_id,
                "wallet_address_present": user.wallet_address.is_some(),
                "public_key_present": user.public_key.is_some(),
            }),
            Some("system"),
        )
        .await?;

        info!("Successfully provisioned cloud resources for identity");
        Ok(user)
    }

    async fn create_user_in_datastax(&self, user: &CloudUser) -> CloudResult<()> {
        let query = format!(
            "INSERT INTO {}.users \
             (user_id, identity_id, wallet_address, public_key, encrypted_private_data, created_at, last_login, is_active, metadata) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            self.qualified_keyspace()
        );

        self.execute(
            &query,
            vec![
                json!(user.user_id.to_string()),
                json!(user.identity_id),
                option_to_value(user.wallet_address.as_ref()),
                option_to_value(user.public_key.as_ref()),
                Value::Null,
                json!(user.created_at.timestamp_millis()),
                option_to_value(user.last_login.as_ref().map(|timestamp| timestamp.timestamp_millis())),
                json!(user.is_active),
                user.metadata.clone(),
            ],
        )
        .await?;

        let lookup_query = format!(
            "INSERT INTO {}.users_by_identity \
             (identity_id, user_id, wallet_address, public_key, encrypted_private_data, created_at, last_login, is_active, metadata) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            self.qualified_keyspace()
        );

        self.execute(
            &lookup_query,
            vec![
                json!(user.identity_id),
                json!(user.user_id.to_string()),
                option_to_value(user.wallet_address.as_ref()),
                option_to_value(user.public_key.as_ref()),
                Value::Null,
                json!(user.created_at.timestamp_millis()),
                option_to_value(user.last_login.as_ref().map(|timestamp| timestamp.timestamp_millis())),
                json!(user.is_active),
                user.metadata.clone(),
            ],
        )
        .await?;

        info!("Created user record in cloud storage");
        Ok(())
    }

    async fn create_default_workspace(&self, user: &CloudUser) -> CloudResult<()> {
        let workspace_id = Uuid::new_v4();
        let created_at = user.created_at.timestamp_millis();

        let workspace_query = format!(
            "INSERT INTO {}.workspaces \
             (workspace_id, name, owner_id, created_at, updated_at, settings, is_active, member_count) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            self.qualified_keyspace()
        );

        self.execute(
            &workspace_query,
            vec![
                json!(workspace_id.to_string()),
                json!("My Workspace"),
                json!(user.user_id.to_string()),
                json!(created_at),
                json!(created_at),
                json!({ "theme": "default" }),
                json!(true),
                json!(1),
            ],
        )
        .await?;

        let membership_query = format!(
            "INSERT INTO {}.workspace_members \
             (workspace_id, user_id, role, joined_at, invited_by, is_active) \
             VALUES (?, ?, ?, ?, ?, ?)",
            self.qualified_keyspace()
        );

        self.execute(
            &membership_query,
            vec![
                json!(workspace_id.to_string()),
                json!(user.user_id.to_string()),
                json!("owner"),
                json!(created_at),
                json!(user.user_id.to_string()),
                json!(true),
            ],
        )
        .await?;

        info!("Created default workspace for provisioned user");
        Ok(())
    }

    async fn initialize_user_encryption(&self, user: &CloudUser) -> CloudResult<()> {
        let (key_id, key_material) = EncryptionService::new()?.export_master_key();
        let encrypted_key = self.encryption_service.encrypt(key_material.as_bytes())?;
        let encrypted_key_payload =
            serde_json::to_vec(&encrypted_key).map_err(|error| CloudError::SerializationError(error.to_string()))?;

        let query = format!(
            "INSERT INTO {}.encryption_keys \
             (user_id, key_id, encrypted_key, algorithm, created_at, rotated_at, is_active) \
             VALUES (?, ?, textAsBlob(?), ?, ?, ?, ?)",
            self.qualified_keyspace()
        );

        self.execute(
            &query,
            vec![
                json!(user.user_id.to_string()),
                json!(key_id),
                json!(BASE64.encode(encrypted_key_payload)),
                json!(encrypted_key.algorithm),
                json!(user.created_at.timestamp_millis()),
                Value::Null,
                json!(true),
            ],
        )
        .await?;

        self.record_audit_event(
            user.user_id,
            AuditEventType::InitializeEncryptionKey,
            json!({
                "key_id": key_id.to_string(),
                "algorithm": "AES-256-GCM",
                "reason": "initial_provisioning",
            }),
            Some("system"),
        )
        .await?;

        info!("Initialized user encryption keys");
        Ok(())
    }

    async fn create_session(&self, user: &CloudUser) -> CloudResult<String> {
        let session_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let token = format!("ddb_{}", Uuid::new_v4().simple());
        let token_hash = format!("{:x}", sha2::Sha256::digest(token.as_bytes()));
        let expires_at = Utc::now() + chrono::Duration::hours(24);

        let query = format!(
            "INSERT INTO {}.sessions \
             (session_id, user_id, device_id, token_hash, created_at, expires_at, is_active, ip_address, user_agent) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            self.qualified_keyspace()
        );

        self.execute(
            &query,
            vec![
                json!(session_id.to_string()),
                json!(user.user_id.to_string()),
                json!(device_id.to_string()),
                json!(token_hash),
                json!(user.created_at.timestamp_millis()),
                json!(expires_at.timestamp_millis()),
                json!(true),
                Value::Null,
                Value::Null,
            ],
        )
        .await?;

        self.record_audit_event(
            user.user_id,
            AuditEventType::CreateSession,
            json!({
                "session_id": session_id.to_string(),
                "device_id": device_id.to_string(),
                "expires_at": expires_at.timestamp_millis(),
                "origin_metadata_present": false,
            }),
            None,
        )
        .await?;

        info!("Created initial session for provisioned user");
        Ok(token)
    }

    pub async fn is_user_provisioned(&self, identity_id: &IdentityId) -> CloudResult<bool> {
        self.ensure_configured_keyspace()?;
        let query = format!(
            "SELECT user_id FROM {}.users_by_identity WHERE identity_id = ?",
            self.qualified_keyspace()
        );

        let result = self.execute(&query, vec![json!(identity_id.to_string())]).await?;
        Ok(!result.data.is_empty())
    }

    pub async fn get_user_by_identity(&self, identity_id: &IdentityId) -> CloudResult<Option<CloudUser>> {
        self.ensure_configured_keyspace()?;
        let query = format!(
            "SELECT * FROM {}.users_by_identity WHERE identity_id = ?",
            self.qualified_keyspace()
        );

        let result = self.execute(&query, vec![json!(identity_id.to_string())]).await?;
        result.data.first().map(parse_cloud_user_row).transpose()
    }

    #[instrument(skip(self))]
    pub async fn deprovision_user(&self, identity_id: &IdentityId) -> CloudResult<()> {
        self.ensure_configured_keyspace()?;
        info!("Deprovisioning user");

        if let Some(user) = self.get_user_by_identity(identity_id).await? {
            self.record_audit_event(
                user.user_id,
                AuditEventType::DeprovisionUserStarted,
                json!({
                    "identity_id": identity_id.to_string(),
                    "workspace_owner_cleanup": true,
                }),
                Some("system"),
            )
            .await?;

            for table in ["sessions", "workspace_members", "permissions", "encryption_keys"] {
                let query = format!(
                    "DELETE FROM {}.{} WHERE user_id = ?",
                    self.qualified_keyspace(),
                    sanitize_identifier(table)
                );

                self.execute(&query, vec![json!(user.user_id.to_string())])
                    .await
                    .map_err(|err| {
                        error!("Failed to delete from {}: {}", table, err);
                        CloudError::ProvisioningError(format!("Failed to delete from {}: {}", table, err))
                    })?;
            }

            for table in [
                "documents",
                "documents_by_owner",
                "document_content",
                "document_content_by_owner",
            ] {
                let query = format!(
                    "DELETE FROM {}.{} WHERE owner_id = ?",
                    self.qualified_keyspace(),
                    sanitize_identifier(table)
                );

                self.execute(&query, vec![json!(user.user_id.to_string())])
                    .await
                    .map_err(|err| {
                        error!("Failed to delete owner-scoped records from {}: {}", table, err);
                        CloudError::ProvisioningError(format!(
                            "Failed to delete owner-scoped records from {}: {}",
                            table, err
                        ))
                    })?;
            }

            let workspace_query = format!(
                "DELETE FROM {}.workspaces WHERE owner_id = ?",
                self.qualified_keyspace()
            );
            self.execute(&workspace_query, vec![json!(user.user_id.to_string())])
                .await
                .map_err(|err| CloudError::ProvisioningError(format!("Failed to delete from workspaces: {}", err)))?;

            let user_query = format!("DELETE FROM {}.users WHERE user_id = ?", self.qualified_keyspace());
            self.execute(&user_query, vec![json!(user.user_id.to_string())]).await?;
            let lookup_query = format!(
                "DELETE FROM {}.users_by_identity WHERE identity_id = ?",
                self.qualified_keyspace()
            );
            self.execute(&lookup_query, vec![json!(identity_id.to_string())])
                .await?;

            self.record_audit_event(
                user.user_id,
                AuditEventType::DeprovisionUserCompleted,
                json!({
                    "identity_id": identity_id.to_string(),
                    "tables_deleted": [
                        "sessions",
                        "workspace_members",
                        "documents",
                        "documents_by_owner",
                        "document_content",
                        "document_content_by_owner",
                        "permissions",
                        "encryption_keys",
                        "workspaces",
                        "users",
                        "users_by_identity",
                    ],
                }),
                Some("system"),
            )
            .await?;

            info!("Successfully deprovisioned user");
        }

        Ok(())
    }

    async fn execute(&self, query: &str, params: Vec<Value>) -> CloudResult<CqlQueryResult> {
        self.cql_executor.execute_cql(query, Some(params)).await
    }

    async fn record_audit_event(
        &self,
        user_id: Uuid,
        event_type: AuditEventType,
        metadata: Value,
        origin: Option<&str>,
    ) -> CloudResult<()> {
        let query = format!(
            "INSERT INTO {}.audit_log \
             (user_id, event_id, event_type, metadata, ip_hash, timestamp) \
             VALUES (?, now(), ?, ?, ?, ?)",
            self.qualified_keyspace()
        );

        self.execute(
            &query,
            vec![
                json!(user_id.to_string()),
                json!(event_type.as_str()),
                json!(metadata.to_string()),
                option_to_value(origin.map(sha256_hex)),
                json!(Utc::now().timestamp_millis()),
            ],
        )
        .await?;

        Ok(())
    }

    fn qualified_keyspace(&self) -> String {
        format!("\"{}\"", escape_cql_identifier(&self.keyspace))
    }
}

pub async fn provision_user<E: CqlExecutor>(executor: Arc<E>, user_id: &IdentityId) -> CloudResult<()> {
    let service = UserProvisioningService::new(executor)?;
    service.provision_user(user_id, None, None).await?;
    Ok(())
}

pub async fn deprovision_user<E: CqlExecutor>(executor: Arc<E>, user_id: &IdentityId) -> CloudResult<()> {
    let service = UserProvisioningService::new(executor)?;
    service.deprovision_user(user_id).await
}

fn provisioning_encryption_service_from_env() -> CloudResult<EncryptionService> {
    let raw_key = std::env::var(PROVISIONING_MASTER_KEY_ENV)
        .map_err(|_| CloudError::ConfigError(format!("{PROVISIONING_MASTER_KEY_ENV} must be configured")))?;
    let key_material = BASE64
        .decode(raw_key.trim())
        .map_err(|error| CloudError::ConfigError(format!("Invalid provisioning master key: {error}")))?;
    if key_material.len() != 32 {
        return Err(CloudError::ConfigError(
            "Provisioning master key must decode to exactly 32 bytes".to_string(),
        ));
    }

    let key_id = format!("provisioning:{:x}", sha2::Sha256::digest(&key_material));
    EncryptionService::from_master_key(key_material, key_id)
}

fn option_to_value<T>(value: Option<T>) -> Value
where
    T: Serialize,
{
    match value {
        Some(value) => json!(value),
        None => Value::Null,
    }
}

fn sanitize_identifier(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect()
}

fn escape_cql_identifier(value: &str) -> String {
    value.replace('"', "\"\"")
}

fn sha256_hex(value: &str) -> String {
    format!("{:x}", sha2::Sha256::digest(value.as_bytes()))
}

fn configured_keyspace() -> CloudResult<String> {
    for name in ["DATASTAX_KEYSPACE", "ASTRA_DB_KEYSPACE"] {
        if let Ok(value) = std::env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() && trimmed != PLACEHOLDER_KEYSPACE {
                return Ok(trimmed.to_string());
            }
        }
    }

    Err(CloudError::ConfigError(
        "Provisioning keyspace must be provided via DATASTAX_KEYSPACE or ASTRA_DB_KEYSPACE".to_string(),
    ))
}

fn parse_cloud_user_row(row: &Value) -> CloudResult<CloudUser> {
    let user_id = row
        .get("user_id")
        .and_then(Value::as_str)
        .ok_or_else(|| CloudError::ProvisioningError("Missing user_id in provisioning result".to_string()))?;

    Ok(CloudUser {
        user_id: Uuid::parse_str(user_id)
            .map_err(|err| CloudError::ProvisioningError(format!("Invalid user_id in provisioning result: {}", err)))?,
        identity_id: row
            .get("identity_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        wallet_address: row.get("wallet_address").and_then(Value::as_str).map(ToOwned::to_owned),
        public_key: row.get("public_key").and_then(Value::as_str).map(ToOwned::to_owned),
        encrypted_private_data: None,
        created_at: parse_required_timestamp(row, "created_at")?,
        last_login: parse_optional_timestamp(row, "last_login")?,
        is_active: row.get("is_active").and_then(Value::as_bool).unwrap_or(false),
        metadata: row.get("metadata").cloned().unwrap_or_else(|| json!({})),
    })
}

fn parse_required_timestamp(row: &Value, field: &str) -> CloudResult<chrono::DateTime<chrono::Utc>> {
    parse_optional_timestamp(row, field)?
        .ok_or_else(|| CloudError::ProvisioningError(format!("Missing {} in provisioning result", field)))
}

fn parse_optional_timestamp(row: &Value, field: &str) -> CloudResult<Option<chrono::DateTime<chrono::Utc>>> {
    let Some(raw_value) = row.get(field) else {
        return Ok(None);
    };

    if raw_value.is_null() {
        return Ok(None);
    }

    let millis = raw_value
        .as_i64()
        .or_else(|| raw_value.as_str().and_then(|value| value.parse::<i64>().ok()))
        .ok_or_else(|| CloudError::ProvisioningError(format!("Invalid {} in provisioning result", field)))?;

    chrono::DateTime::from_timestamp_millis(millis)
        .map(Some)
        .ok_or_else(|| CloudError::ProvisioningError(format!("Out-of-range {} in provisioning result", field)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex};

    #[derive(Debug, Clone)]
    struct QueryRecord {
        query: String,
        params: Vec<Value>,
    }

    #[derive(Default)]
    struct MockExecutor {
        queries: Mutex<Vec<QueryRecord>>,
        responses: Mutex<VecDeque<CqlQueryResult>>,
        next_error: Mutex<Option<String>>,
        query_errors: Mutex<Vec<(String, String)>>,
    }

    impl MockExecutor {
        fn push_response(&self, response: CqlQueryResult) {
            self.responses.lock().unwrap().push_back(response);
        }

        fn fail_once(&self, message: impl Into<String>) {
            *self.next_error.lock().unwrap() = Some(message.into());
        }

        fn fail_on_query_contains(&self, needle: impl Into<String>, message: impl Into<String>) {
            self.query_errors.lock().unwrap().push((needle.into(), message.into()));
        }

        fn queries(&self) -> Vec<QueryRecord> {
            self.queries.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl CqlExecutor for MockExecutor {
        async fn execute_cql(&self, query: &str, params: Option<Vec<Value>>) -> CloudResult<CqlQueryResult> {
            self.queries.lock().unwrap().push(QueryRecord {
                query: query.to_string(),
                params: params.unwrap_or_default(),
            });

            if let Some(message) = self.next_error.lock().unwrap().take() {
                return Err(CloudError::QueryError(message));
            }

            let mut query_errors = self.query_errors.lock().unwrap();
            if let Some(index) = query_errors.iter().position(|(needle, _)| query.contains(needle)) {
                let (_, message) = query_errors.remove(index);
                return Err(CloudError::QueryError(message));
            }

            Ok(self.responses.lock().unwrap().pop_front().unwrap_or_default())
        }
    }

    #[tokio::test]
    async fn provisioning_uses_parameterized_queries_for_identity_input() {
        let executor = Arc::new(MockExecutor::default());
        let service = UserProvisioningService::with_keyspace(
            executor.clone(),
            Arc::new(EncryptionService::new().unwrap()),
            "tenant_a",
        );
        let identity = IdentityId::from_string("did:octo:test' OR 1=1 --").unwrap();

        service
            .provision_user(&identity, Some("wallet'one".to_string()), Some("pub'key".to_string()))
            .await
            .unwrap();

        let queries = executor.queries();
        assert_eq!(queries.len(), 9);
        assert!(queries[0].query.contains("VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"));
        assert!(!queries[0].query.contains("did:octo:test' OR 1=1 --"));
        assert_eq!(queries[0].params[1], json!("did:octo:test' OR 1=1 --"));
        assert_eq!(queries[0].params[2], json!("wallet'one"));
        assert_eq!(queries[0].params[3], json!("pub'key"));
        assert!(queries[1].query.contains(".users_by_identity"));
        assert_eq!(queries[1].params[0], json!("did:octo:test' OR 1=1 --"));
        assert_eq!(
            queries
                .iter()
                .filter(|record| record.query.contains(".audit_log"))
                .count(),
            3
        );
        assert!(queries
            .iter()
            .flat_map(|record| record.params.iter())
            .all(|param| param.as_str().map(|value| !value.starts_with("ddb_")).unwrap_or(true)));
    }

    #[tokio::test]
    async fn provisioning_does_not_invent_session_origin_metadata() {
        let executor = Arc::new(MockExecutor::default());
        let service = UserProvisioningService::with_keyspace(
            executor.clone(),
            Arc::new(EncryptionService::new().unwrap()),
            "tenant_a",
        );
        let identity = IdentityId::from_string("did:octo:session-metadata").unwrap();

        service.provision_user(&identity, None, None).await.unwrap();

        let queries = executor.queries();
        assert_eq!(
            queries
                .iter()
                .filter(|record| record.query.contains(".audit_log"))
                .count(),
            3
        );

        let session_query = queries
            .iter()
            .find(|record| record.query.contains("INSERT INTO \"tenant_a\".sessions"))
            .expect("expected session insert query");

        assert_eq!(session_query.params[7], Value::Null);
        assert_eq!(session_query.params[8], Value::Null);

        let audit_query = queries
            .iter()
            .find(|record| {
                record.query.contains(".audit_log") && record.params.get(1) == Some(&json!("create_session"))
            })
            .expect("expected create_session audit log");
        assert_eq!(audit_query.params[3], Value::Null);
        assert!(audit_query.params[2]
            .as_str()
            .expect("metadata should be serialized JSON")
            .contains("\"origin_metadata_present\":false"));
    }

    #[tokio::test]
    async fn get_user_by_identity_parses_rows_from_executor_results() {
        let executor = Arc::new(MockExecutor::default());
        let service = UserProvisioningService::with_keyspace(
            executor.clone(),
            Arc::new(EncryptionService::new().unwrap()),
            "tenant_a",
        );
        let user_id = Uuid::new_v4();
        let created_at = 1_700_000_000_000_i64;
        let last_login = created_at + 60_000;
        executor.push_response(CqlQueryResult {
            data: vec![json!({
                "user_id": user_id.to_string(),
                "identity_id": "did:octo:test-user",
                "wallet_address": "wallet123",
                "public_key": "public-key",
                "created_at": created_at,
                "last_login": last_login,
                "is_active": true,
                "metadata": {"tier": "enterprise"}
            })],
        });

        let user = service
            .get_user_by_identity(&IdentityId::from_string("did:octo:test-user").unwrap())
            .await
            .unwrap()
            .unwrap();

        let queries = executor.queries();
        let lookup_query = queries.first().expect("expected identity lookup query");
        assert!(lookup_query.query.contains(".users_by_identity"));
        assert!(!lookup_query.query.contains("ALLOW FILTERING"));

        assert_eq!(user.user_id, user_id);
        assert_eq!(user.identity_id, "did:octo:test-user");
        assert_eq!(user.wallet_address.as_deref(), Some("wallet123"));
        assert_eq!(user.public_key.as_deref(), Some("public-key"));
        assert_eq!(user.created_at.timestamp_millis(), created_at);
        assert_eq!(
            user.last_login.map(|timestamp| timestamp.timestamp_millis()),
            Some(last_login)
        );
        assert!(user.is_active);
        assert_eq!(user.metadata["tier"], json!("enterprise"));
    }

    #[tokio::test]
    async fn provisioning_stops_when_executor_returns_an_error() {
        let executor = Arc::new(MockExecutor::default());
        let service = UserProvisioningService::with_keyspace(
            executor.clone(),
            Arc::new(EncryptionService::new().unwrap()),
            "tenant_a",
        );
        let identity = IdentityId::from_string("did:octo:dependency-failure").unwrap();
        executor.fail_once("astra unavailable");

        let error = service.provision_user(&identity, None, None).await.unwrap_err();

        assert!(matches!(error, CloudError::QueryError(message) if message == "astra unavailable"));
        assert_eq!(executor.queries().len(), 1);
    }

    #[tokio::test]
    async fn with_keyspace_preserves_and_escapes_caller_input() {
        let executor = Arc::new(MockExecutor::default());
        let encryption_service = Arc::new(EncryptionService::new().unwrap());
        let service = UserProvisioningService::with_keyspace(executor.clone(), encryption_service, r#"tenant-a"blue"#);
        let identity = IdentityId::from_string("did:octo:keyspace-check").unwrap();

        service.provision_user(&identity, None, None).await.unwrap();

        assert_eq!(service.qualified_keyspace(), r#""tenant-a""blue""#);
        assert!(executor
            .queries()
            .first()
            .expect("expected provisioning query")
            .query
            .contains(r#"INSERT INTO "tenant-a""blue".users"#));
    }

    #[tokio::test]
    async fn with_clients_requires_explicit_keyspace() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        let executor = Arc::new(MockExecutor::default());
        std::env::remove_var("DATASTAX_KEYSPACE");
        std::env::remove_var("ASTRA_DB_KEYSPACE");

        assert!(matches!(
            UserProvisioningService::with_clients(executor, Arc::new(EncryptionService::new().unwrap())),
            Err(CloudError::ConfigError(message)) if message.contains("DATASTAX_KEYSPACE or ASTRA_DB_KEYSPACE")
        ));
    }

    #[tokio::test]
    async fn new_requires_stable_provisioning_master_key() {
        let _guard = crate::test_support::ENV_LOCK.lock().unwrap();
        let executor = Arc::new(MockExecutor::default());
        let original = std::env::var(PROVISIONING_MASTER_KEY_ENV).ok();
        std::env::remove_var(PROVISIONING_MASTER_KEY_ENV);

        let result = UserProvisioningService::new(executor);

        if let Some(value) = original {
            std::env::set_var(PROVISIONING_MASTER_KEY_ENV, value);
        } else {
            std::env::remove_var(PROVISIONING_MASTER_KEY_ENV);
        }

        assert!(matches!(
            result,
            Err(CloudError::ConfigError(message)) if message.contains(PROVISIONING_MASTER_KEY_ENV)
        ));
    }

    #[tokio::test]
    async fn deprovisioning_preserves_audit_log_and_records_durable_events() {
        let executor = Arc::new(MockExecutor::default());
        let service = UserProvisioningService::with_keyspace(
            executor.clone(),
            Arc::new(EncryptionService::new().unwrap()),
            "tenant_a",
        );
        let user_id = Uuid::new_v4();
        let identity = IdentityId::from_string("did:octo:deprovision-user").unwrap();
        executor.push_response(CqlQueryResult {
            data: vec![json!({
                "user_id": user_id.to_string(),
                "identity_id": identity.to_string(),
                "created_at": 1_700_000_000_000_i64,
                "last_login": Value::Null,
                "is_active": true,
                "metadata": {}
            })],
        });

        service.deprovision_user(&identity).await.unwrap();

        let queries = executor.queries();
        assert_eq!(
            queries
                .iter()
                .filter(|record| record.query.contains(".audit_log"))
                .count(),
            2
        );
        assert!(queries
            .iter()
            .filter(|record| record.query.starts_with("DELETE FROM"))
            .all(|record| !record.query.contains(".audit_log")));
        assert!(queries.iter().any(|record| {
            record.query.contains(".audit_log") && record.params.get(1) == Some(&json!("deprovision_user_started"))
        }));
        assert!(queries.iter().any(|record| {
            record.query.contains(".audit_log") && record.params.get(1) == Some(&json!("deprovision_user_completed"))
        }));
        assert!(queries.iter().any(|record| record
            .query
            .contains("DELETE FROM \"tenant_a\".users_by_identity WHERE identity_id = ?")));
        assert!(queries.iter().any(|record| record
            .query
            .contains("DELETE FROM \"tenant_a\".documents_by_owner WHERE owner_id = ?")));
        assert!(queries.iter().any(|record| record
            .query
            .contains("DELETE FROM \"tenant_a\".document_content_by_owner WHERE owner_id = ?")));
    }

    #[tokio::test]
    async fn deprovisioning_fails_closed_without_completion_audit_when_delete_fails() {
        let executor = Arc::new(MockExecutor::default());
        let service = UserProvisioningService::with_keyspace(
            executor.clone(),
            Arc::new(EncryptionService::new().unwrap()),
            "tenant_a",
        );
        let user_id = Uuid::new_v4();
        let identity = IdentityId::from_string("did:octo:deprovision-delete-failure").unwrap();
        executor.push_response(CqlQueryResult {
            data: vec![json!({
                "user_id": user_id.to_string(),
                "identity_id": identity.to_string(),
                "created_at": 1_700_000_000_000_i64,
                "last_login": Value::Null,
                "is_active": true,
                "metadata": {}
            })],
        });
        executor.fail_on_query_contains(".workspace_members", "membership delete failed");

        let error = service.deprovision_user(&identity).await.unwrap_err();

        assert!(matches!(
            error,
            CloudError::ProvisioningError(message) if message.contains("workspace_members")
        ));

        let queries = executor.queries();
        assert!(queries.iter().any(|record| {
            record.query.contains(".audit_log") && record.params.get(1) == Some(&json!("deprovision_user_started"))
        }));
        assert!(!queries.iter().any(|record| {
            record.query.contains(".audit_log") && record.params.get(1) == Some(&json!("deprovision_user_completed"))
        }));
    }
}
