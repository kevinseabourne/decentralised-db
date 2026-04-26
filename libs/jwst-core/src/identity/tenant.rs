/// Tenant Context Layer
///
/// Provides multi-tenant awareness for both local P2P and cloud operations.
///
/// ## Architecture
///
/// ```text
/// Local P2P Mode              Cloud Mode
/// ==============              ==========
///
/// UserIdentity                UserIdentity + TenantContext
///      |                            |              |
///      |                            |              |
///      v                            v              v
/// Workspace                   Workspace       Tenant ID
/// (no tenant)                 (tenant-scoped) (isolation)
/// ```
///
/// ## Usage
///
/// ```rust
/// use jwst_core::identity::{UserIdentity, TenantContext};
///
/// # async fn run() -> jwst_core::identity::Result<()> {
/// let local_identity = UserIdentity::from_passphrase("local-passphrase", None).await?;
/// let local_context = TenantContext::local(local_identity);
///
/// let cloud_identity = UserIdentity::from_passphrase("cloud-passphrase", None).await?;
/// let cloud_context = TenantContext::cloud(
///     cloud_identity,
///     "org_123",
///     jwst_core::identity::TenantRole::Member,
/// )?;
///
/// let workspace_id = "org_123-workspace";
/// let _ = local_context.can_access_workspace(workspace_id)?;
/// let _ = cloud_context.can_access_workspace(workspace_id)?;
/// # Ok(())
/// # }
/// ```
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use super::{IdentityError, PublicKey, Result, UserIdentity};

/// Tenant identifier
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TenantId(String);

impl TenantId {
    /// Creates a new tenant ID
    pub fn new(id: impl Into<String>) -> Result<Self> {
        let id = id.into();

        // Validate tenant ID format
        if id.is_empty() {
            return Err(IdentityError::InvalidInput("Tenant ID cannot be empty".to_string()));
        }

        if id.len() > 64 {
            return Err(IdentityError::InvalidInput(
                "Tenant ID cannot exceed 64 characters".to_string(),
            ));
        }

        // Must be alphanumeric with underscores/hyphens
        if !id.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') {
            return Err(IdentityError::InvalidInput(
                "Tenant ID must be alphanumeric with underscores or hyphens".to_string(),
            ));
        }

        Ok(Self(id))
    }

    /// Returns the tenant ID as a string
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TenantId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Tenant operation mode
#[derive(Debug, Clone, PartialEq)]
pub enum TenantMode {
    /// Local P2P mode - no tenant isolation
    /// Used for personal workspaces, direct peer-to-peer
    Local,

    /// Cloud mode - multi-tenant with isolation
    /// Used for organization workspaces, managed hosting
    Cloud {
        tenant_id: TenantId,
        /// API key for cloud authentication (optional)
        api_key: Option<String>,
    },
}

/// Tenant role within an organization
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TenantRole {
    /// Full administrative access
    Owner,
    /// Can manage users and workspaces
    Admin,
    /// Can read and write documents
    Member,
    /// Can only read documents
    Viewer,
}

impl TenantRole {
    /// Returns true if this role can manage users
    pub fn can_manage_users(&self) -> bool {
        matches!(self, TenantRole::Owner | TenantRole::Admin)
    }

    /// Returns true if this role can write documents
    pub fn can_write(&self) -> bool {
        matches!(self, TenantRole::Owner | TenantRole::Admin | TenantRole::Member)
    }

    /// Returns true if this role can read documents
    pub fn can_read(&self) -> bool {
        true // All roles can read
    }
}

/// Tenant context for operations
///
/// Combines user identity with tenant information for access control
/// and request routing.
#[derive(Clone)]
pub struct TenantContext {
    /// User identity (keypair, recovery phrase, etc.)
    identity: UserIdentity,

    /// Tenant operation mode
    mode: TenantMode,

    /// User's role within the tenant (cloud mode only)
    role: Option<TenantRole>,

    /// Cached workspace IDs this user can access
    #[allow(dead_code)]
    accessible_workspaces: HashSet<String>,
}

impl TenantContext {
    /// Creates a local P2P context (no tenant)
    ///
    /// Used for personal workspaces and direct peer-to-peer collaboration.
    pub fn local(identity: UserIdentity) -> Self {
        Self {
            identity,
            mode: TenantMode::Local,
            role: None,
            accessible_workspaces: HashSet::new(),
        }
    }

    /// Creates a cloud context with tenant
    ///
    /// Used for organization workspaces with multi-tenant isolation.
    pub fn cloud(identity: UserIdentity, tenant_id: impl Into<String>, role: TenantRole) -> Result<Self> {
        let tenant_id = TenantId::new(tenant_id)?;

        Ok(Self {
            identity,
            mode: TenantMode::Cloud {
                tenant_id,
                api_key: None,
            },
            role: Some(role),
            accessible_workspaces: HashSet::new(),
        })
    }

    /// Creates a cloud context with API key
    ///
    /// Used when authenticating with tenant API key instead of user passphrase.
    pub fn cloud_with_api_key(
        identity: UserIdentity,
        tenant_id: impl Into<String>,
        api_key: impl Into<String>,
        role: TenantRole,
    ) -> Result<Self> {
        let tenant_id = TenantId::new(tenant_id)?;

        Ok(Self {
            identity,
            mode: TenantMode::Cloud {
                tenant_id,
                api_key: Some(api_key.into()),
            },
            role: Some(role),
            accessible_workspaces: HashSet::new(),
        })
    }

    /// Returns the user identity
    pub fn identity(&self) -> &UserIdentity {
        &self.identity
    }

    /// Returns the tenant mode
    pub fn mode(&self) -> &TenantMode {
        &self.mode
    }

    /// Returns true if in local P2P mode
    pub fn is_local(&self) -> bool {
        matches!(self.mode, TenantMode::Local)
    }

    /// Returns true if in cloud mode
    pub fn is_cloud(&self) -> bool {
        matches!(self.mode, TenantMode::Cloud { .. })
    }

    /// Returns the tenant ID (cloud mode only)
    pub fn tenant_id(&self) -> Option<&TenantId> {
        match &self.mode {
            TenantMode::Cloud { tenant_id, .. } => Some(tenant_id),
            TenantMode::Local => None,
        }
    }

    /// Returns the user's role (cloud mode only)
    pub fn role(&self) -> Option<&TenantRole> {
        self.role.as_ref()
    }

    /// Returns the API key (cloud mode only)
    pub fn api_key(&self) -> Option<&str> {
        match &self.mode {
            TenantMode::Cloud { api_key, .. } => api_key.as_deref(),
            TenantMode::Local => None,
        }
    }

    /// Checks if user can access a workspace
    ///
    /// In local mode, always returns true.
    /// In cloud mode, checks tenant ownership and permissions.
    pub fn can_access_workspace(&self, workspace_id: &str) -> Result<bool> {
        match &self.mode {
            TenantMode::Local => {
                // Local mode: user owns all their workspaces
                Ok(true)
            }
            TenantMode::Cloud { tenant_id, .. } => {
                Ok(Self::extract_tenant_id(workspace_id).as_ref() == Some(tenant_id))
            }
        }
    }

    /// Checks if user can write to a workspace
    pub fn can_write_workspace(&self, workspace_id: &str) -> Result<bool> {
        if !self.can_access_workspace(workspace_id)? {
            return Ok(false);
        }

        match &self.role {
            None => Ok(true), // Local mode
            Some(role) => Ok(role.can_write()),
        }
    }

    /// Checks if user can manage users in the tenant
    pub fn can_manage_users(&self) -> bool {
        match &self.role {
            None => false, // Local mode has no user management
            Some(role) => role.can_manage_users(),
        }
    }

    /// Generates a tenant-scoped workspace ID
    ///
    /// Format: `{tenant_id}:{workspace_name}` (cloud) or `{workspace_name}` (local)
    pub fn generate_workspace_id(&self, workspace_name: &str) -> String {
        match &self.mode {
            TenantMode::Local => workspace_name.to_string(),
            TenantMode::Cloud { tenant_id, .. } => {
                format!("{}:{}", tenant_id, workspace_name)
            }
        }
    }

    /// Extracts tenant ID from a workspace ID
    ///
    /// Returns None for local workspaces or invalid format.
    pub fn extract_tenant_id(workspace_id: &str) -> Option<TenantId> {
        workspace_id
            .split_once(':')
            .and_then(|(tenant, _)| TenantId::new(tenant).ok())
    }

    /// Validates that a workspace belongs to this tenant
    pub fn validate_workspace_ownership(&self, workspace_id: &str) -> Result<()> {
        match &self.mode {
            TenantMode::Local => Ok(()),
            TenantMode::Cloud { tenant_id, .. } => {
                let workspace_tenant = Self::extract_tenant_id(workspace_id);

                if workspace_tenant.as_ref() != Some(tenant_id) {
                    return Err(IdentityError::PermissionDenied(
                        "Workspace does not belong to this tenant".to_string(),
                    ));
                }

                Ok(())
            }
        }
    }
}

/// Request context for tenant-aware operations
///
/// Provides authentication and authorization information for each request.
#[derive(Clone)]
pub struct RequestContext {
    /// Tenant context
    pub tenant: TenantContext,

    /// Request ID for tracing
    pub request_id: String,

    /// Client IP address (optional)
    pub client_ip: Option<String>,

    /// User agent (optional)
    pub user_agent: Option<String>,
}

impl RequestContext {
    /// Creates a new request context
    pub fn new(tenant: TenantContext, request_id: String) -> Self {
        Self {
            tenant,
            request_id,
            client_ip: None,
            user_agent: None,
        }
    }

    /// Sets client IP
    pub fn with_client_ip(mut self, ip: String) -> Self {
        self.client_ip = Some(ip);
        self
    }

    /// Sets user agent
    pub fn with_user_agent(mut self, ua: String) -> Self {
        self.user_agent = Some(ua);
        self
    }

    /// Returns the user's ID
    pub fn user_id(&self) -> String {
        self.tenant.identity().user_id()
    }

    /// Returns the public key
    pub fn public_key(&self) -> &PublicKey {
        self.tenant.identity().public_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tenant_id_validation() {
        // Valid IDs
        assert!(TenantId::new("org_123").is_ok());
        assert!(TenantId::new("company-456").is_ok());
        assert!(TenantId::new("team_alpha_1").is_ok());

        // Invalid IDs
        assert!(TenantId::new("").is_err()); // Empty
        assert!(TenantId::new("org/123").is_err()); // Invalid char
        assert!(TenantId::new("org@123").is_err()); // Invalid char
        assert!(TenantId::new("a".repeat(65)).is_err()); // Too long
    }

    #[tokio::test]
    async fn test_local_context() {
        let identity = UserIdentity::from_passphrase("test-passphrase-long", None)
            .await
            .unwrap();

        let context = TenantContext::local(identity);

        assert!(context.is_local());
        assert!(!context.is_cloud());
        assert!(context.tenant_id().is_none());
        assert!(context.role().is_none());

        // Local mode can access any workspace
        assert!(context.can_access_workspace("any-workspace").unwrap());
        assert!(context.can_write_workspace("any-workspace").unwrap());
    }

    #[tokio::test]
    async fn test_cloud_context() {
        let identity = UserIdentity::from_passphrase("test-passphrase-long", None)
            .await
            .unwrap();

        let context = TenantContext::cloud(identity, "org_123", TenantRole::Member).unwrap();

        assert!(!context.is_local());
        assert!(context.is_cloud());
        assert_eq!(context.tenant_id().unwrap().as_str(), "org_123");
        assert_eq!(context.role(), Some(&TenantRole::Member));

        // Can access tenant workspaces
        assert!(context.can_access_workspace("org_123:my-workspace").unwrap());

        // Cannot access other tenant workspaces
        assert!(!context.can_access_workspace("org_456:other-workspace").unwrap());
    }

    #[test]
    fn test_workspace_id_generation() {
        let identity = tokio_test::block_on(async {
            UserIdentity::from_passphrase("test-passphrase-long", None)
                .await
                .unwrap()
        });

        let local_ctx = TenantContext::local(identity.clone());
        assert_eq!(local_ctx.generate_workspace_id("my-doc"), "my-doc");

        let cloud_ctx = TenantContext::cloud(identity, "org_123", TenantRole::Member).unwrap();
        assert_eq!(cloud_ctx.generate_workspace_id("my-doc"), "org_123:my-doc");
    }

    #[test]
    fn test_extract_tenant_id() {
        assert_eq!(
            TenantContext::extract_tenant_id("org_123:workspace").unwrap().as_str(),
            "org_123"
        );

        assert!(TenantContext::extract_tenant_id("local-workspace").is_none());
        assert!(TenantContext::extract_tenant_id("").is_none());
    }

    #[test]
    fn test_tenant_roles() {
        assert!(TenantRole::Owner.can_manage_users());
        assert!(TenantRole::Admin.can_manage_users());
        assert!(!TenantRole::Member.can_manage_users());
        assert!(!TenantRole::Viewer.can_manage_users());

        assert!(TenantRole::Owner.can_write());
        assert!(TenantRole::Admin.can_write());
        assert!(TenantRole::Member.can_write());
        assert!(!TenantRole::Viewer.can_write());

        assert!(TenantRole::Viewer.can_read());
    }

    #[tokio::test]
    async fn test_workspace_ownership_validation() {
        let identity = UserIdentity::from_passphrase("test-passphrase-long", None)
            .await
            .unwrap();

        let context = TenantContext::cloud(identity, "org_123", TenantRole::Owner).unwrap();

        // Valid workspace
        assert!(context.validate_workspace_ownership("org_123:my-doc").is_ok());

        // Invalid workspace (wrong tenant)
        assert!(context.validate_workspace_ownership("org_456:other-doc").is_err());
    }
}
