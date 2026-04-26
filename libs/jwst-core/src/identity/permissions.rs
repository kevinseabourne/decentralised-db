use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
/// Document-Level Permissions (Access Control Lists)
///
/// Provides fine-grained access control for documents with integration
/// to tenant and user identity systems.
///
/// ## Architecture
///
/// ```text
/// Document
///    |
///    ├─ Owner (UserIdentity)
///    ├─ ACL (Access Control List)
///    │   ├─ User Permissions (user_id → Permission)
///    │   ├─ Tenant Permissions (tenant_id → Permission)
///    │   └─ Public Access (Optional)
///    └─ Audit Log
/// ```
///
/// ## Permission Model
///
/// Permissions are hierarchical:
/// - **Owner** > **Admin** > **Write** > **Read** > **None**
///
/// Permission checks follow this priority:
/// 1. Document owner (always has full access)
/// 2. Explicit user permissions
/// 3. Tenant-level permissions (if in cloud mode)
/// 4. Public access (if enabled)
///
/// ## Usage
///
/// ```rust
/// use jwst_core::identity::{
///     DocumentPermissions, Permission, TenantContext, TenantId, TenantRole, UserIdentity,
/// };
///
/// # async fn run() -> jwst_core::identity::Result<()> {
/// let owner = UserIdentity::from_passphrase("owner-passphrase", None).await?;
/// let owner_user_id = owner.user_id();
/// let context = TenantContext::cloud(owner, "org_456", TenantRole::Owner)?;
/// let mut perms = DocumentPermissions::new(owner_user_id.clone());
///
/// perms.grant_user("user_123", Permission::Write, owner_user_id.clone())?;
/// perms.grant_tenant(
///     TenantId::new("org_456")?,
///     Permission::Read,
///     owner_user_id.clone(),
/// )?;
///
/// if perms.can_write(&context) {
///     // Proceed with write
/// }
///
/// perms.revoke_user("user_123", owner_user_id)?;
/// # Ok(())
/// # }
/// ```
use std::collections::HashMap;

use super::{IdentityError, Result, TenantContext, TenantId};

/// Permission level for document access
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Permission {
    /// No access
    None,
    /// Can read document
    Read,
    /// Can read and write document
    Write,
    /// Can read, write, and manage permissions
    Admin,
    /// Full control (delete, transfer ownership)
    Owner,
}

impl Permission {
    /// Returns true if this permission allows reading
    pub fn can_read(&self) -> bool {
        matches!(
            self,
            Permission::Read | Permission::Write | Permission::Admin | Permission::Owner
        )
    }

    /// Returns true if this permission allows writing
    pub fn can_write(&self) -> bool {
        matches!(self, Permission::Write | Permission::Admin | Permission::Owner)
    }

    /// Returns true if this permission allows managing permissions
    pub fn can_admin(&self) -> bool {
        matches!(self, Permission::Admin | Permission::Owner)
    }

    /// Returns true if this is owner permission
    pub fn is_owner(&self) -> bool {
        matches!(self, Permission::Owner)
    }
}

/// Access control entry
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccessControlEntry {
    /// Permission level
    permission: Permission,
    /// When this permission was granted
    granted_at: DateTime<Utc>,
    /// Who granted this permission
    granted_by: String,
}

/// Document permissions manager
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentPermissions {
    /// Document owner (always has full access)
    owner_user_id: String,

    /// User-specific permissions
    user_permissions: HashMap<String, AccessControlEntry>,

    /// Tenant-specific permissions (for cloud mode)
    tenant_permissions: HashMap<String, AccessControlEntry>,

    /// Public access level (None = private)
    public_access: Permission,

    /// When the document was created
    created_at: DateTime<Utc>,

    /// Audit log of permission changes
    audit_log: Vec<AuditEntry>,
}

/// Audit entry for permission changes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Timestamp of the change
    timestamp: DateTime<Utc>,
    /// User who made the change
    actor: String,
    /// Type of change
    action: AuditAction,
    /// Target of the change (user_id or tenant_id)
    target: String,
    /// Old permission (if any)
    old_permission: Option<Permission>,
    /// New permission (if any)
    new_permission: Option<Permission>,
}

/// Audit action types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuditAction {
    /// Document created
    Created,
    /// Permission granted
    Grant,
    /// Permission revoked
    Revoke,
    /// Permission modified
    Modify,
    /// Ownership transferred
    TransferOwnership,
    /// Document deleted
    Deleted,
}

impl DocumentPermissions {
    /// Creates new document permissions with owner
    pub fn new(owner_user_id: impl Into<String>) -> Self {
        let owner_user_id = owner_user_id.into();
        let now = Utc::now();

        Self {
            owner_user_id: owner_user_id.clone(),
            user_permissions: HashMap::new(),
            tenant_permissions: HashMap::new(),
            public_access: Permission::None,
            created_at: now,
            audit_log: vec![AuditEntry {
                timestamp: now,
                actor: owner_user_id.clone(),
                action: AuditAction::Created,
                target: owner_user_id,
                old_permission: None,
                new_permission: Some(Permission::Owner),
            }],
        }
    }

    /// Returns the document owner
    pub fn owner(&self) -> &str {
        &self.owner_user_id
    }

    /// Returns creation timestamp
    pub fn created_at(&self) -> DateTime<Utc> {
        self.created_at
    }

    /// Grants permission to a user
    pub fn grant_user(
        &mut self,
        user_id: impl Into<String>,
        permission: Permission,
        granted_by: impl Into<String>,
    ) -> Result<()> {
        if permission == Permission::Owner {
            return Err(IdentityError::PermissionDenied(
                "Cannot grant Owner permission. Use transfer_ownership instead".to_string(),
            ));
        }

        let user_id = user_id.into();
        let granted_by = granted_by.into();
        let now = Utc::now();

        let old_permission = self.user_permissions.get(&user_id).map(|e| e.permission);

        self.user_permissions.insert(
            user_id.clone(),
            AccessControlEntry {
                permission,
                granted_at: now,
                granted_by: granted_by.clone(),
            },
        );

        self.audit_log.push(AuditEntry {
            timestamp: now,
            actor: granted_by,
            action: if old_permission.is_some() {
                AuditAction::Modify
            } else {
                AuditAction::Grant
            },
            target: user_id,
            old_permission,
            new_permission: Some(permission),
        });

        Ok(())
    }

    /// Grants permission to a tenant (cloud mode)
    pub fn grant_tenant(
        &mut self,
        tenant_id: TenantId,
        permission: Permission,
        granted_by: impl Into<String>,
    ) -> Result<()> {
        if permission == Permission::Owner {
            return Err(IdentityError::PermissionDenied(
                "Cannot grant Owner permission to tenant".to_string(),
            ));
        }

        let tenant_id_str = tenant_id.as_str().to_string();
        let granted_by = granted_by.into();
        let now = Utc::now();

        let old_permission = self.tenant_permissions.get(&tenant_id_str).map(|e| e.permission);

        self.tenant_permissions.insert(
            tenant_id_str.clone(),
            AccessControlEntry {
                permission,
                granted_at: now,
                granted_by: granted_by.clone(),
            },
        );

        self.audit_log.push(AuditEntry {
            timestamp: now,
            actor: granted_by,
            action: if old_permission.is_some() {
                AuditAction::Modify
            } else {
                AuditAction::Grant
            },
            target: format!("tenant:{}", tenant_id_str),
            old_permission,
            new_permission: Some(permission),
        });

        Ok(())
    }

    /// Revokes user permission
    pub fn revoke_user(&mut self, user_id: &str, revoked_by: impl Into<String>) -> Result<()> {
        let old_permission = self.user_permissions.remove(user_id).map(|e| e.permission);

        if old_permission.is_none() {
            return Err(IdentityError::InvalidInput(
                "User has no permissions to revoke".to_string(),
            ));
        }

        self.audit_log.push(AuditEntry {
            timestamp: Utc::now(),
            actor: revoked_by.into(),
            action: AuditAction::Revoke,
            target: user_id.to_string(),
            old_permission,
            new_permission: None,
        });

        Ok(())
    }

    /// Revokes tenant permission
    pub fn revoke_tenant(&mut self, tenant_id: &TenantId, revoked_by: impl Into<String>) -> Result<()> {
        let tenant_id_str = tenant_id.as_str();
        let old_permission = self.tenant_permissions.remove(tenant_id_str).map(|e| e.permission);

        if old_permission.is_none() {
            return Err(IdentityError::InvalidInput(
                "Tenant has no permissions to revoke".to_string(),
            ));
        }

        self.audit_log.push(AuditEntry {
            timestamp: Utc::now(),
            actor: revoked_by.into(),
            action: AuditAction::Revoke,
            target: format!("tenant:{}", tenant_id_str),
            old_permission,
            new_permission: None,
        });

        Ok(())
    }

    /// Sets public access level
    pub fn set_public_access(&mut self, permission: Permission, set_by: impl Into<String>) -> Result<()> {
        if permission == Permission::Owner || permission == Permission::Admin {
            return Err(IdentityError::PermissionDenied(
                "Cannot grant Owner or Admin permission publicly".to_string(),
            ));
        }

        let old_permission = self.public_access;
        self.public_access = permission;

        self.audit_log.push(AuditEntry {
            timestamp: Utc::now(),
            actor: set_by.into(),
            action: AuditAction::Modify,
            target: "public".to_string(),
            old_permission: Some(old_permission),
            new_permission: Some(permission),
        });

        Ok(())
    }

    /// Transfers ownership to another user
    pub fn transfer_ownership(
        &mut self,
        new_owner_user_id: impl Into<String>,
        transferred_by: impl Into<String>,
    ) -> Result<()> {
        let new_owner = new_owner_user_id.into();
        let transferred_by = transferred_by.into();
        let old_owner = self.owner_user_id.clone();

        // Remove new owner from explicit permissions (now owner)
        self.user_permissions.remove(&new_owner);

        // Add old owner as Admin
        self.user_permissions.insert(
            old_owner.clone(),
            AccessControlEntry {
                permission: Permission::Admin,
                granted_at: Utc::now(),
                granted_by: transferred_by.clone(),
            },
        );

        self.owner_user_id = new_owner.clone();

        self.audit_log.push(AuditEntry {
            timestamp: Utc::now(),
            actor: transferred_by,
            action: AuditAction::TransferOwnership,
            target: format!("{} -> {}", old_owner, new_owner),
            old_permission: Some(Permission::Owner),
            new_permission: Some(Permission::Owner),
        });

        Ok(())
    }

    /// Gets effective permission for a context
    pub fn get_permission(&self, context: &TenantContext) -> Permission {
        let user_id = context.identity().user_id();

        // Check if owner
        if user_id == self.owner_user_id {
            return Permission::Owner;
        }

        // Check explicit user permission
        if let Some(entry) = self.user_permissions.get(&user_id) {
            return entry.permission;
        }

        // Check tenant permission (cloud mode)
        if let Some(tenant_id) = context.tenant_id() {
            if let Some(entry) = self.tenant_permissions.get(tenant_id.as_str()) {
                return entry.permission;
            }
        }

        // Fall back to public access
        self.public_access
    }

    /// Checks if context can read document
    pub fn can_read(&self, context: &TenantContext) -> bool {
        self.get_permission(context).can_read()
    }

    /// Checks if context can write document
    pub fn can_write(&self, context: &TenantContext) -> bool {
        self.get_permission(context).can_write()
    }

    /// Checks if context can manage permissions
    pub fn can_admin(&self, context: &TenantContext) -> bool {
        self.get_permission(context).can_admin()
    }

    /// Checks if context is owner
    pub fn is_owner(&self, context: &TenantContext) -> bool {
        context.identity().user_id() == self.owner_user_id
    }

    /// Lists all users with permissions
    pub fn list_user_permissions(&self) -> Vec<(String, Permission)> {
        self.user_permissions
            .iter()
            .map(|(user, entry)| (user.clone(), entry.permission))
            .collect()
    }

    /// Lists all tenants with permissions
    pub fn list_tenant_permissions(&self) -> Vec<(String, Permission)> {
        self.tenant_permissions
            .iter()
            .map(|(tenant, entry)| (tenant.clone(), entry.permission))
            .collect()
    }

    /// Returns public access level
    pub fn public_access(&self) -> Permission {
        self.public_access
    }

    /// Returns audit log
    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit_log
    }

    /// Returns audit log filtered by actor
    pub fn audit_log_by_actor(&self, actor: &str) -> Vec<&AuditEntry> {
        self.audit_log.iter().filter(|e| e.actor == actor).collect()
    }

    /// Returns audit log filtered by date range
    pub fn audit_log_by_date(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<&AuditEntry> {
        self.audit_log
            .iter()
            .filter(|e| e.timestamp >= start && e.timestamp <= end)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::UserIdentity;

    #[tokio::test]
    async fn test_document_permissions_owner() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let perms = DocumentPermissions::new(owner.user_id());
        let context = TenantContext::local(owner.clone());

        assert_eq!(perms.owner(), owner.user_id());
        assert!(perms.is_owner(&context));
        assert!(perms.can_read(&context));
        assert!(perms.can_write(&context));
        assert!(perms.can_admin(&context));
    }

    #[tokio::test]
    async fn test_grant_and_check_user_permission() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let user = UserIdentity::from_passphrase("user-pass-long", None).await.unwrap();

        let mut perms = DocumentPermissions::new(owner.user_id());
        let user_context = TenantContext::local(user.clone());

        // Initially no access
        assert!(!perms.can_read(&user_context));

        // Grant read permission
        perms
            .grant_user(user.user_id(), Permission::Read, owner.user_id())
            .unwrap();

        assert!(perms.can_read(&user_context));
        assert!(!perms.can_write(&user_context));

        // Grant write permission
        perms
            .grant_user(user.user_id(), Permission::Write, owner.user_id())
            .unwrap();

        assert!(perms.can_write(&user_context));
        assert!(!perms.can_admin(&user_context));
    }

    #[tokio::test]
    async fn test_revoke_permission() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let user = UserIdentity::from_passphrase("user-pass-long", None).await.unwrap();

        let mut perms = DocumentPermissions::new(owner.user_id());

        perms
            .grant_user(user.user_id(), Permission::Write, owner.user_id())
            .unwrap();

        let user_context = TenantContext::local(user.clone());
        assert!(perms.can_write(&user_context));

        perms.revoke_user(&user.user_id(), owner.user_id()).unwrap();
        assert!(!perms.can_write(&user_context));
    }

    #[tokio::test]
    async fn test_tenant_permissions() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let user = UserIdentity::from_passphrase("user-pass-long", None).await.unwrap();

        let mut perms = DocumentPermissions::new(owner.user_id());
        let tenant_id = TenantId::new("org_123").unwrap();

        // Grant tenant-level permission
        perms
            .grant_tenant(tenant_id.clone(), Permission::Read, owner.user_id())
            .unwrap();

        // User in that tenant can read
        let user_context = TenantContext::cloud(user, "org_123", super::super::TenantRole::Member).unwrap();

        assert!(perms.can_read(&user_context));
        assert!(!perms.can_write(&user_context));
    }

    #[tokio::test]
    async fn test_public_access() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let user = UserIdentity::from_passphrase("user-pass-long", None).await.unwrap();

        let mut perms = DocumentPermissions::new(owner.user_id());
        let user_context = TenantContext::local(user);

        // Initially no access
        assert!(!perms.can_read(&user_context));

        // Set public read access
        perms.set_public_access(Permission::Read, owner.user_id()).unwrap();

        assert!(perms.can_read(&user_context));
        assert!(!perms.can_write(&user_context));
    }

    #[tokio::test]
    async fn test_transfer_ownership() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let new_owner = UserIdentity::from_passphrase("new-owner-pass-long", None)
            .await
            .unwrap();

        let mut perms = DocumentPermissions::new(owner.user_id());

        perms.transfer_ownership(new_owner.user_id(), owner.user_id()).unwrap();

        let new_owner_context = TenantContext::local(new_owner.clone());
        assert!(perms.is_owner(&new_owner_context));

        let old_owner_context = TenantContext::local(owner);
        assert!(!perms.is_owner(&old_owner_context));
        assert!(perms.can_admin(&old_owner_context)); // Still has admin
    }

    #[test]
    fn test_permission_hierarchy() {
        assert!(Permission::Owner > Permission::Admin);
        assert!(Permission::Admin > Permission::Write);
        assert!(Permission::Write > Permission::Read);
        assert!(Permission::Read > Permission::None);

        assert!(Permission::Owner.can_read());
        assert!(Permission::Owner.can_write());
        assert!(Permission::Owner.can_admin());

        assert!(Permission::Read.can_read());
        assert!(!Permission::Read.can_write());
        assert!(!Permission::Read.can_admin());
    }

    #[tokio::test]
    async fn test_audit_log() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let user = UserIdentity::from_passphrase("user-pass-long", None).await.unwrap();

        let mut perms = DocumentPermissions::new(owner.user_id());

        // Check creation logged
        assert_eq!(perms.audit_log().len(), 1);
        assert!(matches!(perms.audit_log()[0].action, AuditAction::Created));

        // Grant permission
        perms
            .grant_user(user.user_id(), Permission::Write, owner.user_id())
            .unwrap();

        assert_eq!(perms.audit_log().len(), 2);

        // Revoke permission
        perms.revoke_user(&user.user_id(), owner.user_id()).unwrap();

        assert_eq!(perms.audit_log().len(), 3);
        assert!(matches!(perms.audit_log()[2].action, AuditAction::Revoke));
    }

    #[tokio::test]
    async fn test_cannot_grant_owner_permission() {
        let owner = UserIdentity::from_passphrase("owner-pass-long", None).await.unwrap();

        let user = UserIdentity::from_passphrase("user-pass-long", None).await.unwrap();

        let mut perms = DocumentPermissions::new(owner.user_id());

        let result = perms.grant_user(user.user_id(), Permission::Owner, owner.user_id());

        assert!(result.is_err());
    }
}
