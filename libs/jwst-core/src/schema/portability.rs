use serde::{Deserialize, Serialize};

use super::current_timestamp;
use super::errors::SchemaError;
use super::registry::SchemaRegistry;

/// Portable package containing schemas for cross-environment transfer
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaPackage {
    /// Registry snapshot (schemas without runtime migrations)
    pub registry: SchemaRegistry,

    /// Package metadata
    pub metadata: PackageMetadata,

    /// Format version for future compatibility
    pub format_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageMetadata {
    /// When package was created
    pub created_at: u64,

    /// Who created the package
    pub created_by: String,

    /// Source environment (local/cloud)
    pub source_environment: String,

    /// Package checksum for integrity verification
    pub checksum: String,

    /// Optional description
    pub description: String,
}

impl SchemaPackage {
    /// Create new package from registry
    pub fn new(registry: SchemaRegistry, created_by: String, source_env: String) -> Self {
        let checksum = Self::compute_checksum(&registry);

        Self {
            registry,
            metadata: PackageMetadata {
                created_at: current_timestamp(),
                created_by,
                source_environment: source_env,
                checksum,
                description: String::new(),
            },
            format_version: 1,
        }
    }

    /// Create package with description
    pub fn with_description(mut self, description: String) -> Self {
        self.metadata.description = description;
        self
    }

    /// Serialize to bytes (JSON format)
    pub fn to_bytes(&self) -> Result<Vec<u8>, SchemaError> {
        let json = self.to_json()?;
        Ok(json.into_bytes())
    }

    /// Deserialize from bytes
    pub fn from_bytes(data: &[u8]) -> Result<Self, SchemaError> {
        let json =
            std::str::from_utf8(data).map_err(|e| SchemaError::InvalidSchema(format!("Invalid UTF-8: {}", e)))?;
        Self::from_json(json)
    }

    /// Serialize to JSON (human-readable)
    pub fn to_json(&self) -> Result<String, SchemaError> {
        serde_json::to_string_pretty(self).map_err(|e| SchemaError::InvalidSchema(e.to_string()))
    }

    /// Deserialize from JSON
    pub fn from_json(json: &str) -> Result<Self, SchemaError> {
        serde_json::from_str(json).map_err(|e| SchemaError::InvalidSchema(e.to_string()))
    }

    /// Verify package integrity
    pub fn verify(&self) -> Result<(), SchemaError> {
        let computed = Self::compute_checksum(&self.registry);
        if computed != self.metadata.checksum {
            return Err(SchemaError::InvalidSchema(format!(
                "Package checksum mismatch: expected {}, got {}",
                self.metadata.checksum, computed
            )));
        }
        Ok(())
    }

    /// Compute checksum for integrity verification
    fn compute_checksum(registry: &SchemaRegistry) -> String {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();

        // Hash all schema names and versions
        let info_list = registry.list();
        for info in info_list {
            info.name.hash(&mut hasher);
            info.active_version.hash(&mut hasher);
        }

        format!("{:x}", hasher.finish())
    }
}

/// Strategy for merging registries when importing
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeStrategy {
    /// Keep local schemas, only import new ones
    LocalWins,

    /// Overwrite with remote schemas
    RemoteWins,

    /// Merge all versions (superset)
    MergeVersions,

    /// Fail on conflicts (manual resolution required)
    FailOnConflict,
}

impl SchemaRegistry {
    /// Export registry to portable package
    pub fn export(&self, created_by: String, source_env: String) -> SchemaPackage {
        SchemaPackage::new(self.clone(), created_by, source_env)
    }

    /// Import registry from package
    pub fn import(&mut self, package: SchemaPackage, strategy: MergeStrategy) -> Result<ImportResult, SchemaError> {
        // Verify package integrity
        package.verify()?;

        let mut result = ImportResult {
            schemas_added: 0,
            schemas_updated: 0,
            schemas_unchanged: 0,
            conflicts: Vec::new(),
        };

        for (name, remote_versions) in package.registry.schemas {
            match self.schemas.get(&name) {
                Some(_local_versions) => {
                    // Schema exists in both
                    let remote_active = package.registry.active_versions.get(&name).copied().unwrap_or(1);
                    let local_active = self.active_versions.get(&name).copied().unwrap_or(1);

                    if remote_active == local_active {
                        result.schemas_unchanged += 1;
                        continue;
                    }

                    match strategy {
                        MergeStrategy::LocalWins => {
                            // Keep local version
                            result.schemas_unchanged += 1;
                        }
                        MergeStrategy::RemoteWins => {
                            // Overwrite with remote
                            self.schemas.insert(name.clone(), remote_versions.clone());
                            self.active_versions.insert(name, remote_active);
                            result.schemas_updated += 1;
                        }
                        MergeStrategy::MergeVersions => {
                            // Merge all versions
                            let local = self.schemas.get_mut(&name).unwrap();
                            for (version, def) in remote_versions.versions {
                                local.versions.entry(version).or_insert(def);
                            }
                            // Use higher version number
                            if remote_active > local_active {
                                self.active_versions.insert(name, remote_active);
                            }
                            result.schemas_updated += 1;
                        }
                        MergeStrategy::FailOnConflict => {
                            // Record conflict
                            result.conflicts.push(SchemaConflict {
                                schema_name: name.clone(),
                                local_version: local_active,
                                remote_version: remote_active,
                            });
                        }
                    }
                }
                None => {
                    // New schema from remote
                    self.schemas.insert(name.clone(), remote_versions);
                    if let Some(&version) = package.registry.active_versions.get(&name) {
                        self.active_versions.insert(name, version);
                    }
                    result.schemas_added += 1;
                }
            }
        }

        // If conflicts and strategy is FailOnConflict, return error
        if !result.conflicts.is_empty() && strategy == MergeStrategy::FailOnConflict {
            return Err(SchemaError::InvalidSchema(format!(
                "Import failed: {} schema conflicts detected",
                result.conflicts.len()
            )));
        }

        self.update_checksum();

        Ok(result)
    }

    /// Check compatibility with another registry
    pub fn is_compatible_with(&self, other: &SchemaRegistry) -> bool {
        // Get all schema names from both
        let local_names: std::collections::HashSet<_> = self.schemas.keys().collect();
        let remote_names: std::collections::HashSet<_> = other.schemas.keys().collect();

        // Check if any schema exists in both with incompatible versions
        for name in local_names.intersection(&remote_names) {
            let local_versions = &self.schemas[*name].versions;
            let remote_versions = &other.schemas[*name].versions;

            // Check if there's any version overlap
            let has_overlap = local_versions.keys().any(|v| remote_versions.contains_key(v));

            if !has_overlap {
                return false;
            }
        }

        true
    }

    /// Compute diff between registries
    pub fn diff(&self, other: &SchemaRegistry) -> SchemaDiff {
        let mut new_schemas = Vec::new();
        let mut updated_schemas = Vec::new();
        let mut deleted_schemas = Vec::new();
        let mut conflicts = Vec::new();

        // Find new and updated schemas
        for name in other.schemas.keys() {
            if let Some(_local_versions) = self.schemas.get(name) {
                let remote_active = other.active_versions.get(name).copied().unwrap_or(1);
                let local_active = self.active_versions.get(name).copied().unwrap_or(1);

                if remote_active != local_active {
                    if remote_active > local_active {
                        updated_schemas.push(name.clone());
                    } else {
                        conflicts.push(SchemaConflict {
                            schema_name: name.clone(),
                            local_version: local_active,
                            remote_version: remote_active,
                        });
                    }
                }
            } else {
                new_schemas.push(name.clone());
            }
        }

        // Find deleted schemas
        for name in self.schemas.keys() {
            if !other.schemas.contains_key(name) {
                deleted_schemas.push(name.clone());
            }
        }

        SchemaDiff {
            new_schemas,
            updated_schemas,
            deleted_schemas,
            conflicts,
        }
    }
}

/// Result of importing schemas
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub schemas_added: usize,
    pub schemas_updated: usize,
    pub schemas_unchanged: usize,
    pub conflicts: Vec<SchemaConflict>,
}

/// Schema conflict between local and remote
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaConflict {
    pub schema_name: String,
    pub local_version: u32,
    pub remote_version: u32,
}

/// Diff between two registries
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaDiff {
    pub new_schemas: Vec<String>,
    pub updated_schemas: Vec<String>,
    pub deleted_schemas: Vec<String>,
    pub conflicts: Vec<SchemaConflict>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::migration::{Migration, MigrationChain, MigrationComplexity};
    use serde_json::json;

    #[test]
    fn test_package_creation() {
        let mut registry = SchemaRegistry::new();
        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_test".to_string(),
            )
            .unwrap();

        let package = registry.export("user_test".to_string(), "local".to_string());

        assert_eq!(package.metadata.source_environment, "local");
        assert_eq!(package.metadata.created_by, "user_test");
        assert_eq!(package.format_version, 1);
    }

    #[test]
    fn test_package_bytes_serialization() {
        let mut registry = SchemaRegistry::new();
        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_test".to_string(),
            )
            .unwrap();

        let package = registry.export("user_test".to_string(), "local".to_string());
        let bytes = package.to_bytes().unwrap();
        let restored = SchemaPackage::from_bytes(&bytes).unwrap();

        assert_eq!(restored.registry.count(), 1);
        assert!(restored.registry.exists("users"));
    }

    #[test]
    fn test_package_json_serialization() {
        let mut registry = SchemaRegistry::new();
        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_test".to_string(),
            )
            .unwrap();

        let package = registry.export("user_test".to_string(), "local".to_string());
        let json_str = package.to_json().unwrap();
        let restored = SchemaPackage::from_json(&json_str).unwrap();

        assert_eq!(restored.registry.count(), 1);
        assert!(restored.registry.exists("users"));
    }

    #[test]
    fn test_package_verification() {
        let mut registry = SchemaRegistry::new();
        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_test".to_string(),
            )
            .unwrap();

        let package = registry.export("user_test".to_string(), "local".to_string());
        assert!(package.verify().is_ok());
    }

    #[test]
    fn test_import_local_wins() {
        let mut local = SchemaRegistry::new();
        local
            .create(
                "users".to_string(),
                json!({ "type": "object", "properties": { "name": { "type": "string" } } }),
                "user_local".to_string(),
            )
            .unwrap();

        let mut remote = SchemaRegistry::new();
        remote
            .create(
                "users".to_string(),
                json!({ "type": "object", "properties": { "email": { "type": "string" } } }),
                "user_remote".to_string(),
            )
            .unwrap();

        let package = remote.export("user_remote".to_string(), "cloud".to_string());
        let result = local.import(package, MergeStrategy::LocalWins).unwrap();

        assert_eq!(result.schemas_unchanged, 1);
        assert_eq!(result.schemas_added, 0);
    }

    #[test]
    fn test_import_remote_wins() {
        let mut local = SchemaRegistry::new();
        local
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_local".to_string(),
            )
            .unwrap();

        let mut remote = SchemaRegistry::new();
        remote
            .create(
                "users".to_string(),
                json!({ "type": "object", "properties": { "email": { "type": "string" } } }),
                "user_remote".to_string(),
            )
            .unwrap();

        // Add a version to remote so it differs from local
        remote
            .add_version(
                "users",
                json!({ "type": "object", "properties": { "email": { "type": "string" }, "name": { "type": "string" } } }),
                "user_remote".to_string(),
                "Added name field".to_string(),
            )
            .unwrap();

        let package = remote.export("user_remote".to_string(), "cloud".to_string());
        let result = local.import(package, MergeStrategy::RemoteWins).unwrap();

        assert_eq!(result.schemas_updated, 1);
        assert_eq!(local.get_active("users").unwrap().version, 2);
    }

    #[test]
    fn test_import_new_schema() {
        let mut local = SchemaRegistry::new();

        let mut remote = SchemaRegistry::new();
        remote
            .create(
                "products".to_string(),
                json!({ "type": "object" }),
                "user_remote".to_string(),
            )
            .unwrap();

        let package = remote.export("user_remote".to_string(), "cloud".to_string());
        let result = local.import(package, MergeStrategy::LocalWins).unwrap();

        assert_eq!(result.schemas_added, 1);
        assert!(local.exists("products"));
    }

    #[test]
    fn test_import_fail_on_conflict() {
        let mut local = SchemaRegistry::new();
        local
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_local".to_string(),
            )
            .unwrap();

        local
            .add_version(
                "users",
                json!({ "type": "object", "properties": { "name": { "type": "string" } } }),
                "user_local".to_string(),
                "Added name".to_string(),
            )
            .unwrap();

        let mut remote = SchemaRegistry::new();
        remote
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_remote".to_string(),
            )
            .unwrap();

        let package = remote.export("user_remote".to_string(), "cloud".to_string());
        let result = local.import(package, MergeStrategy::FailOnConflict);

        assert!(result.is_err());
    }

    #[test]
    fn test_compatibility_check() {
        let mut registry1 = SchemaRegistry::new();
        registry1
            .create("users".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();

        let mut registry2 = SchemaRegistry::new();
        registry2
            .create("users".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();

        assert!(registry1.is_compatible_with(&registry2));
    }

    #[test]
    fn test_self_import() {
        let mut registry = SchemaRegistry::new();
        registry
            .create("users".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();

        // Export and re-import into same registry
        let package = registry.export("user".to_string(), "local".to_string());
        let result = registry.import(package, MergeStrategy::LocalWins).unwrap();

        // Should recognize no changes
        assert_eq!(result.schemas_unchanged, 1);
        assert_eq!(result.schemas_added, 0);
        assert_eq!(result.schemas_updated, 0);
    }

    #[test]
    fn test_migration_error_propagation() {
        let migration = Migration::custom(
            1,
            2,
            "failing migration".to_string(),
            Box::new(|_| Err("Test error".to_string())),
            MigrationComplexity::Complex,
        );

        let chain = MigrationChain::empty().add(migration);
        let data = json!({ "test": "value" });
        let result = chain.apply(data);

        assert!(result.is_err());
        let error = result.unwrap_err();
        assert!(error.contains("Test error"));
        assert!(error.contains("Migration 0"));
    }

    #[test]
    fn test_invalid_checksum() {
        let mut registry = SchemaRegistry::new();
        registry
            .create("users".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();

        let mut package = registry.export("user".to_string(), "local".to_string());

        // Corrupt the checksum
        package.metadata.checksum = "invalid_checksum".to_string();

        // Verification should fail
        assert!(package.verify().is_err());
    }

    #[test]
    fn test_diff_calculation() {
        let mut local = SchemaRegistry::new();
        local
            .create("users".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();

        let mut remote = SchemaRegistry::new();
        remote
            .create("users".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();
        remote
            .add_version(
                "users",
                json!({ "type": "object", "properties": { "name": { "type": "string" } } }),
                "user".to_string(),
                "Added name".to_string(),
            )
            .unwrap();
        remote
            .create("products".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();

        let diff = local.diff(&remote);

        assert_eq!(diff.new_schemas.len(), 1);
        assert_eq!(diff.updated_schemas.len(), 1);
        assert!(diff.new_schemas.contains(&"products".to_string()));
        assert!(diff.updated_schemas.contains(&"users".to_string()));
    }
}
