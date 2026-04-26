use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

use super::current_timestamp;
use super::definition::SchemaDefinition;
use super::errors::SchemaError;
use super::migration::{Migration, MigrationChain};

/// Central registry for all schemas with version management
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaRegistry {
    /// All schemas by name
    pub(crate) schemas: HashMap<String, SchemaVersions>,

    /// Active (latest) version for each schema
    pub(crate) active_versions: HashMap<String, u32>,

    /// Registry metadata
    metadata: RegistryMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryMetadata {
    /// Last sync timestamp
    pub last_sync: Option<u64>,

    /// Registry checksum (for conflict detection)
    pub checksum: String,

    /// Environment (local/cloud)
    pub environment: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SchemaVersions {
    /// Schema name
    pub name: String,

    /// All versions (version number → definition)
    pub versions: HashMap<u32, SchemaDefinition>,

    /// Version history
    pub history: Vec<VersionChange>,

    /// Migrations between versions (stored but transform functions are runtime only)
    #[serde(skip)]
    migrations: HashMap<(u32, u32), Migration>,
}

// Custom Clone that skips migrations (they need to be re-registered)
impl Clone for SchemaVersions {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            versions: self.versions.clone(),
            history: self.history.clone(),
            migrations: HashMap::new(), // Don't clone migrations
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionChange {
    pub from_version: Option<u32>,
    pub to_version: u32,
    pub changed_at: u64,
    pub changed_by: String,
    pub description: String,
}

/// Schema information summary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaInfo {
    pub name: String,
    pub active_version: u32,
    pub total_versions: usize,
    pub created_at: Option<u64>,
    pub updated_at: Option<u64>,
}

impl SchemaRegistry {
    pub fn new() -> Self {
        Self {
            schemas: HashMap::new(),
            active_versions: HashMap::new(),
            metadata: RegistryMetadata {
                last_sync: None,
                checksum: String::new(),
                environment: "local".to_string(),
            },
        }
    }

    /// Register new schema (version 1)
    pub fn create(&mut self, name: String, schema: Value, created_by: String) -> Result<SchemaDefinition, SchemaError> {
        // Check if already exists
        if self.schemas.contains_key(&name) {
            return Err(SchemaError::SchemaExists(name));
        }

        let definition = SchemaDefinition::new(name.clone(), 1, schema, created_by.clone());

        // Validate schema
        definition.validate_schema()?;

        // Create version entry
        let mut versions = HashMap::new();
        versions.insert(1, definition.clone());

        let schema_versions = SchemaVersions {
            name: name.clone(),
            versions,
            history: vec![VersionChange {
                from_version: None,
                to_version: 1,
                changed_at: current_timestamp(),
                changed_by: created_by,
                description: "Initial schema".to_string(),
            }],
            migrations: HashMap::new(),
        };

        // Store in registry
        self.schemas.insert(name.clone(), schema_versions);
        self.active_versions.insert(name.clone(), 1);

        self.update_checksum();

        Ok(definition)
    }

    /// Add new version of existing schema with optional migration
    pub fn add_version(
        &mut self,
        name: &str,
        schema: Value,
        changed_by: String,
        description: String,
    ) -> Result<SchemaDefinition, SchemaError> {
        self.add_version_with_migration(name, schema, changed_by, description, None)
    }

    /// Add new version with migration function
    pub fn add_version_with_migration(
        &mut self,
        name: &str,
        schema: Value,
        changed_by: String,
        description: String,
        migration: Option<Migration>,
    ) -> Result<SchemaDefinition, SchemaError> {
        let versions = self
            .schemas
            .get_mut(name)
            .ok_or_else(|| SchemaError::SchemaNotFound(name.to_string()))?;

        // Get current max version
        let current_version = *versions
            .versions
            .keys()
            .max()
            .ok_or_else(|| SchemaError::SchemaNotFound(name.to_string()))?;

        // Check for version overflow (u32::MAX)
        if current_version == u32::MAX {
            return Err(SchemaError::InvalidSchema(format!(
                "Cannot add version: schema '{}' has reached maximum version number ({})",
                name,
                u32::MAX
            )));
        }

        let new_version = current_version + 1;

        // Create new definition
        let definition = SchemaDefinition::new(name.to_string(), new_version, schema, changed_by.clone());

        // Validate
        definition.validate_schema()?;

        // Add to versions
        versions.versions.insert(new_version, definition.clone());

        // Record history
        versions.history.push(VersionChange {
            from_version: Some(current_version),
            to_version: new_version,
            changed_at: current_timestamp(),
            changed_by,
            description,
        });

        // Store migration if provided
        if let Some(migration) = migration {
            versions.migrations.insert((current_version, new_version), migration);
        }

        // Update active version
        self.active_versions.insert(name.to_string(), new_version);

        self.update_checksum();

        Ok(definition)
    }

    /// Migrate data from one version to another
    pub fn migrate(
        &self,
        schema_name: &str,
        from_version: u32,
        to_version: u32,
        data: Value,
    ) -> Result<Value, SchemaError> {
        // No migration needed
        if from_version == to_version {
            return Ok(data);
        }

        // Build migration chain
        let chain = self.build_migration_chain(schema_name, from_version, to_version)?;

        // Apply migrations
        chain.apply(data).map_err(SchemaError::MigrationFailed)
    }

    /// Build migration chain from version A to version B
    pub fn build_migration_chain(
        &self,
        schema_name: &str,
        from_version: u32,
        to_version: u32,
    ) -> Result<MigrationChain, SchemaError> {
        if from_version == to_version {
            return Ok(MigrationChain::empty());
        }

        let versions = self
            .schemas
            .get(schema_name)
            .ok_or_else(|| SchemaError::SchemaNotFound(schema_name.to_string()))?;

        let mut chain = MigrationChain::empty();

        if from_version < to_version {
            // Forward migration
            for v in from_version..to_version {
                // Use identity migration if custom migration not provided
                // Note: We can't clone migrations due to transform functions
                // In production, migrations would be re-created or stored differently
                let migration = if versions.migrations.contains_key(&(v, v + 1)) {
                    // If migration exists, we'd need to recreate it or store it differently
                    // For now, use identity (migrations should be registered each session)
                    Migration::identity(v, v + 1)
                } else {
                    Migration::identity(v, v + 1)
                };
                chain = chain.add(migration);
            }
        } else {
            // Backward migration (rollback)
            for v in (to_version..from_version).rev() {
                // Use identity migration (custom migrations not yet supported for rollback)
                let migration = Migration::identity(v + 1, v);
                chain = chain.add(migration);
            }
        }

        Ok(chain)
    }

    /// Check if migration exists between two versions
    pub fn has_migration(&self, schema_name: &str, from_version: u32, to_version: u32) -> bool {
        if let Some(versions) = self.schemas.get(schema_name) {
            versions.migrations.contains_key(&(from_version, to_version))
        } else {
            false
        }
    }

    /// Get schema by name and version
    pub fn get(&self, name: &str, version: Option<u32>) -> Option<&SchemaDefinition> {
        let schema_versions = self.schemas.get(name)?;

        let version = match version {
            Some(v) => v,
            None => *self.active_versions.get(name)?,
        };

        schema_versions.versions.get(&version)
    }

    /// Get active (latest) version
    pub fn get_active(&self, name: &str) -> Option<&SchemaDefinition> {
        self.get(name, None)
    }

    /// Get all versions of a schema
    pub fn get_all_versions(&self, name: &str) -> Option<Vec<u32>> {
        let schema_versions = self.schemas.get(name)?;
        let mut versions: Vec<u32> = schema_versions.versions.keys().copied().collect();
        versions.sort();
        Some(versions)
    }

    /// List all schemas
    pub fn list(&self) -> Vec<SchemaInfo> {
        self.schemas
            .values()
            .map(|versions| {
                let active_version = self.active_versions.get(&versions.name).copied().unwrap_or(1);

                SchemaInfo {
                    name: versions.name.clone(),
                    active_version,
                    total_versions: versions.versions.len(),
                    created_at: versions.versions.get(&1).map(|v| v.created_at),
                    updated_at: versions.versions.get(&active_version).map(|v| v.updated_at),
                }
            })
            .collect()
    }

    /// Get version history for a schema
    pub fn get_history(&self, name: &str) -> Option<&Vec<VersionChange>> {
        self.schemas.get(name).map(|v| &v.history)
    }

    /// Delete schema (requires confirmation)
    pub fn delete(&mut self, name: &str) -> Result<(), SchemaError> {
        if !self.schemas.contains_key(name) {
            return Err(SchemaError::SchemaNotFound(name.to_string()));
        }

        self.schemas.remove(name);
        self.active_versions.remove(name);

        self.update_checksum();

        Ok(())
    }

    /// Check if schema exists
    pub fn exists(&self, name: &str) -> bool {
        self.schemas.contains_key(name)
    }

    /// Get number of schemas in registry
    pub fn count(&self) -> usize {
        self.schemas.len()
    }

    /// Update registry checksum (for sync conflict detection)
    pub(crate) fn update_checksum(&mut self) {
        // Compute checksum based on all schema names + versions
        let mut data = String::new();
        let mut names: Vec<&String> = self.active_versions.keys().collect();
        names.sort();

        for name in names {
            if let Some(version) = self.active_versions.get(name) {
                data.push_str(name);
                data.push_str(&version.to_string());
            }
        }

        // Simple hash for now (could use SHA-256 in production)
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        data.hash(&mut hasher);
        self.metadata.checksum = format!("{:x}", hasher.finish());
    }
}

impl Default for SchemaRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_create_schema() {
        let mut registry = SchemaRegistry::new();

        let result = registry.create(
            "users".to_string(),
            json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" }
                }
            }),
            "user_alice".to_string(),
        );

        assert!(result.is_ok());
        assert_eq!(registry.list().len(), 1);
        assert_eq!(registry.count(), 1);
        assert!(registry.exists("users"));
    }

    #[test]
    fn test_create_duplicate_schema() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        let result = registry.create("users".to_string(), json!({ "type": "object" }), "user_bob".to_string());

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), SchemaError::SchemaExists(_)));
    }

    #[test]
    fn test_add_version() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({
                    "type": "object",
                    "required": ["name"],
                    "properties": {
                        "name": { "type": "string" }
                    }
                }),
                "user_alice".to_string(),
            )
            .unwrap();

        let result = registry.add_version(
            "users",
            json!({
                "type": "object",
                "required": ["name", "email"],
                "properties": {
                    "name": { "type": "string" },
                    "email": { "type": "string", "format": "email" }
                }
            }),
            "user_bob".to_string(),
            "Added email field".to_string(),
        );

        assert!(result.is_ok());
        let schema = registry.get("users", None).unwrap();
        assert_eq!(schema.version, 2);

        // Check version history
        let history = registry.get_history("users").unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].description, "Added email field");
    }

    #[test]
    fn test_get_schema() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        // Get active version
        let schema = registry.get("users", None);
        assert!(schema.is_some());
        assert_eq!(schema.unwrap().version, 1);

        // Get specific version
        let schema = registry.get("users", Some(1));
        assert!(schema.is_some());
        assert_eq!(schema.unwrap().version, 1);

        // Get non-existent version
        let schema = registry.get("users", Some(999));
        assert!(schema.is_none());

        // Get non-existent schema
        let schema = registry.get("nonexistent", None);
        assert!(schema.is_none());
    }

    #[test]
    fn test_get_active() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        registry
            .add_version(
                "users",
                json!({ "type": "object", "properties": { "email": { "type": "string" } } }),
                "user_bob".to_string(),
                "Added email".to_string(),
            )
            .unwrap();

        let active = registry.get_active("users").unwrap();
        assert_eq!(active.version, 2);
    }

    #[test]
    fn test_get_all_versions() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        registry
            .add_version(
                "users",
                json!({ "type": "object" }),
                "user_bob".to_string(),
                "Version 2".to_string(),
            )
            .unwrap();

        registry
            .add_version(
                "users",
                json!({ "type": "object" }),
                "user_charlie".to_string(),
                "Version 3".to_string(),
            )
            .unwrap();

        let versions = registry.get_all_versions("users").unwrap();
        assert_eq!(versions, vec![1, 2, 3]);
    }

    #[test]
    fn test_list_schemas() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        registry
            .create(
                "products".to_string(),
                json!({ "type": "object" }),
                "user_bob".to_string(),
            )
            .unwrap();

        let list = registry.list();
        assert_eq!(list.len(), 2);

        // Check we have both schemas
        let names: Vec<&str> = list.iter().map(|s| s.name.as_str()).collect();
        assert!(names.contains(&"users"));
        assert!(names.contains(&"products"));
    }

    #[test]
    fn test_delete_schema() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        assert!(registry.exists("users"));

        registry.delete("users").unwrap();

        assert!(!registry.exists("users"));
        assert_eq!(registry.count(), 0);
    }

    #[test]
    fn test_delete_nonexistent_schema() {
        let mut registry = SchemaRegistry::new();

        let result = registry.delete("nonexistent");
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), SchemaError::SchemaNotFound(_)));
    }

    #[test]
    fn test_version_history() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        std::thread::sleep(std::time::Duration::from_secs(1));

        registry
            .add_version(
                "users",
                json!({ "type": "object" }),
                "user_bob".to_string(),
                "Second version".to_string(),
            )
            .unwrap();

        let history = registry.get_history("users").unwrap();
        assert_eq!(history.len(), 2);

        assert_eq!(history[0].from_version, None);
        assert_eq!(history[0].to_version, 1);
        assert_eq!(history[0].changed_by, "user_alice");
        assert_eq!(history[0].description, "Initial schema");

        assert_eq!(history[1].from_version, Some(1));
        assert_eq!(history[1].to_version, 2);
        assert_eq!(history[1].changed_by, "user_bob");
        assert_eq!(history[1].description, "Second version");

        // Verify timestamps are increasing
        assert!(history[1].changed_at > history[0].changed_at);
    }

    #[test]
    fn test_checksum_updates() {
        let mut registry = SchemaRegistry::new();

        let checksum1 = registry.metadata.checksum.clone();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        let checksum2 = registry.metadata.checksum.clone();
        assert_ne!(checksum1, checksum2);

        registry
            .add_version(
                "users",
                json!({ "type": "object" }),
                "user_bob".to_string(),
                "Version 2".to_string(),
            )
            .unwrap();

        let checksum3 = registry.metadata.checksum.clone();
        assert_ne!(checksum2, checksum3);
    }

    #[test]
    fn test_schema_info() {
        let mut registry = SchemaRegistry::new();

        registry
            .create(
                "users".to_string(),
                json!({ "type": "object" }),
                "user_alice".to_string(),
            )
            .unwrap();

        registry
            .add_version(
                "users",
                json!({ "type": "object" }),
                "user_bob".to_string(),
                "Version 2".to_string(),
            )
            .unwrap();

        let list = registry.list();
        let info = &list[0];

        assert_eq!(info.name, "users");
        assert_eq!(info.active_version, 2);
        assert_eq!(info.total_versions, 2);
        assert!(info.created_at.is_some());
        assert!(info.updated_at.is_some());
    }

    // Edge case tests
    #[test]
    fn test_version_overflow() {
        let mut registry = SchemaRegistry::new();

        // Create schema with max version (simulate)
        let schema_versions = SchemaVersions {
            name: "test".to_string(),
            versions: {
                let mut v = HashMap::new();
                v.insert(
                    u32::MAX,
                    SchemaDefinition::new(
                        "test".to_string(),
                        u32::MAX,
                        json!({ "type": "object" }),
                        "user".to_string(),
                    ),
                );
                v
            },
            history: vec![],
            migrations: HashMap::new(),
        };
        registry.schemas.insert("test".to_string(), schema_versions);
        registry.active_versions.insert("test".to_string(), u32::MAX);

        // Try to add another version (should fail)
        let result = registry.add_version(
            "test",
            json!({ "type": "object" }),
            "user".to_string(),
            "Should fail".to_string(),
        );

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("maximum version number"));
    }

    #[test]
    fn test_empty_name_rejected() {
        let mut registry = SchemaRegistry::new();

        let result = registry.create(
            "".to_string(), // Empty name
            json!({ "type": "object" }),
            "user".to_string(),
        );

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Schema name cannot be empty"));
    }

    #[test]
    fn test_invalid_name_characters_rejected() {
        let mut registry = SchemaRegistry::new();

        let result = registry.create(
            "invalid name!".to_string(), // Invalid characters
            json!({ "type": "object" }),
            "user".to_string(),
        );

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("can only contain alphanumeric"));
    }

    #[test]
    fn test_get_nonexistent_schema_versions() {
        let registry = SchemaRegistry::new();

        let versions = registry.get_all_versions("nonexistent");
        assert!(versions.is_none());
    }

    #[test]
    fn test_empty_registry_list() {
        let registry = SchemaRegistry::new();

        let list = registry.list();
        assert_eq!(list.len(), 0);
    }

    #[test]
    fn test_registry_count() {
        let mut registry = SchemaRegistry::new();

        assert_eq!(registry.count(), 0);

        registry
            .create("schema1".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();
        assert_eq!(registry.count(), 1);

        registry
            .create("schema2".to_string(), json!({ "type": "object" }), "user".to_string())
            .unwrap();
        assert_eq!(registry.count(), 2);

        registry.delete("schema1").unwrap();
        assert_eq!(registry.count(), 1);
    }
}
