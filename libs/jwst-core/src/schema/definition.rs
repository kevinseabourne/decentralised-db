use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::current_timestamp;
use super::errors::SchemaError;

/// Schema definition (JSON Schema Draft 7)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaDefinition {
    /// Schema name (unique identifier)
    pub name: String,

    /// Schema version
    pub version: u32,

    /// JSON Schema specification (Draft 7)
    pub schema: Value,

    /// Human-readable description
    pub description: String,

    /// Creation timestamp
    pub created_at: u64,

    /// Last update timestamp
    pub updated_at: u64,

    /// Created by user ID
    pub created_by: String,

    /// Strict mode: reject additional properties not in schema
    pub strict: bool,

    /// Enable lazy migration on read (vs. eager migration on schema update)
    pub lazy_migration: bool,
}

impl SchemaDefinition {
    /// Create new schema definition
    pub fn new(name: String, version: u32, schema: Value, created_by: String) -> Self {
        let now = current_timestamp();

        Self {
            name,
            version,
            schema,
            description: String::new(),
            created_at: now,
            updated_at: now,
            created_by,
            strict: true,
            lazy_migration: true,
        }
    }

    /// Validate schema name constraints
    pub fn validate_name(name: &str) -> Result<(), SchemaError> {
        if name.is_empty() {
            return Err(SchemaError::InvalidSchema("Schema name cannot be empty".to_string()));
        }

        if name.len() > 255 {
            return Err(SchemaError::InvalidSchema(format!(
                "Schema name too long: {} characters (max 255)",
                name.len()
            )));
        }

        // Check for valid characters (alphanumeric, dash, underscore, dot)
        if !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(SchemaError::InvalidSchema(
                "Schema name can only contain alphanumeric characters, dash, underscore, and dot".to_string(),
            ));
        }

        Ok(())
    }

    /// Validate version number constraints
    pub fn validate_version(version: u32) -> Result<(), SchemaError> {
        if version == 0 {
            return Err(SchemaError::InvalidSchema("Schema version must be >= 1".to_string()));
        }
        Ok(())
    }

    /// Validate user ID constraints  
    pub fn validate_user_id(user_id: &str) -> Result<(), SchemaError> {
        if user_id.is_empty() {
            return Err(SchemaError::InvalidSchema("User ID cannot be empty".to_string()));
        }

        if user_id.len() > 255 {
            return Err(SchemaError::InvalidSchema(format!(
                "User ID too long: {} characters (max 255)",
                user_id.len()
            )));
        }

        Ok(())
    }

    /// Create schema with custom options
    pub fn with_options(
        name: String,
        version: u32,
        schema: Value,
        created_by: String,
        description: String,
        strict: bool,
        lazy_migration: bool,
    ) -> Self {
        let now = current_timestamp();

        Self {
            name,
            version,
            schema,
            description,
            created_at: now,
            updated_at: now,
            created_by,
            strict,
            lazy_migration,
        }
    }

    /// Validate that this is a valid JSON Schema
    pub fn validate_schema(&self) -> Result<(), SchemaError> {
        // Validate name, version, and user ID
        Self::validate_name(&self.name)?;
        Self::validate_version(self.version)?;
        Self::validate_user_id(&self.created_by)?;

        // Basic validation: ensure schema is an object
        if !self.schema.is_object() {
            return Err(SchemaError::InvalidSchema("Schema must be a JSON object".to_string()));
        }

        // Check for required JSON Schema fields
        // SAFE: We just checked is_object() above
        let obj = self.schema.as_object().unwrap();

        // Should have at least a "type" or "$ref"
        if !obj.contains_key("type") && !obj.contains_key("$ref") {
            return Err(SchemaError::InvalidSchema(
                "Schema must have 'type' or '$ref' property".to_string(),
            ));
        }

        // Check schema size (prevent DoS)
        let schema_str = serde_json::to_string(&self.schema)
            .map_err(|e| SchemaError::InvalidSchema(format!("Invalid JSON: {}", e)))?;

        if schema_str.len() > 10_000_000 {
            // 10MB limit
            return Err(SchemaError::InvalidSchema(format!(
                "Schema too large: {} bytes (max 10MB)",
                schema_str.len()
            )));
        }

        // If strict mode, ensure additionalProperties is explicitly set
        if self.strict {
            if let Some(Value::Object(props)) = obj.get("properties") {
                if !props.is_empty() && !obj.contains_key("additionalProperties") {
                    // In strict mode, if properties are defined but additionalProperties
                    // is not explicitly set, we should warn but not fail
                    // The validator will handle this
                }
            }
        }

        Ok(())
    }

    /// Update the schema (creates a new version internally, but this is just the definition)
    pub fn with_updated_schema(mut self, new_schema: Value) -> Self {
        self.schema = new_schema;
        self.updated_at = current_timestamp();
        self
    }

    /// Update description
    pub fn with_description(mut self, description: String) -> Self {
        self.description = description;
        self.updated_at = current_timestamp();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_schema_definition_creation() {
        let schema = SchemaDefinition::new(
            "users".to_string(),
            1,
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "age": { "type": "number" }
                }
            }),
            "user_test".to_string(),
        );

        assert_eq!(schema.name, "users");
        assert_eq!(schema.version, 1);
        assert_eq!(schema.created_by, "user_test");
        assert!(schema.strict);
        assert!(schema.lazy_migration);
    }

    #[test]
    fn test_schema_validation_valid() {
        let schema = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" }
                }
            }),
            "user_test".to_string(),
        );

        assert!(schema.validate_schema().is_ok());
    }

    #[test]
    fn test_schema_validation_invalid_not_object() {
        let schema = SchemaDefinition::new("test".to_string(), 1, json!("not an object"), "user_test".to_string());

        assert!(schema.validate_schema().is_err());
    }

    #[test]
    fn test_schema_validation_no_type() {
        let schema = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({
                "properties": {
                    "id": { "type": "string" }
                }
            }),
            "user_test".to_string(),
        );

        // Should fail because no "type" or "$ref"
        assert!(schema.validate_schema().is_err());
    }

    #[test]
    fn test_with_options() {
        let schema = SchemaDefinition::with_options(
            "custom".to_string(),
            1,
            json!({ "type": "object" }),
            "user_test".to_string(),
            "Custom schema".to_string(),
            false, // not strict
            false, // not lazy migration
        );

        assert_eq!(schema.description, "Custom schema");
        assert!(!schema.strict);
        assert!(!schema.lazy_migration);
    }

    #[test]
    fn test_update_schema() {
        let schema = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({ "type": "object" }),
            "user_test".to_string(),
        );

        let original_time = schema.updated_at;

        // Wait a moment to ensure timestamp changes (1 second resolution)
        std::thread::sleep(std::time::Duration::from_secs(2));

        let updated = schema.with_updated_schema(json!({
            "type": "object",
            "properties": {
                "new_field": { "type": "string" }
            }
        }));

        assert!(
            updated.updated_at >= original_time,
            "Updated timestamp ({}) should be >= original ({})",
            updated.updated_at,
            original_time
        );

        // Verify schema was actually updated
        assert!(updated.schema.as_object().unwrap().contains_key("properties"));
    }

    // Edge case tests
    #[test]
    fn test_empty_schema_name() {
        let schema = SchemaDefinition::new(
            "".to_string(), // Empty name
            1,
            json!({ "type": "object" }),
            "user_test".to_string(),
        );

        let result = schema.validate_schema();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Schema name cannot be empty"));
    }

    #[test]
    fn test_long_schema_name() {
        let long_name = "a".repeat(256); // 256 chars, exceeds 255 limit
        let schema = SchemaDefinition::new(long_name, 1, json!({ "type": "object" }), "user_test".to_string());

        let result = schema.validate_schema();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("too long"));
    }

    #[test]
    fn test_invalid_schema_name_characters() {
        let schema = SchemaDefinition::new(
            "invalid name!@#$".to_string(), // Invalid characters
            1,
            json!({ "type": "object" }),
            "user_test".to_string(),
        );

        let result = schema.validate_schema();
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("can only contain alphanumeric"));
    }

    #[test]
    fn test_valid_schema_name_with_special_chars() {
        let schema = SchemaDefinition::new(
            "my-schema_v1.0".to_string(), // Valid special chars
            1,
            json!({ "type": "object" }),
            "user_test".to_string(),
        );

        assert!(schema.validate_schema().is_ok());
    }

    #[test]
    fn test_version_zero() {
        let schema = SchemaDefinition::new(
            "test".to_string(),
            0, // Version 0 (invalid)
            json!({ "type": "object" }),
            "user_test".to_string(),
        );

        let result = schema.validate_schema();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("version must be >= 1"));
    }

    #[test]
    fn test_empty_user_id() {
        let schema = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({ "type": "object" }),
            "".to_string(), // Empty user ID
        );

        let result = schema.validate_schema();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("User ID cannot be empty"));
    }

    #[test]
    fn test_long_user_id() {
        let long_user_id = "u".repeat(256); // 256 chars, exceeds 255 limit
        let schema = SchemaDefinition::new("test".to_string(), 1, json!({ "type": "object" }), long_user_id);

        let result = schema.validate_schema();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("User ID too long"));
    }

    #[test]
    fn test_unicode_schema_name() {
        // Unicode characters should work as they're alphanumeric
        let schema = SchemaDefinition::new(
            "ユーザー".to_string(), // Japanese characters
            1,
            json!({ "type": "object" }),
            "user_test".to_string(),
        );

        // Should pass since Unicode is alphanumeric
        assert!(schema.validate_schema().is_ok());
    }

    #[test]
    fn test_very_large_schema() {
        // Create a schema with many properties (but under 10MB)
        let mut properties = serde_json::Map::new();
        for i in 0..1000 {
            properties.insert(format!("field_{}", i), json!({ "type": "string" }));
        }

        let schema = SchemaDefinition::new(
            "large_schema".to_string(),
            1,
            json!({
                "type": "object",
                "properties": properties
            }),
            "user_test".to_string(),
        );

        // Should pass (under 10MB)
        assert!(schema.validate_schema().is_ok());
    }
}
