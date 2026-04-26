use jsonschema::{Draft, JSONSchema};
use serde_json::Value;

use super::definition::SchemaDefinition;
use super::errors::{FieldError, SchemaError, ValidationError};

/// Schema validator that compiles and caches JSON Schema for fast validation
pub struct SchemaValidator {
    definition: SchemaDefinition,
    compiled_schema: JSONSchema,
}

impl SchemaValidator {
    /// Create new validator from schema definition
    pub fn new(definition: SchemaDefinition) -> Result<Self, SchemaError> {
        // Validate schema is valid JSON Schema
        definition.validate_schema()?;

        // Compile JSON Schema for fast validation
        let compiled = JSONSchema::options()
            .with_draft(Draft::Draft7)
            .compile(&definition.schema)
            .map_err(|e| SchemaError::InvalidSchema(e.to_string()))?;

        Ok(Self {
            definition,
            compiled_schema: compiled,
        })
    }

    /// Validate data against schema
    pub fn validate(&self, data: &Value) -> Result<(), ValidationError> {
        match self.compiled_schema.validate(data) {
            Ok(_) => Ok(()),
            Err(errors) => {
                let field_errors: Vec<FieldError> = errors
                    .map(|e| FieldError::new(e.instance_path.to_string(), format!("{:?}", e.kind), e.to_string()))
                    .collect();

                Err(ValidationError {
                    schema_name: self.definition.name.clone(),
                    schema_version: self.definition.version,
                    field_errors,
                    received_data: data.clone(),
                    expected_schema: self.definition.schema.clone(),
                })
            }
        }
    }

    /// Validate with user-friendly error messages
    pub fn validate_with_hints(&self, data: &Value) -> Result<(), SchemaError> {
        self.validate(data)
            .map_err(|e| SchemaError::ValidationFailed(e.to_user_friendly_string()))
    }

    /// Check if data is valid (boolean result, no details)
    pub fn is_valid(&self, data: &Value) -> bool {
        self.compiled_schema.is_valid(data)
    }

    /// Get schema definition
    pub fn definition(&self) -> &SchemaDefinition {
        &self.definition
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_basic_validation_valid() {
        let schema_def = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["name", "age"],
                "properties": {
                    "name": { "type": "string" },
                    "age": { "type": "number", "minimum": 0 }
                },
                "additionalProperties": false
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Valid data
        let valid_data = json!({
            "name": "Alice",
            "age": 30
        });
        assert!(validator.validate(&valid_data).is_ok());
        assert!(validator.is_valid(&valid_data));
    }

    #[test]
    fn test_missing_required_field() {
        let schema_def = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["name", "age"],
                "properties": {
                    "name": { "type": "string" },
                    "age": { "type": "number" }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Missing required field
        let invalid_data = json!({
            "name": "Bob"
        });

        let result = validator.validate(&invalid_data);
        assert!(result.is_err());

        let err = result.unwrap_err();
        assert_eq!(err.schema_name, "test");
        assert!(!err.field_errors.is_empty());
    }

    #[test]
    fn test_wrong_type() {
        let schema_def = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["name", "age"],
                "properties": {
                    "name": { "type": "string" },
                    "age": { "type": "number" }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Wrong type
        let invalid_data = json!({
            "name": "Charlie",
            "age": "thirty"
        });

        assert!(validator.validate(&invalid_data).is_err());
        assert!(!validator.is_valid(&invalid_data));
    }

    #[test]
    fn test_additional_properties_rejected() {
        let schema_def = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["name", "age"],
                "properties": {
                    "name": { "type": "string" },
                    "age": { "type": "number" }
                },
                "additionalProperties": false
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Additional property (should be rejected)
        let invalid_data = json!({
            "name": "Dave",
            "age": 25,
            "extra": "not allowed"
        });

        assert!(validator.validate(&invalid_data).is_err());
    }

    #[test]
    fn test_nested_validation() {
        let schema_def = SchemaDefinition::new(
            "nested".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["user", "address"],
                "properties": {
                    "user": {
                        "type": "object",
                        "required": ["name", "email"],
                        "properties": {
                            "name": { "type": "string" },
                            "email": { "type": "string", "format": "email" }
                        }
                    },
                    "address": {
                        "type": "object",
                        "required": ["city", "country"],
                        "properties": {
                            "city": { "type": "string" },
                            "country": { "type": "string" }
                        }
                    }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Valid nested data
        let valid_data = json!({
            "user": {
                "name": "Alice",
                "email": "alice@example.com"
            },
            "address": {
                "city": "San Francisco",
                "country": "USA"
            }
        });

        assert!(validator.validate(&valid_data).is_ok());

        // Invalid nested data (missing city)
        let invalid_data = json!({
            "user": {
                "name": "Bob",
                "email": "bob@example.com"
            },
            "address": {
                "country": "USA"
            }
        });

        assert!(validator.validate(&invalid_data).is_err());
    }

    #[test]
    fn test_email_format_validation() {
        let schema_def = SchemaDefinition::new(
            "user".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["email"],
                "properties": {
                    "email": { "type": "string", "format": "email" }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Valid email
        let valid_data = json!({
            "email": "test@example.com"
        });
        assert!(validator.is_valid(&valid_data));

        // Invalid email
        let invalid_data = json!({
            "email": "not-an-email"
        });
        assert!(!validator.is_valid(&invalid_data));
    }

    #[test]
    fn test_number_range_validation() {
        let schema_def = SchemaDefinition::new(
            "price".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["amount"],
                "properties": {
                    "amount": { "type": "number", "minimum": 0, "maximum": 1000 }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Valid range
        assert!(validator.is_valid(&json!({ "amount": 50 })));
        assert!(validator.is_valid(&json!({ "amount": 0 })));
        assert!(validator.is_valid(&json!({ "amount": 1000 })));

        // Invalid range
        assert!(!validator.is_valid(&json!({ "amount": -1 })));
        assert!(!validator.is_valid(&json!({ "amount": 1001 })));
    }

    #[test]
    fn test_string_pattern_validation() {
        let schema_def = SchemaDefinition::new(
            "stock".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["symbol"],
                "properties": {
                    "symbol": { "type": "string", "pattern": "^[A-Z]{3,5}$" }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Valid patterns
        assert!(validator.is_valid(&json!({ "symbol": "AAPL" })));
        assert!(validator.is_valid(&json!({ "symbol": "GOOGL" })));

        // Invalid patterns
        assert!(!validator.is_valid(&json!({ "symbol": "aa" }))); // Too short
        assert!(!validator.is_valid(&json!({ "symbol": "TOOOLONG" }))); // Too long
        assert!(!validator.is_valid(&json!({ "symbol": "aapl" }))); // Lowercase
    }

    #[test]
    fn test_enum_validation() {
        let schema_def = SchemaDefinition::new(
            "order".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["status"],
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["pending", "paid", "shipped", "delivered"]
                    }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Valid enum values
        assert!(validator.is_valid(&json!({ "status": "pending" })));
        assert!(validator.is_valid(&json!({ "status": "shipped" })));

        // Invalid enum value
        assert!(!validator.is_valid(&json!({ "status": "cancelled" })));
    }

    #[test]
    fn test_array_validation() {
        let schema_def = SchemaDefinition::new(
            "tags".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["tags"],
                "properties": {
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" },
                        "minItems": 1,
                        "maxItems": 5
                    }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        // Valid array
        assert!(validator.is_valid(&json!({ "tags": ["tag1", "tag2"] })));

        // Too few items
        assert!(!validator.is_valid(&json!({ "tags": [] })));

        // Too many items
        assert!(!validator.is_valid(&json!({
            "tags": ["tag1", "tag2", "tag3", "tag4", "tag5", "tag6"]
        })));

        // Wrong item type
        assert!(!validator.is_valid(&json!({ "tags": ["tag1", 123] })));
    }

    #[test]
    fn test_validate_with_hints() {
        let schema_def = SchemaDefinition::new(
            "test".to_string(),
            1,
            json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string" }
                }
            }),
            "user_test".to_string(),
        );

        let validator = SchemaValidator::new(schema_def).unwrap();

        let invalid_data = json!({
            "email": "test@example.com"
        });

        let result = validator.validate_with_hints(&invalid_data);
        assert!(result.is_err());

        if let Err(SchemaError::ValidationFailed(msg)) = result {
            assert!(msg.contains("Schema validation failed"));
            assert!(msg.contains("test"));
        } else {
            panic!("Expected ValidationFailed error");
        }
    }
}
