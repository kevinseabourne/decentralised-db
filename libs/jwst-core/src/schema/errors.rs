use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Schema validation and management errors
#[derive(Debug, Error, Clone, Serialize, Deserialize)]
pub enum SchemaError {
    #[error("Invalid schema: {0}")]
    InvalidSchema(String),

    #[error("Schema not found: {0}")]
    SchemaNotFound(String),

    #[error("Schema validation failed:\n{0}")]
    ValidationFailed(String),

    #[error("Migration failed: {0}")]
    MigrationFailed(String),

    #[error("Schema version mismatch: expected v{expected}, got v{actual}")]
    VersionMismatch { expected: u32, actual: u32 },

    #[error("Schema already exists: {0}")]
    SchemaExists(String),

    #[error("Cannot delete schema: {reason}")]
    DeleteFailed { reason: String },
}

/// Detailed field-level validation error
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldError {
    /// JSON path to the field (e.g., "address.city")
    pub field_path: String,

    /// Error type (e.g., "type", "required", "pattern")
    pub error_type: String,

    /// Human-readable error message
    pub message: String,

    /// Expected value/type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,

    /// Actual received value
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received: Option<Value>,
}

impl FieldError {
    pub fn new(field_path: String, error_type: String, message: String) -> Self {
        Self {
            field_path,
            error_type,
            message,
            expected: None,
            received: None,
        }
    }

    pub fn with_values(mut self, expected: Value, received: Value) -> Self {
        self.expected = Some(expected);
        self.received = Some(received);
        self
    }
}

/// Detailed validation error with helpful context
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationError {
    /// Schema that failed validation
    pub schema_name: String,
    pub schema_version: u32,

    /// List of field errors
    pub field_errors: Vec<FieldError>,

    /// The data that failed validation
    pub received_data: Value,

    /// The expected schema
    pub expected_schema: Value,
}

impl ValidationError {
    /// Convert to user-friendly error message
    pub fn to_user_friendly_string(&self) -> String {
        let mut msg = format!(
            "❌ Schema validation failed for '{}' (version {})\n\n",
            self.schema_name, self.schema_version
        );

        msg.push_str("Errors:\n");
        for (i, err) in self.field_errors.iter().enumerate() {
            msg.push_str(&format!(
                "  {}. Field: {}\n     Error: {}\n",
                i + 1,
                err.field_path,
                err.message
            ));

            if let Some(expected) = &err.expected {
                msg.push_str(&format!(
                    "     Expected: {}\n",
                    serde_json::to_string_pretty(expected).unwrap_or_default()
                ));
            }

            if let Some(received) = &err.received {
                msg.push_str(&format!(
                    "     Received: {}\n",
                    serde_json::to_string_pretty(received).unwrap_or_default()
                ));
            }

            msg.push('\n');
        }

        msg.push_str("\nExpected schema:\n");
        msg.push_str(&serde_json::to_string_pretty(&self.expected_schema).unwrap_or_default());

        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_field_error_creation() {
        let error = FieldError::new(
            "email".to_string(),
            "format".to_string(),
            "Invalid email format".to_string(),
        );

        assert_eq!(error.field_path, "email");
        assert_eq!(error.error_type, "format");
        assert_eq!(error.message, "Invalid email format");
    }

    #[test]
    fn test_validation_error_message() {
        let validation_error = ValidationError {
            schema_name: "users".to_string(),
            schema_version: 1,
            field_errors: vec![FieldError::new(
                "age".to_string(),
                "type".to_string(),
                "Expected number, got string".to_string(),
            )],
            received_data: json!({ "age": "thirty" }),
            expected_schema: json!({
                "type": "object",
                "properties": {
                    "age": { "type": "number" }
                }
            }),
        };

        let message = validation_error.to_user_friendly_string();
        assert!(message.contains("Schema validation failed"));
        assert!(message.contains("age"));
        assert!(message.contains("Expected number, got string"));
    }
}
