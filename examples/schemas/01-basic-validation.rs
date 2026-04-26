//! Basic Schema Validation Example
//! 
//! This example demonstrates:
//! - Creating a schema registry
//! - Defining a customer schema
//! - Validating data
//! - Handling validation errors

use jwst_core::schema::{SchemaRegistry, SchemaValidator, SchemaError};
use serde_json::json;

fn main() -> Result<(), SchemaError> {
    // Step 1: Create registry
    let mut registry = SchemaRegistry::new();

    // Step 2: Define customer schema
    registry.create(
        "customers".to_string(),
        json!({
            "type": "object",
            "required": ["email", "name", "phone"],
            "properties": {
                "email": {
                    "type": "string",
                    "format": "email",
                    "description": "Customer email address"
                },
                "name": {
                    "type": "string",
                    "minLength": 2,
                    "maxLength": 100,
                    "description": "Customer full name"
                },
                "phone": {
                    "type": "string",
                    "pattern": "^\\+?[1-9]\\d{1,14}$",
                    "description": "Phone number in E.164 format"
                },
                "age": {
                    "type": "integer",
                    "minimum": 18,
                    "maximum": 120,
                    "description": "Customer age (must be 18+)"
                }
            },
            "additionalProperties": false
        }),
        "admin".to_string(),
    )?;

    // Step 3: Get schema and create validator
    let schema = registry.get_active("customers").unwrap().clone();
    let validator = SchemaValidator::new(schema)?;

    // Step 4: Valid customer data
    println!("✅ Testing valid customer...");
    let valid_customer = json!({
        "email": "alice@example.com",
        "name": "Alice Smith",
        "phone": "+14155552671",
        "age": 30
    });

    match validator.validate(&valid_customer) {
        Ok(_) => println!("   Valid customer data!"),
        Err(e) => println!("   ERROR: {:?}", e),
    }

    // Step 5: Invalid email
    println!("\n❌ Testing invalid email...");
    let invalid_email = json!({
        "email": "not-an-email",
        "name": "Bob Jones",
        "phone": "+14155552672",
        "age": 25
    });

    match validator.validate(&invalid_email) {
        Ok(_) => println!("   Unexpected success!"),
        Err(e) => println!("   Expected error: {}", e.to_user_friendly_string()),
    }

    // Step 6: Missing required field
    println!("\n❌ Testing missing required field...");
    let missing_field = json!({
        "email": "charlie@example.com",
        "name": "Charlie Brown"
        // Missing phone!
    });

    match validator.validate(&missing_field) {
        Ok(_) => println!("   Unexpected success!"),
        Err(e) => println!("   Expected error: {}", e.to_user_friendly_string()),
    }

    // Step 7: Age too young
    println!("\n❌ Testing age validation...");
    let too_young = json!({
        "email": "dave@example.com",
        "name": "Dave Miller",
        "phone": "+14155552673",
        "age": 16 // Must be 18+
    });

    match validator.validate(&too_young) {
        Ok(_) => println!("   Unexpected success!"),
        Err(e) => println!("   Expected error: {}", e.to_user_friendly_string()),
    }

    // Step 8: Additional property (typo)
    println!("\n❌ Testing additional properties...");
    let extra_property = json!({
        "email": "eve@example.com",
        "name": "Eve Williams",
        "phone": "+14155552674",
        "age": 28,
        "emial": "eve@typo.com" // Typo! additionalProperties: false catches this
    });

    match validator.validate(&extra_property) {
        Ok(_) => println!("   Unexpected success!"),
        Err(e) => println!("   Expected error: {}", e.to_user_friendly_string()),
    }

    println!("\n✅ All validation tests completed!");

    Ok(())
}
