//! Comprehensive tests covering different domains and use cases

use super::*;
use serde_json::json;

// ========================================
// FINANCIAL DOMAIN TESTS
// ========================================

#[test]
fn test_financial_stock_price_schema() {
    let schema_def = SchemaDefinition::new(
        "stock-prices".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["symbol", "timestamp", "open", "high", "low", "close", "volume"],
            "properties": {
                "symbol": { "type": "string", "pattern": "^[A-Z]{3,5}$" },
                "timestamp": { "type": "number" },
                "open": { "type": "number", "minimum": 0 },
                "high": { "type": "number", "minimum": 0 },
                "low": { "type": "number", "minimum": 0 },
                "close": { "type": "number", "minimum": 0 },
                "volume": { "type": "number", "minimum": 0 }
            },
            "additionalProperties": false
        }),
        "financial_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid stock price
    let valid_data = json!({
        "symbol": "AAPL",
        "timestamp": 1705334400000_u64,
        "open": 185.50,
        "high": 187.20,
        "low": 184.80,
        "close": 186.90,
        "volume": 50000000
    });
    assert!(validator.is_valid(&valid_data));

    // Missing required field (close)
    let missing_close = json!({
        "symbol": "AAPL",
        "timestamp": 1705334400000_u64,
        "open": 185.50,
        "high": 187.20,
        "low": 184.80,
        "volume": 50000000
    });
    assert!(!validator.is_valid(&missing_close));

    // Invalid symbol format
    let invalid_symbol = json!({
        "symbol": "ap",  // Too short
        "timestamp": 1705334400000_u64,
        "open": 185.50,
        "high": 187.20,
        "low": 184.80,
        "close": 186.90,
        "volume": 50000000
    });
    assert!(!validator.is_valid(&invalid_symbol));
}

#[test]
fn test_financial_bitcoin_price_schema() {
    let schema_def = SchemaDefinition::new(
        "bitcoin-prices".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["pair", "timestamp", "price", "volume_24h"],
            "properties": {
                "pair": { "type": "string", "pattern": "^[A-Z]{3}/[A-Z]{3}$" },
                "timestamp": { "type": "number" },
                "price": { "type": "number", "minimum": 0 },
                "volume_24h": { "type": "number", "minimum": 0 },
                "market_cap": { "type": "number", "minimum": 0 }
            }
        }),
        "crypto_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid Bitcoin price
    let valid_data = json!({
        "pair": "BTC/USD",
        "timestamp": 1705334400000_u64,
        "price": 45000.50,
        "volume_24h": 25000000000.0,
        "market_cap": 880000000000.0
    });
    assert!(validator.is_valid(&valid_data));
}

#[test]
fn test_financial_transaction_schema() {
    let schema_def = SchemaDefinition::new(
        "transactions".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["id", "from_account", "to_account", "amount", "currency", "timestamp", "status"],
            "properties": {
                "id": { "type": "string" },
                "from_account": { "type": "string" },
                "to_account": { "type": "string" },
                "amount": { "type": "number", "minimum": 0 },
                "currency": { "type": "string", "enum": ["USD", "EUR", "GBP", "JPY"] },
                "timestamp": { "type": "number" },
                "status": { "type": "string", "enum": ["pending", "completed", "failed"] },
                "description": { "type": "string" }
            }
        }),
        "banking_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid transaction
    let valid_data = json!({
        "id": "txn_123",
        "from_account": "acc_001",
        "to_account": "acc_002",
        "amount": 100.50,
        "currency": "USD",
        "timestamp": 1705334400000_u64,
        "status": "completed",
        "description": "Payment for services"
    });
    assert!(validator.is_valid(&valid_data));
}

// ========================================
// E-COMMERCE DOMAIN TESTS
// ========================================

#[test]
fn test_ecommerce_product_schema() {
    let schema_def = SchemaDefinition::new(
        "products".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["id", "name", "sku", "price", "stock", "category"],
            "properties": {
                "id": { "type": "string" },
                "name": { "type": "string", "minLength": 1 },
                "sku": { "type": "string", "pattern": "^[A-Z]{2}-[A-Z]{3}-\\d{3}$" },
                "price": { "type": "number", "minimum": 0 },
                "stock": { "type": "number", "minimum": 0 },
                "category": { "type": "string" },
                "description": { "type": "string" },
                "images": {
                    "type": "array",
                    "items": { "type": "string" }
                },
                "sizes": {
                    "type": "array",
                    "items": { "type": "string" }
                },
                "colors": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            }
        }),
        "ecommerce_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid product
    let valid_data = json!({
        "id": "prod_001",
        "name": "Classic White T-Shirt",
        "sku": "TS-WHT-001",
        "price": 29.99,
        "stock": 150,
        "category": "t-shirts",
        "description": "Premium cotton t-shirt",
        "images": ["/images/tshirt-white.jpg"],
        "sizes": ["S", "M", "L", "XL"],
        "colors": ["White", "Black"]
    });
    assert!(validator.is_valid(&valid_data));

    // Invalid SKU format
    let invalid_sku = json!({
        "id": "prod_002",
        "name": "T-Shirt",
        "sku": "INVALID",
        "price": 29.99,
        "stock": 150,
        "category": "t-shirts"
    });
    assert!(!validator.is_valid(&invalid_sku));
}

#[test]
fn test_ecommerce_order_schema() {
    let schema_def = SchemaDefinition::new(
        "orders".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["id", "customer_id", "items", "total", "status", "created_at"],
            "properties": {
                "id": { "type": "string" },
                "customer_id": { "type": "string" },
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "required": ["product_id", "quantity", "price"],
                        "properties": {
                            "product_id": { "type": "string" },
                            "quantity": { "type": "number", "minimum": 1 },
                            "price": { "type": "number", "minimum": 0 }
                        }
                    }
                },
                "total": { "type": "number", "minimum": 0 },
                "status": {
                    "type": "string",
                    "enum": ["pending", "paid", "shipped", "delivered", "cancelled"]
                },
                "created_at": { "type": "number" },
                "shipping_address": {
                    "type": "object",
                    "required": ["street", "city", "country"],
                    "properties": {
                        "street": { "type": "string" },
                        "city": { "type": "string" },
                        "state": { "type": "string" },
                        "zip": { "type": "string" },
                        "country": { "type": "string" }
                    }
                }
            }
        }),
        "ecommerce_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid order
    let valid_data = json!({
        "id": "order_001",
        "customer_id": "cust_123",
        "items": [
            {
                "product_id": "prod_001",
                "quantity": 2,
                "price": 29.99
            }
        ],
        "total": 59.98,
        "status": "pending",
        "created_at": 1705334400000_u64,
        "shipping_address": {
            "street": "123 Main St",
            "city": "San Francisco",
            "state": "CA",
            "zip": "94102",
            "country": "USA"
        }
    });
    assert!(validator.is_valid(&valid_data));

    // Empty items array (should fail)
    let empty_items = json!({
        "id": "order_002",
        "customer_id": "cust_123",
        "items": [],
        "total": 0,
        "status": "pending",
        "created_at": 1705334400000_u64
    });
    assert!(!validator.is_valid(&empty_items));
}

#[test]
fn test_ecommerce_customer_schema() {
    let schema_def = SchemaDefinition::new(
        "customers".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["id", "email", "name", "created_at"],
            "properties": {
                "id": { "type": "string" },
                "email": { "type": "string", "format": "email" },
                "name": { "type": "string", "minLength": 1 },
                "phone": { "type": "string" },
                "created_at": { "type": "number" },
                "loyalty_points": { "type": "number", "minimum": 0 },
                "address": {
                    "type": "object",
                    "properties": {
                        "street": { "type": "string" },
                        "city": { "type": "string" },
                        "country": { "type": "string" }
                    }
                }
            }
        }),
        "ecommerce_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid customer
    let valid_data = json!({
        "id": "cust_001",
        "email": "john@example.com",
        "name": "John Doe",
        "phone": "+1-555-0100",
        "created_at": 1705334400000_u64,
        "loyalty_points": 150,
        "address": {
            "street": "123 Main St",
            "city": "San Francisco",
            "country": "USA"
        }
    });
    assert!(validator.is_valid(&valid_data));
}

// ========================================
// EDUCATION DOMAIN TESTS
// ========================================

#[test]
fn test_education_student_schema() {
    let schema_def = SchemaDefinition::new(
        "students".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["student_id", "name", "email", "enrollment_date"],
            "properties": {
                "student_id": { "type": "string" },
                "name": { "type": "string", "minLength": 1 },
                "email": { "type": "string", "format": "email" },
                "date_of_birth": { "type": "string", "format": "date" },
                "enrollment_date": { "type": "number" },
                "gpa": { "type": "number", "minimum": 0, "maximum": 4.0 },
                "major": { "type": "string" },
                "year": { "type": "string", "enum": ["freshman", "sophomore", "junior", "senior"] }
            }
        }),
        "education_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid student
    let valid_data = json!({
        "student_id": "STU001",
        "name": "Alice Smith",
        "email": "alice@university.edu",
        "date_of_birth": "2000-05-15",
        "enrollment_date": 1630454400000_u64,
        "gpa": 3.8,
        "major": "Computer Science",
        "year": "senior"
    });
    assert!(validator.is_valid(&valid_data));

    // Invalid GPA (> 4.0)
    let invalid_gpa = json!({
        "student_id": "STU002",
        "name": "Bob Jones",
        "email": "bob@university.edu",
        "enrollment_date": 1630454400000_u64,
        "gpa": 4.5
    });
    assert!(!validator.is_valid(&invalid_gpa));
}

#[test]
fn test_education_course_schema() {
    let schema_def = SchemaDefinition::new(
        "courses".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["course_id", "name", "credits", "instructor"],
            "properties": {
                "course_id": { "type": "string" },
                "name": { "type": "string" },
                "credits": { "type": "number", "minimum": 1, "maximum": 6 },
                "instructor": { "type": "string" },
                "department": { "type": "string" },
                "schedule": {
                    "type": "object",
                    "properties": {
                        "days": {
                            "type": "array",
                            "items": { "type": "string", "enum": ["Mon", "Tue", "Wed", "Thu", "Fri"] }
                        },
                        "start_time": { "type": "string" },
                        "end_time": { "type": "string" }
                    }
                }
            }
        }),
        "education_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid course
    let valid_data = json!({
        "course_id": "CS101",
        "name": "Introduction to Programming",
        "credits": 3,
        "instructor": "Dr. Smith",
        "department": "Computer Science",
        "schedule": {
            "days": ["Mon", "Wed", "Fri"],
            "start_time": "10:00",
            "end_time": "11:00"
        }
    });
    assert!(validator.is_valid(&valid_data));
}

// ========================================
// MECHANICS/SERVICE DOMAIN TESTS
// ========================================

#[test]
fn test_mechanics_vehicle_schema() {
    let schema_def = SchemaDefinition::new(
        "vehicles".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["vin", "make", "model", "year", "customer_id"],
            "properties": {
                "vin": { "type": "string", "pattern": "^[A-HJ-NPR-Z0-9]{17}$" },
                "make": { "type": "string" },
                "model": { "type": "string" },
                "year": { "type": "number", "minimum": 1900, "maximum": 2100 },
                "customer_id": { "type": "string" },
                "mileage": { "type": "number", "minimum": 0 },
                "color": { "type": "string" },
                "license_plate": { "type": "string" }
            }
        }),
        "mechanics_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid vehicle
    let valid_data = json!({
        "vin": "1HGBH41JXMN109186",
        "make": "Honda",
        "model": "Accord",
        "year": 2020,
        "customer_id": "cust_001",
        "mileage": 45000,
        "color": "Silver",
        "license_plate": "ABC123"
    });
    assert!(validator.is_valid(&valid_data));

    // Invalid VIN (too short)
    let invalid_vin = json!({
        "vin": "INVALID",
        "make": "Toyota",
        "model": "Camry",
        "year": 2019,
        "customer_id": "cust_002"
    });
    assert!(!validator.is_valid(&invalid_vin));
}

#[test]
fn test_mechanics_service_record_schema() {
    let schema_def = SchemaDefinition::new(
        "service_records".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["id", "vehicle_vin", "date", "service_type", "cost"],
            "properties": {
                "id": { "type": "string" },
                "vehicle_vin": { "type": "string" },
                "date": { "type": "number" },
                "service_type": {
                    "type": "string",
                    "enum": ["oil_change", "tire_rotation", "brake_service", "inspection", "repair"]
                },
                "cost": { "type": "number", "minimum": 0 },
                "mechanic": { "type": "string" },
                "parts_used": {
                    "type": "array",
                    "items": { "type": "string" }
                },
                "notes": { "type": "string" }
            }
        }),
        "mechanics_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid service record
    let valid_data = json!({
        "id": "service_001",
        "vehicle_vin": "1HGBH41JXMN109186",
        "date": 1705334400000_u64,
        "service_type": "oil_change",
        "cost": 45.99,
        "mechanic": "John Mechanic",
        "parts_used": ["5W-30 Oil", "Oil Filter"],
        "notes": "Routine oil change"
    });
    assert!(validator.is_valid(&valid_data));
}

#[test]
fn test_mechanics_parts_inventory_schema() {
    let schema_def = SchemaDefinition::new(
        "parts_inventory".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["part_number", "name", "quantity", "price"],
            "properties": {
                "part_number": { "type": "string" },
                "name": { "type": "string" },
                "manufacturer": { "type": "string" },
                "quantity": { "type": "number", "minimum": 0 },
                "price": { "type": "number", "minimum": 0 },
                "location": { "type": "string" },
                "compatible_vehicles": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            }
        }),
        "mechanics_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid parts inventory
    let valid_data = json!({
        "part_number": "OF-123",
        "name": "Oil Filter",
        "manufacturer": "FRAM",
        "quantity": 50,
        "price": 12.99,
        "location": "Shelf A3",
        "compatible_vehicles": ["Honda Accord", "Honda Civic", "Acura TLX"]
    });
    assert!(validator.is_valid(&valid_data));
}

// ========================================
// HEALTHCARE DOMAIN TESTS
// ========================================

#[test]
fn test_healthcare_patient_schema() {
    let schema_def = SchemaDefinition::new(
        "patients".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["patient_id", "name", "date_of_birth", "blood_type"],
            "properties": {
                "patient_id": { "type": "string" },
                "name": { "type": "string" },
                "date_of_birth": { "type": "string", "format": "date" },
                "blood_type": {
                    "type": "string",
                    "enum": ["A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-"]
                },
                "allergies": {
                    "type": "array",
                    "items": { "type": "string" }
                },
                "emergency_contact": {
                    "type": "object",
                    "required": ["name", "phone"],
                    "properties": {
                        "name": { "type": "string" },
                        "phone": { "type": "string" },
                        "relationship": { "type": "string" }
                    }
                }
            }
        }),
        "healthcare_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid patient
    let valid_data = json!({
        "patient_id": "PAT001",
        "name": "Jane Doe",
        "date_of_birth": "1985-03-15",
        "blood_type": "A+",
        "allergies": ["Penicillin", "Peanuts"],
        "emergency_contact": {
            "name": "John Doe",
            "phone": "+1-555-0100",
            "relationship": "Spouse"
        }
    });
    assert!(validator.is_valid(&valid_data));

    // Invalid blood type
    let invalid_blood = json!({
        "patient_id": "PAT002",
        "name": "Bob Smith",
        "date_of_birth": "1990-07-20",
        "blood_type": "C+"
    });
    assert!(!validator.is_valid(&invalid_blood));
}

// ========================================
// REAL ESTATE DOMAIN TESTS
// ========================================

#[test]
fn test_real_estate_property_schema() {
    let schema_def = SchemaDefinition::new(
        "properties".to_string(),
        1,
        json!({
            "type": "object",
            "required": ["id", "address", "type", "price", "bedrooms", "bathrooms", "sqft"],
            "properties": {
                "id": { "type": "string" },
                "address": {
                    "type": "object",
                    "required": ["street", "city", "state", "zip"],
                    "properties": {
                        "street": { "type": "string" },
                        "city": { "type": "string" },
                        "state": { "type": "string" },
                        "zip": { "type": "string" }
                    }
                },
                "type": {
                    "type": "string",
                    "enum": ["house", "condo", "apartment", "townhouse"]
                },
                "price": { "type": "number", "minimum": 0 },
                "bedrooms": { "type": "number", "minimum": 0 },
                "bathrooms": { "type": "number", "minimum": 0 },
                "sqft": { "type": "number", "minimum": 0 },
                "year_built": { "type": "number", "minimum": 1800 },
                "features": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            }
        }),
        "realestate_app".to_string(),
    );

    let validator = SchemaValidator::new(schema_def).unwrap();

    // Valid property
    let valid_data = json!({
        "id": "prop_001",
        "address": {
            "street": "123 Oak Street",
            "city": "San Francisco",
            "state": "CA",
            "zip": "94102"
        },
        "type": "house",
        "price": 1200000,
        "bedrooms": 3,
        "bathrooms": 2.5,
        "sqft": 2000,
        "year_built": 1995,
        "features": ["garage", "backyard", "hardwood floors"]
    });
    assert!(validator.is_valid(&valid_data));
}
