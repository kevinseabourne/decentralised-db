//! Schema Evolution & Migration Example
//!
//! This example demonstrates:
//! - Creating initial schema version
//! - Adding new schema version
//! - Registering migrations
//! - Migrating data between versions

use jwst_core::schema::{SchemaRegistry, Migration, SchemaError};
use serde_json::json;

fn main() -> Result<(), SchemaError> {
    let mut registry = SchemaRegistry::new();

    println!("📝 Schema Evolution Example\n");

    // ==========================================
    // Version 1: Basic Product Schema
    // ==========================================
    println!("Step 1: Creating Version 1 (basic product)...");
    registry.create(
        "products".to_string(),
        json!({
            "type": "object",
            "required": ["sku", "name", "price"],
            "properties": {
                "sku": { "type": "string" },
                "name": { "type": "string" },
                "price": { "type": "number", "minimum": 0 }
            }
        }),
        "admin".to_string(),
    )?;

    let v1_product = json!({
        "sku": "TSHIRT-001",
        "name": "Classic White T-Shirt",
        "price": 29.99
    });
    println!("   V1 Product: {}\n", serde_json::to_string_pretty(&v1_product)?);

    // ==========================================
    // Version 2: Add Stock Tracking
    // ==========================================
    println!("Step 2: Creating Version 2 (add stock field)...");
    registry.add_version(
        "products",
        json!({
            "type": "object",
            "required": ["sku", "name", "price", "stock"],
            "properties": {
                "sku": { "type": "string" },
                "name": { "type": "string" },
                "price": { "type": "number", "minimum": 0 },
                "stock": { "type": "integer", "minimum": 0 }
            }
        }),
        "admin".to_string(),
        "Added stock tracking".to_string(),
    )?;

    // Register migration: add stock field with default value 0
    registry.register_migration(
        "products",
        Migration::add_field(1, 2, "stock".to_string(), json!(0)),
    )?;

    // Migrate v1 product to v2
    let v2_product = registry.migrate("products", 1, 2, v1_product.clone())?;
    println!("   V2 Product (migrated): {}\n", serde_json::to_string_pretty(&v2_product)?);

    // ==========================================
    // Version 3: Add Category & Rename Price
    // ==========================================
    println!("Step 3: Creating Version 3 (add category, rename price)...");
    registry.add_version(
        "products",
        json!({
            "type": "object",
            "required": ["sku", "name", "priceUsd", "stock", "category"],
            "properties": {
                "sku": { "type": "string" },
                "name": { "type": "string" },
                "priceUsd": { "type": "number", "minimum": 0 },
                "stock": { "type": "integer", "minimum": 0 },
                "category": { "type": "string", "enum": ["clothing", "electronics", "books"] }
            }
        }),
        "admin".to_string(),
        "Renamed price to priceUsd, added category".to_string(),
    )?;

    // Register migrations for v2 → v3
    registry.register_migration(
        "products",
        Migration::rename_field(2, 3, "price".to_string(), "priceUsd".to_string()),
    )?;

    registry.register_migration(
        "products",
        Migration::add_field(2, 3, "category".to_string(), json!("clothing")),
    )?;

    // Migrate v1 → v3 (automatic chain: v1 → v2 → v3)
    let v3_product = registry.migrate("products", 1, 3, v1_product.clone())?;
    println!("   V3 Product (v1→v3 migrated): {}\n", serde_json::to_string_pretty(&v3_product)?);

    // ==========================================
    // Version 4: Complex Transformation
    // ==========================================
    println!("Step 4: Creating Version 4 (price in cents)...");
    registry.add_version(
        "products",
        json!({
            "type": "object",
            "required": ["sku", "name", "priceCents", "stock", "category"],
            "properties": {
                "sku": { "type": "string" },
                "name": { "type": "string" },
                "priceCents": { "type": "integer", "minimum": 0 },
                "stock": { "type": "integer", "minimum": 0 },
                "category": { "type": "string", "enum": ["clothing", "electronics", "books"] }
            }
        }),
        "admin".to_string(),
        "Convert price to cents (USD * 100)".to_string(),
    )?;

    // Custom transformation: USD to cents
    use jwst_core::schema::migration::transforms;
    registry.register_migration(
        "products",
        Migration::custom(
            3,
            4,
            "Convert priceUsd to priceCents".to_string(),
            Box::new(|mut doc| {
                if let Some(price_usd) = doc.get("priceUsd").and_then(|v| v.as_f64()) {
                    let price_cents = (price_usd * 100.0).round() as i64;
                    doc.as_object_mut().unwrap().insert("priceCents".to_string(), json!(price_cents));
                    doc.as_object_mut().unwrap().remove("priceUsd");
                }
                Ok(doc)
            }),
            jwst_core::schema::MigrationComplexity::Medium,
        ),
    )?;

    // Migrate v1 → v4 (full chain)
    let v4_product = registry.migrate("products", 1, 4, v1_product)?;
    println!("   V4 Product (v1→v4 migrated): {}\n", serde_json::to_string_pretty(&v4_product)?);

    // ==========================================
    // Version History
    // ==========================================
    println!("📚 Version History:");
    let history = registry.get_history("products")?;
    for version_info in history {
        println!("   v{}: {} (by {} at {})",
            version_info.version,
            version_info.description,
            version_info.created_by,
            version_info.created_at
        );
    }

    println!("\n✅ Schema evolution completed successfully!");

    Ok(())
}
