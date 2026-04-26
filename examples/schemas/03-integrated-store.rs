//! Integrated Document Store with Automatic Validation & Indexing
//!
//! This example demonstrates:
//! - Creating schema-aware document store
//! - Creating indexes for fast queries
//! - Automatic validation on insert/update
//! - Automatic indexing
//! - Query builder usage

use jwst_core::schema::{
    SchemaRegistry, SchemaDocumentStore, IndexType, SchemaError
};
use serde_json::json;

fn main() -> Result<(), SchemaError> {
    println!("🏪 E-Commerce Store Example\n");

    // ==========================================
    // Setup: Registry + Schema + Store
    // ==========================================
    let mut registry = SchemaRegistry::new();

    // Define product schema
    registry.create(
        "products".to_string(),
        json!({
            "type": "object",
            "required": ["sku", "name", "price", "stock", "category"],
            "properties": {
                "sku": {
                    "type": "string",
                    "pattern": "^[A-Z]{2}-[0-9]{4}$"
                },
                "name": {
                    "type": "string",
                    "minLength": 3,
                    "maxLength": 200
                },
                "price": {
                    "type": "number",
                    "minimum": 0,
                    "maximum": 1000000
                },
                "stock": {
                    "type": "integer",
                    "minimum": 0
                },
                "category": {
                    "type": "string",
                    "enum": ["electronics", "clothing", "books", "toys"]
                },
                "tags": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": 10
                },
                "description": {
                    "type": "string",
                    "maxLength": 1000
                }
            },
            "additionalProperties": false
        }),
        "admin".to_string(),
    )?;

    // Create schema-aware store
    let mut store = SchemaDocumentStore::new(registry);

    // Create indexes
    println!("Step 1: Creating indexes...");
    store.create_index(
        "products",
        "sku_idx".to_string(),
        "sku".to_string(),
        IndexType::Hash,
    )?;

    store.create_index(
        "products",
        "category_idx".to_string(),
        "category".to_string(),
        IndexType::Hash,
    )?;

    store.create_index(
        "products",
        "price_idx".to_string(),
        "price".to_string(),
        IndexType::BTree,
    )?;

    store.create_index(
        "products",
        "description_idx".to_string(),
        "description".to_string(),
        IndexType::FullText,
    )?;
    println!("   ✅ 4 indexes created\n");

    // ==========================================
    // Insert Products (with validation)
    // ==========================================
    println!("Step 2: Inserting products...");

    // Product 1: Valid
    store.insert(
        "products",
        "prod_001".to_string(),
        json!({
            "sku": "TS-0001",
            "name": "Classic White T-Shirt",
            "price": 29.99,
            "stock": 150,
            "category": "clothing",
            "tags": ["casual", "cotton", "basic"],
            "description": "Premium cotton t-shirt with perfect fit"
        }),
    )?;
    println!("   ✅ Product 1 inserted");

    // Product 2: Valid
    store.insert(
        "products",
        "prod_002".to_string(),
        json!({
            "sku": "LP-0042",
            "name": "Wireless Laptop Mouse",
            "price": 24.99,
            "stock": 200,
            "category": "electronics",
            "tags": ["wireless", "ergonomic"],
            "description": "Ergonomic wireless mouse with precision tracking"
        }),
    )?;
    println!("   ✅ Product 2 inserted");

    // Product 3: Valid
    store.insert(
        "products",
        "prod_003".to_string(),
        json!({
            "sku": "BK-1234",
            "name": "Learn Rust Programming",
            "price": 39.99,
            "stock": 50,
            "category": "books",
            "tags": ["programming", "rust", "tutorial"],
            "description": "Comprehensive guide to Rust programming language"
        }),
    )?;
    println!("   ✅ Product 3 inserted");

    // Product 4: INVALID (bad SKU format)
    println!("\n   Attempting invalid insert (bad SKU)...");
    match store.insert(
        "products",
        "prod_004".to_string(),
        json!({
            "sku": "INVALID",  // Doesn't match pattern ^[A-Z]{2}-[0-9]{4}$
            "name": "Invalid Product",
            "price": 19.99,
            "stock": 10,
            "category": "toys"
        }),
    ) {
        Ok(_) => println!("   ❌ Should have failed!"),
        Err(e) => println!("   ✅ Correctly rejected: {}", e),
    }

    // ==========================================
    // Querying (using indexes)
    // ==========================================
    println!("\nStep 3: Querying products...\n");

    // Query by SKU (O(1) hash lookup)
    println!("   Query 1: Find product by SKU...");
    let by_sku = store.query_by_index("products", "sku_idx", "TS-0001")?;
    println!("   Found {} products with SKU TS-0001", by_sku.len());

    // Query by category (O(1) hash lookup)
    println!("\n   Query 2: Find all clothing items...");
    let clothing = store.query_by_index("products", "category_idx", "clothing")?;
    println!("   Found {} clothing items", clothing.len());

    // Range query by price (O(log n) btree)
    println!("\n   Query 3: Find products priced $20-$30...");
    let mid_range = store.query_by_range("products", "price_idx", "20", "30")?;
    println!("   Found {} products in price range", mid_range.len());
    for product in mid_range {
        if let (Some(name), Some(price)) = (product.get("name"), product.get("price")) {
            println!("      - {} (${:.2})", name.as_str().unwrap(), price.as_f64().unwrap());
        }
    }

    // Full-text search (tokenized)
    println!("\n   Query 4: Full-text search for 'wireless'...");
    let wireless = store.query_by_index("products", "description_idx", "wireless")?;
    println!("   Found {} products matching 'wireless'", wireless.len());

    // ==========================================
    // Query Builder (multiple filters)
    // ==========================================
    println!("\nStep 4: Complex query with builder...");
    let electronics = store
        .query("products")
        .where_eq("category_idx", "electronics")
        .execute()?;
    println!("   Found {} electronics", electronics.len());

    // ==========================================
    // Update Product (reindexes automatically)
    // ==========================================
    println!("\nStep 5: Updating product...");
    store.update(
        "products",
        "prod_001",
        json!({
            "sku": "TS-0001",
            "name": "Classic White T-Shirt",
            "price": 24.99,  // Price reduced!
            "stock": 145,    // Stock reduced
            "category": "clothing",
            "tags": ["casual", "cotton", "basic", "sale"],
            "description": "Premium cotton t-shirt with perfect fit"
        }),
    )?;
    println!("   ✅ Product updated (price: $29.99 → $24.99)");

    // Verify price index updated
    let new_range = store.query_by_range("products", "price_idx", "20", "30")?;
    println!("   ✅ Price index updated automatically ({} products in range)", new_range.len());

    // ==========================================
    // Delete Product (removes from indexes)
    // ==========================================
    println!("\nStep 6: Deleting product...");
    store.delete("products", "prod_003")?;
    println!("   ✅ Product deleted");

    let books = store.query_by_index("products", "category_idx", "books")?;
    println!("   ✅ Indexes updated (books remaining: {})", books.len());

    // ==========================================
    // Summary
    // ==========================================
    println!("\n📊 Final Summary:");
    println!("   Total products: {}", store.count("products"));
    println!("   Clothing: {}", store.query_by_index("products", "category_idx", "clothing")?.len());
    println!("   Electronics: {}", store.query_by_index("products", "category_idx", "electronics")?.len());
    println!("   Books: {}", store.query_by_index("products", "category_idx", "books")?.len());

    println!("\n✅ All operations completed successfully!");

    Ok(())
}
