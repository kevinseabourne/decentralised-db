# Schema System Examples

This directory contains complete, runnable examples demonstrating the DecentralisedDB schema validation system.

## Examples

### 1. Basic Validation (`01-basic-validation.rs`)
**What it demonstrates:**
- Creating a schema registry
- Defining schemas with validation rules
- Validating data against schemas
- Handling validation errors

**Run it:**
```bash
cargo run --example 01-basic-validation
```

**Key concepts:**
- Required fields
- Type validation
- Format validation (email)
- Pattern matching (phone numbers)
- Range validation (age min/max)
- Additional properties control

---

### 2. Schema Evolution & Migrations (`02-schema-evolution.rs`)
**What it demonstrates:**
- Creating multiple schema versions
- Registering migrations between versions
- Automatic data transformation
- Migration chains (v1 → v2 → v3)
- Custom transformation functions

**Run it:**
```bash
cargo run --example 02-schema-evolution
```

**Key concepts:**
- Schema versioning
- Built-in migrations (add/rename fields)
- Custom transformations (USD → cents)
- Version history tracking
- Automatic migration chain execution

---

### 3. Integrated Document Store (`03-integrated-store.rs`)
**What it demonstrates:**
- Schema-aware document store
- Automatic validation on insert/update
- Creating indexes for fast queries
- Automatic index updates
- Query builder usage

**Run it:**
```bash
cargo run --example 03-integrated-store
```

**Key concepts:**
- SchemaDocumentStore
- Hash indexes (O(1) lookups)
- BTree indexes (range queries)
- Full-text search indexes
- Automatic validation + indexing
- Query builder API

---

## Quick Start

All examples are self-contained and can be run independently:

```bash
# Run all examples in order
cargo run --example 01-basic-validation
cargo run --example 02-schema-evolution  
cargo run --example 03-integrated-store

# Or run specific example
cargo run --example 03-integrated-store
```

## Real-World Use Cases

### E-Commerce Store
```rust
// Product validation + fast queries
let mut store = SchemaDocumentStore::new(registry);
store.create_index("products", "sku_idx", "sku", IndexType::Hash)?;
store.create_index("products", "price_idx", "price", IndexType::BTree)?;

// Insert validated product
store.insert("products", "prod_001", product_data)?;

// Fast queries
let by_sku = store.query_by_index("products", "sku_idx", "TS-0001")?;
let in_range = store.query_by_range("products", "price_idx", "20", "50")?;
```

### Customer Data Protection
```rust
// Prevent data corruption
registry.create("customers", json!({
    "type": "object",
    "required": ["email", "lastPurchaseDate"],
    "properties": {
        "email": { "type": "string", "format": "email" },
        "lastPurchaseDate": { "type": "number" }
    }
}), "admin")?;

// Bad data rejected automatically
store.insert("customers", "alice", json!({
    "email": "invalid"  // ❌ Rejected!
}))?;
→ Error: "Invalid email format"
```

### Schema Upgrades
```rust
// Add new required field
registry.add_version("customers", new_schema, "admin", "Added loyalty points")?;

// Register migration
registry.register_migration(
    "customers",
    Migration::add_field(1, 2, "loyaltyPoints", json!(0))
)?;

// Old data automatically migrated
let migrated = registry.migrate("customers", 1, 2, old_customer)?;
```

## Industry Templates

The `schema/tests.rs` file contains validated schemas for:

- **Finance**: Bitcoin prices, stock prices, transactions
- **E-Commerce**: Products, orders, customers
- **Education**: Students, courses
- **Automotive**: Vehicles, service records, parts
- **Healthcare**: Patient records
- **Real Estate**: Property listings

Copy these as starting points for your domain.

## Next Steps

1. **Try the examples** - Run them to see the API in action
2. **Customize schemas** - Modify examples for your use case
3. **Read the docs** - See `/docs/schema-system.md` for details
4. **Check the tests** - `libs/jwst-core/src/schema/tests.rs` has 100+ test cases

## Getting Help

- **Documentation**: [/docs/schema-system.md](/docs/schema-system.md)
- **API Reference**: Run `cargo doc --open`
- **Test Suite**: 197 tests in `libs/jwst-core/src/schema/`

## Common Patterns

### Pattern 1: Strict Validation
```rust
json!({
    "type": "object",
    "required": ["id", "name", "email"],
    "properties": {
        "id": { "type": "string", "format": "uuid" },
        "name": { "type": "string", "minLength": 1 },
        "email": { "type": "string", "format": "email" }
    },
    "additionalProperties": false  // Catch typos!
})
```

### Pattern 2: Flexible with Defaults
```rust
json!({
    "type": "object",
    "required": ["name"],
    "properties": {
        "name": { "type": "string" },
        "status": { "type": "string", "default": "active" },
        "tags": { "type": "array", "default": [] }
    },
    "additionalProperties": true
})
```

### Pattern 3: Enum Validation
```rust
json!({
    "properties": {
        "status": { 
            "type": "string",
            "enum": ["draft", "published", "archived"]
        },
        "priority": {
            "type": "integer",
            "enum": [1, 2, 3, 4, 5]
        }
    }
})
```

### Pattern 4: Nested Objects
```rust
json!({
    "type": "object",
    "properties": {
        "address": {
            "type": "object",
            "required": ["street", "city", "zip"],
            "properties": {
                "street": { "type": "string" },
                "city": { "type": "string" },
                "zip": { "type": "string", "pattern": "^\\d{5}$" }
            }
        }
    }
})
```

## Performance Tips

1. **Index strategically** - Index fields you query frequently
2. **Use appropriate index types**:
   - Hash: exact matches (email, ID, status)
   - BTree: ranges (price, date, quantity)
   - FullText: search (descriptions, titles)
3. **Validate once, query many** - Validation cost amortized over queries
4. **Use additionalProperties: false** - Catches typos at validation time

## Troubleshooting

**Q: Validation fails but I'm not sure why?**
```rust
validator.validate_with_hints(data)?; // Get detailed error messages
```

**Q: Migration not applying?**
```rust
// Check if migration is registered
let has_migration = registry.has_migration("schema_name", from_version, to_version);
```

**Q: Index not working?**
```rust
// Check if index exists
let has_index = manager.has_index("index_name");

// Rebuild if needed
store.rebuild_indexes("schema_name")?;
```

---

**Ready to build?** Start with Example 1 and work your way through!
