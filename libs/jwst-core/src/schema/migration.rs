use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Migration between two schema versions
#[derive(Serialize, Deserialize)]
pub struct Migration {
    /// Source version
    pub from_version: u32,

    /// Target version
    pub to_version: u32,

    /// Human-readable description
    pub description: String,

    /// Can this migration be reversed?
    pub reversible: bool,

    /// Estimated complexity (for UI progress)
    pub complexity: MigrationComplexity,

    /// Transformation function (stored as serialized type descriptor)
    #[serde(skip)]
    transform: Option<TransformFn>,
}

// Custom Debug implementation (can't debug function pointers)
impl std::fmt::Debug for Migration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Migration")
            .field("from_version", &self.from_version)
            .field("to_version", &self.to_version)
            .field("description", &self.description)
            .field("reversible", &self.reversible)
            .field("complexity", &self.complexity)
            .field("transform", &self.transform.as_ref().map(|_| "<function>"))
            .finish()
    }
}

/// Transformation function type
pub type TransformFn = Box<dyn Fn(Value) -> Result<Value, String> + Send + Sync>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MigrationComplexity {
    Simple,   // Add field with default value
    Moderate, // Transform existing fields
    Complex,  // Major restructuring
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MigrationStrategy {
    Lazy,   // Migrate on read
    Eager,  // Migrate all data immediately
    Manual, // User controls migration
}

impl Migration {
    /// Create migration with custom transform function
    pub fn new(from_version: u32, to_version: u32, description: String, transform: TransformFn) -> Self {
        Self {
            from_version,
            to_version,
            description,
            reversible: false,
            complexity: MigrationComplexity::Complex,
            transform: Some(transform),
        }
    }

    /// Create simple migration (add field with default)
    pub fn add_field(from_version: u32, to_version: u32, field_name: String, default_value: Value) -> Self {
        let field_name_clone = field_name.clone();
        let default_clone = default_value.clone();

        Self {
            from_version,
            to_version,
            description: format!("Add field '{}' with default value", field_name),
            reversible: true,
            complexity: MigrationComplexity::Simple,
            transform: Some(Box::new(move |mut data| {
                if let Value::Object(ref mut map) = data {
                    map.insert(field_name_clone.clone(), default_clone.clone());
                }
                Ok(data)
            })),
        }
    }

    /// Create migration to remove field
    pub fn remove_field(from_version: u32, to_version: u32, field_name: String) -> Self {
        let field_name_clone = field_name.clone();

        Self {
            from_version,
            to_version,
            description: format!("Remove field '{}'", field_name),
            reversible: false,
            complexity: MigrationComplexity::Simple,
            transform: Some(Box::new(move |mut data| {
                if let Value::Object(ref mut map) = data {
                    map.remove(&field_name_clone);
                }
                Ok(data)
            })),
        }
    }

    /// Create migration to rename field
    pub fn rename_field(from_version: u32, to_version: u32, old_name: String, new_name: String) -> Self {
        let old = old_name.clone();
        let new = new_name.clone();

        Self {
            from_version,
            to_version,
            description: format!("Rename field '{}' to '{}'", old_name, new_name),
            reversible: true,
            complexity: MigrationComplexity::Simple,
            transform: Some(Box::new(move |mut data| {
                if let Value::Object(ref mut map) = data {
                    if let Some(value) = map.remove(&old) {
                        map.insert(new.clone(), value);
                    }
                }
                Ok(data)
            })),
        }
    }

    /// Create migration with custom transform
    pub fn custom(
        from_version: u32,
        to_version: u32,
        description: String,
        transform: TransformFn,
        complexity: MigrationComplexity,
    ) -> Self {
        Self {
            from_version,
            to_version,
            description,
            reversible: false,
            complexity,
            transform: Some(transform),
        }
    }

    /// Create identity migration (no changes)
    pub fn identity(from_version: u32, to_version: u32) -> Self {
        Self {
            from_version,
            to_version,
            description: format!("No changes from v{} to v{}", from_version, to_version),
            reversible: true,
            complexity: MigrationComplexity::Simple,
            transform: Some(Box::new(Ok)),
        }
    }

    /// Execute migration on data
    pub fn apply(&self, data: Value) -> Result<Value, String> {
        match &self.transform {
            Some(f) => f(data),
            None => Err("No transform function available".to_string()),
        }
    }

    /// Set transform function (builder pattern)
    pub fn with_transform(mut self, transform: TransformFn) -> Self {
        self.transform = Some(transform);
        self
    }

    /// Set reversibility (builder pattern)
    pub fn with_reversible(mut self, reversible: bool) -> Self {
        self.reversible = reversible;
        self
    }

    /// Set complexity (builder pattern)
    pub fn with_complexity(mut self, complexity: MigrationComplexity) -> Self {
        self.complexity = complexity;
        self
    }
}

/// Migration chain: sequence of migrations to go from A to B
#[derive(Debug)]
pub struct MigrationChain {
    migrations: Vec<Migration>,
}

impl MigrationChain {
    pub fn new(migrations: Vec<Migration>) -> Self {
        Self { migrations }
    }

    /// Create empty chain
    pub fn empty() -> Self {
        Self { migrations: Vec::new() }
    }

    /// Add migration to chain
    #[allow(clippy::should_implement_trait)]
    pub fn add(mut self, migration: Migration) -> Self {
        self.migrations.push(migration);
        self
    }

    /// Apply all migrations in sequence
    pub fn apply(&self, mut data: Value) -> Result<Value, String> {
        for (i, migration) in self.migrations.iter().enumerate() {
            data = migration.apply(data).map_err(|e| {
                format!(
                    "Migration {} (v{} → v{}) failed: {}",
                    i, migration.from_version, migration.to_version, e
                )
            })?;
        }
        Ok(data)
    }

    /// Get total complexity
    pub fn complexity(&self) -> MigrationComplexity {
        if self
            .migrations
            .iter()
            .any(|m| matches!(m.complexity, MigrationComplexity::Complex))
        {
            MigrationComplexity::Complex
        } else if self
            .migrations
            .iter()
            .any(|m| matches!(m.complexity, MigrationComplexity::Moderate))
        {
            MigrationComplexity::Moderate
        } else {
            MigrationComplexity::Simple
        }
    }

    /// Get number of migrations in chain
    pub fn len(&self) -> usize {
        self.migrations.len()
    }

    /// Check if chain is empty
    pub fn is_empty(&self) -> bool {
        self.migrations.is_empty()
    }

    /// Get all migrations
    pub fn migrations(&self) -> &[Migration] {
        &self.migrations
    }
}

/// Common transformation functions
pub mod transforms {
    use super::*;

    /// Add field with default value
    pub fn add_field_with_default(field_name: &str, default_value: Value) -> TransformFn {
        let field = field_name.to_string();
        let default = default_value;

        Box::new(move |mut data| {
            if let Value::Object(ref mut map) = data {
                map.insert(field.clone(), default.clone());
            }
            Ok(data)
        })
    }

    /// Remove field
    pub fn remove_field(field_name: &str) -> TransformFn {
        let field = field_name.to_string();

        Box::new(move |mut data| {
            if let Value::Object(ref mut map) = data {
                map.remove(&field);
            }
            Ok(data)
        })
    }

    /// Rename field
    pub fn rename_field(old_name: &str, new_name: &str) -> TransformFn {
        let old = old_name.to_string();
        let new = new_name.to_string();

        Box::new(move |mut data| {
            if let Value::Object(ref mut map) = data {
                if let Some(value) = map.remove(&old) {
                    map.insert(new.clone(), value);
                }
            }
            Ok(data)
        })
    }

    /// Transform field value
    pub fn transform_field<F>(field_name: &str, transform: F) -> TransformFn
    where
        F: Fn(Value) -> Result<Value, String> + Send + Sync + 'static,
    {
        let field = field_name.to_string();

        Box::new(move |mut data| {
            if let Value::Object(ref mut map) = data {
                if let Some(value) = map.remove(&field) {
                    let transformed = transform(value)?;
                    map.insert(field.clone(), transformed);
                }
            }
            Ok(data)
        })
    }

    /// Split field into multiple fields
    pub fn split_field<F>(source_field: &str, extractors: Vec<(&str, F)>) -> TransformFn
    where
        F: Fn(&Value) -> Value + Send + Sync + Clone + 'static,
    {
        let source = source_field.to_string();
        type Extractor = Box<dyn Fn(&Value) -> Value + Send + Sync>;
        let target_extractors: Vec<(String, Extractor)> = extractors
            .into_iter()
            .map(|(name, f)| (name.to_string(), Box::new(f) as Extractor))
            .collect();

        Box::new(move |mut data| {
            if let Value::Object(ref mut map) = data {
                // Clone source value first to avoid borrow checker issues
                if let Some(source_value) = map.get(&source).cloned() {
                    for (target_name, extractor) in &target_extractors {
                        let extracted = extractor(&source_value);
                        map.insert(target_name.clone(), extracted);
                    }
                }
            }
            Ok(data)
        })
    }

    /// Merge multiple fields into one
    pub fn merge_fields<F>(target_field: &str, source_fields: Vec<&str>, merger: F) -> TransformFn
    where
        F: Fn(Vec<Value>) -> Value + Send + Sync + 'static,
    {
        let target = target_field.to_string();
        let sources: Vec<String> = source_fields.iter().map(|s| s.to_string()).collect();

        Box::new(move |mut data| {
            if let Value::Object(ref mut map) = data {
                let mut values = Vec::new();
                for source in &sources {
                    if let Some(value) = map.get(source) {
                        values.push(value.clone());
                    }
                }

                if !values.is_empty() {
                    let merged = merger(values);
                    map.insert(target.clone(), merged);
                }
            }
            Ok(data)
        })
    }

    /// Convert field type (e.g., string to number)
    pub fn convert_type<F>(field_name: &str, converter: F) -> TransformFn
    where
        F: Fn(&Value) -> Result<Value, String> + Send + Sync + 'static,
    {
        let field = field_name.to_string();

        Box::new(move |mut data| {
            if let Value::Object(ref mut map) = data {
                if let Some(value) = map.get(&field).cloned() {
                    match converter(&value) {
                        Ok(converted) => {
                            map.insert(field.clone(), converted);
                        }
                        Err(e) => return Err(format!("Failed to convert field '{}': {}", field, e)),
                    }
                }
            }
            Ok(data)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_add_field_migration() {
        let migration = Migration::add_field(1, 2, "new_field".to_string(), json!("default"));

        let data = json!({
            "existing": "value"
        });

        let result = migration.apply(data).unwrap();

        assert_eq!(
            result,
            json!({
                "existing": "value",
                "new_field": "default"
            })
        );
    }

    #[test]
    fn test_remove_field_migration() {
        let migration = Migration::remove_field(1, 2, "old_field".to_string());

        let data = json!({
            "old_field": "value",
            "keep_field": "value2"
        });

        let result = migration.apply(data).unwrap();

        assert_eq!(
            result,
            json!({
                "keep_field": "value2"
            })
        );
    }

    #[test]
    fn test_rename_field_migration() {
        let migration = Migration::rename_field(1, 2, "old_name".to_string(), "new_name".to_string());

        let data = json!({
            "old_name": "value",
            "other": "value2"
        });

        let result = migration.apply(data).unwrap();

        assert_eq!(
            result,
            json!({
                "new_name": "value",
                "other": "value2"
            })
        );
    }

    #[test]
    fn test_identity_migration() {
        let migration = Migration::identity(1, 2);

        let data = json!({
            "field": "value"
        });

        let result = migration.apply(data.clone()).unwrap();
        assert_eq!(result, data);
    }

    #[test]
    fn test_migration_chain() {
        let chain = MigrationChain::empty()
            .add(Migration::add_field(1, 2, "field1".to_string(), json!("default1")))
            .add(Migration::add_field(2, 3, "field2".to_string(), json!("default2")))
            .add(Migration::rename_field(
                3,
                4,
                "field1".to_string(),
                "renamed_field".to_string(),
            ));

        let data = json!({
            "original": "value"
        });

        let result = chain.apply(data).unwrap();

        assert_eq!(
            result,
            json!({
                "original": "value",
                "renamed_field": "default1",
                "field2": "default2"
            })
        );
    }

    #[test]
    fn test_migration_chain_complexity() {
        let simple_chain = MigrationChain::empty()
            .add(Migration::add_field(1, 2, "field".to_string(), json!(1)))
            .add(Migration::remove_field(2, 3, "old".to_string()));

        assert_eq!(simple_chain.complexity(), MigrationComplexity::Simple);

        let complex_chain = MigrationChain::empty()
            .add(Migration::add_field(1, 2, "field".to_string(), json!(1)))
            .add(Migration::custom(
                2,
                3,
                "complex".to_string(),
                Box::new(|d| Ok(d)),
                MigrationComplexity::Complex,
            ));

        assert_eq!(complex_chain.complexity(), MigrationComplexity::Complex);
    }

    #[test]
    fn test_transform_add_field() {
        let transform = transforms::add_field_with_default("new_field", json!("default"));

        let data = json!({ "existing": "value" });
        let result = transform(data).unwrap();

        assert_eq!(
            result,
            json!({
                "existing": "value",
                "new_field": "default"
            })
        );
    }

    #[test]
    fn test_transform_rename_field() {
        let transform = transforms::rename_field("old", "new");

        let data = json!({ "old": "value", "other": "value2" });
        let result = transform(data).unwrap();

        assert_eq!(
            result,
            json!({
                "new": "value",
                "other": "value2"
            })
        );
    }

    #[test]
    fn test_transform_field() {
        let transform = transforms::transform_field("age", |value| {
            if let Value::Number(n) = value {
                Ok(json!(n.as_i64().unwrap() + 1))
            } else {
                Err("Not a number".to_string())
            }
        });

        let data = json!({ "age": 30 });
        let result = transform(data).unwrap();

        assert_eq!(result, json!({ "age": 31 }));
    }

    #[test]
    fn test_transform_convert_type() {
        let transform = transforms::convert_type("price", |value| {
            if let Value::String(s) = value {
                s.parse::<f64>().map(|n| json!(n)).map_err(|e| e.to_string())
            } else {
                Ok(value.clone())
            }
        });

        let data = json!({ "price": "29.99" });
        let result = transform(data).unwrap();

        assert_eq!(result, json!({ "price": 29.99 }));
    }

    #[test]
    fn test_migration_builder() {
        let migration = Migration::new(1, 2, "test".to_string(), Box::new(|d| Ok(d)))
            .with_reversible(true)
            .with_complexity(MigrationComplexity::Moderate);

        assert!(migration.reversible);
        assert_eq!(migration.complexity, MigrationComplexity::Moderate);
    }

    #[test]
    fn test_chain_length() {
        let chain = MigrationChain::empty()
            .add(Migration::identity(1, 2))
            .add(Migration::identity(2, 3))
            .add(Migration::identity(3, 4));

        assert_eq!(chain.len(), 3);
        assert!(!chain.is_empty());
    }

    #[test]
    fn test_empty_chain() {
        let chain = MigrationChain::empty();
        assert_eq!(chain.len(), 0);
        assert!(chain.is_empty());

        let data = json!({ "test": "value" });
        let result = chain.apply(data.clone()).unwrap();
        assert_eq!(result, data);
    }

    #[test]
    fn test_migration_error_propagation() {
        let migration = Migration::custom(
            1,
            2,
            "failing migration".to_string(),
            Box::new(|_| Err("Intentional error".to_string())),
            MigrationComplexity::Complex,
        );

        let data = json!({ "test": "value" });
        let result = migration.apply(data);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Intentional error"));
    }

    #[test]
    fn test_chain_error_includes_migration_info() {
        let chain = MigrationChain::empty()
            .add(Migration::identity(1, 2))
            .add(Migration::custom(
                2,
                3,
                "failing".to_string(),
                Box::new(|_| Err("Test error".to_string())),
                MigrationComplexity::Complex,
            ));

        let data = json!({ "test": "value" });
        let result = chain.apply(data);

        assert!(result.is_err());
        let error = result.unwrap_err();
        assert!(error.contains("Migration 1"));
        assert!(error.contains("v2 → v3"));
        assert!(error.contains("Test error"));
    }
}
