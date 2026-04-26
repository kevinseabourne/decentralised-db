// Secure CQL query builder to prevent injection attacks

use serde_json::Value;

/// Secure CQL query builder that uses parameterized queries
pub struct SecureCqlBuilder {
    query: String,
    params: Vec<Value>,
}

impl SecureCqlBuilder {
    /// Create a new INSERT query builder
    pub fn insert(keyspace: &str, table: &str) -> Self {
        // Validate keyspace and table names (alphanumeric and underscore only)
        let keyspace = Self::sanitize_identifier(keyspace);
        let table = Self::sanitize_identifier(table);

        Self {
            query: format!("INSERT INTO {}.{}", keyspace, table),
            params: Vec::new(),
        }
    }

    /// Create a new SELECT query builder
    pub fn select(keyspace: &str, table: &str) -> Self {
        let keyspace = Self::sanitize_identifier(keyspace);
        let table = Self::sanitize_identifier(table);

        Self {
            query: format!("SELECT * FROM {}.{}", keyspace, table),
            params: Vec::new(),
        }
    }

    /// Create a new DELETE query builder
    pub fn delete(keyspace: &str, table: &str) -> Self {
        let keyspace = Self::sanitize_identifier(keyspace);
        let table = Self::sanitize_identifier(table);

        Self {
            query: format!("DELETE FROM {}.{}", keyspace, table),
            params: Vec::new(),
        }
    }

    /// Add columns and values for INSERT
    pub fn columns_and_values(mut self, columns: Vec<&str>, values: Vec<Value>) -> Self {
        if columns.len() != values.len() {
            panic!("Columns and values must have the same length");
        }

        let sanitized_columns: Vec<String> = columns.iter().map(|c| Self::sanitize_identifier(c)).collect();

        let placeholders: Vec<&str> = vec!["?"; values.len()];

        self.query = format!(
            "{} ({}) VALUES ({})",
            self.query,
            sanitized_columns.join(", "),
            placeholders.join(", ")
        );

        self.params = values;
        self
    }

    /// Add WHERE clause with parameters
    pub fn where_clause(mut self, conditions: Vec<(&str, Value)>) -> Self {
        if conditions.is_empty() {
            return self;
        }

        let where_parts: Vec<String> = conditions
            .iter()
            .map(|(col, _)| format!("{} = ?", Self::sanitize_identifier(col)))
            .collect();

        self.query = format!("{} WHERE {}", self.query, where_parts.join(" AND "));

        for (_, value) in conditions {
            self.params.push(value);
        }

        self
    }

    /// Add specific columns to SELECT
    pub fn select_columns(mut self, columns: Vec<&str>) -> Self {
        let sanitized: Vec<String> = columns.iter().map(|c| Self::sanitize_identifier(c)).collect();

        // Replace SELECT * with specific columns
        self.query = self
            .query
            .replace("SELECT *", &format!("SELECT {}", sanitized.join(", ")));
        self
    }

    /// Build the final query and parameters
    pub fn build(self) -> (String, Vec<Value>) {
        (self.query, self.params)
    }

    /// Sanitize identifiers to prevent injection
    fn sanitize_identifier(identifier: &str) -> String {
        // Only allow alphanumeric, underscore, and quotes for CQL
        identifier
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '"')
            .collect()
    }

    /// Escape string values for CQL
    pub fn escape_string(value: &str) -> String {
        // Escape single quotes by doubling them
        value.replace('\'', "''")
    }
}

/// Helper to create parameter list for CQL execution
pub fn create_param_list(params: Vec<Value>) -> Option<Vec<Value>> {
    if params.is_empty() {
        return None;
    }
    Some(params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_insert_query_builder() {
        let (query, params) = SecureCqlBuilder::insert("investorsEdgeDb", "documents")
            .columns_and_values(
                vec!["document_id", "owner_id", "title"],
                vec![
                    json!("123e4567-e89b-12d3-a456-426614174000"),
                    json!("user123"),
                    json!("My Document"),
                ],
            )
            .build();

        assert_eq!(
            query,
            "INSERT INTO investorsEdgeDb.documents (document_id, owner_id, title) VALUES (?, ?, ?)"
        );
        assert_eq!(params.len(), 3);
    }

    #[test]
    fn test_select_query_builder() {
        let (query, params) = SecureCqlBuilder::select("investorsEdgeDb", "documents")
            .select_columns(vec!["document_id", "title"])
            .where_clause(vec![
                ("owner_id", json!("user123")),
                ("workspace_id", json!("workspace456")),
            ])
            .build();

        assert_eq!(
            query,
            "SELECT document_id, title FROM investorsEdgeDb.documents WHERE owner_id = ? AND workspace_id = ?"
        );
        assert_eq!(params.len(), 2);
    }

    #[test]
    fn test_delete_query_builder() {
        let (query, params) = SecureCqlBuilder::delete("investorsEdgeDb", "documents")
            .where_clause(vec![("document_id", json!("doc-1"))])
            .build();

        assert_eq!(query, "DELETE FROM investorsEdgeDb.documents WHERE document_id = ?");
        assert_eq!(params, vec![json!("doc-1")]);
    }

    #[test]
    fn test_sql_injection_prevention() {
        let malicious_input = "'; DROP TABLE documents; --";
        let sanitized = SecureCqlBuilder::sanitize_identifier(malicious_input);

        // Should remove all dangerous characters
        assert_eq!(sanitized, "DROPTABLEdocuments");
    }
}
