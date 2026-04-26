use serde_json::Value;
use std::collections::HashMap;

use super::operators::{FieldCondition, Filter, LogicalOp, SortField, SortOrder};
use super::parser::Query;
use crate::schema::SchemaError;

/// Query executor that evaluates filters against documents
pub struct QueryExecutor;

impl QueryExecutor {
    /// Execute query on collection of documents
    pub fn execute(documents: &HashMap<String, Value>, query: &Query) -> Result<Vec<(String, Value)>, SchemaError> {
        // Step 1: Apply filter
        let mut results: Vec<(String, Value)> = documents
            .iter()
            .filter(|(_, doc)| {
                if let Some(ref filter) = query.filter {
                    Self::evaluate_filter(filter, doc)
                } else {
                    true // No filter = all match
                }
            })
            .map(|(id, doc)| (id.clone(), doc.clone()))
            .collect();

        // Step 2: Sort
        if let Some(ref sort_specs) = query.sort {
            Self::sort_results(&mut results, sort_specs);
        }

        // Step 3: Pagination (offset + limit)
        if let Some(offset) = query.offset {
            results = results.into_iter().skip(offset).collect();
        }

        if let Some(limit) = query.limit {
            results.truncate(limit);
        }

        // Step 4: Projection
        if let Some(ref fields) = query.projection {
            results = results
                .into_iter()
                .map(|(id, doc)| (id, Self::project_fields(&doc, fields)))
                .collect();
        }

        Ok(results)
    }

    /// Evaluate filter against document
    pub fn evaluate_filter(filter: &Filter, document: &Value) -> bool {
        match filter {
            Filter::Logical(op) => Self::evaluate_logical(op, document),
            Filter::Field { field, condition } => {
                let field_value = Self::get_field_value(document, field);
                Self::evaluate_field_condition(condition, &field_value)
            }
        }
    }

    fn evaluate_logical(op: &LogicalOp, document: &Value) -> bool {
        match op {
            LogicalOp::And(filters) => filters.iter().all(|f| Self::evaluate_filter(f, document)),
            LogicalOp::Or(filters) => filters.iter().any(|f| Self::evaluate_filter(f, document)),
            LogicalOp::Not(filter) => !Self::evaluate_filter(filter, document),
            LogicalOp::Nor(filters) => !filters.iter().any(|f| Self::evaluate_filter(f, document)),
        }
    }

    fn evaluate_field_condition(condition: &FieldCondition, value: &Value) -> bool {
        match condition {
            FieldCondition::Comparison(op) => op.evaluate(value),
            FieldCondition::String(op) => op.evaluate(value),
            FieldCondition::Value(target) => value == target,
        }
    }

    fn get_field_value(document: &Value, field_path: &str) -> Value {
        let parts: Vec<&str> = field_path.split('.').collect();
        let mut current = document;

        for part in parts {
            if let Value::Object(map) = current {
                if let Some(v) = map.get(part) {
                    current = v;
                } else {
                    return Value::Null;
                }
            } else {
                return Value::Null;
            }
        }

        current.clone()
    }

    fn sort_results(results: &mut [(String, Value)], sort_specs: &[SortField]) {
        results.sort_by(|a, b| {
            for spec in sort_specs {
                let a_val = Self::get_field_value(&a.1, &spec.field);
                let b_val = Self::get_field_value(&b.1, &spec.field);

                let cmp = Self::compare_values(&a_val, &b_val);
                if cmp != std::cmp::Ordering::Equal {
                    return match spec.order {
                        SortOrder::Asc => cmp,
                        SortOrder::Desc => cmp.reverse(),
                    };
                }
            }
            std::cmp::Ordering::Equal
        });
    }

    fn compare_values(a: &Value, b: &Value) -> std::cmp::Ordering {
        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                let a_f64 = a.as_f64().unwrap_or(0.0);
                let b_f64 = b.as_f64().unwrap_or(0.0);
                a_f64.partial_cmp(&b_f64).unwrap_or(std::cmp::Ordering::Equal)
            }
            (Value::String(a), Value::String(b)) => a.cmp(b),
            (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
            (Value::Null, Value::Null) => std::cmp::Ordering::Equal,
            (Value::Null, _) => std::cmp::Ordering::Less,
            (_, Value::Null) => std::cmp::Ordering::Greater,
            _ => std::cmp::Ordering::Equal,
        }
    }

    fn project_fields(document: &Value, fields: &[String]) -> Value {
        if let Value::Object(map) = document {
            let mut result = serde_json::Map::new();
            for field in fields {
                if let Some(value) = map.get(field) {
                    result.insert(field.clone(), value.clone());
                }
            }
            Value::Object(result)
        } else {
            document.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::operators::{ComparisonOp, StringOp};
    use super::*;
    use serde_json::json;

    fn create_test_docs() -> HashMap<String, Value> {
        let mut docs = HashMap::new();

        docs.insert(
            "doc1".to_string(),
            json!({
                "name": "Product A",
                "category": "electronics",
                "price": 50,
                "stock": 10,
                "featured": true
            }),
        );

        docs.insert(
            "doc2".to_string(),
            json!({
                "name": "Product B",
                "category": "electronics",
                "price": 75,
                "stock": 0,
                "featured": false
            }),
        );

        docs.insert(
            "doc3".to_string(),
            json!({
                "name": "Product C",
                "category": "books",
                "price": 25,
                "stock": 100,
                "featured": false
            }),
        );

        docs.insert(
            "doc4".to_string(),
            json!({
                "name": "Product D",
                "category": "books",
                "price": 150,
                "stock": 5,
                "featured": true
            }),
        );

        docs
    }

    #[test]
    fn test_simple_eq_filter() {
        let docs = create_test_docs();

        let query = Query {
            filter: Some(Filter::Field {
                field: "category".to_string(),
                condition: FieldCondition::Value(json!("electronics")),
            }),
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();
        assert_eq!(results.len(), 2); // doc1 and doc2
    }

    #[test]
    fn test_comparison_filter() {
        let docs = create_test_docs();

        let query = Query {
            filter: Some(Filter::Field {
                field: "price".to_string(),
                condition: FieldCondition::Comparison(ComparisonOp::Gte(json!(75))),
            }),
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();
        assert_eq!(results.len(), 2); // doc2 (75) and doc4 (150)
    }

    #[test]
    fn test_and_filter() {
        let docs = create_test_docs();

        let query = Query {
            filter: Some(Filter::Logical(LogicalOp::And(vec![
                Filter::Field {
                    field: "category".to_string(),
                    condition: FieldCondition::Value(json!("electronics")),
                },
                Filter::Field {
                    field: "stock".to_string(),
                    condition: FieldCondition::Comparison(ComparisonOp::Gt(json!(0))),
                },
            ]))),
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();
        assert_eq!(results.len(), 1); // Only doc1 (electronics with stock > 0)
    }

    #[test]
    fn test_or_filter() {
        let docs = create_test_docs();

        let query = Query {
            filter: Some(Filter::Logical(LogicalOp::Or(vec![
                Filter::Field {
                    field: "category".to_string(),
                    condition: FieldCondition::Value(json!("electronics")),
                },
                Filter::Field {
                    field: "featured".to_string(),
                    condition: FieldCondition::Value(json!(true)),
                },
            ]))),
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();
        assert_eq!(results.len(), 3); // doc1, doc2, doc4
    }

    #[test]
    fn test_complex_nested() {
        let docs = create_test_docs();

        // category = electronics AND (price >= 50 OR featured = true)
        let query = Query {
            filter: Some(Filter::Logical(LogicalOp::And(vec![
                Filter::Field {
                    field: "category".to_string(),
                    condition: FieldCondition::Value(json!("electronics")),
                },
                Filter::Logical(LogicalOp::Or(vec![
                    Filter::Field {
                        field: "price".to_string(),
                        condition: FieldCondition::Comparison(ComparisonOp::Gte(json!(50))),
                    },
                    Filter::Field {
                        field: "featured".to_string(),
                        condition: FieldCondition::Value(json!(true)),
                    },
                ])),
            ]))),
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();
        assert_eq!(results.len(), 2); // doc1 and doc2
    }

    #[test]
    fn test_sort_asc() {
        let docs = create_test_docs();

        let query = Query {
            filter: None,
            sort: Some(vec![SortField {
                field: "price".to_string(),
                order: SortOrder::Asc,
            }]),
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();

        // Should be sorted by price: 25, 50, 75, 150
        let prices: Vec<i64> = results.iter().map(|(_, doc)| doc["price"].as_i64().unwrap()).collect();
        assert_eq!(prices, vec![25, 50, 75, 150]);
    }

    #[test]
    fn test_sort_desc() {
        let docs = create_test_docs();

        let query = Query {
            filter: None,
            sort: Some(vec![SortField {
                field: "price".to_string(),
                order: SortOrder::Desc,
            }]),
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();

        // Should be sorted by price desc: 150, 75, 50, 25
        let prices: Vec<i64> = results.iter().map(|(_, doc)| doc["price"].as_i64().unwrap()).collect();
        assert_eq!(prices, vec![150, 75, 50, 25]);
    }

    #[test]
    fn test_pagination() {
        let docs = create_test_docs();

        let query = Query {
            filter: None,
            sort: Some(vec![SortField {
                field: "price".to_string(),
                order: SortOrder::Asc,
            }]),
            limit: Some(2),
            offset: Some(1),
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();

        // Skip 1, take 2: should get prices 50, 75
        assert_eq!(results.len(), 2);
        let prices: Vec<i64> = results.iter().map(|(_, doc)| doc["price"].as_i64().unwrap()).collect();
        assert_eq!(prices, vec![50, 75]);
    }

    #[test]
    fn test_projection() {
        let docs = create_test_docs();

        let query = Query {
            filter: None,
            sort: None,
            limit: Some(1),
            offset: None,
            projection: Some(vec!["name".to_string(), "price".to_string()]),
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();
        assert_eq!(results.len(), 1);

        let doc = &results[0].1;
        assert!(doc.get("name").is_some());
        assert!(doc.get("price").is_some());
        assert!(doc.get("category").is_none()); // Not in projection
    }

    #[test]
    fn test_string_contains() {
        let docs = create_test_docs();

        let query = Query {
            filter: Some(Filter::Field {
                field: "name".to_string(),
                condition: FieldCondition::String(StringOp::Contains("Product".to_string())),
            }),
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        };

        let results = QueryExecutor::execute(&docs, &query).unwrap();
        assert_eq!(results.len(), 4); // All products contain "Product"
    }
}
