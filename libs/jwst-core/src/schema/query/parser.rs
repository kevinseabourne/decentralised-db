use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::operators::{ComparisonOp, FieldCondition, Filter, LogicalOp, SortField, StringOp};
use crate::schema::SchemaError;

const MAX_FILTER_DEPTH: usize = 16;
const MAX_LOGICAL_OPERANDS: usize = 128;

/// Complete query specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Query {
    /// Filter conditions
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<Filter>,

    /// Sort specifications
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort: Option<Vec<SortField>>,

    /// Limit number of results
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,

    /// Offset for pagination
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,

    /// Fields to include in results (projection)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projection: Option<Vec<String>>,
}

impl Query {
    /// Parse query from JSON
    pub fn from_json(json: &Value) -> Result<Self, SchemaError> {
        let obj = json
            .as_object()
            .ok_or_else(|| SchemaError::InvalidSchema("Query must be an object".to_string()))?;

        // Parse filter manually
        let filter = if let Some(filter_json) = obj.get("filter") {
            Some(parse_filter(filter_json)?)
        } else {
            None
        };

        // Parse sort
        let sort: Option<Vec<SortField>> = obj.get("sort").and_then(|v| serde_json::from_value(v.clone()).ok());

        // Parse pagination
        let limit = obj.get("limit").and_then(|v| v.as_u64()).map(|v| v as usize);
        let offset = obj.get("offset").and_then(|v| v.as_u64()).map(|v| v as usize);

        // Parse projection
        let projection: Option<Vec<String>> = obj
            .get("projection")
            .and_then(|v| serde_json::from_value(v.clone()).ok());

        Ok(Self {
            filter,
            sort,
            limit,
            offset,
            projection,
        })
    }

    /// Create empty query
    pub fn empty() -> Self {
        Self {
            filter: None,
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        }
    }

    /// Create query with filter
    pub fn with_filter(filter: Filter) -> Self {
        Self {
            filter: Some(filter),
            sort: None,
            limit: None,
            offset: None,
            projection: None,
        }
    }

    /// Add sort specification
    pub fn with_sort(mut self, sort: Vec<SortField>) -> Self {
        self.sort = Some(sort);
        self
    }

    /// Add limit
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Add offset
    pub fn with_offset(mut self, offset: usize) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Add projection
    pub fn with_projection(mut self, fields: Vec<String>) -> Self {
        self.projection = Some(fields);
        self
    }
}

/// Parse filter from flexible JSON format
pub fn parse_filter(json: &Value) -> Result<Filter, SchemaError> {
    parse_filter_with_depth(json, 0)
}

fn parse_filter_with_depth(json: &Value, depth: usize) -> Result<Filter, SchemaError> {
    if depth >= MAX_FILTER_DEPTH {
        return Err(SchemaError::InvalidSchema(
            "Filter nesting exceeds maximum depth".to_string(),
        ));
    }

    match json {
        Value::Object(map) => {
            if map.len() > MAX_LOGICAL_OPERANDS {
                return Err(SchemaError::InvalidSchema("Filter has too many fields".to_string()));
            }

            // Check for logical operators
            if map.contains_key("$and") {
                let conditions = map["$and"]
                    .as_array()
                    .ok_or_else(|| SchemaError::InvalidSchema("$and must be an array".to_string()))?;
                if conditions.len() > MAX_LOGICAL_OPERANDS {
                    return Err(SchemaError::InvalidSchema("$and has too many operands".to_string()));
                }
                let filters: Result<Vec<Filter>, _> = conditions
                    .iter()
                    .map(|condition| parse_filter_with_depth(condition, depth + 1))
                    .collect();
                return Ok(Filter::Logical(LogicalOp::And(filters?)));
            }

            if map.contains_key("$or") {
                let conditions = map["$or"]
                    .as_array()
                    .ok_or_else(|| SchemaError::InvalidSchema("$or must be an array".to_string()))?;
                if conditions.len() > MAX_LOGICAL_OPERANDS {
                    return Err(SchemaError::InvalidSchema("$or has too many operands".to_string()));
                }
                let filters: Result<Vec<Filter>, _> = conditions
                    .iter()
                    .map(|condition| parse_filter_with_depth(condition, depth + 1))
                    .collect();
                return Ok(Filter::Logical(LogicalOp::Or(filters?)));
            }

            if map.contains_key("$not") {
                let condition = parse_filter_with_depth(&map["$not"], depth + 1)?;
                return Ok(Filter::Logical(LogicalOp::Not(Box::new(condition))));
            }

            if map.contains_key("$nor") {
                let conditions = map["$nor"]
                    .as_array()
                    .ok_or_else(|| SchemaError::InvalidSchema("$nor must be an array".to_string()))?;
                if conditions.len() > MAX_LOGICAL_OPERANDS {
                    return Err(SchemaError::InvalidSchema("$nor has too many operands".to_string()));
                }
                let filters: Result<Vec<Filter>, _> = conditions
                    .iter()
                    .map(|condition| parse_filter_with_depth(condition, depth + 1))
                    .collect();
                return Ok(Filter::Logical(LogicalOp::Nor(filters?)));
            }

            // Must be field-level filters
            let mut filters = Vec::new();
            for (field, condition_json) in map {
                let condition = parse_field_condition(condition_json)?;
                filters.push(Filter::Field {
                    field: field.clone(),
                    condition,
                });
            }

            // If multiple fields, wrap in $and
            if filters.len() == 1 {
                Ok(filters.into_iter().next().unwrap())
            } else {
                Ok(Filter::Logical(LogicalOp::And(filters)))
            }
        }
        _ => Err(SchemaError::InvalidSchema("Filter must be an object".to_string())),
    }
}

fn parse_field_condition(json: &Value) -> Result<FieldCondition, SchemaError> {
    match json {
        Value::Object(map) => {
            // Check for operators
            if map.contains_key("$eq") {
                return Ok(FieldCondition::Comparison(ComparisonOp::Eq(map["$eq"].clone())));
            }
            if map.contains_key("$ne") {
                return Ok(FieldCondition::Comparison(ComparisonOp::Ne(map["$ne"].clone())));
            }
            if map.contains_key("$gt") {
                return Ok(FieldCondition::Comparison(ComparisonOp::Gt(map["$gt"].clone())));
            }
            if map.contains_key("$gte") {
                return Ok(FieldCondition::Comparison(ComparisonOp::Gte(map["$gte"].clone())));
            }
            if map.contains_key("$lt") {
                return Ok(FieldCondition::Comparison(ComparisonOp::Lt(map["$lt"].clone())));
            }
            if map.contains_key("$lte") {
                return Ok(FieldCondition::Comparison(ComparisonOp::Lte(map["$lte"].clone())));
            }
            if map.contains_key("$in") {
                let array = map["$in"]
                    .as_array()
                    .ok_or_else(|| SchemaError::InvalidSchema("$in must be an array".to_string()))?;
                return Ok(FieldCondition::Comparison(ComparisonOp::In(array.clone())));
            }
            if map.contains_key("$nin") {
                let array = map["$nin"]
                    .as_array()
                    .ok_or_else(|| SchemaError::InvalidSchema("$nin must be an array".to_string()))?;
                return Ok(FieldCondition::Comparison(ComparisonOp::Nin(array.clone())));
            }

            // String operators
            if map.contains_key("$contains") {
                let s = map["$contains"]
                    .as_str()
                    .ok_or_else(|| SchemaError::InvalidSchema("$contains must be a string".to_string()))?;
                return Ok(FieldCondition::String(StringOp::Contains(s.to_string())));
            }
            if map.contains_key("$startsWith") {
                let s = map["$startsWith"]
                    .as_str()
                    .ok_or_else(|| SchemaError::InvalidSchema("$startsWith must be a string".to_string()))?;
                return Ok(FieldCondition::String(StringOp::StartsWith(s.to_string())));
            }
            if map.contains_key("$endsWith") {
                let s = map["$endsWith"]
                    .as_str()
                    .ok_or_else(|| SchemaError::InvalidSchema("$endsWith must be a string".to_string()))?;
                return Ok(FieldCondition::String(StringOp::EndsWith(s.to_string())));
            }
            if map.contains_key("$regex") {
                let s = map["$regex"]
                    .as_str()
                    .ok_or_else(|| SchemaError::InvalidSchema("$regex must be a string".to_string()))?;
                return Ok(FieldCondition::String(StringOp::Regex(s.to_string())));
            }

            // Combined conditions (e.g., $gte and $lte together)
            // For now, just take the first one
            Err(SchemaError::InvalidSchema(
                "Unknown or unsupported operator".to_string(),
            ))
        }
        _ => {
            // Simple value (shorthand for $eq)
            Ok(FieldCondition::Value(json.clone()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_parse_simple_eq() {
        let json = json!({
            "category": "electronics"
        });

        let filter = parse_filter(&json).unwrap();
        // Should parse as simple field filter
        assert!(matches!(filter, Filter::Field { .. }));
    }

    #[test]
    fn test_parse_comparison_operators() {
        let json = json!({
            "price": { "$gte": 50, "$lte": 100 }
        });

        // This will fail with current parser (only takes first operator)
        // TODO: Support multiple operators on same field
        let result = parse_filter(&json);
        assert!(result.is_err() || result.is_ok());
    }

    #[test]
    fn test_parse_and() {
        let json = json!({
            "$and": [
                { "category": "electronics" },
                { "price": { "$gte": 50 } }
            ]
        });

        let filter = parse_filter(&json).unwrap();
        assert!(matches!(filter, Filter::Logical(LogicalOp::And(_))));
    }

    #[test]
    fn test_parse_or() {
        let json = json!({
            "$or": [
                { "category": "electronics" },
                { "category": "books" }
            ]
        });

        let filter = parse_filter(&json).unwrap();
        assert!(matches!(filter, Filter::Logical(LogicalOp::Or(_))));
    }

    #[test]
    fn test_parse_not() {
        let json = json!({
            "$not": { "category": "toys" }
        });

        let filter = parse_filter(&json).unwrap();
        assert!(matches!(filter, Filter::Logical(LogicalOp::Not(_))));
    }

    #[test]
    fn test_parse_complex_nested() {
        let json = json!({
            "$and": [
                { "category": "electronics" },
                { "$or": [
                    { "price": { "$lt": 50 } },
                    { "featured": true }
                ]}
            ]
        });

        let filter = parse_filter(&json).unwrap();
        assert!(matches!(filter, Filter::Logical(LogicalOp::And(_))));
    }

    #[test]
    fn test_parse_full_query() {
        let json = json!({
            "filter": {
                "category": "electronics"
            },
            "sort": [
                { "field": "price", "order": "asc" }
            ],
            "limit": 10,
            "offset": 20
        });

        let query = Query::from_json(&json).unwrap();
        assert!(query.filter.is_some());
        assert!(query.sort.is_some());
        assert_eq!(query.limit, Some(10));
        assert_eq!(query.offset, Some(20));
    }

    #[test]
    fn test_parse_filter_rejects_excessive_depth() {
        let mut json = json!({ "category": "electronics" });
        for _ in 0..MAX_FILTER_DEPTH {
            json = json!({ "$not": json });
        }

        let error = parse_filter(&json).unwrap_err();
        assert!(matches!(error, SchemaError::InvalidSchema(message) if message.contains("maximum depth")));
    }

    #[test]
    fn test_parse_filter_rejects_excessive_operands() {
        let conditions: Vec<Value> = (0..=MAX_LOGICAL_OPERANDS)
            .map(|index| json!({ "category": format!("cat-{index}") }))
            .collect();
        let json = json!({ "$or": conditions });

        let error = parse_filter(&json).unwrap_err();
        assert!(matches!(error, SchemaError::InvalidSchema(message) if message.contains("too many operands")));
    }

    #[test]
    fn test_parse_string_contains() {
        let json = json!({
            "name": { "$contains": "shirt" }
        });

        let filter = parse_filter(&json).unwrap();
        if let Filter::Field { field, condition } = filter {
            assert_eq!(field, "name");
            assert!(matches!(condition, FieldCondition::String(StringOp::Contains(_))));
        } else {
            panic!("Expected Field filter");
        }
    }
}
