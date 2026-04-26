use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Comparison operators for queries
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ComparisonOp {
    /// Equal
    #[serde(rename = "$eq")]
    Eq(Value),

    /// Not equal
    #[serde(rename = "$ne")]
    Ne(Value),

    /// Greater than
    #[serde(rename = "$gt")]
    Gt(Value),

    /// Greater than or equal
    #[serde(rename = "$gte")]
    Gte(Value),

    /// Less than
    #[serde(rename = "$lt")]
    Lt(Value),

    /// Less than or equal
    #[serde(rename = "$lte")]
    Lte(Value),

    /// In array
    #[serde(rename = "$in")]
    In(Vec<Value>),

    /// Not in array
    #[serde(rename = "$nin")]
    Nin(Vec<Value>),
}

/// String operators
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum StringOp {
    /// Contains substring
    #[serde(rename = "$contains")]
    Contains(String),

    /// Starts with prefix
    #[serde(rename = "$startsWith")]
    StartsWith(String),

    /// Ends with suffix
    #[serde(rename = "$endsWith")]
    EndsWith(String),

    /// Regex match
    #[serde(rename = "$regex")]
    Regex(String),
}

/// Logical operators
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum LogicalOp {
    /// All conditions must match
    #[serde(rename = "$and")]
    And(Vec<Filter>),

    /// At least one condition must match
    #[serde(rename = "$or")]
    Or(Vec<Filter>),

    /// Condition must not match
    #[serde(rename = "$not")]
    Not(Box<Filter>),

    /// No conditions must match
    #[serde(rename = "$nor")]
    Nor(Vec<Filter>),
}

/// Field filter condition
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum Filter {
    /// Logical operator
    Logical(LogicalOp),

    /// Field-level filter
    Field {
        field: String,

        #[serde(flatten)]
        condition: FieldCondition,
    },
}

/// Condition on a specific field
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum FieldCondition {
    /// Comparison operator
    Comparison(ComparisonOp),

    /// String operator
    String(StringOp),

    /// Simple equality (shorthand for $eq)
    Value(Value),
}

/// Sort order
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SortOrder {
    Asc,
    Desc,
}

/// Sort specification
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SortField {
    pub field: String,
    pub order: SortOrder,
}

impl ComparisonOp {
    /// Evaluate comparison against a value
    pub fn evaluate(&self, value: &Value) -> bool {
        match self {
            ComparisonOp::Eq(target) => value == target,
            ComparisonOp::Ne(target) => value != target,
            ComparisonOp::Gt(target) => Self::compare_values(value, target) == Some(std::cmp::Ordering::Greater),
            ComparisonOp::Gte(target) => {
                matches!(
                    Self::compare_values(value, target),
                    Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
                )
            }
            ComparisonOp::Lt(target) => Self::compare_values(value, target) == Some(std::cmp::Ordering::Less),
            ComparisonOp::Lte(target) => {
                matches!(
                    Self::compare_values(value, target),
                    Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
                )
            }
            ComparisonOp::In(targets) => targets.contains(value),
            ComparisonOp::Nin(targets) => !targets.contains(value),
        }
    }

    fn compare_values(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
        match (a, b) {
            (Value::Number(a), Value::Number(b)) => {
                let a_f64 = a.as_f64()?;
                let b_f64 = b.as_f64()?;
                a_f64.partial_cmp(&b_f64)
            }
            (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
            (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
            _ => None,
        }
    }
}

impl StringOp {
    /// Evaluate string operation
    pub fn evaluate(&self, value: &Value) -> bool {
        let s = match value.as_str() {
            Some(s) => s,
            None => return false,
        };

        match self {
            StringOp::Contains(substring) => s.contains(substring),
            StringOp::StartsWith(prefix) => s.starts_with(prefix),
            StringOp::EndsWith(suffix) => s.ends_with(suffix),
            StringOp::Regex(pattern) => {
                // Simple regex support (could use regex crate for full support)
                // For now, just use contains as fallback
                s.contains(pattern)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_comparison_eq() {
        let op = ComparisonOp::Eq(json!(42));
        assert!(op.evaluate(&json!(42)));
        assert!(!op.evaluate(&json!(43)));
    }

    #[test]
    fn test_comparison_ne() {
        let op = ComparisonOp::Ne(json!(42));
        assert!(op.evaluate(&json!(43)));
        assert!(!op.evaluate(&json!(42)));
    }

    #[test]
    fn test_comparison_gt() {
        let op = ComparisonOp::Gt(json!(10));
        assert!(op.evaluate(&json!(11)));
        assert!(!op.evaluate(&json!(10)));
        assert!(!op.evaluate(&json!(9)));
    }

    #[test]
    fn test_comparison_gte() {
        let op = ComparisonOp::Gte(json!(10));
        assert!(op.evaluate(&json!(11)));
        assert!(op.evaluate(&json!(10)));
        assert!(!op.evaluate(&json!(9)));
    }

    #[test]
    fn test_comparison_lt() {
        let op = ComparisonOp::Lt(json!(10));
        assert!(op.evaluate(&json!(9)));
        assert!(!op.evaluate(&json!(10)));
        assert!(!op.evaluate(&json!(11)));
    }

    #[test]
    fn test_comparison_lte() {
        let op = ComparisonOp::Lte(json!(10));
        assert!(op.evaluate(&json!(9)));
        assert!(op.evaluate(&json!(10)));
        assert!(!op.evaluate(&json!(11)));
    }

    #[test]
    fn test_comparison_in() {
        let op = ComparisonOp::In(vec![json!("a"), json!("b"), json!("c")]);
        assert!(op.evaluate(&json!("a")));
        assert!(op.evaluate(&json!("b")));
        assert!(!op.evaluate(&json!("d")));
    }

    #[test]
    fn test_comparison_nin() {
        let op = ComparisonOp::Nin(vec![json!("a"), json!("b")]);
        assert!(op.evaluate(&json!("c")));
        assert!(!op.evaluate(&json!("a")));
    }

    #[test]
    fn test_string_contains() {
        let op = StringOp::Contains("world".to_string());
        assert!(op.evaluate(&json!("hello world")));
        assert!(!op.evaluate(&json!("hello")));
        assert!(!op.evaluate(&json!(42))); // Not a string
    }

    #[test]
    fn test_string_starts_with() {
        let op = StringOp::StartsWith("hello".to_string());
        assert!(op.evaluate(&json!("hello world")));
        assert!(!op.evaluate(&json!("world hello")));
    }

    #[test]
    fn test_string_ends_with() {
        let op = StringOp::EndsWith("world".to_string());
        assert!(op.evaluate(&json!("hello world")));
        assert!(!op.evaluate(&json!("world hello")));
    }

    #[test]
    fn test_string_comparison() {
        let op = ComparisonOp::Gt(json!("b"));
        assert!(op.evaluate(&json!("c")));
        assert!(!op.evaluate(&json!("a")));
    }
}
