//! Request ID Tracking - W3C Trace Context Standard
//!
//! Implements distributed request tracing following W3C Trace Context specification:
//! https://www.w3.org/TR/trace-context/
//!
//! This enables end-to-end request tracking across all services:
//! - Client -> RPC -> Storage -> Auth -> Cloud
//! - Compatible with OpenTelemetry, Jaeger, Zipkin
//! - IBM-style observability for production debugging
//!
//! Format: traceparent: 00-<trace-id>-<span-id>-<trace-flags>
//! Example: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01

use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

/// W3C Trace Context version (currently 00)
const TRACE_CONTEXT_VERSION: &str = "00";

/// Thread-safe span ID generator
static SPAN_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Request context following W3C Trace Context standard
///
/// This travels with every request through the system, enabling
/// full distributed tracing like AWS X-Ray or Google Cloud Trace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContext {
    /// Trace ID (128-bit identifier)
    /// Format: 32 hex characters
    /// Example: 4bf92f3577b34da6a3ce929d0e0e4736
    pub trace_id: String,

    /// Parent Span ID (64-bit identifier)  
    /// Format: 16 hex characters
    /// Example: 00f067aa0ba902b7
    pub parent_span_id: Option<String>,

    /// Current Span ID (64-bit identifier)
    /// Format: 16 hex characters  
    pub span_id: String,

    /// Trace flags (8-bit flags)
    /// - Bit 0: sampled (1 = trace, 0 = don't trace)
    /// - Bits 1-7: reserved
    pub trace_flags: u8,

    /// Human-readable operation name
    /// Example: "POST /api/v1/documents", "jwst-storage::save_document"
    pub operation_name: String,

    /// Service name that created this span
    /// Example: "jwst-rpc", "jwst-storage", "jwst-auth"
    pub service_name: String,

    /// Timestamp when span started (Unix milliseconds)
    pub start_time: i64,

    /// Additional metadata for debugging
    pub metadata: std::collections::HashMap<String, String>,
}

impl RequestContext {
    /// Create a new root request context (entry point)
    ///
    /// Use this when a request enters your system (HTTP endpoint, RPC call, etc.)
    pub fn new_root(operation_name: impl Into<String>, service_name: impl Into<String>) -> Self {
        let trace_id = Self::generate_trace_id();
        let span_id = Self::generate_span_id();

        Self {
            trace_id,
            parent_span_id: None,
            span_id,
            trace_flags: 0x01, // Sampled by default
            operation_name: operation_name.into(),
            service_name: service_name.into(),
            start_time: chrono::Utc::now().timestamp_millis(),
            metadata: std::collections::HashMap::new(),
        }
    }

    /// Create a child span from this context
    ///
    /// Use this when calling another service or starting a sub-operation
    pub fn create_child(&self, operation_name: impl Into<String>, service_name: impl Into<String>) -> Self {
        Self {
            trace_id: self.trace_id.clone(),
            parent_span_id: Some(self.span_id.clone()),
            span_id: Self::generate_span_id(),
            trace_flags: self.trace_flags,
            operation_name: operation_name.into(),
            service_name: service_name.into(),
            start_time: chrono::Utc::now().timestamp_millis(),
            metadata: std::collections::HashMap::new(),
        }
    }

    /// Parse from W3C traceparent header
    ///
    /// Format: 00-<trace-id>-<span-id>-<trace-flags>
    /// Example: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
    pub fn from_traceparent(
        traceparent: &str,
        operation_name: impl Into<String>,
        service_name: impl Into<String>,
    ) -> Result<Self, TraceError> {
        let parts: Vec<&str> = traceparent.split('-').collect();

        if parts.len() != 4 {
            return Err(TraceError::InvalidFormat("Expected 4 parts in traceparent".into()));
        }

        // Validate version
        if parts[0] != TRACE_CONTEXT_VERSION {
            return Err(TraceError::UnsupportedVersion(parts[0].to_string()));
        }

        // Validate trace ID (32 hex chars)
        if parts[1].len() != 32 || !parts[1].chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(TraceError::InvalidTraceId(parts[1].to_string()));
        }

        // Validate span ID (16 hex chars)
        if parts[2].len() != 16 || !parts[2].chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(TraceError::InvalidSpanId(parts[2].to_string()));
        }

        // Parse trace flags
        let trace_flags =
            u8::from_str_radix(parts[3], 16).map_err(|_| TraceError::InvalidTraceFlags(parts[3].to_string()))?;

        Ok(Self {
            trace_id: parts[1].to_string(),
            parent_span_id: Some(parts[2].to_string()),
            span_id: Self::generate_span_id(),
            trace_flags,
            operation_name: operation_name.into(),
            service_name: service_name.into(),
            start_time: chrono::Utc::now().timestamp_millis(),
            metadata: std::collections::HashMap::new(),
        })
    }

    /// Generate W3C traceparent header value
    ///
    /// Format: 00-<trace-id>-<span-id>-<trace-flags>
    pub fn to_traceparent(&self) -> String {
        format!(
            "{}-{}-{}-{:02x}",
            TRACE_CONTEXT_VERSION, self.trace_id, self.span_id, self.trace_flags
        )
    }

    /// Add metadata for debugging
    pub fn add_metadata(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.metadata.insert(key.into(), value.into());
    }

    /// Check if this trace is sampled (should be recorded)
    pub fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }

    /// Get elapsed time in milliseconds
    pub fn elapsed_ms(&self) -> i64 {
        chrono::Utc::now().timestamp_millis() - self.start_time
    }

    /// Generate a 128-bit trace ID (32 hex chars)
    fn generate_trace_id() -> String {
        let uuid1 = Uuid::new_v4();
        let uuid2 = Uuid::new_v4();
        format!("{}{}", uuid1.simple(), uuid2.simple())[..32].to_string()
    }

    /// Generate a 64-bit span ID (16 hex chars)
    fn generate_span_id() -> String {
        let counter = SPAN_ID_COUNTER.fetch_add(1, Ordering::SeqCst);
        let timestamp = chrono::Utc::now().timestamp_millis() as u64;
        let combined = timestamp.wrapping_add(counter);
        format!("{:016x}", combined)
    }

    /// Get correlation ID for logs (trace-id:span-id)
    pub fn correlation_id(&self) -> String {
        format!("{}:{}", &self.trace_id[..16], &self.span_id[..8])
    }
}

impl fmt::Display for RequestContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (trace={}, span={}, parent={})",
            self.service_name,
            self.operation_name,
            &self.trace_id[..16],
            &self.span_id[..8],
            self.parent_span_id.as_ref().map(|s| &s[..8]).unwrap_or("root")
        )
    }
}

/// Trace context errors
#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    #[error("Invalid traceparent format: {0}")]
    InvalidFormat(String),

    #[error("Unsupported trace context version: {0}")]
    UnsupportedVersion(String),

    #[error("Invalid trace ID: {0}")]
    InvalidTraceId(String),

    #[error("Invalid span ID: {0}")]
    InvalidSpanId(String),

    #[error("Invalid trace flags: {0}")]
    InvalidTraceFlags(String),
}

/// Macro for instrumenting functions with request context
///
/// Usage:
/// ```ignore
/// #[instrument_with_context(ctx)]
/// async fn my_function(ctx: &RequestContext, data: &str) -> Result<()> {
///     // Function is automatically traced
/// }
/// ```
#[macro_export]
macro_rules! instrument_with_context {
    ($ctx:expr) => {
        tracing::info_span!(
            "operation",
            trace_id = %$ctx.trace_id,
            span_id = %$ctx.span_id,
            operation = %$ctx.operation_name,
            service = %$ctx.service_name
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_root_context() {
        let ctx = RequestContext::new_root("test_operation", "test_service");

        assert_eq!(ctx.trace_id.len(), 32);
        assert_eq!(ctx.span_id.len(), 16);
        assert!(ctx.parent_span_id.is_none());
        assert_eq!(ctx.operation_name, "test_operation");
        assert_eq!(ctx.service_name, "test_service");
        assert!(ctx.is_sampled());
    }

    #[test]
    fn test_create_child() {
        let parent = RequestContext::new_root("parent_op", "service_a");
        let child = parent.create_child("child_op", "service_b");

        // Same trace ID
        assert_eq!(child.trace_id, parent.trace_id);

        // Different span ID
        assert_ne!(child.span_id, parent.span_id);

        // Child's parent is parent's span
        assert_eq!(child.parent_span_id, Some(parent.span_id));

        // Different operation and service
        assert_eq!(child.operation_name, "child_op");
        assert_eq!(child.service_name, "service_b");
    }

    #[test]
    fn test_traceparent_roundtrip() {
        let ctx = RequestContext::new_root("test", "service");
        let traceparent = ctx.to_traceparent();

        // Should be valid W3C format
        assert!(traceparent.starts_with("00-"));
        assert_eq!(traceparent.split('-').count(), 4);

        // Parse it back
        let parsed = RequestContext::from_traceparent(&traceparent, "test2", "service2").unwrap();
        assert_eq!(parsed.trace_id, ctx.trace_id);
        assert_eq!(parsed.parent_span_id, Some(ctx.span_id));
    }

    #[test]
    fn test_invalid_traceparent() {
        // Too few parts
        assert!(RequestContext::from_traceparent("00-abc-def", "op", "svc").is_err());

        // Wrong version
        assert!(RequestContext::from_traceparent(
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "op",
            "svc"
        )
        .is_err());

        // Invalid trace ID (too short)
        assert!(RequestContext::from_traceparent("00-abc123-00f067aa0ba902b7-01", "op", "svc").is_err());
    }

    #[test]
    fn test_correlation_id() {
        let ctx = RequestContext::new_root("test", "service");
        let corr_id = ctx.correlation_id();

        // Should be trace_id prefix : span_id prefix
        assert!(corr_id.contains(':'));
        assert_eq!(corr_id.split(':').count(), 2);
    }

    #[test]
    fn test_metadata() {
        let mut ctx = RequestContext::new_root("test", "service");
        ctx.add_metadata("user_id", "user_123");
        ctx.add_metadata("tenant_id", "tenant_456");

        assert_eq!(ctx.metadata.get("user_id"), Some(&"user_123".to_string()));
        assert_eq!(ctx.metadata.get("tenant_id"), Some(&"tenant_456".to_string()));
    }

    #[test]
    fn test_display() {
        let ctx = RequestContext::new_root("test_operation", "test_service");
        let display = format!("{}", ctx);

        assert!(display.contains("test_service"));
        assert!(display.contains("test_operation"));
        assert!(display.contains("trace="));
        assert!(display.contains("span="));
    }
}
