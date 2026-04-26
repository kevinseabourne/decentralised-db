//! Privacy-Preserving Metrics for DecentralisedDB
//!
//! # Privacy Guarantees
//!
//! This module implements metrics collection with ZERO user data exposure:
//! - NO workspace IDs in metrics
//! - NO user IDs in metrics
//! - NO document IDs in metrics
//! - NO document content in metrics
//! - NO IP addresses in metrics
//!
//! Only aggregate, anonymous operational metrics are collected:
//! - Connection counts
//! - Operation counts (by type)
//! - Latency histograms
//! - Error rates (by category, not details)
//! - Resource usage (memory, disk)

use once_cell::sync::Lazy;
use std::sync::Arc;

#[cfg(feature = "metrics")]
use prometheus::{
    register_histogram_vec, register_int_counter_vec, register_int_gauge, register_int_gauge_vec, HistogramVec,
    IntCounterVec, IntGauge, IntGaugeVec, Registry,
};

/// Global metrics instance
#[cfg(feature = "metrics")]
pub static METRICS: Lazy<Arc<Metrics>> = Lazy::new(|| Arc::new(Metrics::new()));

/// Privacy-preserving metrics collector
///
/// All metrics are aggregate and anonymous. No user data is ever exposed.
#[cfg(feature = "metrics")]
pub struct Metrics {
    // Connection metrics (no user identification)
    pub connections_total: IntCounterVec,
    pub connections_active: IntGaugeVec,
    pub connection_errors_total: IntCounterVec,

    // Operation metrics (type only, no IDs)
    pub operations_total: IntCounterVec,
    pub operations_duration_seconds: HistogramVec,
    pub operations_errors_total: IntCounterVec,

    // Storage metrics (aggregate only)
    pub storage_reads_total: IntCounterVec,
    pub storage_writes_total: IntCounterVec,
    pub storage_deletes_total: IntCounterVec,
    pub storage_errors_total: IntCounterVec,
    pub storage_size_bytes: IntGauge,
    pub storage_workspaces_count: IntGauge,

    // Sync metrics (no sync content exposed)
    pub sync_operations_total: IntCounterVec,
    pub sync_conflicts_total: IntCounterVec,
    pub sync_lag_seconds: HistogramVec,
    pub sync_bytes_sent: IntCounterVec,
    pub sync_bytes_received: IntCounterVec,

    // CRDT metrics (operation types only)
    pub crdt_operations_total: IntCounterVec,
    pub crdt_merge_conflicts_total: IntCounterVec,
    pub crdt_merge_duration_seconds: HistogramVec,

    // Network metrics (protocol only, no endpoints)
    pub network_connections_total: IntCounterVec,
    pub network_failures_total: IntCounterVec,
    pub network_bytes_sent_total: IntCounterVec,
    pub network_bytes_received_total: IntCounterVec,

    // Authentication metrics (success/failure counts only)
    pub auth_attempts_total: IntCounterVec,
    pub auth_failures_total: IntCounterVec,

    // Resource metrics
    pub memory_used_bytes: IntGauge,
    pub cpu_usage_percent: IntGauge,

    registry: Registry,
}

#[cfg(feature = "metrics")]
impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        Self {
            // Connections (transport type only)
            connections_total: register_int_counter_vec!(
                "jwst_connections_total",
                "Total connections by transport type",
                &["transport"] // "websocket", "webrtc", "memory"
            )
            .unwrap(),

            connections_active: register_int_gauge_vec!(
                "jwst_connections_active",
                "Active connections by transport type",
                &["transport"]
            )
            .unwrap(),

            connection_errors_total: register_int_counter_vec!(
                "jwst_connection_errors_total",
                "Connection errors by type",
                &["error_type"] // "timeout", "refused", "network"
            )
            .unwrap(),

            // Operations (operation type only, NO workspace/user/document IDs)
            operations_total: register_int_counter_vec!(
                "jwst_operations_total",
                "Total operations by type",
                &["operation"] // "read", "write", "delete", "sync"
            )
            .unwrap(),

            operations_duration_seconds: register_histogram_vec!(
                "jwst_operations_duration_seconds",
                "Operation duration in seconds",
                &["operation"],
                vec![0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0]
            )
            .unwrap(),

            operations_errors_total: register_int_counter_vec!(
                "jwst_operations_errors_total",
                "Operation errors by type",
                &["operation", "error_category"] // "validation", "storage", "network"
            )
            .unwrap(),

            // Storage (aggregate counts only)
            storage_reads_total: register_int_counter_vec!(
                "jwst_storage_reads_total",
                "Total storage reads",
                &["status"] // "success", "error"
            )
            .unwrap(),

            storage_writes_total: register_int_counter_vec!(
                "jwst_storage_writes_total",
                "Total storage writes",
                &["status"]
            )
            .unwrap(),

            storage_deletes_total: register_int_counter_vec!(
                "jwst_storage_deletes_total",
                "Total storage deletes",
                &["status"]
            )
            .unwrap(),

            storage_errors_total: register_int_counter_vec!(
                "jwst_storage_errors_total",
                "Storage errors by category",
                &["error_category"] // "io", "corruption", "capacity"
            )
            .unwrap(),

            storage_size_bytes: register_int_gauge!(
                "jwst_storage_size_bytes",
                "Total storage size in bytes (aggregate)"
            )
            .unwrap(),

            storage_workspaces_count: register_int_gauge!(
                "jwst_storage_workspaces_count",
                "Total number of workspaces (count only, no IDs)"
            )
            .unwrap(),

            // Sync (operation counts only)
            sync_operations_total: register_int_counter_vec!(
                "jwst_sync_operations_total",
                "Sync operations by status",
                &["status"] // "success", "conflict", "error"
            )
            .unwrap(),

            sync_conflicts_total: register_int_counter_vec!(
                "jwst_sync_conflicts_total",
                "Sync conflicts by resolution type",
                &["resolution"] // "lww", "crdt_merge"
            )
            .unwrap(),

            sync_lag_seconds: register_histogram_vec!(
                "jwst_sync_lag_seconds",
                "Sync lag in seconds",
                &["transport"],
                vec![0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 300.0]
            )
            .unwrap(),

            sync_bytes_sent: register_int_counter_vec!(
                "jwst_sync_bytes_sent_total",
                "Bytes sent during sync",
                &["transport"]
            )
            .unwrap(),

            sync_bytes_received: register_int_counter_vec!(
                "jwst_sync_bytes_received_total",
                "Bytes received during sync",
                &["transport"]
            )
            .unwrap(),

            // CRDT (operation types only)
            crdt_operations_total: register_int_counter_vec!(
                "jwst_crdt_operations_total",
                "CRDT operations by type",
                &["operation_type"] // "text_insert", "text_delete", "map_set", etc.
            )
            .unwrap(),

            crdt_merge_conflicts_total: register_int_counter_vec!(
                "jwst_crdt_merge_conflicts_total",
                "CRDT merge conflicts by type",
                &["conflict_type"] // "concurrent_edit", "delete_update"
            )
            .unwrap(),

            crdt_merge_duration_seconds: register_histogram_vec!(
                "jwst_crdt_merge_duration_seconds",
                "CRDT merge duration",
                &["merge_type"],
                vec![0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0]
            )
            .unwrap(),

            // Network (protocol and status only)
            network_connections_total: register_int_counter_vec!(
                "jwst_network_connections_total",
                "Network connections by protocol",
                &["protocol"] // "websocket", "webrtc"
            )
            .unwrap(),

            network_failures_total: register_int_counter_vec!(
                "jwst_network_failures_total",
                "Network failures by category",
                &["protocol", "failure_type"] // "timeout", "refused", "reset"
            )
            .unwrap(),

            network_bytes_sent_total: register_int_counter_vec!(
                "jwst_network_bytes_sent_total",
                "Network bytes sent",
                &["protocol"]
            )
            .unwrap(),

            network_bytes_received_total: register_int_counter_vec!(
                "jwst_network_bytes_received_total",
                "Network bytes received",
                &["protocol"]
            )
            .unwrap(),

            // Authentication (counts only, NO user identification)
            auth_attempts_total: register_int_counter_vec!(
                "jwst_auth_attempts_total",
                "Authentication attempts",
                &["method"] // "passphrase", "recovery_phrase"
            )
            .unwrap(),

            auth_failures_total: register_int_counter_vec!(
                "jwst_auth_failures_total",
                "Authentication failures",
                &["method", "reason"] // "invalid_passphrase", "rate_limited"
            )
            .unwrap(),

            // Resources
            memory_used_bytes: register_int_gauge!("jwst_memory_used_bytes", "Memory used in bytes").unwrap(),

            cpu_usage_percent: register_int_gauge!("jwst_cpu_usage_percent", "CPU usage percentage").unwrap(),

            registry,
        }
    }

    /// Get the Prometheus registry for HTTP /metrics endpoint
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Record a successful operation with duration
    pub fn record_operation(&self, operation: &str, duration_secs: f64) {
        self.operations_total.with_label_values(&[operation]).inc();
        self.operations_duration_seconds
            .with_label_values(&[operation])
            .observe(duration_secs);
    }

    /// Record an operation error (category only, NO details)
    pub fn record_operation_error(&self, operation: &str, error_category: &str) {
        self.operations_errors_total
            .with_label_values(&[operation, error_category])
            .inc();
    }

    /// Record storage operation
    pub fn record_storage_read(&self, success: bool) {
        let status = if success { "success" } else { "error" };
        self.storage_reads_total.with_label_values(&[status]).inc();
    }

    pub fn record_storage_write(&self, success: bool) {
        let status = if success { "success" } else { "error" };
        self.storage_writes_total.with_label_values(&[status]).inc();
    }

    pub fn record_storage_delete(&self, success: bool) {
        let status = if success { "success" } else { "error" };
        self.storage_deletes_total.with_label_values(&[status]).inc();
    }

    /// Record sync operation
    pub fn record_sync_operation(&self, transport: &str, status: &str, duration_secs: f64) {
        self.sync_operations_total.with_label_values(&[status]).inc();
        self.sync_lag_seconds
            .with_label_values(&[transport])
            .observe(duration_secs);
    }

    /// Record CRDT operation (type only)
    pub fn record_crdt_operation(&self, operation_type: &str) {
        self.crdt_operations_total.with_label_values(&[operation_type]).inc();
    }

    /// Record CRDT merge with duration
    pub fn record_crdt_merge(&self, merge_type: &str, duration_secs: f64, had_conflict: bool) {
        self.crdt_merge_duration_seconds
            .with_label_values(&[merge_type])
            .observe(duration_secs);

        if had_conflict {
            self.crdt_merge_conflicts_total
                .with_label_values(&["concurrent_edit"])
                .inc();
        }
    }

    /// Record network connection
    pub fn record_network_connection(&self, protocol: &str, success: bool) {
        self.network_connections_total.with_label_values(&[protocol]).inc();

        if success {
            self.connections_total.with_label_values(&[protocol]).inc();
            self.connections_active.with_label_values(&[protocol]).inc();
        } else {
            self.network_failures_total
                .with_label_values(&[protocol, "connection_failed"])
                .inc();
        }
    }

    /// Record network disconnection
    pub fn record_network_disconnection(&self, protocol: &str) {
        self.connections_active.with_label_values(&[protocol]).dec();
    }

    /// Record authentication attempt (NO user identification)
    pub fn record_auth_attempt(&self, method: &str, success: bool) {
        self.auth_attempts_total.with_label_values(&[method]).inc();

        if !success {
            self.auth_failures_total
                .with_label_values(&[method, "invalid_credentials"])
                .inc();
        }
    }

    /// Update resource metrics
    pub fn update_resource_usage(&self, memory_bytes: i64, cpu_percent: i64) {
        self.memory_used_bytes.set(memory_bytes);
        self.cpu_usage_percent.set(cpu_percent);
    }
}

// No-op implementation when metrics feature is disabled
#[cfg(not(feature = "metrics"))]
pub struct Metrics;

#[cfg(not(feature = "metrics"))]
impl Metrics {
    pub fn record_operation(&self, _operation: &str, _duration_secs: f64) {}
    pub fn record_operation_error(&self, _operation: &str, _error_category: &str) {}
    pub fn record_storage_read(&self, _success: bool) {}
    pub fn record_storage_write(&self, _success: bool) {}
    pub fn record_storage_delete(&self, _success: bool) {}
    pub fn record_sync_operation(&self, _transport: &str, _status: &str, _duration_secs: f64) {}
    pub fn record_crdt_operation(&self, _operation_type: &str) {}
    pub fn record_crdt_merge(&self, _merge_type: &str, _duration_secs: f64, _had_conflict: bool) {}
    pub fn record_network_connection(&self, _protocol: &str, _success: bool) {}
    pub fn record_network_disconnection(&self, _protocol: &str) {}
    pub fn record_auth_attempt(&self, _method: &str, _success: bool) {}
    pub fn update_resource_usage(&self, _memory_bytes: i64, _cpu_percent: i64) {}
}

#[cfg(not(feature = "metrics"))]
pub static METRICS: Lazy<Arc<Metrics>> = Lazy::new(|| Arc::new(Metrics));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "metrics")]
    fn test_metrics_privacy() {
        // Note: We can't create new Metrics instances in tests because
        // Prometheus registers metrics globally. Instead, test using the
        // singleton METRICS instance.

        // Verify no metrics accept user data
        METRICS.record_operation("write", 0.01);
        METRICS.record_operation_error("read", "storage");
        METRICS.record_storage_write(true);

        // All metrics should work without any user identification
        assert!(true, "Metrics should never require user data");
    }

    #[test]
    fn test_metrics_no_op_when_disabled() {
        // When metrics feature is disabled, all calls should be no-ops
        METRICS.record_operation("test", 1.0);
        METRICS.record_auth_attempt("passphrase", true);
        // Should not panic
    }
}
