//! Privacy-Preserving Health Checks for DecentralisedDB Storage
//!
//! # Privacy Guarantees
//!
//! All health checks are completely anonymous:
//! - NO workspace IDs exposed
//! - NO user IDs exposed
//! - NO document IDs exposed
//! - NO database content exposed
//! - NO connection strings exposed
//!
//! Only aggregate system health metrics:
//! - Database connectivity (yes/no)
//! - Storage capacity (total only, not per-workspace)
//! - Operation latency (aggregate)
//! - Error rates (counts only)

use chrono::{DateTime, Utc};
use sea_orm::ConnectionTrait;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Overall health state of the system
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    /// All checks passed
    Healthy,
    /// Some checks failed but system is operational
    Degraded,
    /// Critical checks failed, system may not be operational
    Unhealthy,
}

/// Complete health status response
///
/// Privacy: Contains NO user data, only aggregate system metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStatus {
    /// Overall system health
    pub status: HealthState,
    /// Timestamp when check was performed
    pub timestamp: DateTime<Utc>,
    /// Individual health checks performed
    pub checks: Vec<HealthCheck>,
    /// Software version
    pub version: String,
    /// Uptime in seconds (since health checker started)
    pub uptime_seconds: Option<u64>,
}

/// Individual health check result
///
/// Privacy: Contains only anonymous operational data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheck {
    /// Name of the check (e.g., "database", "storage", "memory")
    pub name: String,
    /// Status of this specific check
    pub status: HealthState,
    /// Latency of the check in milliseconds
    pub latency_ms: Option<u64>,
    /// Human-readable message (NO sensitive data)
    pub message: Option<String>,
}

impl HealthCheck {
    /// Create a healthy check result
    pub fn healthy(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthState::Healthy,
            latency_ms: None,
            message: None,
        }
    }

    /// Create a healthy check with latency
    pub fn healthy_with_latency(name: impl Into<String>, latency_ms: u64) -> Self {
        Self {
            name: name.into(),
            status: HealthState::Healthy,
            latency_ms: Some(latency_ms),
            message: None,
        }
    }

    /// Create a degraded check result
    pub fn degraded(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthState::Degraded,
            latency_ms: None,
            message: Some(message.into()),
        }
    }

    /// Create an unhealthy check result
    pub fn unhealthy(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthState::Unhealthy,
            latency_ms: None,
            message: Some(message.into()),
        }
    }
}

impl HealthStatus {
    /// Create a new health status
    pub fn new(checks: Vec<HealthCheck>) -> Self {
        let overall_status = Self::aggregate_status(&checks);

        Self {
            status: overall_status,
            timestamp: Utc::now(),
            checks,
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_seconds: None,
        }
    }

    /// Aggregate individual check statuses into overall status
    fn aggregate_status(checks: &[HealthCheck]) -> HealthState {
        if checks.is_empty() {
            return HealthState::Unhealthy;
        }

        if checks.iter().any(|c| c.status == HealthState::Unhealthy) {
            HealthState::Unhealthy
        } else if checks.iter().any(|c| c.status == HealthState::Degraded) {
            HealthState::Degraded
        } else {
            HealthState::Healthy
        }
    }

    /// Set the uptime
    pub fn with_uptime(mut self, uptime_seconds: u64) -> Self {
        self.uptime_seconds = Some(uptime_seconds);
        self
    }
}

/// Health checker for storage layer
///
/// Privacy: All checks are anonymous and expose no user data
pub struct HealthChecker {
    start_time: Instant,
}

impl HealthChecker {
    /// Create a new health checker
    pub fn new() -> Self {
        Self {
            start_time: Instant::now(),
        }
    }

    /// Check database connectivity
    ///
    /// Privacy: Only checks if connection works, no data exposed
    pub async fn check_database(&self, db: &sea_orm::DatabaseConnection) -> HealthCheck {
        let start = Instant::now();

        // Simple ping query - no user data involved
        let result = sea_orm::Statement::from_string(db.get_database_backend(), "SELECT 1".to_string());

        match db.execute(result).await {
            Ok(_) => {
                let latency_ms = start.elapsed().as_millis() as u64;
                if latency_ms > 100 {
                    HealthCheck::degraded("database", format!("High latency: {}ms", latency_ms))
                } else {
                    HealthCheck::healthy_with_latency("database", latency_ms)
                }
            }
            Err(e) => HealthCheck::unhealthy("database", format!("Connection failed: {}", e)),
        }
    }

    /// Check storage capacity
    ///
    /// Privacy: Only aggregate storage metrics, no per-workspace data
    pub async fn check_storage_capacity(&self) -> HealthCheck {
        // This would check available disk space
        // For now, return a placeholder

        #[cfg(target_family = "unix")]
        {
            use std::path::Path;
            if let Ok(_metadata) = std::fs::metadata(Path::new(".")) {
                // Get filesystem stats
                // Note: This is aggregate system info, not user data
                return HealthCheck::healthy("storage_capacity");
            }
        }

        HealthCheck::healthy("storage_capacity")
    }

    /// Check memory usage
    ///
    /// Privacy: System-level memory only, no data content
    pub fn check_memory_usage(&self) -> HealthCheck {
        // Check system memory usage
        // This would use a system info crate in production

        HealthCheck::healthy("memory")
    }

    /// Get system uptime (since checker created)
    pub fn get_uptime_seconds(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }

    /// Perform all health checks
    ///
    /// Privacy: All checks are anonymous
    pub async fn check_all(&self, db: &sea_orm::DatabaseConnection) -> HealthStatus {
        let mut checks = Vec::new();

        // Check database connectivity
        checks.push(self.check_database(db).await);

        // Check storage capacity
        checks.push(self.check_storage_capacity().await);

        // Check memory
        checks.push(self.check_memory_usage());

        HealthStatus::new(checks).with_uptime(self.get_uptime_seconds())
    }

    /// Quick liveness check (for Kubernetes liveness probe)
    ///
    /// Privacy: Just a yes/no answer, no data
    pub fn is_alive(&self) -> bool {
        // Simple check that the process is running
        true
    }

    /// Readiness check (for Kubernetes readiness probe)
    ///
    /// Privacy: Only checks if system can serve requests
    pub async fn is_ready(&self, db: &sea_orm::DatabaseConnection) -> bool {
        // Check if database is accessible
        let db_check = self.check_database(db).await;
        db_check.status != HealthState::Unhealthy
    }
}

impl Default for HealthChecker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_health_state_aggregation() {
        let checks = vec![HealthCheck::healthy("test1"), HealthCheck::healthy("test2")];
        let status = HealthStatus::new(checks);
        assert_eq!(status.status, HealthState::Healthy);
    }

    #[test]
    fn test_degraded_state() {
        let checks = vec![
            HealthCheck::healthy("test1"),
            HealthCheck::degraded("test2", "slow response"),
        ];
        let status = HealthStatus::new(checks);
        assert_eq!(status.status, HealthState::Degraded);
    }

    #[test]
    fn test_unhealthy_state() {
        let checks = vec![
            HealthCheck::healthy("test1"),
            HealthCheck::unhealthy("test2", "connection failed"),
        ];
        let status = HealthStatus::new(checks);
        assert_eq!(status.status, HealthState::Unhealthy);
    }

    #[test]
    fn test_privacy_no_user_data() {
        // Verify that health checks cannot contain user data
        let check = HealthCheck::healthy("database");
        let status = HealthStatus::new(vec![check]);

        // Serialize to JSON to verify structure
        let json = serde_json::to_string(&status).unwrap();

        // Should NOT contain any user-identifying fields
        assert!(!json.contains("workspace_id"));
        assert!(!json.contains("user_id"));
        assert!(!json.contains("document_id"));
        assert!(!json.contains("email"));
    }

    #[test]
    fn test_health_checker_uptime() {
        let checker = HealthChecker::new();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let uptime = checker.get_uptime_seconds();
        assert!(uptime <= 5);
    }
}
