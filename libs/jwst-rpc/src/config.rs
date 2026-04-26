//! Configuration for RPC operations
//!
//! Privacy: Configuration contains NO user data, only operational settings

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Timeout configuration for all network operations
///
/// Privacy: All timeouts are system-level, no user-specific configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeoutConfig {
    /// Timeout for establishing network connections
    pub connection_timeout: Duration,

    /// Timeout for individual network operations (read/write)
    pub operation_timeout: Duration,

    /// Timeout for database queries
    pub query_timeout: Duration,

    /// Timeout for database transactions
    pub transaction_timeout: Duration,

    /// Idle timeout before closing connection
    pub idle_timeout: Duration,

    /// Timeout for sync operations
    pub sync_timeout: Duration,

    /// Timeout for WebRTC ICE gathering
    pub webrtc_ice_timeout: Duration,

    /// Timeout for WebRTC data channel operations
    pub webrtc_data_timeout: Duration,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connection_timeout: Duration::from_secs(10),
            operation_timeout: Duration::from_secs(30),
            query_timeout: Duration::from_secs(30),
            transaction_timeout: Duration::from_secs(60),
            idle_timeout: Duration::from_secs(300), // 5 minutes
            sync_timeout: Duration::from_secs(120), // 2 minutes
            webrtc_ice_timeout: Duration::from_secs(30),
            webrtc_data_timeout: Duration::from_secs(10),
        }
    }
}

impl TimeoutConfig {
    /// Create a builder for customizing timeout configuration
    ///
    /// IBM DB2 pattern: Builder pattern for complex configuration objects
    ///
    /// # Example
    /// ```ignore
    /// let config = TimeoutConfig::builder()
    ///     .connection_timeout(Duration::from_secs(10))
    ///     .operation_timeout(Duration::from_secs(30))
    ///     .build();
    /// ```
    pub fn builder() -> TimeoutConfigBuilder {
        TimeoutConfigBuilder::new()
    }

    /// Create a configuration optimized for fast local networks
    pub fn fast_local() -> Self {
        Self {
            connection_timeout: Duration::from_secs(2),
            operation_timeout: Duration::from_secs(5),
            query_timeout: Duration::from_secs(10),
            transaction_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(180),
            sync_timeout: Duration::from_secs(60),
            webrtc_ice_timeout: Duration::from_secs(10),
            webrtc_data_timeout: Duration::from_secs(5),
        }
    }

    /// Create a configuration optimized for slow/unreliable networks
    pub fn slow_network() -> Self {
        Self {
            connection_timeout: Duration::from_secs(30),
            operation_timeout: Duration::from_secs(60),
            query_timeout: Duration::from_secs(60),
            transaction_timeout: Duration::from_secs(120),
            idle_timeout: Duration::from_secs(600), // 10 minutes
            sync_timeout: Duration::from_secs(300), // 5 minutes
            webrtc_ice_timeout: Duration::from_secs(60),
            webrtc_data_timeout: Duration::from_secs(20),
        }
    }

    /// Validate that all timeouts are reasonable
    pub fn validate(&self) -> Result<(), String> {
        if self.connection_timeout.as_secs() == 0 {
            return Err("connection_timeout must be > 0".to_string());
        }
        if self.operation_timeout.as_secs() == 0 {
            return Err("operation_timeout must be > 0".to_string());
        }
        if self.query_timeout.as_secs() == 0 {
            return Err("query_timeout must be > 0".to_string());
        }
        Ok(())
    }
}

/// Builder for TimeoutConfig (IBM DB2 pattern)
///
/// Provides a fluent API for constructing complex timeout configurations
/// without requiring all 8 parameters upfront.
pub struct TimeoutConfigBuilder {
    config: TimeoutConfig,
}

impl TimeoutConfigBuilder {
    pub fn new() -> Self {
        Self {
            config: TimeoutConfig::default(),
        }
    }

    pub fn connection_timeout(mut self, timeout: Duration) -> Self {
        self.config.connection_timeout = timeout;
        self
    }

    pub fn operation_timeout(mut self, timeout: Duration) -> Self {
        self.config.operation_timeout = timeout;
        self
    }

    pub fn query_timeout(mut self, timeout: Duration) -> Self {
        self.config.query_timeout = timeout;
        self
    }

    pub fn transaction_timeout(mut self, timeout: Duration) -> Self {
        self.config.transaction_timeout = timeout;
        self
    }

    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.config.idle_timeout = timeout;
        self
    }

    pub fn sync_timeout(mut self, timeout: Duration) -> Self {
        self.config.sync_timeout = timeout;
        self
    }

    pub fn webrtc_ice_timeout(mut self, timeout: Duration) -> Self {
        self.config.webrtc_ice_timeout = timeout;
        self
    }

    pub fn webrtc_data_timeout(mut self, timeout: Duration) -> Self {
        self.config.webrtc_data_timeout = timeout;
        self
    }

    pub fn build(self) -> TimeoutConfig {
        self.config
    }
}

impl Default for TimeoutConfigBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Circuit breaker configuration
///
/// Privacy: Tracks aggregate failure counts only, no user identification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Number of consecutive failures before opening the circuit
    pub failure_threshold: u32,

    /// Time to wait before attempting to close the circuit
    pub reset_timeout: Duration,

    /// Number of successful requests needed to close the circuit
    pub success_threshold: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            reset_timeout: Duration::from_secs(30),
            success_threshold: 2,
        }
    }
}

impl CircuitBreakerConfig {
    /// Create a new circuit breaker configuration
    pub fn new(failure_threshold: u32, reset_timeout: Duration, success_threshold: u32) -> Self {
        Self {
            failure_threshold,
            reset_timeout,
            success_threshold,
        }
    }

    /// Create a configuration that's more tolerant of failures
    pub fn tolerant() -> Self {
        Self {
            failure_threshold: 10,
            reset_timeout: Duration::from_secs(60),
            success_threshold: 3,
        }
    }

    /// Create a configuration that's strict about failures
    pub fn strict() -> Self {
        Self {
            failure_threshold: 3,
            reset_timeout: Duration::from_secs(15),
            success_threshold: 1,
        }
    }
}

/// Complete RPC configuration
///
/// Privacy: All configuration is operational, contains NO user data
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RpcConfig {
    /// Timeout configuration
    pub timeouts: TimeoutConfig,

    /// Circuit breaker configuration
    pub circuit_breaker: CircuitBreakerConfig,
}

impl RpcConfig {
    /// Create a new RPC configuration
    pub fn new(timeouts: TimeoutConfig, circuit_breaker: CircuitBreakerConfig) -> Self {
        Self {
            timeouts,
            circuit_breaker,
        }
    }

    /// Create a configuration optimized for local development
    pub fn local_dev() -> Self {
        Self {
            timeouts: TimeoutConfig::fast_local(),
            circuit_breaker: CircuitBreakerConfig::tolerant(),
        }
    }

    /// Create a configuration optimized for production
    pub fn production() -> Self {
        Self {
            timeouts: TimeoutConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }

    /// Create a configuration optimized for unreliable networks
    pub fn unreliable_network() -> Self {
        Self {
            timeouts: TimeoutConfig::slow_network(),
            circuit_breaker: CircuitBreakerConfig::tolerant(),
        }
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), String> {
        self.timeouts.validate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_default_config() {
        let config = RpcConfig::default();
        assert!(config.validate().is_ok());
        assert_eq!(config.timeouts.connection_timeout.as_secs(), 10);
    }

    #[test]
    fn test_local_dev_config() {
        let config = RpcConfig::local_dev();
        assert!(config.validate().is_ok());
        assert_eq!(config.timeouts.connection_timeout.as_secs(), 2);
    }

    #[test]
    fn test_unreliable_network_config() {
        let config = RpcConfig::unreliable_network();
        assert!(config.validate().is_ok());
        assert_eq!(config.timeouts.connection_timeout.as_secs(), 30);
        assert_eq!(config.circuit_breaker.failure_threshold, 10);
    }

    #[test]
    fn test_privacy_no_user_data() {
        let config = RpcConfig::default();
        let json = serde_json::to_string(&config).unwrap();

        // Verify NO user identifiers in configuration
        assert!(!json.contains("user_id"));
        assert!(!json.contains("workspace_id"));
        assert!(!json.contains("document_id"));
        assert!(!json.contains("email"));
    }
}
