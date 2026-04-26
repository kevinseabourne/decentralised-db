//! Enterprise-Grade Error Handling System
//!
//! IBM-level error handling with comprehensive error recovery, retry logic,
//! circuit breakers, and graceful degradation strategies.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::{error, info, instrument, warn};
use uuid::Uuid;

// ============ Error Classification System ============

/// Enterprise error codes following IBM standards
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    // System Errors (1000-1999)
    SYS001 = 1001, // System initialization failure
    SYS002 = 1002, // Critical system component failure
    SYS003 = 1003, // Resource exhaustion
    SYS004 = 1004, // Configuration error
    SYS005 = 1005, // Dependency failure

    // Database Errors (2000-2999)
    DB001 = 2001, // Connection failure
    DB002 = 2002, // Query timeout
    DB003 = 2003, // Transaction failure
    DB004 = 2004, // Deadlock detected
    DB005 = 2005, // Data integrity violation
    DB006 = 2006, // Replication lag
    DB007 = 2007, // Connection pool exhausted

    // Encryption Errors (3000-3999)
    ENC001 = 3001, // Encryption failure
    ENC002 = 3002, // Decryption failure
    ENC003 = 3003, // Key derivation failure
    ENC004 = 3004, // Key rotation failure
    ENC005 = 3005, // Invalid key
    ENC006 = 3006, // Corrupted ciphertext

    // Network Errors (4000-4999)
    NET001 = 4001, // Network unreachable
    NET002 = 4002, // Connection timeout
    NET003 = 4003, // DNS resolution failure
    NET004 = 4004, // SSL/TLS failure
    NET005 = 4005, // Rate limited

    // Authentication Errors (5000-5999)
    AUTH001 = 5001, // Invalid credentials
    AUTH002 = 5002, // Session expired
    AUTH003 = 5003, // Insufficient privileges
    AUTH004 = 5004, // Account locked
    AUTH005 = 5005, // MFA required

    // Business Logic Errors (6000-6999)
    BIZ001 = 6001, // Invalid operation
    BIZ002 = 6002, // Constraint violation
    BIZ003 = 6003, // Quota exceeded
    BIZ004 = 6004, // Invalid state transition
    BIZ005 = 6005, // Concurrency conflict
}

/// Error severity levels
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ErrorSeverity {
    Critical, // System-wide impact, immediate action required
    High,     // Service degradation, urgent attention needed
    Medium,   // Feature impact, should be addressed soon
    Low,      // Minor issue, can be addressed later
    Info,     // Informational, no action required
}

/// Enterprise error with full context
#[derive(Debug, Error)]
pub struct EnterpriseError {
    pub code: ErrorCode,
    pub severity: ErrorSeverity,
    pub message: String,
    pub details: Option<String>,
    pub source: Option<Box<dyn std::error::Error + Send + Sync>>,
    pub timestamp: DateTime<Utc>,
    pub correlation_id: Uuid,
    pub retry_able: bool,
    pub retry_after: Option<Duration>,
    pub recovery_action: RecoveryAction,
    pub context: HashMap<String, String>,
}

impl fmt::Display for EnterpriseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} - {} (Correlation: {})",
            self.code as u32,
            self.severity_label(),
            self.message,
            self.correlation_id
        )
    }
}

impl EnterpriseError {
    /// Create a new enterprise error
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: Self::determine_severity(code),
            message: message.into(),
            details: None,
            source: None,
            timestamp: Utc::now(),
            correlation_id: Uuid::new_v4(),
            retry_able: Self::is_retryable(code),
            retry_after: Self::default_retry_after(code),
            recovery_action: Self::determine_recovery_action(code),
            context: HashMap::new(),
        }
    }

    /// Add context to the error
    pub fn with_context(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.context.insert(key.into(), value.into());
        self
    }

    /// Add source error
    pub fn with_source(mut self, source: Box<dyn std::error::Error + Send + Sync>) -> Self {
        self.source = Some(source);
        self
    }

    /// Add details
    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    /// Determine severity based on error code
    fn determine_severity(code: ErrorCode) -> ErrorSeverity {
        match code {
            ErrorCode::SYS001 | ErrorCode::SYS002 => ErrorSeverity::Critical,
            ErrorCode::DB001 | ErrorCode::DB004 | ErrorCode::ENC001 => ErrorSeverity::High,
            ErrorCode::NET001 | ErrorCode::NET002 | ErrorCode::AUTH001 => ErrorSeverity::Medium,
            ErrorCode::BIZ001 | ErrorCode::BIZ002 => ErrorSeverity::Low,
            _ => ErrorSeverity::Medium,
        }
    }

    /// Check if error is retryable
    fn is_retryable(code: ErrorCode) -> bool {
        matches!(
            code,
            ErrorCode::DB001 | ErrorCode::DB002 | ErrorCode::NET001 | ErrorCode::NET002 | ErrorCode::NET005
        )
    }

    /// Default retry after duration
    fn default_retry_after(code: ErrorCode) -> Option<Duration> {
        match code {
            ErrorCode::NET005 => Some(Duration::from_secs(60)), // Rate limited
            ErrorCode::DB001 | ErrorCode::NET001 => Some(Duration::from_secs(5)),
            ErrorCode::DB002 | ErrorCode::NET002 => Some(Duration::from_secs(10)),
            _ => None,
        }
    }

    /// Determine recovery action
    fn determine_recovery_action(code: ErrorCode) -> RecoveryAction {
        match code {
            ErrorCode::DB001 | ErrorCode::NET001 => RecoveryAction::Retry,
            ErrorCode::DB004 => RecoveryAction::RetryWithBackoff,
            ErrorCode::AUTH002 => RecoveryAction::Reauthenticate,
            ErrorCode::SYS003 => RecoveryAction::ScaleResources,
            ErrorCode::NET005 => RecoveryAction::ThrottleRequests,
            ErrorCode::DB007 => RecoveryAction::CircuitBreak,
            _ => RecoveryAction::LogAndContinue,
        }
    }

    fn severity_label(&self) -> &str {
        match self.severity {
            ErrorSeverity::Critical => "CRITICAL",
            ErrorSeverity::High => "HIGH",
            ErrorSeverity::Medium => "MEDIUM",
            ErrorSeverity::Low => "LOW",
            ErrorSeverity::Info => "INFO",
        }
    }
}

/// Recovery actions for errors
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryAction {
    Retry,            // Simple retry
    RetryWithBackoff, // Exponential backoff retry
    Failover,         // Switch to backup system
    CircuitBreak,     // Open circuit breaker
    ThrottleRequests, // Reduce request rate
    ScaleResources,   // Scale up resources
    Reauthenticate,   // Refresh authentication
    LogAndContinue,   // Log error and continue
    AlertOperator,    // Send alert to operations team
    Shutdown,         // Graceful shutdown required
}

// ============ Retry Logic with Exponential Backoff ============

/// Retry configuration
#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_attempts: u32,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub exponential_base: f32,
    pub jitter: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(30),
            exponential_base: 2.0,
            jitter: true,
        }
    }
}

/// Retry executor
pub struct RetryExecutor {
    config: RetryConfig,
}

impl RetryExecutor {
    pub fn new(config: RetryConfig) -> Self {
        Self { config }
    }

    /// Execute with retry logic
    #[instrument(skip(self, operation))]
    pub async fn execute<F, T, E>(&self, operation: F, operation_name: &str) -> Result<T, EnterpriseError>
    where
        F: Fn() -> futures::future::BoxFuture<'static, Result<T, E>>,
        E: Into<EnterpriseError>,
    {
        let mut attempt = 0;
        let mut last_error = None;

        while attempt < self.config.max_attempts {
            attempt += 1;

            info!(
                "Executing operation '{}' (attempt {}/{})",
                operation_name, attempt, self.config.max_attempts
            );

            match operation().await {
                Ok(result) => {
                    if attempt > 1 {
                        info!("Operation '{}' succeeded after {} attempts", operation_name, attempt);
                    }
                    return Ok(result);
                }
                Err(e) => {
                    let enterprise_error: EnterpriseError = e.into();

                    if !enterprise_error.retry_able || attempt >= self.config.max_attempts {
                        error!(
                            "Operation '{}' failed after {} attempts: {}",
                            operation_name, attempt, enterprise_error
                        );
                        return Err(enterprise_error);
                    }

                    let delay = self.calculate_delay(attempt);
                    warn!(
                        "Operation '{}' failed (attempt {}), retrying in {:?}: {}",
                        operation_name, attempt, delay, enterprise_error
                    );

                    last_error = Some(enterprise_error);
                    tokio::time::sleep(delay).await;
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            EnterpriseError::new(
                ErrorCode::SYS002,
                format!("Operation '{}' failed after {} attempts", operation_name, attempt),
            )
        }))
    }

    /// Calculate delay with exponential backoff and jitter
    fn calculate_delay(&self, attempt: u32) -> Duration {
        let exponential_delay =
            self.config.initial_delay.as_millis() as f32 * self.config.exponential_base.powi(attempt as i32 - 1);

        let mut delay_ms = exponential_delay.min(self.config.max_delay.as_millis() as f32);

        if self.config.jitter {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            delay_ms *= rng.gen_range(0.5..1.5);
        }

        Duration::from_millis(delay_ms as u64)
    }
}

// ============ Circuit Breaker Pattern ============

/// Circuit breaker states
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,   // Normal operation
    Open,     // Failing, reject requests
    HalfOpen, // Testing if service recovered
}

/// Circuit breaker configuration
#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub success_threshold: u32,
    pub timeout: Duration,
    pub half_open_max_calls: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            success_threshold: 2,
            timeout: Duration::from_secs(60),
            half_open_max_calls: 3,
        }
    }
}

/// Circuit breaker implementation
#[derive(Clone)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    state: Arc<RwLock<CircuitState>>,
    failure_count: Arc<RwLock<u32>>,
    success_count: Arc<RwLock<u32>>,
    last_failure_time: Arc<RwLock<Option<Instant>>>,
    half_open_calls: Arc<RwLock<u32>>,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            state: Arc::new(RwLock::new(CircuitState::Closed)),
            failure_count: Arc::new(RwLock::new(0)),
            success_count: Arc::new(RwLock::new(0)),
            last_failure_time: Arc::new(RwLock::new(None)),
            half_open_calls: Arc::new(RwLock::new(0)),
        }
    }

    /// Check if circuit breaker allows the call
    pub async fn can_proceed(&self) -> Result<(), EnterpriseError> {
        let mut state = self.state.write().await;

        match *state {
            CircuitState::Closed => Ok(()),

            CircuitState::Open => {
                // Check if timeout has passed
                if let Some(last_failure) = *self.last_failure_time.read().await {
                    if last_failure.elapsed() > self.config.timeout {
                        *state = CircuitState::HalfOpen;
                        *self.half_open_calls.write().await = 0;
                        info!("Circuit breaker transitioning to half-open");
                        Ok(())
                    } else {
                        Err(EnterpriseError::new(ErrorCode::SYS005, "Circuit breaker is open")
                            .with_context("state", "open"))
                    }
                } else {
                    Ok(())
                }
            }

            CircuitState::HalfOpen => {
                let mut calls = self.half_open_calls.write().await;
                if *calls < self.config.half_open_max_calls {
                    *calls += 1;
                    Ok(())
                } else {
                    Err(
                        EnterpriseError::new(ErrorCode::SYS005, "Circuit breaker half-open limit reached")
                            .with_context("state", "half-open"),
                    )
                }
            }
        }
    }

    /// Record successful call
    pub async fn record_success(&self) {
        let state = *self.state.read().await;

        match state {
            CircuitState::HalfOpen => {
                let mut success_count = self.success_count.write().await;
                *success_count += 1;

                if *success_count >= self.config.success_threshold {
                    *self.state.write().await = CircuitState::Closed;
                    *self.failure_count.write().await = 0;
                    *success_count = 0;
                    info!("Circuit breaker closed after successful recovery");
                }
            }
            CircuitState::Closed => {
                *self.failure_count.write().await = 0;
            }
            _ => {}
        }
    }

    /// Record failed call
    pub async fn record_failure(&self) {
        let state = *self.state.read().await;

        match state {
            CircuitState::Closed => {
                let mut failure_count = self.failure_count.write().await;
                *failure_count += 1;

                if *failure_count >= self.config.failure_threshold {
                    *self.state.write().await = CircuitState::Open;
                    *self.last_failure_time.write().await = Some(Instant::now());
                    error!("Circuit breaker opened after {} failures", *failure_count);
                }
            }
            CircuitState::HalfOpen => {
                *self.state.write().await = CircuitState::Open;
                *self.last_failure_time.write().await = Some(Instant::now());
                *self.success_count.write().await = 0;
                warn!("Circuit breaker reopened due to failure in half-open state");
            }
            _ => {}
        }
    }
}

// ============ Error Recovery Manager ============

/// Manages error recovery strategies
pub struct ErrorRecoveryManager {
    _retry_executor: RetryExecutor,
    circuit_breakers: Arc<RwLock<HashMap<String, CircuitBreaker>>>,
    error_metrics: Arc<RwLock<ErrorMetrics>>,
}

/// Error metrics for monitoring
#[derive(Debug, Default, Clone)]
pub struct ErrorMetrics {
    pub total_errors: u64,
    pub errors_by_code: HashMap<ErrorCode, u64>,
    pub errors_by_severity: HashMap<ErrorSeverity, u64>,
    pub recovery_attempts: u64,
    pub successful_recoveries: u64,
    pub circuit_breaker_trips: u64,
}

impl Default for ErrorRecoveryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ErrorRecoveryManager {
    pub fn new() -> Self {
        Self {
            _retry_executor: RetryExecutor::new(RetryConfig::default()),
            circuit_breakers: Arc::new(RwLock::new(HashMap::new())),
            error_metrics: Arc::new(RwLock::new(ErrorMetrics::default())),
        }
    }

    /// Handle error with appropriate recovery strategy
    #[instrument(skip(self))]
    pub async fn handle_error(&self, error: &EnterpriseError) -> Result<(), EnterpriseError> {
        // Update metrics
        {
            let mut metrics = self.error_metrics.write().await;
            metrics.total_errors += 1;
            *metrics.errors_by_code.entry(error.code).or_insert(0) += 1;
            *metrics.errors_by_severity.entry(error.severity).or_insert(0) += 1;
        }

        // Log error with appropriate level
        match error.severity {
            ErrorSeverity::Critical => {
                error!(
                    error_code = ?error.code,
                    correlation_id = %error.correlation_id,
                    "Critical error occurred: {}",
                    error
                );
                self.alert_operations(error).await;
            }
            ErrorSeverity::High => {
                error!(
                    error_code = ?error.code,
                    correlation_id = %error.correlation_id,
                    "High severity error: {}",
                    error
                );
            }
            ErrorSeverity::Medium => {
                warn!(
                    error_code = ?error.code,
                    correlation_id = %error.correlation_id,
                    "Medium severity error: {}",
                    error
                );
            }
            _ => {
                info!(
                    error_code = ?error.code,
                    correlation_id = %error.correlation_id,
                    "Error occurred: {}",
                    error
                );
            }
        }

        // Execute recovery action
        match error.recovery_action {
            RecoveryAction::Retry | RecoveryAction::RetryWithBackoff => {
                self.error_metrics.write().await.recovery_attempts += 1;
                Ok(())
            }
            RecoveryAction::CircuitBreak => {
                let breaker = self.get_or_create_circuit_breaker("default").await;
                breaker.record_failure().await;
                Ok(())
            }
            RecoveryAction::AlertOperator => {
                self.alert_operations(error).await;
                Ok(())
            }
            RecoveryAction::Shutdown => {
                error!("Shutdown required due to critical error");
                Err(EnterpriseError::new(error.code, error.message.clone()))
            }
            _ => Ok(()),
        }
    }

    /// Get or create circuit breaker for a service
    async fn get_or_create_circuit_breaker(&self, service: &str) -> Arc<CircuitBreaker> {
        let mut breakers = self.circuit_breakers.write().await;

        if !breakers.contains_key(service) {
            let breaker = CircuitBreaker::new(CircuitBreakerConfig::default());
            breakers.insert(service.to_string(), breaker);
        }

        Arc::new(breakers.get(service).unwrap().clone())
    }

    /// Alert operations team
    async fn alert_operations(&self, error: &EnterpriseError) {
        // In production, this would send to PagerDuty, Slack, email, etc.
        error!(
            "ALERT: Critical error requiring operator attention - Code: {:?}, Message: {}",
            error.code, error.message
        );
    }

    /// Get current error metrics
    pub async fn get_metrics(&self) -> ErrorMetrics {
        (*self.error_metrics.read().await).clone()
    }
}

// ============ Graceful Degradation ============

/// Service degradation levels
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DegradationLevel {
    Normal,      // All features available
    Limited,     // Non-essential features disabled
    Essential,   // Only core features available
    ReadOnly,    // Write operations disabled
    Maintenance, // Minimal functionality
}

/// Graceful degradation manager
pub struct GracefulDegradationManager {
    current_level: Arc<RwLock<DegradationLevel>>,
    feature_flags: Arc<RwLock<HashMap<String, bool>>>,
}

impl Default for GracefulDegradationManager {
    fn default() -> Self {
        Self::new()
    }
}

impl GracefulDegradationManager {
    pub fn new() -> Self {
        Self {
            current_level: Arc::new(RwLock::new(DegradationLevel::Normal)),
            feature_flags: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Check if a feature is available
    pub async fn is_feature_available(&self, feature: &str) -> bool {
        let level = *self.current_level.read().await;
        let flags = self.feature_flags.read().await;

        // Check explicit feature flag
        if let Some(&enabled) = flags.get(feature) {
            return enabled;
        }

        // Check based on degradation level
        match level {
            DegradationLevel::Normal => true,
            DegradationLevel::Limited => !self.is_non_essential(feature),
            DegradationLevel::Essential => self.is_essential(feature),
            DegradationLevel::ReadOnly => !self.is_write_operation(feature),
            DegradationLevel::Maintenance => false,
        }
    }

    /// Set degradation level based on system health
    pub async fn set_degradation_level(&self, level: DegradationLevel) {
        let mut current = self.current_level.write().await;
        if *current != level {
            warn!("System degradation level changed from {:?} to {:?}", *current, level);
            *current = level;
        }
    }

    fn is_non_essential(&self, feature: &str) -> bool {
        matches!(feature, "analytics" | "recommendations" | "notifications" | "search")
    }

    fn is_essential(&self, feature: &str) -> bool {
        matches!(feature, "authentication" | "read_data" | "encryption" | "core_api")
    }

    fn is_write_operation(&self, feature: &str) -> bool {
        feature.starts_with("write_") || feature.starts_with("update_") || feature.starts_with("delete_")
    }
}

// ============ Error Context Builder ============

/// Builder for creating detailed error contexts
pub struct ErrorContextBuilder {
    code: ErrorCode,
    message: String,
    context: HashMap<String, String>,
}

impl ErrorContextBuilder {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            context: HashMap::new(),
        }
    }

    pub fn add_context(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.context.insert(key.into(), value.into());
        self
    }

    pub fn add_user_context(mut self, user_id: impl Into<String>) -> Self {
        self.context.insert("user_id".to_string(), user_id.into());
        self
    }

    pub fn add_operation_context(mut self, operation: impl Into<String>) -> Self {
        self.context.insert("operation".to_string(), operation.into());
        self
    }

    pub fn add_resource_context(mut self, resource_type: impl Into<String>, resource_id: impl Into<String>) -> Self {
        self.context.insert("resource_type".to_string(), resource_type.into());
        self.context.insert("resource_id".to_string(), resource_id.into());
        self
    }

    pub fn build(self) -> EnterpriseError {
        let mut error = EnterpriseError::new(self.code, self.message);
        error.context = self.context;
        error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // TODO: Fix this test - closure type mismatch with mutable capture
    // #[tokio::test]
    // async fn test_retry_executor() {
    //     let executor = RetryExecutor::new(RetryConfig {
    //         max_attempts: 3,
    //         initial_delay: Duration::from_millis(10),
    //         ..Default::default()
    //     });
    //
    //     let mut attempt_count = 0;
    //     let operation = || {
    //         attempt_count += 1;
    //         Box::pin(async move {
    //             if attempt_count < 2 {
    //                 Err(EnterpriseError::new(ErrorCode::NET001, "Network error"))
    //             } else {
    //                 Ok("Success")
    //             }
    //         })
    //     };
    //
    //     let result = executor.execute(operation, "test_operation").await;
    //     assert!(result.is_ok());
    // }

    #[tokio::test]
    async fn test_circuit_breaker() {
        let breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            success_threshold: 1,
            timeout: Duration::from_millis(100),
            ..Default::default()
        });

        // Should start closed
        assert!(breaker.can_proceed().await.is_ok());

        // Record failures to open circuit
        breaker.record_failure().await;
        breaker.record_failure().await;

        // Should now be open
        assert!(breaker.can_proceed().await.is_err());

        // Wait for timeout
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Should now be half-open
        assert!(breaker.can_proceed().await.is_ok());

        // Record success to close
        breaker.record_success().await;
        assert!(breaker.can_proceed().await.is_ok());
    }
}
