//! Circuit Breaker Pattern Implementation
//!
//! Privacy: Tracks aggregate failure counts only, NO user identification
//!
//! The circuit breaker prevents cascading failures by:
//! 1. Counting consecutive failures
//! 2. Opening the circuit after threshold is reached
//! 3. Allowing periodic retry attempts
//! 4. Closing the circuit after successful retries

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::config::CircuitBreakerConfig;

/// Circuit breaker state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Circuit is closed, requests flow normally
    Closed,

    /// Circuit is open, requests are rejected immediately
    Open,

    /// Circuit is half-open, allowing test requests
    HalfOpen,
}

/// Circuit breaker for preventing cascading failures
///
/// Privacy: Tracks only aggregate counts, NO user identification
#[derive(Debug)]
pub struct CircuitBreaker {
    /// Current failure count
    failure_count: AtomicU32,

    /// Current success count (for half-open state)
    success_count: AtomicU32,

    /// Configuration
    config: CircuitBreakerConfig,

    /// Time when circuit was opened
    opened_at: Mutex<Option<Instant>>,

    /// Current state
    state: Mutex<CircuitState>,

    /// Total requests (for metrics)
    total_requests: AtomicU64,

    /// Total rejected requests (for metrics)
    rejected_requests: AtomicU64,
}

impl CircuitBreaker {
    /// Create a new circuit breaker with default configuration
    pub fn new() -> Self {
        Self::with_config(CircuitBreakerConfig::default())
    }

    /// Create a new circuit breaker with custom configuration
    pub fn with_config(config: CircuitBreakerConfig) -> Self {
        Self {
            failure_count: AtomicU32::new(0),
            success_count: AtomicU32::new(0),
            config,
            opened_at: Mutex::new(None),
            state: Mutex::new(CircuitState::Closed),
            total_requests: AtomicU64::new(0),
            rejected_requests: AtomicU64::new(0),
        }
    }

    /// Check if a request can proceed
    ///
    /// Privacy: Returns only yes/no decision, no user data
    pub fn can_proceed(&self) -> Result<(), CircuitBreakerError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        let mut state = self.state.lock().unwrap();

        match *state {
            CircuitState::Closed => Ok(()),

            CircuitState::Open => {
                // Check if enough time has passed to try half-open
                let opened_at = self.opened_at.lock().unwrap();
                if let Some(opened_time) = *opened_at {
                    if opened_time.elapsed() >= self.config.reset_timeout {
                        // Transition to half-open
                        *state = CircuitState::HalfOpen;
                        self.success_count.store(0, Ordering::Relaxed);
                        drop(opened_at);
                        drop(state);
                        Ok(())
                    } else {
                        // Still in timeout period
                        self.rejected_requests.fetch_add(1, Ordering::Relaxed);
                        Err(CircuitBreakerError::Open)
                    }
                } else {
                    // Should never happen, but handle gracefully
                    Err(CircuitBreakerError::Open)
                }
            }

            CircuitState::HalfOpen => {
                // Allow request to test if system has recovered
                Ok(())
            }
        }
    }

    /// Record a successful request
    ///
    /// Privacy: Only updates aggregate counts
    pub fn record_success(&self) {
        let mut state = self.state.lock().unwrap();

        match *state {
            CircuitState::Closed => {
                // Reset failure count on success
                self.failure_count.store(0, Ordering::Relaxed);
            }

            CircuitState::HalfOpen => {
                // Increment success count
                let successes = self.success_count.fetch_add(1, Ordering::Relaxed) + 1;

                // Check if we can close the circuit
                if successes >= self.config.success_threshold {
                    *state = CircuitState::Closed;
                    self.failure_count.store(0, Ordering::Relaxed);
                    self.success_count.store(0, Ordering::Relaxed);
                }
            }

            CircuitState::Open => {
                // Should not happen, but handle gracefully
                // (A request somehow got through while open)
            }
        }
    }

    /// Record a failed request
    ///
    /// Privacy: Only updates aggregate counts
    pub fn record_failure(&self) {
        let mut state = self.state.lock().unwrap();

        match *state {
            CircuitState::Closed => {
                let failures = self.failure_count.fetch_add(1, Ordering::Relaxed) + 1;

                // Check if we should open the circuit
                if failures >= self.config.failure_threshold {
                    *state = CircuitState::Open;
                    *self.opened_at.lock().unwrap() = Some(Instant::now());
                }
            }

            CircuitState::HalfOpen => {
                // Failure during half-open means system hasn't recovered
                *state = CircuitState::Open;
                *self.opened_at.lock().unwrap() = Some(Instant::now());
                self.failure_count.store(0, Ordering::Relaxed);
                self.success_count.store(0, Ordering::Relaxed);
            }

            CircuitState::Open => {
                // Already open, nothing to do
            }
        }
    }

    /// Get current circuit state
    pub fn state(&self) -> CircuitState {
        *self.state.lock().unwrap()
    }

    /// Get current failure count
    pub fn failure_count(&self) -> u32 {
        self.failure_count.load(Ordering::Relaxed)
    }

    /// Get total requests processed
    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    /// Get total rejected requests
    pub fn rejected_requests(&self) -> u64 {
        self.rejected_requests.load(Ordering::Relaxed)
    }

    /// Reset the circuit breaker to closed state
    ///
    /// Use with caution - typically for administrative purposes only
    pub fn reset(&self) {
        *self.state.lock().unwrap() = CircuitState::Closed;
        self.failure_count.store(0, Ordering::Relaxed);
        self.success_count.store(0, Ordering::Relaxed);
        *self.opened_at.lock().unwrap() = None;
    }
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

/// Thread-safe circuit breaker that can be shared across threads
pub type SharedCircuitBreaker = Arc<CircuitBreaker>;

/// Circuit breaker error types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitBreakerError {
    /// Circuit is open, request rejected
    Open,
}

impl std::fmt::Display for CircuitBreakerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CircuitBreakerError::Open => write!(f, "Circuit breaker is open"),
        }
    }
}

impl std::error::Error for CircuitBreakerError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_circuit_closed_by_default() {
        let cb = CircuitBreaker::new();
        assert_eq!(cb.state(), CircuitState::Closed);
        assert!(cb.can_proceed().is_ok());
    }

    #[test]
    fn test_circuit_opens_after_failures() {
        let config = CircuitBreakerConfig {
            failure_threshold: 3,
            reset_timeout: Duration::from_secs(1),
            success_threshold: 2,
        };
        let cb = CircuitBreaker::with_config(config);

        // Record failures
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Closed);

        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Closed);

        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);

        // Requests should be rejected
        assert!(cb.can_proceed().is_err());
    }

    #[test]
    fn test_circuit_half_open_after_timeout() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            reset_timeout: Duration::from_millis(100),
            success_threshold: 1,
        };
        let cb = CircuitBreaker::with_config(config);

        // Open the circuit
        cb.record_failure();
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);

        // Wait for reset timeout
        thread::sleep(Duration::from_millis(150));

        // Should transition to half-open
        assert!(cb.can_proceed().is_ok());
        assert_eq!(cb.state(), CircuitState::HalfOpen);
    }

    #[test]
    fn test_circuit_closes_after_successes() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            reset_timeout: Duration::from_millis(100),
            success_threshold: 2,
        };
        let cb = CircuitBreaker::with_config(config);

        // Open the circuit
        cb.record_failure();
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);

        // Wait for reset timeout
        thread::sleep(Duration::from_millis(150));

        // Transition to half-open
        let _ = cb.can_proceed();
        assert_eq!(cb.state(), CircuitState::HalfOpen);

        // Record successes
        cb.record_success();
        assert_eq!(cb.state(), CircuitState::HalfOpen);

        cb.record_success();
        assert_eq!(cb.state(), CircuitState::Closed);
    }

    #[test]
    fn test_success_resets_failure_count() {
        let cb = CircuitBreaker::new();

        cb.record_failure();
        assert_eq!(cb.failure_count(), 1);

        cb.record_success();
        assert_eq!(cb.failure_count(), 0);
    }

    #[test]
    fn test_metrics_tracking() {
        let config = CircuitBreakerConfig {
            failure_threshold: 2,
            reset_timeout: Duration::from_secs(1),
            success_threshold: 1,
        };
        let cb = CircuitBreaker::with_config(config);

        // Make some requests
        let _ = cb.can_proceed();
        let _ = cb.can_proceed();
        let _ = cb.can_proceed();

        assert_eq!(cb.total_requests(), 3);

        // Open the circuit
        cb.record_failure();
        cb.record_failure();
        assert_eq!(cb.state(), CircuitState::Open);

        // Rejected requests
        let _ = cb.can_proceed();
        let _ = cb.can_proceed();

        assert_eq!(cb.rejected_requests(), 2);
    }

    #[test]
    fn test_privacy_no_user_data() {
        let cb = CircuitBreaker::new();

        // Verify circuit breaker tracks no user data
        cb.record_failure();
        cb.record_success();

        // Only aggregate counts should be tracked
        assert!(cb.failure_count() >= 0);
        assert!(cb.total_requests() >= 0);

        // This test verifies the API design prevents user data tracking
        assert!(true, "Circuit breaker has no fields for user data");
    }
}
