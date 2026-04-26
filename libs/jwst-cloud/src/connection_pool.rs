#![allow(dead_code)]
#![allow(deprecated)]

use crate::{
    client::DataStaxClient,
    config::CloudConfig,
    error::{CloudError, CloudResult},
};
use std::{
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex, RwLock, Semaphore},
    time::{sleep, timeout},
};
use tracing::{error, info, instrument, warn};

/// Connection pool statistics
#[derive(Debug, Clone)]
pub struct PoolStats {
    pub total_connections: usize,
    pub active_connections: usize,
    pub idle_connections: usize,
    pub failed_connections: u64,
    pub total_requests: u64,
    pub successful_requests: u64,
    pub failed_requests: u64,
    pub avg_response_time_ms: f64,
}

/// Circuit breaker states
#[derive(Debug, Clone, Copy, PartialEq)]
enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

/// Circuit breaker for handling failures
struct CircuitBreaker {
    state: Arc<RwLock<CircuitState>>,
    failure_count: AtomicUsize,
    last_failure_time: Arc<RwLock<Option<Instant>>>,
    failure_threshold: usize,
    recovery_timeout: Duration,
    half_open_max_requests: usize,
    half_open_requests: AtomicUsize,
}

impl CircuitBreaker {
    fn new(failure_threshold: usize, recovery_timeout: Duration) -> Self {
        Self {
            state: Arc::new(RwLock::new(CircuitState::Closed)),
            failure_count: AtomicUsize::new(0),
            last_failure_time: Arc::new(RwLock::new(None)),
            failure_threshold,
            recovery_timeout,
            half_open_max_requests: 3, // Allow 3 test requests in half-open state
            half_open_requests: AtomicUsize::new(0),
        }
    }

    async fn can_proceed(&self) -> bool {
        let current_state = *self.state.read().await;
        
        match current_state {
            CircuitState::Closed => true,
            CircuitState::Open => {
                // Check if recovery timeout has passed
                if let Some(last_failure) = *self.last_failure_time.read().await {
                    if last_failure.elapsed() >= self.recovery_timeout {
                        // Transition to half-open
                        *self.state.write().await = CircuitState::HalfOpen;
                        self.half_open_requests.store(0, Ordering::SeqCst);
                        info!("Circuit breaker transitioning to half-open state");
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => {
                // Allow limited requests in half-open state
                let requests = self.half_open_requests.fetch_add(1, Ordering::SeqCst);
                requests < self.half_open_max_requests
            }
        }
    }

    async fn record_success(&self) {
        let current_state = *self.state.read().await;
        
        match current_state {
            CircuitState::HalfOpen => {
                // If all test requests succeed, close the circuit
                if self.half_open_requests.load(Ordering::SeqCst) >= self.half_open_max_requests {
                    *self.state.write().await = CircuitState::Closed;
                    self.failure_count.store(0, Ordering::SeqCst);
                    info!("Circuit breaker closed after successful recovery");
                }
            }
            _ => {
                // Reset failure count on success
                self.failure_count.store(0, Ordering::SeqCst);
            }
        }
    }

    async fn record_failure(&self) {
        let failures = self.failure_count.fetch_add(1, Ordering::SeqCst) + 1;
        *self.last_failure_time.write().await = Some(Instant::now());
        
        let current_state = *self.state.read().await;
        
        match current_state {
            CircuitState::Closed => {
                if failures >= self.failure_threshold {
                    *self.state.write().await = CircuitState::Open;
                    warn!(
                        "Circuit breaker opened after {} failures",
                        failures
                    );
                }
            }
            CircuitState::HalfOpen => {
                // Any failure in half-open state reopens the circuit
                *self.state.write().await = CircuitState::Open;
                warn!("Circuit breaker reopened due to failure in half-open state");
            }
            CircuitState::Open => {
                // Already open, nothing to do
            }
        }
    }

    async fn get_state(&self) -> CircuitState {
        *self.state.read().await
    }
}

/// Retry configuration
#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_retries: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub backoff_multiplier: f64,
    pub timeout_per_request: Duration,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(10),
            backoff_multiplier: 2.0,
            timeout_per_request: Duration::from_secs(30),
        }
    }
}

/// Connection pool for managing DataStax connections
pub struct ConnectionPool {
    /// Pool of connections
    connections: Arc<RwLock<Vec<Arc<DataStaxClient>>>>,
    /// Semaphore for limiting concurrent connections
    connection_semaphore: Arc<Semaphore>,
    /// Configuration
    config: CloudConfig,
    /// Retry configuration
    retry_config: RetryConfig,
    /// Circuit breaker
    circuit_breaker: Arc<CircuitBreaker>,
    /// Pool statistics
    total_requests: AtomicU64,
    successful_requests: AtomicU64,
    failed_requests: AtomicU64,
    total_response_time_ms: AtomicU64,
    /// Maximum pool size
    max_pool_size: usize,
    /// Minimum pool size
    min_pool_size: usize,
    /// Connection idle timeout
    _idle_timeout: Duration,
    /// Health check interval
    health_check_interval: Duration,
    /// Last health check time
    last_health_check: Arc<Mutex<Instant>>,
}

impl ConnectionPool {
    /// Create a new connection pool
    pub async fn new(config: CloudConfig, max_pool_size: usize) -> CloudResult<Self> {
        let min_pool_size = (max_pool_size / 4).max(1);
        
        let pool = Self {
            connections: Arc::new(RwLock::new(Vec::new())),
            connection_semaphore: Arc::new(Semaphore::new(max_pool_size)),
            config: config.clone(),
            retry_config: RetryConfig::default(),
            circuit_breaker: Arc::new(CircuitBreaker::new(5, Duration::from_secs(60))),
            total_requests: AtomicU64::new(0),
            successful_requests: AtomicU64::new(0),
            failed_requests: AtomicU64::new(0),
            total_response_time_ms: AtomicU64::new(0),
            max_pool_size,
            min_pool_size,
            _idle_timeout: Duration::from_secs(300), // 5 minutes
            health_check_interval: Duration::from_secs(30),
            last_health_check: Arc::new(Mutex::new(Instant::now())),
        };
        
        // Initialize minimum connections
        pool.initialize_connections().await?;
        
        // Start background health check task
        pool.start_health_check_task();
        
        Ok(pool)
    }

    /// Initialize minimum number of connections
    async fn initialize_connections(&self) -> CloudResult<()> {
        let mut connections = self.connections.write().await;
        
        for _ in 0..self.min_pool_size {
            match DataStaxClient::new(self.config.clone()).await {
                Ok(client) => {
                    connections.push(Arc::new(client));
                }
                Err(e) => {
                    warn!("Failed to create initial connection: {}", e);
                    // Continue with fewer connections
                }
            }
        }
        
        if connections.is_empty() {
            return Err(CloudError::ConnectionError(
                "Failed to create any initial connections".to_string(),
            ));
        }
        
        info!(
            "Initialized connection pool with {} connections",
            connections.len()
        );
        
        Ok(())
    }

    /// Get a connection from the pool with retry logic
    #[instrument(skip(self))]
    pub async fn get_connection(&self) -> CloudResult<Arc<DataStaxClient>> {
        // Check circuit breaker
        if !self.circuit_breaker.can_proceed().await {
            return Err(CloudError::ConnectionError(
                "Circuit breaker is open - service unavailable".to_string(),
            ));
        }
        
        let start_time = Instant::now();
        self.total_requests.fetch_add(1, Ordering::SeqCst);
        
        // Try to get connection with retries
        let result = self.get_connection_with_retry().await;
        
        let elapsed = start_time.elapsed().as_millis() as u64;
        self.total_response_time_ms.fetch_add(elapsed, Ordering::SeqCst);
        
        match result {
            Ok(conn) => {
                self.successful_requests.fetch_add(1, Ordering::SeqCst);
                self.circuit_breaker.record_success().await;
                Ok(conn)
            }
            Err(e) => {
                self.failed_requests.fetch_add(1, Ordering::SeqCst);
                self.circuit_breaker.record_failure().await;
                Err(e)
            }
        }
    }

    /// Get connection with retry logic
    async fn get_connection_with_retry(&self) -> CloudResult<Arc<DataStaxClient>> {
        let mut backoff = self.retry_config.initial_backoff;
        
        for attempt in 0..=self.retry_config.max_retries {
            match self.try_get_connection().await {
                Ok(conn) => return Ok(conn),
                Err(e) => {
                    if attempt == self.retry_config.max_retries {
                        return Err(e);
                    }
                    
                    warn!(
                        "Connection attempt {} failed: {}. Retrying in {:?}",
                        attempt + 1,
                        e,
                        backoff
                    );
                    
                    sleep(backoff).await;
                    
                    // Exponential backoff with jitter
                    backoff = Duration::from_millis(
                        (backoff.as_millis() as f64 * self.retry_config.backoff_multiplier) as u64
                    ).min(self.retry_config.max_backoff);
                }
            }
        }
        
        Err(CloudError::ConnectionError(
            "All retry attempts exhausted".to_string(),
        ))
    }

    /// Try to get a connection once
    async fn try_get_connection(&self) -> CloudResult<Arc<DataStaxClient>> {
        // Try to get existing connection
        {
            let connections = self.connections.read().await;
            if !connections.is_empty() {
                // Simple round-robin selection
                let index = rand::random::<usize>() % connections.len();
                return Ok(Arc::clone(&connections[index]));
            }
        }
        
        // Need to create new connection
        self.create_new_connection().await
    }

    /// Create a new connection
    async fn create_new_connection(&self) -> CloudResult<Arc<DataStaxClient>> {
        // Check if we can create more connections
        let permit = self.connection_semaphore
            .try_acquire()
            .map_err(|_| CloudError::ConnectionError(
                "Maximum pool size reached".to_string(),
            ))?;
        
        // Create new connection with timeout
        let client = match timeout(
            self.retry_config.timeout_per_request,
            DataStaxClient::new(self.config.clone())
        ).await {
            Ok(Ok(client)) => client,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(CloudError::ConnectionError(
                "Connection creation timed out".to_string(),
            )),
        };
        
        let client_arc = Arc::new(client);
        
        // Add to pool
        {
            let mut connections = self.connections.write().await;
            connections.push(Arc::clone(&client_arc));
        }
        
        // Forget the permit so the connection stays counted
        permit.forget();
        
        info!("Created new connection, pool size: {}", self.get_pool_size().await);
        
        Ok(client_arc)
    }

    /// Get current pool size
    async fn get_pool_size(&self) -> usize {
        self.connections.read().await.len()
    }

    /// Start background health check task
    fn start_health_check_task(&self) {
        let connections = Arc::clone(&self.connections);
        let last_health_check = Arc::clone(&self.last_health_check);
        let health_check_interval = self.health_check_interval;
        let min_pool_size = self.min_pool_size;
        let config = self.config.clone();
        
        tokio::spawn(async move {
            loop {
                sleep(health_check_interval).await;
                
                // Update last health check time
                *last_health_check.lock().await = Instant::now();
                
                // Check connection health
                let mut unhealthy_indices = Vec::new();
                {
                    let connections_read = connections.read().await;
                    for (i, _conn) in connections_read.iter().enumerate() {
                        // Simple health check - try to execute a query
                        // TODO: Implement health check when migrating to astra::AstraClient
                        // if conn.session.query("SELECT now() FROM system.local", &[]).await.is_err() {
                        //     unhealthy_indices.push(i);
                        // }
                        let _ = i; // Suppress warning
                    }
                }
                
                // Remove unhealthy connections
                if !unhealthy_indices.is_empty() {
                    let mut connections_write = connections.write().await;
                    // Remove in reverse order to maintain indices
                    for i in unhealthy_indices.iter().rev() {
                        connections_write.remove(*i);
                        warn!("Removed unhealthy connection at index {}", i);
                    }
                    
                    // Ensure minimum pool size
                    while connections_write.len() < min_pool_size {
                        match DataStaxClient::new(config.clone()).await {
                            Ok(client) => {
                                connections_write.push(Arc::new(client));
                                info!("Added replacement connection to maintain minimum pool size");
                            }
                            Err(e) => {
                                error!("Failed to create replacement connection: {}", e);
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    /// Get pool statistics
    pub fn get_stats(&self) -> PoolStats {
        let total_requests = self.total_requests.load(Ordering::SeqCst);
        let successful_requests = self.successful_requests.load(Ordering::SeqCst);
        let failed_requests = self.failed_requests.load(Ordering::SeqCst);
        let total_response_time = self.total_response_time_ms.load(Ordering::SeqCst);
        
        let avg_response_time_ms = if successful_requests > 0 {
            total_response_time as f64 / successful_requests as f64
        } else {
            0.0
        };
        
        PoolStats {
            total_connections: self.max_pool_size,
            active_connections: self.max_pool_size - self.connection_semaphore.available_permits(),
            idle_connections: self.connection_semaphore.available_permits(),
            failed_connections: 0, // Would need to track this separately
            total_requests,
            successful_requests,
            failed_requests,
            avg_response_time_ms,
        }
    }

    /// Get circuit breaker state
    pub async fn get_circuit_state(&self) -> String {
        match self.circuit_breaker.get_state().await {
            CircuitState::Closed => "closed".to_string(),
            CircuitState::Open => "open".to_string(),
            CircuitState::HalfOpen => "half-open".to_string(),
        }
    }

    /// Force close all connections (for shutdown)
    pub async fn close_all(&self) {
        let mut connections = self.connections.write().await;
        connections.clear();
        info!("Closed all connections in pool");
    }
}

/// Execute a function with automatic retry
pub async fn execute_with_retry<F, T, Fut>(
    f: F,
    retry_config: &RetryConfig,
) -> CloudResult<T>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = CloudResult<T>>,
{
    let mut backoff = retry_config.initial_backoff;
    
    for attempt in 0..=retry_config.max_retries {
        match timeout(retry_config.timeout_per_request, f()).await {
            Ok(Ok(result)) => return Ok(result),
            Ok(Err(e)) => {
                if attempt == retry_config.max_retries {
                    return Err(e);
                }
                
                warn!(
                    "Attempt {} failed: {}. Retrying in {:?}",
                    attempt + 1,
                    e,
                    backoff
                );
                
                sleep(backoff).await;
                
                backoff = Duration::from_millis(
                    (backoff.as_millis() as f64 * retry_config.backoff_multiplier) as u64
                ).min(retry_config.max_backoff);
            }
            Err(_) => {
                if attempt == retry_config.max_retries {
                    return Err(CloudError::Internal("Operation timed out".to_string()));
                }
                
                warn!("Attempt {} timed out. Retrying in {:?}", attempt + 1, backoff);
                sleep(backoff).await;
                
                backoff = Duration::from_millis(
                    (backoff.as_millis() as f64 * retry_config.backoff_multiplier) as u64
                ).min(retry_config.max_backoff);
            }
        }
    }
    
    Err(CloudError::Internal("All retry attempts exhausted".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_circuit_breaker() {
        let breaker = CircuitBreaker::new(2, Duration::from_millis(100));
        
        // Should start closed
        assert!(breaker.can_proceed().await);
        
        // Record failures
        breaker.record_failure().await;
        breaker.record_failure().await;
        
        // Should be open now
        assert!(!breaker.can_proceed().await);
        
        // Wait for recovery timeout
        sleep(Duration::from_millis(150)).await;
        
        // Should be half-open
        assert!(breaker.can_proceed().await);
    }

    #[tokio::test]
    async fn test_retry_logic() {
        let mut attempts = 0;
        let config = RetryConfig {
            max_retries: 2,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_secs(1),
            backoff_multiplier: 2.0,
            timeout_per_request: Duration::from_secs(1),
        };
        
        let result = execute_with_retry(
            || async {
                attempts += 1;
                if attempts < 3 {
                    Err(CloudError::Internal("Test error".to_string()))
                } else {
                    Ok(42)
                }
            },
            &config,
        ).await;
        
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 42);
    }
}
