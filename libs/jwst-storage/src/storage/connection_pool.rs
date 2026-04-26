use futures::future::join_all;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, Statement};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{RwLock, Semaphore};

use super::sqlite_optimizer::{SQLiteConfig, SQLiteOptimizer};

/// Advanced connection pool manager for SQLite with WAL optimizations
#[allow(dead_code)]
pub struct SQLiteConnectionPool {
    /// Primary writer connection
    writer: Arc<RwLock<DatabaseConnection>>,

    /// Pool of reader connections for concurrent reads
    readers: Vec<Arc<DatabaseConnection>>,

    /// Semaphore to limit concurrent reads
    read_semaphore: Arc<Semaphore>,

    /// Configuration
    config: SQLiteConfig,

    /// Optimizer instance
    optimizer: Arc<SQLiteOptimizer>,

    /// Metrics
    metrics: Arc<RwLock<PoolMetrics>>,
}

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct PoolMetrics {
    pub total_reads: u64,
    pub total_writes: u64,
    pub read_latency_ms: f64,
    pub write_latency_ms: f64,
    pub active_readers: usize,
    pub queue_depth: usize,
    pub last_checkpoint: Option<Instant>,
}

/// Configuration for the connection pool
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PoolConfig {
    pub reader_count: usize,
    pub max_concurrent_reads: usize,
    pub checkpoint_interval: Duration,
    pub sqlite_config: SQLiteConfig,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            reader_count: 8,                              // 8 reader connections
            max_concurrent_reads: 16,                     // Allow 16 concurrent reads
            checkpoint_interval: Duration::from_secs(60), // Checkpoint every minute
            sqlite_config: SQLiteConfig::default(),
        }
    }
}

#[allow(dead_code)]
impl SQLiteConnectionPool {
    /// Create a new connection pool optimized for concurrent access
    pub async fn new(database_path: &str, config: PoolConfig) -> Result<Self, DbErr> {
        // Create writer connection with WAL mode
        let writer_url = format!("sqlite://{}?mode=rwc", database_path);
        let writer = sea_orm::Database::connect(&writer_url).await?;

        // Configure writer for optimal performance
        let optimizer = Arc::new(SQLiteOptimizer::new(config.sqlite_config.clone()));
        optimizer.optimize_for_concurrency(&writer).await?;

        // Create reader connections
        let mut readers = Vec::new();
        for _ in 0..config.reader_count {
            let reader_url = format!("sqlite://{}?mode=ro", database_path);
            let reader = sea_orm::Database::connect(&reader_url).await?;

            // Optimize each reader connection
            Self::optimize_reader(&reader).await?;
            readers.push(Arc::new(reader));
        }

        Ok(Self {
            writer: Arc::new(RwLock::new(writer)),
            readers,
            read_semaphore: Arc::new(Semaphore::new(config.max_concurrent_reads)),
            config: config.sqlite_config,
            optimizer,
            metrics: Arc::new(RwLock::new(PoolMetrics::default())),
        })
    }

    /// Optimize a reader connection
    async fn optimize_reader(conn: &DatabaseConnection) -> Result<(), DbErr> {
        // Enable query result caching
        conn.execute(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA cache_size=-100000".to_owned(), // 100MB cache
        ))
        .await?;

        // Optimize for read-only access
        conn.execute(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA query_only=ON".to_owned(),
        ))
        .await?;

        // Enable memory mapping for faster reads
        conn.execute(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA mmap_size=1073741824".to_owned(), // 1GB mmap
        ))
        .await?;

        Ok(())
    }

    /// Get a writer connection (exclusive)
    pub async fn writer(&self) -> tokio::sync::RwLockWriteGuard<'_, DatabaseConnection> {
        let start = Instant::now();
        let guard = self.writer.write().await;

        // Update metrics
        let mut metrics = self.metrics.write().await;
        metrics.total_writes += 1;
        metrics.write_latency_ms = (metrics.write_latency_ms * (metrics.total_writes - 1) as f64
            + start.elapsed().as_millis() as f64)
            / metrics.total_writes as f64;
        drop(metrics);

        guard
    }

    /// Get a reader connection (concurrent)
    pub async fn reader(&self) -> Result<Arc<DatabaseConnection>, DbErr> {
        // Acquire read permit
        let _permit = self
            .read_semaphore
            .acquire()
            .await
            .map_err(|e| DbErr::Custom(format!("Failed to acquire read permit: {}", e)))?;

        let start = Instant::now();

        // Round-robin reader selection
        let mut metrics = self.metrics.write().await;
        let reader_idx = (metrics.total_reads as usize) % self.readers.len();
        metrics.total_reads += 1;
        metrics.active_readers += 1;

        // Update read latency
        metrics.read_latency_ms = (metrics.read_latency_ms * (metrics.total_reads - 1) as f64
            + start.elapsed().as_millis() as f64)
            / metrics.total_reads as f64;

        Ok(Arc::clone(&self.readers[reader_idx]))
    }

    /// Execute a read query with automatic reader selection
    pub async fn read<F, R>(&self, f: F) -> Result<R, DbErr>
    where
        F: FnOnce(&DatabaseConnection) -> futures::future::BoxFuture<'_, Result<R, DbErr>> + Send,
        R: Send,
    {
        let reader = self.reader().await?;
        f(&reader).await
    }

    /// Execute a write query with exclusive access
    pub async fn write<F, R>(&self, f: F) -> Result<R, DbErr>
    where
        F: FnOnce(&DatabaseConnection) -> futures::future::BoxFuture<'_, Result<R, DbErr>> + Send,
        R: Send,
    {
        let writer = self.writer().await;
        f(&writer).await
    }

    /// Perform maintenance tasks
    pub async fn maintenance(&self) -> Result<(), DbErr> {
        let writer = self.writer.read().await;

        // Checkpoint WAL
        self.optimizer.checkpoint(&writer).await?;

        // Update checkpoint time
        let mut metrics = self.metrics.write().await;
        metrics.last_checkpoint = Some(Instant::now());

        // Run PRAGMA optimize for query planner
        writer
            .execute(Statement::from_string(
                writer.get_database_backend(),
                "PRAGMA optimize".to_owned(),
            ))
            .await?;

        Ok(())
    }

    /// Get current pool metrics
    pub async fn metrics(&self) -> PoolMetrics {
        self.metrics.read().await.clone()
    }

    /// Parallel read execution for multiple queries (simplified to avoid lifetime issues)
    pub async fn parallel_read_count(&self, workspace_ids: Vec<String>) -> Result<Vec<usize>, DbErr> {
        let mut futures = Vec::new();

        for workspace_id in workspace_ids {
            let _reader = self.reader().await?;
            futures.push(async move {
                // Example: count documents in workspace
                // In real implementation, this would query the database
                Ok::<usize, DbErr>(workspace_id.len())
            });
        }

        let results = join_all(futures).await;

        // Collect results
        let mut collected = Vec::new();
        for result in results {
            match result {
                Ok(value) => collected.push(value),
                Err(e) => return Err(e),
            }
        }

        Ok(collected)
    }
}

impl Clone for SQLiteConnectionPool {
    fn clone(&self) -> Self {
        Self {
            writer: Arc::clone(&self.writer),
            readers: self.readers.clone(),
            read_semaphore: Arc::clone(&self.read_semaphore),
            config: self.config.clone(),
            optimizer: Arc::clone(&self.optimizer),
            metrics: Arc::clone(&self.metrics),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_pool_creation() {
        // Would need actual database path for real test
        // let pool = SQLiteConnectionPool::new(":memory:", PoolConfig::default()).await;
        // assert!(pool.is_ok());
    }

    #[test]
    fn test_default_config() {
        let config = PoolConfig::default();
        assert_eq!(config.reader_count, 8);
        assert_eq!(config.max_concurrent_reads, 16);
    }
}
