use jwst_logger::{debug, info};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, Statement};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Configuration for SQLite optimizations
#[derive(Debug, Clone)]
pub struct SQLiteConfig {
    /// Enable WAL mode for concurrent readers
    pub enable_wal: bool,

    /// WAL autocheckpoint interval
    pub wal_autocheckpoint: u32,

    /// Busy timeout in milliseconds
    pub busy_timeout: u32,

    /// Cache size in KB (negative for KB, positive for pages)
    pub cache_size_kb: i32,

    /// Memory map size in bytes
    pub mmap_size: u64,

    /// Use memory for temp tables
    pub temp_store_memory: bool,

    /// Enable foreign keys
    pub foreign_keys: bool,

    /// Synchronous mode (NORMAL, FULL, OFF)
    pub synchronous: SynchronousMode,
}

/// Synchronous mode enum matching SQLite PRAGMA values
/// Similar to IBM DB2's LOG ARCHIVAL MODE:
/// - OFF: Fastest, no fsync (like DB2 INACTIVE)
/// - NORMAL: Balanced durability and performance (like DB2 LOGRETAIN)
/// - FULL: Maximum durability, fsync all writes (like DB2 USEREXIT)
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub enum SynchronousMode {
    /// No fsync, maximum performance, data at risk on power failure
    Off,
    /// fsync at critical moments (WAL checkpoints), balanced
    Normal,
    /// fsync after every write, maximum durability
    Full,
}

/// Display implementation outputs SQLite PRAGMA-compatible strings
impl std::fmt::Display for SynchronousMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            SynchronousMode::Off => "OFF",
            SynchronousMode::Normal => "NORMAL",
            SynchronousMode::Full => "FULL",
        };
        write!(f, "{}", s)
    }
}

impl Default for SQLiteConfig {
    fn default() -> Self {
        Self {
            enable_wal: true,
            wal_autocheckpoint: 1000,     // Checkpoint every 1000 pages
            busy_timeout: 5000,           // 5 seconds
            cache_size_kb: 64000,         // 64MB cache
            mmap_size: 256 * 1024 * 1024, // 256MB memory map
            temp_store_memory: true,
            foreign_keys: true,
            synchronous: SynchronousMode::Normal,
        }
    }
}

/// SQLite optimizer for concurrent performance
pub struct SQLiteOptimizer {
    config: SQLiteConfig,
    metrics: Arc<RwLock<OptimizationMetrics>>,
}

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct OptimizationMetrics {
    pub wal_checkpoints: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub busy_retries: u64,
    pub transactions_completed: u64,
}

impl SQLiteOptimizer {
    pub fn new(config: SQLiteConfig) -> Self {
        Self {
            config,
            metrics: Arc::new(RwLock::new(OptimizationMetrics::default())),
        }
    }

    /// Apply all optimizations to the connection
    pub async fn optimize_for_concurrency(&self, conn: &DatabaseConnection) -> Result<(), DbErr> {
        // Enable WAL mode for concurrent readers
        if self.config.enable_wal {
            self.enable_wal_mode(conn).await?;
        }

        // Set WAL configuration
        self.configure_wal(conn).await?;

        // Set connection-level optimizations
        self.set_connection_pragmas(conn).await?;

        // Set memory optimizations
        self.configure_memory(conn).await?;

        // Additional optimizations
        self.additional_optimizations(conn).await?;

        Ok(())
    }

    /// Enable WAL mode
    async fn enable_wal_mode(&self, conn: &DatabaseConnection) -> Result<(), DbErr> {
        let sql = "PRAGMA journal_mode=WAL";
        conn.execute(Statement::from_string(conn.get_database_backend(), sql.to_owned()))
            .await?;

        info!("SQLite: WAL mode enabled for concurrent access");
        Ok(())
    }

    /// Configure WAL settings
    async fn configure_wal(&self, conn: &DatabaseConnection) -> Result<(), DbErr> {
        // Set autocheckpoint interval
        let sql = format!("PRAGMA wal_autocheckpoint={}", self.config.wal_autocheckpoint);
        conn.execute(Statement::from_string(conn.get_database_backend(), sql))
            .await?;

        // Perform initial checkpoint
        conn.execute(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA wal_checkpoint(TRUNCATE)".to_owned(),
        ))
        .await?;

        let mut metrics = self.metrics.write().await;
        metrics.wal_checkpoints += 1;

        debug!(
            "SQLite: WAL configured with autocheckpoint={}",
            self.config.wal_autocheckpoint
        );
        Ok(())
    }

    /// Set connection-level PRAGMA settings
    async fn set_connection_pragmas(&self, conn: &DatabaseConnection) -> Result<(), DbErr> {
        // Busy timeout for handling concurrent writes
        let sql = format!("PRAGMA busy_timeout={}", self.config.busy_timeout);
        conn.execute(Statement::from_string(conn.get_database_backend(), sql))
            .await?;

        // Cache size for better performance
        let sql = format!("PRAGMA cache_size=-{}", self.config.cache_size_kb);
        conn.execute(Statement::from_string(conn.get_database_backend(), sql))
            .await?;

        // Synchronous mode for durability vs performance tradeoff
        let sql = format!("PRAGMA synchronous={}", self.config.synchronous);
        conn.execute(Statement::from_string(conn.get_database_backend(), sql))
            .await?;

        // Foreign keys
        if self.config.foreign_keys {
            conn.execute(Statement::from_string(
                conn.get_database_backend(),
                "PRAGMA foreign_keys=ON".to_owned(),
            ))
            .await?;
        }

        debug!("SQLite: Connection pragmas configured");
        Ok(())
    }

    /// Configure memory settings
    async fn configure_memory(&self, conn: &DatabaseConnection) -> Result<(), DbErr> {
        // Memory-mapped I/O for faster access
        let sql = format!("PRAGMA mmap_size={}", self.config.mmap_size);
        conn.execute(Statement::from_string(conn.get_database_backend(), sql))
            .await?;

        // Use memory for temporary tables
        if self.config.temp_store_memory {
            conn.execute(Statement::from_string(
                conn.get_database_backend(),
                "PRAGMA temp_store=MEMORY".to_owned(),
            ))
            .await?;
        }

        debug!("SQLite: Memory configuration applied");
        Ok(())
    }

    /// Additional optimizations
    async fn additional_optimizations(&self, conn: &DatabaseConnection) -> Result<(), DbErr> {
        // Enable query optimizer
        conn.execute(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA optimize".to_owned(),
        ))
        .await?;

        // Incremental vacuum for space reclamation
        conn.execute(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA incremental_vacuum".to_owned(),
        ))
        .await?;

        Ok(())
    }

    /// Perform manual checkpoint
    pub async fn checkpoint(&self, conn: &DatabaseConnection) -> Result<(), DbErr> {
        conn.execute(Statement::from_string(
            conn.get_database_backend(),
            "PRAGMA wal_checkpoint(PASSIVE)".to_owned(),
        ))
        .await?;

        let mut metrics = self.metrics.write().await;
        metrics.wal_checkpoints += 1;

        Ok(())
    }

    /// Get current metrics
    #[allow(dead_code)]
    pub async fn metrics(&self) -> OptimizationMetrics {
        self.metrics.read().await.clone()
    }

    /// Analyze database for optimization opportunities
    pub async fn analyze_database(&self, conn: &DatabaseConnection) -> Result<AnalysisReport, DbErr> {
        let mut report = AnalysisReport::default();

        // Check page count
        let result = conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                "PRAGMA page_count".to_owned(),
            ))
            .await?;

        if let Some(row) = result {
            if let Ok(count) = row.try_get::<i64>("", "page_count") {
                report.page_count = count as u64;
            }
        }

        // Check page size
        let result = conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                "PRAGMA page_size".to_owned(),
            ))
            .await?;

        if let Some(row) = result {
            if let Ok(size) = row.try_get::<i64>("", "page_size") {
                report.page_size = size as u32;
            }
        }

        // Calculate database size
        report.database_size = report.page_count * report.page_size as u64;

        // Check fragmentation
        let result = conn
            .query_one(Statement::from_string(
                conn.get_database_backend(),
                "PRAGMA freelist_count".to_owned(),
            ))
            .await?;

        if let Some(row) = result {
            if let Ok(count) = row.try_get::<i64>("", "freelist_count") {
                report.freelist_count = count as u64;
            }
        }

        // Calculate fragmentation percentage
        if report.page_count > 0 {
            report.fragmentation_percent = (report.freelist_count as f64 / report.page_count as f64) * 100.0;
        }

        // Provide recommendations
        if report.fragmentation_percent > 20.0 {
            report
                .recommendations
                .push("High fragmentation detected. Consider running VACUUM.".to_string());
        }

        if report.database_size > 1_000_000_000 {
            report
                .recommendations
                .push("Large database size. Consider archiving old data.".to_string());
        }

        Ok(report)
    }
}

#[derive(Debug, Default)]
pub struct AnalysisReport {
    pub page_count: u64,
    pub page_size: u32,
    pub database_size: u64,
    pub freelist_count: u64,
    pub fragmentation_percent: f64,
    pub recommendations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = SQLiteConfig::default();
        assert!(config.enable_wal);
        assert_eq!(config.busy_timeout, 5000);
        assert_eq!(config.cache_size_kb, 64000);
    }

    #[test]
    fn test_synchronous_mode_string() {
        assert_eq!(SynchronousMode::Off.to_string(), "OFF");
        assert_eq!(SynchronousMode::Normal.to_string(), "NORMAL");
        assert_eq!(SynchronousMode::Full.to_string(), "FULL");
    }
}
