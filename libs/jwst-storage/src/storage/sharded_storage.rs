use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jwst_logger::{info, warn};
use sea_orm::{DatabaseConnection, DbErr};
use tokio::sync::RwLock;

use super::sqlite_optimizer::{SQLiteConfig, SQLiteOptimizer};

/// Consistent hash router for distributing workspaces
#[allow(dead_code)]
pub struct ConsistentHashRouter {
    ring: Vec<(u64, usize)>, // (hash, shard_id)
    shard_count: usize,
    replicas: usize,
}

#[allow(dead_code)]
impl ConsistentHashRouter {
    pub fn new(shard_count: usize, replicas: usize) -> Self {
        let mut ring = Vec::new();

        // Create virtual nodes for each shard
        for shard_id in 0..shard_count {
            for replica in 0..replicas {
                let key = format!("shard-{}-replica-{}", shard_id, replica);
                let hash = Self::hash_key(&key);
                ring.push((hash, shard_id));
            }
        }

        // Sort ring by hash value
        ring.sort_by_key(|&(hash, _)| hash);

        Self {
            ring,
            shard_count,
            replicas,
        }
    }

    /// Route a workspace to a shard
    pub fn route(&self, workspace_id: &str) -> usize {
        let hash = Self::hash_key(workspace_id);

        // Binary search for the appropriate shard
        match self.ring.binary_search_by_key(&hash, |&(h, _)| h) {
            Ok(idx) => self.ring[idx].1,
            Err(idx) => {
                if idx >= self.ring.len() {
                    self.ring[0].1 // Wrap around
                } else {
                    self.ring[idx].1
                }
            }
        }
    }

    /// Hash a key using a stable hash function
    fn hash_key(key: &str) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        hasher.finish()
    }

    /// Get all shards that should be checked for a migration
    pub fn get_migration_targets(&self, workspace_id: &str) -> Vec<usize> {
        let primary = self.route(workspace_id);
        let mut targets = vec![primary];

        // Add adjacent shards for redundancy during migration
        if self.shard_count > 1 {
            targets.push((primary + 1) % self.shard_count);
            if self.shard_count > 2 {
                targets.push((primary + self.shard_count - 1) % self.shard_count);
            }
        }

        targets
    }
}

/// A single shard in the sharded storage system
#[allow(dead_code)]
pub struct StorageShard {
    id: usize,
    connection: DatabaseConnection,
    optimizer: SQLiteOptimizer,
    path: PathBuf,
    metrics: Arc<RwLock<ShardMetrics>>,
}

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct ShardMetrics {
    pub workspace_count: usize,
    pub total_size: u64,
    pub read_count: u64,
    pub write_count: u64,
    pub last_compaction: Option<std::time::Instant>,
}

#[allow(dead_code)]
impl StorageShard {
    pub async fn new(id: usize, base_path: &Path, config: SQLiteConfig) -> Result<Self, DbErr> {
        let path = base_path.join(format!("shard_{:04}.db", id));

        // Create connection string
        let conn_str = format!("sqlite://{}?mode=rwc", path.display());
        let connection = sea_orm::Database::connect(&conn_str).await?;

        // Apply optimizations
        let optimizer = SQLiteOptimizer::new(config);
        optimizer.optimize_for_concurrency(&connection).await?;

        Ok(Self {
            id,
            connection,
            optimizer,
            path,
            metrics: Arc::new(RwLock::new(ShardMetrics::default())),
        })
    }

    pub fn id(&self) -> usize {
        self.id
    }

    pub fn connection(&self) -> &DatabaseConnection {
        &self.connection
    }

    pub async fn update_metrics<F>(&self, f: F)
    where
        F: FnOnce(&mut ShardMetrics),
    {
        let mut metrics = self.metrics.write().await;
        f(&mut metrics);
    }

    pub async fn metrics(&self) -> ShardMetrics {
        self.metrics.read().await.clone()
    }

    /// Perform maintenance on this shard
    pub async fn maintenance(&self) -> Result<(), DbErr> {
        // Checkpoint WAL
        self.optimizer.checkpoint(&self.connection).await?;

        // Analyze for optimization
        let report = self.optimizer.analyze_database(&self.connection).await?;

        if report.fragmentation_percent > 30.0 {
            info!(
                "Shard {}: High fragmentation {:.1}%, consider VACUUM",
                self.id, report.fragmentation_percent
            );
        }

        // Update metrics
        let mut metrics = self.metrics.write().await;
        metrics.total_size = report.database_size;
        metrics.last_compaction = Some(std::time::Instant::now());

        Ok(())
    }
}

/// Configuration for sharded storage
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ShardedStorageConfig {
    pub shard_count: usize,
    pub replicas: usize,
    pub base_path: PathBuf,
    pub sqlite_config: SQLiteConfig,
    pub auto_rebalance: bool,
    pub rebalance_threshold: f64, // Percentage difference to trigger rebalance
}

impl Default for ShardedStorageConfig {
    fn default() -> Self {
        Self {
            shard_count: 4,
            replicas: 150, // Virtual nodes per shard
            base_path: PathBuf::from("./data/shards"),
            sqlite_config: SQLiteConfig::default(),
            auto_rebalance: true,
            rebalance_threshold: 20.0,
        }
    }
}

/// Main sharded storage implementation
#[allow(dead_code)]
pub struct ShardedStorage {
    shards: Vec<Arc<StorageShard>>,
    router: ConsistentHashRouter,
    config: ShardedStorageConfig,
    workspace_map: Arc<RwLock<HashMap<String, usize>>>, // Cache workspace -> shard mapping
}

/// Metrics for sharded storage
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct ShardedStorageMetrics {
    pub total_workspaces: usize,
    pub total_size: u64,
    pub total_reads: u64,
    pub total_writes: u64,
    pub load_variance: f64,
    pub shard_metrics: Vec<ShardInfo>,
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct ShardInfo {
    pub id: usize,
    pub workspace_count: usize,
    pub size: u64,
    pub read_count: u64,
    pub write_count: u64,
}

#[allow(dead_code)]
impl ShardedStorage {
    pub async fn new(config: ShardedStorageConfig) -> Result<Self, DbErr> {
        // Create base directory if it doesn't exist
        std::fs::create_dir_all(&config.base_path)
            .map_err(|e| DbErr::Custom(format!("Failed to create shard directory: {}", e)))?;

        // Initialize shards
        let mut shards = Vec::new();
        for id in 0..config.shard_count {
            let shard = StorageShard::new(id, &config.base_path, config.sqlite_config.clone()).await?;
            shards.push(Arc::new(shard));
        }

        // Create router
        let router = ConsistentHashRouter::new(config.shard_count, config.replicas);

        Ok(Self {
            shards,
            router,
            config,
            workspace_map: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Get the shard for a workspace
    pub async fn get_shard(&self, workspace_id: &str) -> Arc<StorageShard> {
        // Check cache first
        let cache = self.workspace_map.read().await;
        if let Some(&shard_id) = cache.get(workspace_id) {
            return self.shards[shard_id].clone();
        }
        drop(cache);

        // Route to shard
        let shard_id = self.router.route(workspace_id);

        // Update cache
        let mut cache = self.workspace_map.write().await;
        cache.insert(workspace_id.to_string(), shard_id);

        // Update shard metrics
        let shard = &self.shards[shard_id];
        shard
            .update_metrics(|m| {
                m.workspace_count += 1;
            })
            .await;

        self.shards[shard_id].clone()
    }

    /// Get connection for a workspace (returns Arc to avoid lifetime issues)
    pub async fn get_connection_arc(&self, workspace_id: &str) -> Arc<StorageShard> {
        self.get_shard(workspace_id).await
    }

    /// Perform read operation
    pub async fn read<F, R>(&self, workspace_id: &str, f: F) -> Result<R, DbErr>
    where
        F: FnOnce(&DatabaseConnection) -> Result<R, DbErr>,
    {
        let shard = self.get_shard(workspace_id).await;

        // Update metrics
        shard
            .update_metrics(|m| {
                m.read_count += 1;
            })
            .await;

        f(shard.connection())
    }

    /// Perform write operation
    pub async fn write<F, R>(&self, workspace_id: &str, f: F) -> Result<R, DbErr>
    where
        F: FnOnce(&DatabaseConnection) -> Result<R, DbErr>,
    {
        let shard = self.get_shard(workspace_id).await;

        // Update metrics
        shard
            .update_metrics(|m| {
                m.write_count += 1;
            })
            .await;

        f(shard.connection())
    }

    /// Get metrics for all shards
    pub async fn metrics(&self) -> ShardedStorageMetrics {
        let mut total = ShardedStorageMetrics::default();

        for shard in &self.shards {
            let metrics = shard.metrics().await;
            total.total_workspaces += metrics.workspace_count;
            total.total_size += metrics.total_size;
            total.total_reads += metrics.read_count;
            total.total_writes += metrics.write_count;

            total.shard_metrics.push(ShardInfo {
                id: shard.id(),
                workspace_count: metrics.workspace_count,
                size: metrics.total_size,
                read_count: metrics.read_count,
                write_count: metrics.write_count,
            });
        }

        // Calculate load distribution
        if !total.shard_metrics.is_empty() {
            let avg_workspaces = total.total_workspaces / total.shard_metrics.len();
            let max_workspaces = total.shard_metrics.iter().map(|s| s.workspace_count).max().unwrap_or(0);
            let min_workspaces = total.shard_metrics.iter().map(|s| s.workspace_count).min().unwrap_or(0);

            if avg_workspaces > 0 {
                total.load_variance = ((max_workspaces - min_workspaces) as f64 / avg_workspaces as f64) * 100.0;
            }
        }

        total
    }

    /// Perform maintenance on all shards
    pub async fn maintenance(&self) -> Result<(), DbErr> {
        info!("Starting sharded storage maintenance");

        for shard in &self.shards {
            shard.maintenance().await?;
        }

        // Check if rebalancing is needed
        if self.config.auto_rebalance {
            let metrics = self.metrics().await;
            if metrics.load_variance > self.config.rebalance_threshold {
                warn!(
                    "Load variance {:.1}% exceeds threshold {:.1}%, consider rebalancing",
                    metrics.load_variance, self.config.rebalance_threshold
                );
                // In production, this would trigger a rebalancing operation
            }
        }

        info!("Sharded storage maintenance completed");
        Ok(())
    }

    /// Migrate a workspace to a different shard (for rebalancing)
    pub async fn migrate_workspace(&self, workspace_id: &str, target_shard: usize) -> Result<(), DbErr> {
        if target_shard >= self.shards.len() {
            return Err(DbErr::Custom("Invalid target shard".to_string()));
        }

        // Get current shard
        let current_shard_id = self.router.route(workspace_id);
        if current_shard_id == target_shard {
            return Ok(()); // Already on target shard
        }

        info!(
            "Migrating workspace {} from shard {} to {}",
            workspace_id, current_shard_id, target_shard
        );

        // In a real implementation, this would:
        // 1. Lock the workspace for writes
        // 2. Copy all data to the target shard
        // 3. Update the workspace map
        // 4. Delete from the source shard
        // 5. Unlock the workspace

        // Update cache
        let mut cache = self.workspace_map.write().await;
        cache.insert(workspace_id.to_string(), target_shard);

        // Update metrics
        self.shards[current_shard_id]
            .update_metrics(|m| {
                m.workspace_count = m.workspace_count.saturating_sub(1);
            })
            .await;

        self.shards[target_shard]
            .update_metrics(|m| {
                m.workspace_count += 1;
            })
            .await;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_consistent_hash_router() {
        let router = ConsistentHashRouter::new(4, 150);

        // Test that same workspace always routes to same shard
        let workspace_id = "test-workspace-123";
        let shard1 = router.route(workspace_id);
        let shard2 = router.route(workspace_id);
        assert_eq!(shard1, shard2);

        // Test that different workspaces distribute
        let mut distribution = HashMap::new();
        for i in 0..1000 {
            let workspace = format!("workspace-{}", i);
            let shard = router.route(&workspace);
            *distribution.entry(shard).or_insert(0) += 1;
        }

        // Check that all shards got some workspaces
        assert_eq!(distribution.len(), 4);
        for count in distribution.values() {
            assert!(*count > 0);
        }
    }

    #[test]
    fn test_migration_targets() {
        let router = ConsistentHashRouter::new(4, 150);
        let targets = router.get_migration_targets("test-workspace");

        // Should return primary and adjacent shards
        assert!(!targets.is_empty());
        assert!(targets.len() <= 3);
    }
}
