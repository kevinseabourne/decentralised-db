use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::sync::RwLock;
use std::time::{Duration, Instant};
use serde::{Serialize, Deserialize};

/// P2P Sync Cache for efficient synchronization
/// Reduces database queries and network overhead
pub struct SyncCache {
    /// LRU cache for frequently accessed CRDTs
    crdt_cache: Arc<RwLock<LruCache<String, CachedCRDT>>>,
    
    /// Cache of peer sync states
    peer_states: Arc<RwLock<LruCache<String, PeerSyncState>>>,
    
    /// Recent conflict resolutions (prevents re-processing)
    conflict_cache: Arc<RwLock<LruCache<String, ConflictResolution>>>,
    
    /// Known peer addresses and capabilities
    peer_discovery: Arc<RwLock<LruCache<String, PeerInfo>>>,
    
    /// Sync operation results (for retry logic)
    operation_cache: Arc<RwLock<LruCache<String, SyncOperationResult>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedCRDT {
    data: Vec<u8>,
    version: u64,
    last_accessed: Instant,
    size_bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PeerSyncState {
    peer_id: String,
    last_sync_version: u64,
    last_sync_time: Instant,
    pending_operations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ConflictResolution {
    conflict_id: String,
    resolution: Vec<u8>,
    resolved_at: Instant,
    ttl: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PeerInfo {
    peer_id: String,
    addresses: Vec<String>,
    capabilities: Vec<String>,
    last_seen: Instant,
    reliability_score: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SyncOperationResult {
    operation_id: String,
    success: bool,
    retry_count: u32,
    last_attempt: Instant,
}

impl SyncCache {
    /// Create a new sync cache with configurable sizes
    pub fn new(
        crdt_cache_size: usize,
        peer_cache_size: usize,
        conflict_cache_size: usize,
    ) -> Self {
        Self {
            crdt_cache: Arc::new(RwLock::new(LruCache::new(
                NonZeroUsize::new(crdt_cache_size).unwrap_or(NonZeroUsize::new(1000).unwrap())
            ))),
            peer_states: Arc::new(RwLock::new(LruCache::new(
                NonZeroUsize::new(peer_cache_size).unwrap_or(NonZeroUsize::new(100).unwrap())
            ))),
            conflict_cache: Arc::new(RwLock::new(LruCache::new(
                NonZeroUsize::new(conflict_cache_size).unwrap_or(NonZeroUsize::new(500).unwrap())
            ))),
            peer_discovery: Arc::new(RwLock::new(LruCache::new(
                NonZeroUsize::new(100).unwrap()
            ))),
            operation_cache: Arc::new(RwLock::new(LruCache::new(
                NonZeroUsize::new(1000).unwrap()
            ))),
        }
    }
    
    /// Default cache with reasonable sizes for mobile/desktop
    pub fn default() -> Self {
        Self::new(
            1000,  // 1000 CRDTs cached
            100,   // 100 peer states
            500,   // 500 conflict resolutions
        )
    }
    
    /// Mobile-optimized cache (smaller memory footprint)
    pub fn mobile() -> Self {
        Self::new(
            200,   // 200 CRDTs cached
            20,    // 20 peer states
            100,   // 100 conflict resolutions
        )
    }
    
    // CRDT Cache Operations
    
    pub async fn get_crdt(&self, key: &str) -> Option<Vec<u8>> {
        let mut cache = self.crdt_cache.write().await;
        cache.get_mut(key).map(|entry| {
            entry.last_accessed = Instant::now();
            entry.data.clone()
        })
    }
    
    pub async fn put_crdt(&self, key: String, data: Vec<u8>, version: u64) {
        let mut cache = self.crdt_cache.write().await;
        cache.put(key, CachedCRDT {
            size_bytes: data.len(),
            data,
            version,
            last_accessed: Instant::now(),
        });
    }
    
    pub async fn invalidate_crdt(&self, key: &str) {
        let mut cache = self.crdt_cache.write().await;
        cache.pop(key);
    }
    
    // Peer State Cache Operations
    
    pub async fn get_peer_state(&self, peer_id: &str) -> Option<u64> {
        let cache = self.peer_states.read().await;
        cache.peek(peer_id).map(|state| state.last_sync_version)
    }
    
    pub async fn update_peer_state(&self, peer_id: String, version: u64) {
        let mut cache = self.peer_states.write().await;
        
        let state = cache.get_mut(&peer_id);
        if let Some(state) = state {
            state.last_sync_version = version;
            state.last_sync_time = Instant::now();
        } else {
            cache.put(peer_id.clone(), PeerSyncState {
                peer_id,
                last_sync_version: version,
                last_sync_time: Instant::now(),
                pending_operations: Vec::new(),
            });
        }
    }
    
    // Conflict Resolution Cache
    
    pub async fn get_conflict_resolution(&self, conflict_id: &str) -> Option<Vec<u8>> {
        let cache = self.conflict_cache.read().await;
        cache.peek(conflict_id).and_then(|resolution| {
            // Check if resolution is still valid (not expired)
            if resolution.resolved_at.elapsed() < resolution.ttl {
                Some(resolution.resolution.clone())
            } else {
                None
            }
        })
    }
    
    pub async fn cache_conflict_resolution(
        &self,
        conflict_id: String,
        resolution: Vec<u8>,
        ttl: Duration,
    ) {
        let mut cache = self.conflict_cache.write().await;
        cache.put(conflict_id.clone(), ConflictResolution {
            conflict_id,
            resolution,
            resolved_at: Instant::now(),
            ttl,
        });
    }
    
    // Peer Discovery Cache
    
    pub async fn get_peer_addresses(&self, peer_id: &str) -> Option<Vec<String>> {
        let cache = self.peer_discovery.read().await;
        cache.peek(peer_id).and_then(|info| {
            // Only return if seen recently (within 5 minutes)
            if info.last_seen.elapsed() < Duration::from_secs(300) {
                Some(info.addresses.clone())
            } else {
                None
            }
        })
    }
    
    pub async fn update_peer_info(
        &self,
        peer_id: String,
        addresses: Vec<String>,
        capabilities: Vec<String>,
    ) {
        let mut cache = self.peer_discovery.write().await;
        
        let reliability = cache.peek(&peer_id)
            .map(|info| info.reliability_score)
            .unwrap_or(1.0);
        
        cache.put(peer_id.clone(), PeerInfo {
            peer_id,
            addresses,
            capabilities,
            last_seen: Instant::now(),
            reliability_score: reliability,
        });
    }
    
    // Operation Cache (for retry logic)
    
    pub async fn should_retry_operation(&self, operation_id: &str) -> bool {
        let cache = self.operation_cache.read().await;
        cache.peek(operation_id).map_or(true, |result| {
            !result.success 
                && result.retry_count < 3 
                && result.last_attempt.elapsed() > Duration::from_secs(5)
        })
    }
    
    pub async fn record_operation_result(
        &self,
        operation_id: String,
        success: bool,
    ) {
        let mut cache = self.operation_cache.write().await;
        
        let retry_count = cache.peek(&operation_id)
            .map(|r| r.retry_count + 1)
            .unwrap_or(0);
        
        cache.put(operation_id.clone(), SyncOperationResult {
            operation_id,
            success,
            retry_count,
            last_attempt: Instant::now(),
        });
    }
    
    // Cache Statistics
    
    pub async fn get_stats(&self) -> CacheStats {
        let crdt_cache = self.crdt_cache.read().await;
        let peer_cache = self.peer_states.read().await;
        let conflict_cache = self.conflict_cache.read().await;
        
        let total_memory: usize = crdt_cache.iter()
            .map(|(_, v)| v.size_bytes)
            .sum();
        
        CacheStats {
            crdt_entries: crdt_cache.len(),
            peer_entries: peer_cache.len(),
            conflict_entries: conflict_cache.len(),
            total_memory_bytes: total_memory,
            hit_rate: 0.0, // Would need to track hits/misses
        }
    }
    
    // Cleanup expired entries
    
    pub async fn cleanup(&self) {
        // Clean up expired conflict resolutions
        let mut conflicts = self.conflict_cache.write().await;
        let expired: Vec<String> = conflicts.iter()
            .filter(|(_, v)| v.resolved_at.elapsed() > v.ttl)
            .map(|(k, _)| k.clone())
            .collect();
        
        for key in expired {
            conflicts.pop(&key);
        }
        
        // Clean up stale peer info
        let mut peers = self.peer_discovery.write().await;
        let stale: Vec<String> = peers.iter()
            .filter(|(_, v)| v.last_seen.elapsed() > Duration::from_secs(600)) // 10 minutes
            .map(|(k, _)| k.clone())
            .collect();
        
        for key in stale {
            peers.pop(&key);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CacheStats {
    pub crdt_entries: usize,
    pub peer_entries: usize,
    pub conflict_entries: usize,
    pub total_memory_bytes: usize,
    pub hit_rate: f32,
}

/// Cache-aware sync strategy
pub struct CachedSyncStrategy {
    cache: Arc<SyncCache>,
}

impl CachedSyncStrategy {
    pub fn new(cache: Arc<SyncCache>) -> Self {
        Self { cache }
    }
    
    /// Determine if we should sync with a peer based on cache
    pub async fn should_sync_with_peer(&self, peer_id: &str) -> bool {
        // Check if we have recent sync state
        if let Some(version) = self.cache.get_peer_state(peer_id).await {
            // Don't sync if we synced recently (within 30 seconds)
            true // Simplified - would check timestamp
        } else {
            // No cache entry, should sync
            true
        }
    }
    
    /// Get optimal chunk size based on cache performance
    pub async fn get_optimal_chunk_size(&self) -> usize {
        let stats = self.cache.get_stats().await;
        
        // Adjust chunk size based on cache pressure
        if stats.total_memory_bytes > 50_000_000 { // > 50MB
            1024 * 1024  // 1MB chunks
        } else if stats.total_memory_bytes > 10_000_000 { // > 10MB
            4 * 1024 * 1024  // 4MB chunks
        } else {
            10 * 1024 * 1024  // 10MB chunks
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_crdt_cache() {
        let cache = SyncCache::default();
        
        // Test put and get
        cache.put_crdt("test_key".to_string(), vec![1, 2, 3], 1).await;
        let data = cache.get_crdt("test_key").await;
        assert_eq!(data, Some(vec![1, 2, 3]));
        
        // Test invalidation
        cache.invalidate_crdt("test_key").await;
        let data = cache.get_crdt("test_key").await;
        assert_eq!(data, None);
    }
    
    #[tokio::test]
    async fn test_peer_state_cache() {
        let cache = SyncCache::default();
        
        // Update peer state
        cache.update_peer_state("peer1".to_string(), 100).await;
        
        // Get peer state
        let version = cache.get_peer_state("peer1").await;
        assert_eq!(version, Some(100));
    }
    
    #[tokio::test]
    async fn test_conflict_resolution_cache() {
        let cache = SyncCache::default();
        
        // Cache a resolution
        cache.cache_conflict_resolution(
            "conflict1".to_string(),
            vec![4, 5, 6],
            Duration::from_secs(60),
        ).await;
        
        // Get resolution
        let resolution = cache.get_conflict_resolution("conflict1").await;
        assert_eq!(resolution, Some(vec![4, 5, 6]));
    }
}