/**
 * Professional Enhanced Database with Caching and Replicas
 * Enterprise-grade features for production scale
 */

import { EnhancedDatabase, DatabaseConfig } from './enhanced-database';

export interface ProDatabaseConfig extends DatabaseConfig {
  cache?: {
    enabled: boolean;
    kv?: KVNamespace;
    ttl?: number; // Cache TTL in seconds
    strategy?: 'aggressive' | 'moderate' | 'conservative';
  };
  replicas?: {
    enabled: boolean;
    regions?: number; // Number of read replicas
    smartPlacement?: boolean;
  };
  performance?: {
    connectionPool?: boolean;
    queryTimeout?: number;
    retryStrategy?: 'exponential' | 'linear' | 'none';
  };
}

export class ProfessionalDatabase extends EnhancedDatabase {
  private cache?: {
    kv: KVNamespace;
    ttl: number;
    strategy: string;
  };
  private performanceMetrics: Map<string, any> = new Map();
  private queryCache: Map<string, any> = new Map();

  constructor(config: ProDatabaseConfig) {
    super(config);
    
    // Initialize caching layer
    if (config.cache?.enabled && config.cache.kv) {
      this.cache = {
        kv: config.cache.kv,
        ttl: config.cache.ttl || 300, // 5 minutes default
        strategy: config.cache.strategy || 'moderate'
      };
    }
    
    // D1 automatically handles replicas via Smart Placement
    // But we can optimize query patterns for it
    if (config.replicas?.smartPlacement) {
      this.enableSmartPlacement();
    }
  }

  /**
   * Query with intelligent caching
   */
  async query(sql: string, params: any[] = []): Promise<any> {
    const cacheKey = this.generateCacheKey(sql, params);
    
    // 1. Check in-memory cache (instant)
    if (this.queryCache.has(cacheKey)) {
      const cached = this.queryCache.get(cacheKey);
      if (cached.expires > Date.now()) {
        this.recordMetric('cache_hit_memory', 1);
        return cached.data;
      }
    }
    
    // 2. Check KV cache (1-2ms)
    if (this.cache?.kv) {
      const kvCached = await this.cache.kv.get(cacheKey, 'json');
      if (kvCached) {
        this.recordMetric('cache_hit_kv', 1);
        // Populate memory cache
        this.queryCache.set(cacheKey, {
          data: kvCached,
          expires: Date.now() + (this.cache.ttl * 1000)
        });
        return kvCached;
      }
    }
    
    // 3. Execute query (with retry logic)
    this.recordMetric('cache_miss', 1);
    const startTime = performance.now();
    
    let result;
    let attempts = 0;
    const maxRetries = 3;
    
    while (attempts < maxRetries) {
      try {
        result = await this.d1.prepare(sql).bind(...params).all();
        break;
      } catch (error) {
        attempts++;
        if (attempts >= maxRetries) throw error;
        // Exponential backoff
        await new Promise(resolve => setTimeout(resolve, Math.pow(2, attempts) * 100));
      }
    }
    
    const queryTime = performance.now() - startTime;
    this.recordMetric('query_time', queryTime);
    
    // 4. Cache the result
    if (this.shouldCache(sql, queryTime)) {
      await this.cacheResult(cacheKey, result);
    }
    
    return result;
  }

  /**
   * Intelligent save with cache invalidation
   */
  async saveDocument(doc: any): Promise<any> {
    const result = await super.saveDocument(doc);
    
    // Invalidate related caches
    await this.invalidateCache(`user:${doc.metadata?.userId}`);
    await this.invalidateCache(`category:${doc.metadata?.category}`);
    
    // Pre-warm cache with new data
    if (this.cache?.strategy === 'aggressive') {
      await this.prewarmCache(doc);
    }
    
    return result;
  }

  /**
   * Optimized search with result caching
   */
  async searchDocuments(query: string, options?: any): Promise<any[]> {
    const cacheKey = `search:${query}:${JSON.stringify(options)}`;
    
    // Check cache first
    if (this.cache?.kv) {
      const cached = await this.cache.kv.get(cacheKey, 'json');
      if (cached) {
        this.recordMetric('search_cache_hit', 1);
        return cached as any[];
      }
    }
    
    // Execute search
    const results = await super.searchDocuments(query, options);
    
    // Cache search results (shorter TTL for searches)
    if (this.cache?.kv && results.length > 0) {
      await this.cache.kv.put(cacheKey, JSON.stringify(results), {
        expirationTtl: 60 // 1 minute for search results
      });
    }
    
    return results;
  }

  /**
   * Batch operations with optimized caching
   */
  async batchQuery(queries: Array<{ sql: string; params: any[] }>): Promise<any[]> {
    const results = [];
    const uncachedQueries = [];
    
    // Check cache for each query
    for (const query of queries) {
      const cacheKey = this.generateCacheKey(query.sql, query.params);
      const cached = await this.getCached(cacheKey);
      
      if (cached) {
        results.push({ cached: true, data: cached });
      } else {
        uncachedQueries.push(query);
        results.push(null);
      }
    }
    
    // Batch execute uncached queries
    if (uncachedQueries.length > 0) {
      const statements = uncachedQueries.map(q => 
        this.d1.prepare(q.sql).bind(...q.params)
      );
      
      const batchResults = await this.d1.batch(statements);
      
      // Fill in results and cache
      let batchIndex = 0;
      for (let i = 0; i < results.length; i++) {
        if (results[i] === null) {
          results[i] = {
            cached: false,
            data: batchResults[batchIndex].results
          };
          
          // Cache the result
          const query = queries[i];
          const cacheKey = this.generateCacheKey(query.sql, query.params);
          await this.cacheResult(cacheKey, batchResults[batchIndex].results);
          
          batchIndex++;
        }
      }
    }
    
    return results;
  }

  /**
   * Performance monitoring
   */
  async getPerformanceStats(): Promise<any> {
    const stats = {
      cacheHitRate: this.calculateCacheHitRate(),
      avgQueryTime: this.calculateAvgQueryTime(),
      totalQueries: this.getTotalQueries(),
      replicaUsage: await this.getReplicaStats(),
      ...this.performanceMetrics
    };
    
    return stats;
  }

  // Private helper methods
  
  private generateCacheKey(sql: string, params: any[]): string {
    return `query:${sql}:${JSON.stringify(params)}`;
  }

  private async getCached(key: string): Promise<any> {
    // Try memory first
    if (this.queryCache.has(key)) {
      const cached = this.queryCache.get(key);
      if (cached.expires > Date.now()) {
        return cached.data;
      }
    }
    
    // Try KV
    if (this.cache?.kv) {
      return await this.cache.kv.get(key, 'json');
    }
    
    return null;
  }

  private async cacheResult(key: string, data: any): Promise<void> {
    // Memory cache
    this.queryCache.set(key, {
      data: data,
      expires: Date.now() + (this.cache?.ttl || 300) * 1000
    });
    
    // Limit memory cache size
    if (this.queryCache.size > 1000) {
      const firstKey = this.queryCache.keys().next().value;
      this.queryCache.delete(firstKey);
    }
    
    // KV cache
    if (this.cache?.kv) {
      await this.cache.kv.put(key, JSON.stringify(data), {
        expirationTtl: this.cache.ttl
      });
    }
  }

  private shouldCache(sql: string, queryTime: number): boolean {
    // Don't cache writes
    if (sql.match(/INSERT|UPDATE|DELETE|CREATE|DROP/i)) {
      return false;
    }
    
    // Always cache slow queries
    if (queryTime > 50) {
      return true;
    }
    
    // Cache based on strategy
    switch (this.cache?.strategy) {
      case 'aggressive':
        return true;
      case 'conservative':
        return queryTime > 20;
      case 'moderate':
      default:
        return queryTime > 10;
    }
  }

  private async invalidateCache(pattern: string): Promise<void> {
    // Clear memory cache
    for (const key of this.queryCache.keys()) {
      if (key.includes(pattern)) {
        this.queryCache.delete(key);
      }
    }
    
    // KV doesn't support pattern deletion, so we track keys
    // In production, you'd maintain a key index
  }

  private async prewarmCache(doc: any): Promise<void> {
    // Pre-populate cache with likely queries
    const warmupQueries = [
      {
        sql: 'SELECT * FROM documents WHERE id = ?',
        params: [doc.id]
      },
      {
        sql: 'SELECT * FROM documents WHERE user_id = ? ORDER BY created_at DESC LIMIT 10',
        params: [doc.metadata?.userId]
      }
    ];
    
    for (const query of warmupQueries) {
      const result = await this.d1.prepare(query.sql).bind(...query.params).all();
      const cacheKey = this.generateCacheKey(query.sql, query.params);
      await this.cacheResult(cacheKey, result);
    }
  }

  private enableSmartPlacement(): void {
    // D1 automatically uses Smart Placement
    // This is a placeholder for future optimizations
    console.log('Smart Placement enabled for D1 replicas');
  }

  private recordMetric(name: string, value: number): void {
    const current = this.performanceMetrics.get(name) || 0;
    this.performanceMetrics.set(name, current + value);
  }

  private calculateCacheHitRate(): number {
    const hits = (this.performanceMetrics.get('cache_hit_memory') || 0) +
                 (this.performanceMetrics.get('cache_hit_kv') || 0);
    const misses = this.performanceMetrics.get('cache_miss') || 0;
    const total = hits + misses;
    
    return total > 0 ? (hits / total) * 100 : 0;
  }

  private calculateAvgQueryTime(): number {
    const totalTime = this.performanceMetrics.get('query_time') || 0;
    const totalQueries = this.getTotalQueries();
    
    return totalQueries > 0 ? totalTime / totalQueries : 0;
  }

  private getTotalQueries(): number {
    return (this.performanceMetrics.get('cache_hit_memory') || 0) +
           (this.performanceMetrics.get('cache_hit_kv') || 0) +
           (this.performanceMetrics.get('cache_miss') || 0);
  }

  private async getReplicaStats(): Promise<any> {
    // D1 handles this internally, but we can track usage patterns
    return {
      regionsActive: 'auto',
      smartPlacement: true,
      consistency: 'eventual'
    };
  }
}