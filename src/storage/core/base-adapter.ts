/**
 * Base Storage Adapter
 * Abstract class that provides common functionality for all storage adapters
 */

import {
  IStorageProvider,
  StorageCapabilities,
  StorageConfig,
  WriteResult,
  ReadResult,
  DeleteResult,
  StorageMetadata,
  CapacityInfo,
  UsageInfo,
  HealthStatus,
  BatchItem,
  BatchResult,
  BatchReadResult,
  BenchmarkResult,
  BenchmarkOptions,
  OptimizationResult,
  StorageEvent,
  StorageEventHandler,
  StorageEventData,
  StorageError,
  StorageErrorCode
} from './interfaces';

export abstract class BaseStorageAdapter implements IStorageProvider {
  abstract readonly name: string;
  abstract readonly version: string;
  abstract readonly capabilities: StorageCapabilities;
  
  protected config: StorageConfig = {};
  protected initialized = false;
  protected eventHandlers = new Map<StorageEvent, Set<StorageEventHandler>>();
  protected metadata = new Map<string, StorageMetadata>();
  protected startTime = Date.now();
  protected operationCount = 0;
  protected errorCount = 0;
  protected latencies: number[] = [];
  
  // Memory cache for frequently accessed items
  protected cache = new Map<string, {
    data: Uint8Array;
    timestamp: number;
    accessCount: number;
  }>();
  protected maxCacheSize = 100 * 1024 * 1024; // 100MB default
  protected currentCacheSize = 0;
  
  /**
   * Initialize the storage adapter
   */
  async initialize(config?: StorageConfig): Promise<void> {
    if (this.initialized) {
      console.warn(`${this.name} adapter already initialized`);
      return;
    }
    
    this.config = { ...this.getDefaultConfig(), ...config };
    this.maxCacheSize = this.config.maxCacheSize || this.maxCacheSize;
    
    try {
      await this.doInitialize();
      this.initialized = true;
      this.emit('sync-started', { adapter: this.name });
      console.log(`✅ ${this.name} adapter initialized successfully`);
    } catch (error) {
      throw new StorageError(
        StorageErrorCode.ADAPTER_INIT_FAILED,
        `Failed to initialize ${this.name}: ${error}`,
        false
      );
    }
  }
  
  /**
   * Shutdown the storage adapter
   */
  async shutdown(): Promise<void> {
    if (!this.initialized) {
      return;
    }
    
    await this.doShutdown();
    this.clearCache();
    this.eventHandlers.clear();
    this.initialized = false;
    console.log(`${this.name} adapter shutdown complete`);
  }
  
  /**
   * Perform health check
   */
  async healthCheck(): Promise<HealthStatus> {
    const issues = await this.checkHealth();
    const healthy = issues.filter(i => i.severity === 'critical').length === 0;
    
    return {
      healthy,
      adapter: this.name,
      issues,
      metrics: {
        uptime: Date.now() - this.startTime,
        operations: this.operationCount,
        errors: this.errorCount,
        latencyP50: this.calculatePercentile(50),
        latencyP95: this.calculatePercentile(95),
        latencyP99: this.calculatePercentile(99)
      }
    };
  }
  
  /**
   * Write data with caching and metadata
   */
  async write(
    key: string,
    data: Uint8Array,
    metadata?: Partial<StorageMetadata>
  ): Promise<WriteResult> {
    const startTime = performance.now();
    this.operationCount++;
    
    try {
      // Compress if enabled and beneficial
      let processedData = data;
      let compressed = false;
      
      if (this.config.compressionEnabled && data.length > 1024) {
        const compressedData = await this.compress(data);
        if (compressedData.length < data.length * 0.9) {
          processedData = compressedData;
          compressed = true;
        }
      }
      
      // Encrypt if enabled
      let encrypted = false;
      if (this.config.encryptionEnabled) {
        processedData = await this.encrypt(processedData);
        encrypted = true;
      }
      
      // Store metadata
      const fullMetadata: StorageMetadata = {
        key,
        size: data.length,
        created: Date.now(),
        modified: Date.now(),
        accessed: Date.now(),
        checksum: await this.calculateChecksum(data),
        compressed,
        encrypted,
        location: [],
        ...metadata
      };
      
      // Write to storage
      const result = await this.doWrite(key, processedData, fullMetadata);
      
      // Update cache
      this.updateCache(key, data);
      
      // Store metadata
      this.metadata.set(key, fullMetadata);
      
      // Track latency
      const latency = performance.now() - startTime;
      this.latencies.push(latency);
      
      this.emit('write', { key, size: data.length, latency });
      
      return result;
    } catch (error) {
      this.errorCount++;
      this.emit('error', { operation: 'write', key, error });
      throw error;
    }
  }
  
  /**
   * Read data with caching
   */
  async read(key: string): Promise<ReadResult> {
    const startTime = performance.now();
    this.operationCount++;
    
    try {
      // Check cache first
      const cached = this.cache.get(key);
      if (cached) {
        cached.accessCount++;
        cached.timestamp = Date.now();
        
        const latency = performance.now() - startTime;
        this.latencies.push(latency);
        
        return {
          success: true,
          data: cached.data,
          size: cached.data.length,
          source: 'memory',
          latency,
          cached: true
        };
      }
      
      // Read from storage
      const result = await this.doRead(key);
      
      // Decrypt if needed
      let processedData = result.data;
      const metadata = this.metadata.get(key);
      
      if (metadata?.encrypted) {
        processedData = await this.decrypt(processedData);
      }
      
      // Decompress if needed
      if (metadata?.compressed) {
        processedData = await this.decompress(processedData);
      }
      
      // Update cache
      this.updateCache(key, processedData);
      
      // Update access time in metadata
      if (metadata) {
        metadata.accessed = Date.now();
      }
      
      // Track latency
      const latency = performance.now() - startTime;
      this.latencies.push(latency);
      
      this.emit('read', { key, size: processedData.length, latency });
      
      return {
        ...result,
        data: processedData,
        latency,
        cached: false
      };
    } catch (error) {
      this.errorCount++;
      this.emit('error', { operation: 'read', key, error });
      throw error;
    }
  }
  
  /**
   * Delete data
   */
  async delete(key: string): Promise<DeleteResult> {
    this.operationCount++;
    
    try {
      // Remove from cache
      const cached = this.cache.get(key);
      if (cached) {
        this.currentCacheSize -= cached.data.length;
        this.cache.delete(key);
      }
      
      // Remove metadata
      const metadata = this.metadata.get(key);
      const size = metadata?.size || 0;
      this.metadata.delete(key);
      
      // Delete from storage
      const result = await this.doDelete(key);
      
      this.emit('delete', { key, size });
      
      return result;
    } catch (error) {
      this.errorCount++;
      this.emit('error', { operation: 'delete', key, error });
      throw error;
    }
  }
  
  /**
   * Check if key exists
   */
  async exists(key: string): Promise<boolean> {
    if (this.cache.has(key) || this.metadata.has(key)) {
      return true;
    }
    return await this.doExists(key);
  }
  
  /**
   * Batch write operations
   */
  async writeBatch(items: BatchItem[]): Promise<BatchResult> {
    const startTime = performance.now();
    const successful: string[] = [];
    const failed: Array<{ key: string; error: Error }> = [];
    let totalSize = 0;
    
    // Process in parallel with concurrency limit
    const BATCH_SIZE = 10;
    for (let i = 0; i < items.length; i += BATCH_SIZE) {
      const batch = items.slice(i, i + BATCH_SIZE);
      const results = await Promise.allSettled(
        batch.map(item => this.write(item.key, item.data, item.metadata))
      );
      
      results.forEach((result, index) => {
        const item = batch[index];
        if (result.status === 'fulfilled') {
          successful.push(item.key);
          totalSize += item.data.length;
        } else {
          failed.push({ key: item.key, error: result.reason });
        }
      });
    }
    
    return {
      successful,
      failed,
      totalSize,
      duration: performance.now() - startTime
    };
  }
  
  /**
   * Batch read operations
   */
  async readBatch(keys: string[]): Promise<BatchReadResult> {
    const items = new Map<string, Uint8Array>();
    const missing: string[] = [];
    const errors = new Map<string, Error>();
    
    const results = await Promise.allSettled(
      keys.map(key => this.read(key))
    );
    
    results.forEach((result, index) => {
      const key = keys[index];
      if (result.status === 'fulfilled') {
        items.set(key, result.value.data);
      } else {
        if (result.reason.code === StorageErrorCode.KEY_NOT_FOUND) {
          missing.push(key);
        } else {
          errors.set(key, result.reason);
        }
      }
    });
    
    return { items, missing, errors };
  }
  
  /**
   * Batch delete operations
   */
  async deleteBatch(keys: string[]): Promise<BatchResult> {
    const startTime = performance.now();
    const successful: string[] = [];
    const failed: Array<{ key: string; error: Error }> = [];
    let totalSize = 0;
    
    const results = await Promise.allSettled(
      keys.map(key => this.delete(key))
    );
    
    results.forEach((result, index) => {
      const key = keys[index];
      if (result.status === 'fulfilled') {
        successful.push(key);
        totalSize += result.value.freedSpace;
      } else {
        failed.push({ key, error: result.reason });
      }
    });
    
    return {
      successful,
      failed,
      totalSize,
      duration: performance.now() - startTime
    };
  }
  
  /**
   * Get metadata for a key
   */
  async getMetadata(key: string): Promise<StorageMetadata | null> {
    return this.metadata.get(key) || null;
  }
  
  /**
   * Update metadata for a key
   */
  async updateMetadata(key: string, metadata: Partial<StorageMetadata>): Promise<boolean> {
    const existing = this.metadata.get(key);
    if (!existing) {
      return false;
    }
    
    this.metadata.set(key, { ...existing, ...metadata });
    return true;
  }
  
  /**
   * List keys with optional prefix filter
   */
  async listKeys(prefix?: string, limit?: number): Promise<string[]> {
    let keys = Array.from(this.metadata.keys());
    
    if (prefix) {
      keys = keys.filter(key => key.startsWith(prefix));
    }
    
    if (limit) {
      keys = keys.slice(0, limit);
    }
    
    return keys;
  }
  
  /**
   * Clear the memory cache
   */
  async clearCache(): Promise<void> {
    this.cache.clear();
    this.currentCacheSize = 0;
  }
  
  /**
   * Run performance benchmark
   */
  async benchmark(options?: BenchmarkOptions): Promise<BenchmarkResult> {
    const opts = {
      iterations: 100,
      dataSizes: [1024, 10240, 102400, 1048576], // 1KB, 10KB, 100KB, 1MB
      operations: ['write', 'read', 'delete'] as const,
      warmup: true,
      ...options
    };
    
    console.log(`🏃 Running benchmark for ${this.name}...`);
    
    // Warmup
    if (opts.warmup) {
      const warmupData = new Uint8Array(1024);
      for (let i = 0; i < 10; i++) {
        const key = `warmup_${i}`;
        await this.write(key, warmupData);
        await this.read(key);
        await this.delete(key);
      }
    }
    
    const result = await this.doBenchmark(opts);
    
    console.log(`✅ Benchmark complete for ${this.name}`);
    return result;
  }
  
  /**
   * Event handling
   */
  on(event: StorageEvent, handler: StorageEventHandler): void {
    if (!this.eventHandlers.has(event)) {
      this.eventHandlers.set(event, new Set());
    }
    this.eventHandlers.get(event)!.add(handler);
  }
  
  off(event: StorageEvent, handler: StorageEventHandler): void {
    const handlers = this.eventHandlers.get(event);
    if (handlers) {
      handlers.delete(handler);
    }
  }
  
  protected emit(event: StorageEvent, details: any): void {
    const handlers = this.eventHandlers.get(event);
    if (handlers) {
      const eventData: StorageEventData = {
        type: event,
        timestamp: Date.now(),
        details
      };
      handlers.forEach(handler => handler(eventData));
    }
  }
  
  /**
   * Cache management
   */
  protected updateCache(key: string, data: Uint8Array): void {
    if (!this.config.compressionEnabled) {
      return;
    }
    
    // Check if adding this would exceed cache size
    const existingEntry = this.cache.get(key);
    const existingSize = existingEntry?.data.length || 0;
    const newSize = data.length;
    const sizeDelta = newSize - existingSize;
    
    if (this.currentCacheSize + sizeDelta > this.maxCacheSize) {
      this.evictFromCache(sizeDelta);
    }
    
    // Add/update cache entry
    this.cache.set(key, {
      data,
      timestamp: Date.now(),
      accessCount: existingEntry?.accessCount || 0
    });
    
    this.currentCacheSize += sizeDelta;
  }
  
  protected evictFromCache(bytesNeeded: number): void {
    // LRU eviction
    const entries = Array.from(this.cache.entries())
      .sort((a, b) => {
        const scoreA = a[1].accessCount / (Date.now() - a[1].timestamp);
        const scoreB = b[1].accessCount / (Date.now() - b[1].timestamp);
        return scoreA - scoreB;
      });
    
    let freedBytes = 0;
    for (const [key, entry] of entries) {
      if (freedBytes >= bytesNeeded) break;
      
      freedBytes += entry.data.length;
      this.currentCacheSize -= entry.data.length;
      this.cache.delete(key);
    }
  }
  
  /**
   * Utility methods
   */
  protected async calculateChecksum(data: Uint8Array): Promise<string> {
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }
  
  protected calculatePercentile(percentile: number): number {
    if (this.latencies.length === 0) return 0;
    
    const sorted = [...this.latencies].sort((a, b) => a - b);
    const index = Math.floor((percentile / 100) * sorted.length);
    return sorted[Math.min(index, sorted.length - 1)];
  }
  
  protected getDefaultConfig(): StorageConfig {
    return {
      maxCacheSize: 100 * 1024 * 1024, // 100MB
      compressionEnabled: true,
      encryptionEnabled: false,
      persistentStorage: true,
      syncInterval: 5000,
      prefetchStrategy: 'balanced'
    };
  }
  
  /**
   * Abstract methods that must be implemented by subclasses
   */
  protected abstract doInitialize(): Promise<void>;
  protected abstract doShutdown(): Promise<void>;
  protected abstract doWrite(key: string, data: Uint8Array, metadata: StorageMetadata): Promise<WriteResult>;
  protected abstract doRead(key: string): Promise<ReadResult>;
  protected abstract doDelete(key: string): Promise<DeleteResult>;
  protected abstract doExists(key: string): Promise<boolean>;
  protected abstract checkHealth(): Promise<HealthIssue[]>;
  protected abstract doBenchmark(options: BenchmarkOptions): Promise<BenchmarkResult>;
  abstract getCapacity(): Promise<CapacityInfo>;
  abstract getUsage(): Promise<UsageInfo>;
  abstract requestQuota(bytes: number): Promise<boolean>;
  abstract optimize(): Promise<OptimizationResult>;
  
  /**
   * Compression/decompression (can be overridden)
   */
  protected async compress(data: Uint8Array): Promise<Uint8Array> {
    // Basic compression using CompressionStream API if available
    if ('CompressionStream' in globalThis) {
      const cs = new CompressionStream('gzip');
      const writer = cs.writable.getWriter();
      writer.write(data);
      writer.close();
      
      const chunks: Uint8Array[] = [];
      const reader = cs.readable.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      
      const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
      const result = new Uint8Array(totalLength);
      let offset = 0;
      for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.length;
      }
      
      return result;
    }
    
    // No compression available
    return data;
  }
  
  protected async decompress(data: Uint8Array): Promise<Uint8Array> {
    if ('DecompressionStream' in globalThis) {
      const ds = new DecompressionStream('gzip');
      const writer = ds.writable.getWriter();
      writer.write(data);
      writer.close();
      
      const chunks: Uint8Array[] = [];
      const reader = ds.readable.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      
      const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
      const result = new Uint8Array(totalLength);
      let offset = 0;
      for (const chunk of chunks) {
        result.set(chunk, offset);
        offset += chunk.length;
      }
      
      return result;
    }
    
    return data;
  }
  
  /**
   * Encryption/decryption (must be overridden if encryption is enabled)
   */
  protected async encrypt(data: Uint8Array): Promise<Uint8Array> {
    // Override this method to implement encryption
    console.warn('Encryption requested but not implemented');
    return data;
  }
  
  protected async decrypt(data: Uint8Array): Promise<Uint8Array> {
    // Override this method to implement decryption
    console.warn('Decryption requested but not implemented');
    return data;
  }
}

// Type guards
export interface HealthIssue {
  severity: 'warning' | 'error' | 'critical';
  message: string;
  timestamp: number;
  recoverable: boolean;
}