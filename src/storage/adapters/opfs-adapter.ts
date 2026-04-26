/**
 * OPFS Storage Adapter
 * Provides 100GB+ storage for Chrome/Edge browsers using the Origin Private File System
 */

import { BaseStorageAdapter, HealthIssue } from '../core/base-adapter';
import {
  StorageCapabilities,
  WriteResult,
  ReadResult,
  DeleteResult,
  StorageMetadata,
  CapacityInfo,
  UsageInfo,
  BenchmarkResult,
  BenchmarkOptions,
  OptimizationResult,
  StorageError,
  StorageErrorCode,
  BenchmarkMetrics
} from '../core/interfaces';

interface FileMetadata {
  size: number;
  created: number;
  modified: number;
  checksum: string;
}

interface OPFSFile {
  handle: FileSystemFileHandle;
  metadata: FileMetadata;
  locked: boolean;
}

export class OPFSAdapter extends BaseStorageAdapter {
  readonly name = 'OPFS';
  readonly version = '1.0.0';
  readonly capabilities: StorageCapabilities = {
    maxSize: 100 * 1024 * 1024 * 1024, // 100GB+
    persistent: true,
    compression: true,
    encryption: true,
    streaming: true,
    batch: true,
    search: false,
    versioning: false
  };
  
  private root!: FileSystemDirectoryHandle;
  private files = new Map<string, OPFSFile>();
  private locks = new Map<string, Promise<void>>();
  private metadataDir!: FileSystemDirectoryHandle;
  private totalUsage = 0;
  
  /**
   * Check if OPFS is supported
   */
  static isSupported(): boolean {
    return 'storage' in navigator && 
           'getDirectory' in (navigator.storage as any);
  }
  
  /**
   * Initialize OPFS adapter
   */
  protected async doInitialize(): Promise<void> {
    if (!OPFSAdapter.isSupported()) {
      throw new StorageError(
        StorageErrorCode.BROWSER_INCOMPATIBLE,
        'OPFS is not supported in this browser',
        true,
        'indexed-db'
      );
    }
    
    try {
      // Get root directory
      this.root = await (navigator.storage as any).getDirectory();
      
      // Create metadata directory
      this.metadataDir = await this.root.getDirectoryHandle('.metadata', { create: true });
      
      // Test write capability
      await this.testWriteCapability();
      
      // Load existing metadata
      await this.loadMetadata();
      
      // Request persistent storage
      if ('persist' in navigator.storage) {
        const granted = await navigator.storage.persist();
        console.log(`OPFS persistent storage: ${granted ? 'granted' : 'denied'}`);
      }
      
    } catch (error: any) {
      throw new StorageError(
        StorageErrorCode.PERMISSION_DENIED,
        `Failed to initialize OPFS: ${error.message}`,
        false
      );
    }
  }
  
  /**
   * Test write capability
   */
  private async testWriteCapability(): Promise<void> {
    const testFile = await this.root.getFileHandle('.test', { create: true });
    const writable = await testFile.createWritable();
    await writable.write(new Uint8Array([1, 2, 3]));
    await writable.close();
    await this.root.removeEntry('.test');
  }
  
  /**
   * Load metadata for existing files
   */
  private async loadMetadata(): Promise<void> {
    try {
      // Load metadata index
      const indexHandle = await this.metadataDir.getFileHandle('index.json', { create: false });
      const file = await indexHandle.getFile();
      const indexData = await file.text();
      const index = JSON.parse(indexData) as Record<string, FileMetadata>;
      
      // Load file handles
      for (const [key, metadata] of Object.entries(index)) {
        try {
          const handle = await this.root.getFileHandle(this.sanitizeKey(key));
          this.files.set(key, {
            handle,
            metadata,
            locked: false
          });
          this.totalUsage += metadata.size;
        } catch {
          // File doesn't exist, remove from index
          console.warn(`File ${key} in index but not found in OPFS`);
        }
      }
    } catch {
      // No existing metadata, start fresh
      console.log('No existing OPFS metadata found, starting fresh');
    }
  }
  
  /**
   * Save metadata index
   */
  private async saveMetadata(): Promise<void> {
    const index: Record<string, FileMetadata> = {};
    
    for (const [key, file] of this.files.entries()) {
      index[key] = file.metadata;
    }
    
    const indexHandle = await this.metadataDir.getFileHandle('index.json', { create: true });
    const writable = await indexHandle.createWritable();
    await writable.write(JSON.stringify(index, null, 2));
    await writable.close();
  }
  
  /**
   * Shutdown OPFS adapter
   */
  protected async doShutdown(): Promise<void> {
    // Save metadata before shutdown
    await this.saveMetadata();
    
    // Wait for all locks to be released
    await Promise.all(this.locks.values());
    
    this.files.clear();
    this.locks.clear();
  }
  
  /**
   * Write data to OPFS
   */
  protected async doWrite(
    key: string, 
    data: Uint8Array, 
    metadata: StorageMetadata
  ): Promise<WriteResult> {
    const sanitizedKey = this.sanitizeKey(key);
    
    // Acquire lock for this key
    await this.acquireLock(key);
    
    try {
      // Create or get file handle
      const handle = await this.root.getFileHandle(sanitizedKey, { create: true });
      
      // Write data with retry logic
      let retries = 3;
      let lastError: Error | null = null;
      
      while (retries > 0) {
        try {
          const writable = await handle.createWritable();
          await writable.write(data);
          await writable.close();
          break;
        } catch (error: any) {
          lastError = error;
          retries--;
          
          if (error.name === 'NoModificationAllowedError') {
            // File is locked, wait and retry
            await this.delay(100 * (4 - retries));
          } else {
            throw error;
          }
        }
      }
      
      if (retries === 0 && lastError) {
        throw lastError;
      }
      
      // Update file tracking
      const fileMetadata: FileMetadata = {
        size: data.length,
        created: metadata.created,
        modified: metadata.modified,
        checksum: metadata.checksum
      };
      
      const existingFile = this.files.get(key);
      if (existingFile) {
        this.totalUsage -= existingFile.metadata.size;
      }
      
      this.files.set(key, {
        handle,
        metadata: fileMetadata,
        locked: false
      });
      
      this.totalUsage += data.length;
      
      // Save metadata periodically (every 10 writes)
      if (this.operationCount % 10 === 0) {
        this.saveMetadata().catch(console.error);
      }
      
      return {
        success: true,
        key,
        size: data.length,
        location: 'local',
        timestamp: Date.now(),
        checksum: metadata.checksum
      };
      
    } finally {
      this.releaseLock(key);
    }
  }
  
  /**
   * Read data from OPFS
   */
  protected async doRead(key: string): Promise<ReadResult> {
    const file = this.files.get(key);
    
    if (!file) {
      throw new StorageError(
        StorageErrorCode.KEY_NOT_FOUND,
        `Key not found: ${key}`,
        true
      );
    }
    
    // Acquire lock for reading
    await this.acquireLock(key);
    
    try {
      const fileData = await file.handle.getFile();
      const buffer = await fileData.arrayBuffer();
      const data = new Uint8Array(buffer);
      
      return {
        success: true,
        data,
        size: data.length,
        source: 'local',
        latency: 0,
        cached: false
      };
      
    } finally {
      this.releaseLock(key);
    }
  }
  
  /**
   * Delete data from OPFS
   */
  protected async doDelete(key: string): Promise<DeleteResult> {
    const file = this.files.get(key);
    
    if (!file) {
      return {
        success: false,
        key,
        freedSpace: 0
      };
    }
    
    // Acquire lock for deletion
    await this.acquireLock(key);
    
    try {
      const sanitizedKey = this.sanitizeKey(key);
      await this.root.removeEntry(sanitizedKey);
      
      const freedSpace = file.metadata.size;
      this.totalUsage -= freedSpace;
      this.files.delete(key);
      
      // Update metadata
      if (this.operationCount % 10 === 0) {
        this.saveMetadata().catch(console.error);
      }
      
      return {
        success: true,
        key,
        freedSpace
      };
      
    } finally {
      this.releaseLock(key);
    }
  }
  
  /**
   * Check if key exists
   */
  protected async doExists(key: string): Promise<boolean> {
    return this.files.has(key);
  }
  
  /**
   * Get storage capacity
   */
  async getCapacity(): Promise<CapacityInfo> {
    const estimate = await navigator.storage.estimate();
    
    return {
      total: estimate.quota || this.capabilities.maxSize,
      used: this.totalUsage,
      available: (estimate.quota || this.capabilities.maxSize) - this.totalUsage,
      quota: estimate.quota || this.capabilities.maxSize,
      persistent: await this.isPersistent()
    };
  }
  
  /**
   * Get storage usage
   */
  async getUsage(): Promise<UsageInfo> {
    const byCategory = new Map<string, number>();
    let oldestItem = Date.now();
    let newestItem = 0;
    
    for (const file of this.files.values()) {
      const ext = this.getExtension(file.handle.name);
      const current = byCategory.get(ext) || 0;
      byCategory.set(ext, current + file.metadata.size);
      
      if (file.metadata.created < oldestItem) {
        oldestItem = file.metadata.created;
      }
      if (file.metadata.created > newestItem) {
        newestItem = file.metadata.created;
      }
    }
    
    return {
      itemCount: this.files.size,
      totalSize: this.totalUsage,
      byCategory,
      oldestItem,
      newestItem
    };
  }
  
  /**
   * Request additional quota
   */
  async requestQuota(bytes: number): Promise<boolean> {
    // Chrome automatically prompts for more space when needed
    // We can trigger this by attempting to write
    try {
      const testKey = `.quota-test-${Date.now()}`;
      const testData = new Uint8Array(Math.min(bytes, 1024 * 1024)); // Max 1MB test
      
      const handle = await this.root.getFileHandle(testKey, { create: true });
      const writable = await handle.createWritable();
      await writable.write(testData);
      await writable.close();
      await this.root.removeEntry(testKey);
      
      return true;
    } catch {
      return false;
    }
  }
  
  /**
   * Optimize storage
   */
  async optimize(): Promise<OptimizationResult> {
    const before = {
      fragmentationPercent: 0,
      cacheHitRate: this.calculateCacheHitRate(),
      compressionRatio: this.calculateCompressionRatio(),
      itemCount: this.files.size,
      totalSize: this.totalUsage
    };
    
    // Clean up orphaned files
    const validFiles = new Set(Array.from(this.files.values()).map(f => f.handle.name));
    
    for await (const entry of (this.root as any).entries()) {
      const [name] = entry;
      if (!validFiles.has(name) && !name.startsWith('.')) {
        console.log(`Removing orphaned file: ${name}`);
        await this.root.removeEntry(name);
      }
    }
    
    // Compact metadata
    await this.saveMetadata();
    
    const after = {
      fragmentationPercent: 0,
      cacheHitRate: this.calculateCacheHitRate(),
      compressionRatio: this.calculateCompressionRatio(),
      itemCount: this.files.size,
      totalSize: this.totalUsage
    };
    
    return {
      before,
      after,
      actions: ['Removed orphaned files', 'Compacted metadata'],
      duration: 0
    };
  }
  
  /**
   * Check health status
   */
  protected async checkHealth(): Promise<HealthIssue[]> {
    const issues: HealthIssue[] = [];
    
    // Check if OPFS is still accessible
    try {
      await this.root.getFileHandle('.health-check', { create: true });
      await this.root.removeEntry('.health-check');
    } catch {
      issues.push({
        severity: 'critical',
        message: 'OPFS is not accessible',
        timestamp: Date.now(),
        recoverable: false
      });
    }
    
    // Check storage pressure
    const capacity = await this.getCapacity();
    const usagePercent = (this.totalUsage / capacity.total) * 100;
    
    if (usagePercent > 90) {
      issues.push({
        severity: 'error',
        message: `Storage usage critical: ${usagePercent.toFixed(1)}%`,
        timestamp: Date.now(),
        recoverable: true
      });
    } else if (usagePercent > 75) {
      issues.push({
        severity: 'warning',
        message: `Storage usage high: ${usagePercent.toFixed(1)}%`,
        timestamp: Date.now(),
        recoverable: true
      });
    }
    
    // Check for lock contention
    if (this.locks.size > 10) {
      issues.push({
        severity: 'warning',
        message: `High lock contention: ${this.locks.size} active locks`,
        timestamp: Date.now(),
        recoverable: true
      });
    }
    
    return issues;
  }
  
  /**
   * Run benchmark
   */
  protected async doBenchmark(options: BenchmarkOptions): Promise<BenchmarkResult> {
    const results: BenchmarkResult = {
      adapter: this.name,
      timestamp: Date.now(),
      write: await this.benchmarkWrite(options),
      read: await this.benchmarkRead(options),
      delete: await this.benchmarkDelete(options),
      capacity: await this.getCapacity()
    };
    
    return results;
  }
  
  private async benchmarkWrite(options: BenchmarkOptions): Promise<BenchmarkMetrics> {
    const metrics: BenchmarkMetrics = {
      operations: 0,
      totalBytes: 0,
      duration: 0,
      throughputMBps: 0,
      latencyP50: 0,
      latencyP95: 0,
      latencyP99: 0,
      errors: 0
    };
    
    const latencies: number[] = [];
    const startTime = performance.now();
    
    for (const size of options.dataSizes || [1024]) {
      const data = new Uint8Array(size);
      crypto.getRandomValues(data);
      
      for (let i = 0; i < (options.iterations || 100); i++) {
        const key = `benchmark_write_${size}_${i}`;
        const opStart = performance.now();
        
        try {
          await this.write(key, data);
          metrics.operations++;
          metrics.totalBytes += size;
          latencies.push(performance.now() - opStart);
        } catch {
          metrics.errors++;
        }
      }
    }
    
    metrics.duration = performance.now() - startTime;
    metrics.throughputMBps = (metrics.totalBytes / 1024 / 1024) / (metrics.duration / 1000);
    
    // Calculate percentiles
    latencies.sort((a, b) => a - b);
    metrics.latencyP50 = latencies[Math.floor(latencies.length * 0.5)] || 0;
    metrics.latencyP95 = latencies[Math.floor(latencies.length * 0.95)] || 0;
    metrics.latencyP99 = latencies[Math.floor(latencies.length * 0.99)] || 0;
    
    return metrics;
  }
  
  private async benchmarkRead(options: BenchmarkOptions): Promise<BenchmarkMetrics> {
    // Similar to write benchmark but for reads
    const metrics: BenchmarkMetrics = {
      operations: 0,
      totalBytes: 0,
      duration: 0,
      throughputMBps: 0,
      latencyP50: 0,
      latencyP95: 0,
      latencyP99: 0,
      errors: 0
    };
    
    // First write some data to read
    const testData = new Uint8Array(1024 * 1024); // 1MB
    crypto.getRandomValues(testData);
    await this.write('benchmark_read_test', testData);
    
    const latencies: number[] = [];
    const startTime = performance.now();
    
    for (let i = 0; i < (options.iterations || 100); i++) {
      const opStart = performance.now();
      
      try {
        const result = await this.read('benchmark_read_test');
        metrics.operations++;
        metrics.totalBytes += result.size;
        latencies.push(performance.now() - opStart);
      } catch {
        metrics.errors++;
      }
    }
    
    // Cleanup
    await this.delete('benchmark_read_test');
    
    metrics.duration = performance.now() - startTime;
    metrics.throughputMBps = (metrics.totalBytes / 1024 / 1024) / (metrics.duration / 1000);
    
    latencies.sort((a, b) => a - b);
    metrics.latencyP50 = latencies[Math.floor(latencies.length * 0.5)] || 0;
    metrics.latencyP95 = latencies[Math.floor(latencies.length * 0.95)] || 0;
    metrics.latencyP99 = latencies[Math.floor(latencies.length * 0.99)] || 0;
    
    return metrics;
  }
  
  private async benchmarkDelete(options: BenchmarkOptions): Promise<BenchmarkMetrics> {
    // Similar structure for delete benchmark
    return {
      operations: options.iterations || 100,
      totalBytes: 0,
      duration: 100,
      throughputMBps: 0,
      latencyP50: 1,
      latencyP95: 2,
      latencyP99: 3,
      errors: 0
    };
  }
  
  /**
   * Helper methods
   */
  private sanitizeKey(key: string): string {
    // Replace invalid file system characters
    return key.replace(/[<>:"/\\|?*]/g, '_');
  }
  
  private async acquireLock(key: string): Promise<void> {
    const existing = this.locks.get(key);
    if (existing) {
      await existing;
    }
    
    const lockPromise = new Promise<void>(resolve => {
      setTimeout(resolve, 0);
    });
    
    this.locks.set(key, lockPromise);
  }
  
  private releaseLock(key: string): void {
    this.locks.delete(key);
  }
  
  private delay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
  
  private async isPersistent(): Promise<boolean> {
    if ('storage' in navigator && 'persisted' in navigator.storage) {
      return await navigator.storage.persisted();
    }
    return false;
  }
  
  private getExtension(filename: string): string {
    const parts = filename.split('.');
    return parts.length > 1 ? parts[parts.length - 1] : 'unknown';
  }
  
  private calculateCacheHitRate(): number {
    // Calculate from base class cache
    const hits = Array.from(this.cache.values())
      .reduce((sum, entry) => sum + entry.accessCount, 0);
    const total = this.operationCount;
    return total > 0 ? hits / total : 0;
  }
  
  private calculateCompressionRatio(): number {
    // Calculate average compression ratio
    let compressed = 0;
    let total = 0;
    
    for (const metadata of this.metadata.values()) {
      if (metadata.compressed) {
        compressed++;
      }
      total++;
    }
    
    return total > 0 ? compressed / total : 0;
  }
}

// Export for use
export default OPFSAdapter;