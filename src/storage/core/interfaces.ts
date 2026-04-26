/**
 * Core Storage Interfaces
 * Defines the contract that all storage adapters must implement
 */

// Storage operation results
export interface WriteResult {
  success: boolean;
  key: string;
  size: number;
  location: 'memory' | 'local' | 'cloud';
  timestamp: number;
  checksum?: string;
}

export interface ReadResult {
  success: boolean;
  data: Uint8Array;
  size: number;
  source: 'memory' | 'local' | 'cloud';
  latency: number;
  cached: boolean;
}

export interface DeleteResult {
  success: boolean;
  key: string;
  freedSpace: number;
}

// Metadata for stored items
export interface StorageMetadata {
  key: string;
  size: number;
  created: number;
  modified: number;
  accessed: number;
  checksum: string;
  compressed: boolean;
  encrypted: boolean;
  location: StorageLocation[];
}

export interface StorageLocation {
  type: 'memory' | 'local' | 'cloud';
  size: number;
  url?: string;
}

// Capacity and usage information
export interface CapacityInfo {
  total: number;
  used: number;
  available: number;
  quota: number;
  persistent: boolean;
}

export interface UsageInfo {
  itemCount: number;
  totalSize: number;
  byCategory: Map<string, number>;
  oldestItem: number;
  newestItem: number;
}

// Health and status
export interface HealthStatus {
  healthy: boolean;
  adapter: string;
  issues: HealthIssue[];
  metrics: HealthMetrics;
}

export interface HealthIssue {
  severity: 'warning' | 'error' | 'critical';
  message: string;
  timestamp: number;
  recoverable: boolean;
}

export interface HealthMetrics {
  uptime: number;
  operations: number;
  errors: number;
  latencyP50: number;
  latencyP95: number;
  latencyP99: number;
}

// Batch operations
export interface BatchItem {
  key: string;
  data: Uint8Array;
  metadata?: StorageMetadata;
  priority?: number;
}

export interface BatchResult {
  successful: string[];
  failed: Array<{
    key: string;
    error: Error;
  }>;
  totalSize: number;
  duration: number;
}

export interface BatchReadResult {
  items: Map<string, Uint8Array>;
  missing: string[];
  errors: Map<string, Error>;
}

// Performance benchmarking
export interface BenchmarkResult {
  adapter: string;
  timestamp: number;
  write: BenchmarkMetrics;
  read: BenchmarkMetrics;
  delete: BenchmarkMetrics;
  capacity: CapacityInfo;
}

export interface BenchmarkMetrics {
  operations: number;
  totalBytes: number;
  duration: number;
  throughputMBps: number;
  latencyP50: number;
  latencyP95: number;
  latencyP99: number;
  errors: number;
}

// Optimization
export interface OptimizationResult {
  before: OptimizationMetrics;
  after: OptimizationMetrics;
  actions: string[];
  duration: number;
}

export interface OptimizationMetrics {
  fragmentationPercent: number;
  cacheHitRate: number;
  compressionRatio: number;
  itemCount: number;
  totalSize: number;
}

// Main storage provider interface
export interface IStorageProvider {
  // Identification
  readonly name: string;
  readonly version: string;
  readonly capabilities: StorageCapabilities;
  
  // Lifecycle
  initialize(config?: StorageConfig): Promise<void>;
  shutdown(): Promise<void>;
  healthCheck(): Promise<HealthStatus>;
  
  // CRUD Operations
  write(key: string, data: Uint8Array, metadata?: Partial<StorageMetadata>): Promise<WriteResult>;
  read(key: string): Promise<ReadResult>;
  delete(key: string): Promise<DeleteResult>;
  exists(key: string): Promise<boolean>;
  
  // Batch Operations
  writeBatch(items: BatchItem[]): Promise<BatchResult>;
  readBatch(keys: string[]): Promise<BatchReadResult>;
  deleteBatch(keys: string[]): Promise<BatchResult>;
  
  // Metadata Operations
  getMetadata(key: string): Promise<StorageMetadata | null>;
  updateMetadata(key: string, metadata: Partial<StorageMetadata>): Promise<boolean>;
  listKeys(prefix?: string, limit?: number): Promise<string[]>;
  
  // Capacity Management
  getCapacity(): Promise<CapacityInfo>;
  getUsage(): Promise<UsageInfo>;
  requestQuota(bytes: number): Promise<boolean>;
  
  // Performance & Optimization
  benchmark(options?: BenchmarkOptions): Promise<BenchmarkResult>;
  optimize(): Promise<OptimizationResult>;
  clearCache(): Promise<void>;
  
  // Events
  on(event: StorageEvent, handler: StorageEventHandler): void;
  off(event: StorageEvent, handler: StorageEventHandler): void;
}

// Configuration
export interface StorageConfig {
  maxCacheSize?: number;
  compressionEnabled?: boolean;
  encryptionEnabled?: boolean;
  persistentStorage?: boolean;
  cloudEndpoint?: string;
  syncInterval?: number;
  prefetchStrategy?: 'aggressive' | 'balanced' | 'conservative';
}

export interface StorageCapabilities {
  maxSize: number;
  persistent: boolean;
  compression: boolean;
  encryption: boolean;
  streaming: boolean;
  batch: boolean;
  search: boolean;
  versioning: boolean;
}

export interface BenchmarkOptions {
  iterations?: number;
  dataSizes?: number[];
  operations?: ('read' | 'write' | 'delete')[];
  warmup?: boolean;
}

// Events
export type StorageEvent = 
  | 'write'
  | 'read'
  | 'delete'
  | 'error'
  | 'quota-exceeded'
  | 'sync-started'
  | 'sync-completed'
  | 'optimization-started'
  | 'optimization-completed';

export type StorageEventHandler = (event: StorageEventData) => void;

export interface StorageEventData {
  type: StorageEvent;
  timestamp: number;
  details: any;
}

// Error types
export enum StorageErrorCode {
  QUOTA_EXCEEDED = 'QUOTA_EXCEEDED',
  PERMISSION_DENIED = 'PERMISSION_DENIED',
  NETWORK_ERROR = 'NETWORK_ERROR',
  CORRUPTION_DETECTED = 'CORRUPTION_DETECTED',
  BROWSER_INCOMPATIBLE = 'BROWSER_INCOMPATIBLE',
  ADAPTER_INIT_FAILED = 'ADAPTER_INIT_FAILED',
  KEY_NOT_FOUND = 'KEY_NOT_FOUND',
  INVALID_DATA = 'INVALID_DATA',
  ENCRYPTION_FAILED = 'ENCRYPTION_FAILED',
  COMPRESSION_FAILED = 'COMPRESSION_FAILED'
}

export class StorageError extends Error {
  constructor(
    public code: StorageErrorCode,
    message: string,
    public recoverable: boolean = false,
    public fallbackStrategy?: string
  ) {
    super(message);
    this.name = 'StorageError';
  }
}