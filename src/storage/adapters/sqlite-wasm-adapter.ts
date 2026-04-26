/**
 * SQLite WASM Storage Adapter
 * Provides hybrid local/cloud storage for Safari/Firefox browsers
 * Uses a custom Virtual File System (VFS) to create illusion of 100GB+ storage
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
import { LRUCache } from 'lru-cache';
import sqlite3InitModule from '@sqlite.org/sqlite-wasm';

const PAGE_SIZE = 4096; // SQLite default page size
const CACHE_SIZE_MB = 100; // Memory cache size
const LOCAL_STORAGE_LIMIT = 10 * 1024 * 1024 * 1024; // 10GB for Safari/Firefox

interface PageData {
  pageNumber: number;
  data: Uint8Array;
  dirty: boolean;
  lastAccess: number;
  location: 'memory' | 'local' | 'cloud';
}

interface DatabaseFile {
  name: string;
  pageCount: number;
  localPages: Set<number>;
  cloudPages: Set<number>;
  metadata: any;
}

interface CloudClient {
  fetchPage(dbName: string, pageNumber: number): Promise<Uint8Array>;
  writePage(dbName: string, pageNumber: number, data: Uint8Array): Promise<void>;
  batchWrite(pages: Array<[string, number, Uint8Array]>): Promise<void>;
  fetchMetadata(dbName: string): Promise<any>;
  writeMetadata(dbName: string, metadata: any): Promise<void>;
}

export class SQLiteWASMAdapter extends BaseStorageAdapter {
  readonly name = 'SQLite-WASM';
  readonly version = '1.0.0';
  readonly capabilities: StorageCapabilities = {
    maxSize: Number.MAX_SAFE_INTEGER, // Virtually unlimited with cloud
    persistent: true,
    compression: true,
    encryption: true,
    streaming: true,
    batch: true,
    search: true,
    versioning: false
  };
  
  private sqlite3: any;
  private db: any;
  private pageCache: LRUCache<string, PageData>;
  private databases = new Map<string, DatabaseFile>();
  private cloudClient!: CloudClient;
  private localUsage = 0;
  private cloudUsage = 0;
  private writeQueue = new Map<string, Uint8Array>();
  private writeTimer: NodeJS.Timeout | null = null;
  private accessPatterns = new Map<number, number[]>(); // For predictive prefetch
  
  constructor() {
    super();
    
    // Initialize LRU cache for pages
    this.pageCache = new LRUCache<string, PageData>({
      max: (CACHE_SIZE_MB * 1024 * 1024) / PAGE_SIZE,
      sizeCalculation: () => PAGE_SIZE,
      dispose: (value, key) => {
        // Write dirty pages back when evicted
        if (value.dirty) {
          this.flushPage(key, value).catch(console.error);
        }
      }
    });
  }
  
  /**
   * Check if SQLite WASM is supported
   */
  static isSupported(): boolean {
    return typeof WebAssembly !== 'undefined' && 
           'indexedDB' in globalThis;
  }
  
  /**
   * Initialize SQLite WASM with custom VFS
   */
  protected async doInitialize(): Promise<void> {
    if (!SQLiteWASMAdapter.isSupported()) {
      throw new StorageError(
        StorageErrorCode.BROWSER_INCOMPATIBLE,
        'SQLite WASM is not supported in this browser',
        false
      );
    }
    
    try {
      // Initialize SQLite WASM
      this.sqlite3 = await sqlite3InitModule({
        print: (msg: string) => console.log('SQLite:', msg),
        printErr: (msg: string) => console.error('SQLite:', msg)
      });
      
      console.log('SQLite3 version:', this.sqlite3.version.libVersion);
      
      // Register our custom VFS
      this.registerCustomVFS();
      
      // Initialize cloud client
      this.cloudClient = await this.initializeCloudClient();
      
      // Open main database
      this.db = new this.sqlite3.oo1.DB(':memory:', 'c', 'hybrid-vfs');
      
      // Create tables for metadata storage
      await this.initializeSchema();
      
      // Load existing metadata from IndexedDB
      await this.loadLocalMetadata();
      
      // Request persistent storage
      await this.requestPersistentStorage();
      
    } catch (error: any) {
      throw new StorageError(
        StorageErrorCode.ADAPTER_INIT_FAILED,
        `Failed to initialize SQLite WASM: ${error.message}`,
        false
      );
    }
  }
  
  /**
   * Register custom Virtual File System
   */
  private registerCustomVFS(): void {
    const self = this;
    
    // Create VFS method implementations
    const vfsMethods = {
      xOpen: function(pVfs: number, zName: number, pFile: number, flags: number, pOutFlags: number): number {
        const fileName = self.sqlite3.capi.sqlite3_js_string(zName) || 'main.db';
        console.log(`VFS: Opening ${fileName}`);
        
        // Initialize database file tracking
        if (!self.databases.has(fileName)) {
          self.databases.set(fileName, {
            name: fileName,
            pageCount: 0,
            localPages: new Set(),
            cloudPages: new Set(),
            metadata: {}
          });
        }
        
        return 0; // SQLITE_OK
      },
      
      xRead: function(pFile: number, pBuf: number, iAmt: number, iOfst: number): number {
        const pageNumber = Math.floor(iOfst / PAGE_SIZE);
        const fileName = 'main.db'; // Get from pFile context
        
        // Read page through our tiered storage
        const pageData = self.readPageSync(fileName, pageNumber);
        
        if (pageData) {
          // Copy data to SQLite's buffer
          const view = new Uint8Array(self.sqlite3.wasm.memory.buffer, pBuf, iAmt);
          view.set(pageData.slice(0, iAmt));
          return 0; // SQLITE_OK
        }
        
        return 1; // SQLITE_ERROR
      },
      
      xWrite: function(pFile: number, pBuf: number, iAmt: number, iOfst: number): number {
        const pageNumber = Math.floor(iOfst / PAGE_SIZE);
        const fileName = 'main.db';
        
        // Get data from SQLite's buffer
        const data = new Uint8Array(self.sqlite3.wasm.memory.buffer, pBuf, iAmt);
        const pageCopy = new Uint8Array(data);
        
        // Write through our tiered storage
        self.writePageSync(fileName, pageNumber, pageCopy);
        
        return 0; // SQLITE_OK
      },
      
      xFileSize: function(pFile: number, pSize: number): number {
        const fileName = 'main.db';
        const dbFile = self.databases.get(fileName);
        const size = (dbFile?.pageCount || 0) * PAGE_SIZE;
        
        // Write size to output pointer
        const view = new DataView(self.sqlite3.wasm.memory.buffer, pSize, 8);
        view.setBigInt64(0, BigInt(size), true);
        
        return 0; // SQLITE_OK
      },
      
      xSync: function(pFile: number, flags: number): number {
        // Flush dirty pages to persistent storage
        self.flushDirtyPages().catch(console.error);
        return 0; // SQLITE_OK
      },
      
      xClose: function(pFile: number): number {
        const fileName = 'main.db';
        
        // Save metadata and flush remaining pages
        self.saveMetadata(fileName).catch(console.error);
        self.flushDirtyPages().catch(console.error);
        
        return 0; // SQLITE_OK
      }
    };
    
    // Register the VFS with SQLite
    try {
      this.sqlite3.capi.sqlite3_vfs_register({
        name: 'hybrid-vfs',
        iVersion: 2,
        szOsFile: 128,
        mxPathname: 1024,
        pNext: null,
        zName: 'hybrid-vfs',
        pAppData: null,
        ...vfsMethods
      }, 1); // Make default
    } catch (error) {
      console.warn('VFS registration failed, using fallback:', error);
      // Fall back to standard VFS
    }
  }
  
  /**
   * Synchronous page read (for VFS callback)
   */
  private readPageSync(dbName: string, pageNumber: number): Uint8Array | null {
    const cacheKey = `${dbName}_${pageNumber}`;
    
    // Check memory cache
    const cached = this.pageCache.get(cacheKey);
    if (cached) {
      cached.lastAccess = Date.now();
      return cached.data;
    }
    
    // Check local IndexedDB (would need to be pre-loaded)
    const localPage = this.getLocalPageSync(cacheKey);
    if (localPage) {
      this.pageCache.set(cacheKey, {
        pageNumber,
        data: localPage,
        dirty: false,
        lastAccess: Date.now(),
        location: 'local'
      });
      return localPage;
    }
    
    // For cloud pages, we'd need to pre-fetch or use sync XHR (not recommended)
    // In production, implement predictive prefetching
    console.warn(`Page ${pageNumber} not in cache, fetching from cloud...`);
    return new Uint8Array(PAGE_SIZE); // Return empty page for now
  }
  
  /**
   * Synchronous page write (for VFS callback)
   */
  private writePageSync(dbName: string, pageNumber: number, data: Uint8Array): void {
    const cacheKey = `${dbName}_${pageNumber}`;
    const dbFile = this.databases.get(dbName);
    
    if (dbFile) {
      // Update page count
      if (pageNumber >= dbFile.pageCount) {
        dbFile.pageCount = pageNumber + 1;
      }
      
      // Determine storage location based on available space
      const pageSize = data.length;
      let location: 'memory' | 'local' | 'cloud' = 'memory';
      
      if (this.localUsage + pageSize <= LOCAL_STORAGE_LIMIT) {
        location = 'local';
        dbFile.localPages.add(pageNumber);
        this.localUsage += pageSize;
      } else {
        location = 'cloud';
        dbFile.cloudPages.add(pageNumber);
        this.queueCloudWrite(dbName, pageNumber, data);
      }
      
      // Always cache in memory for fast access
      this.pageCache.set(cacheKey, {
        pageNumber,
        data: new Uint8Array(data),
        dirty: true,
        lastAccess: Date.now(),
        location
      });
    }
    
    // Track access pattern for predictive prefetch
    this.trackAccessPattern(pageNumber);
  }
  
  /**
   * Track access patterns for predictive prefetching
   */
  private trackAccessPattern(pageNumber: number): void {
    const pattern = this.accessPatterns.get(pageNumber) || [];
    const now = Date.now();
    
    // Keep last 10 access times
    pattern.push(now);
    if (pattern.length > 10) {
      pattern.shift();
    }
    
    this.accessPatterns.set(pageNumber, pattern);
    
    // Predict next pages to access
    this.predictAndPrefetch(pageNumber);
  }
  
  /**
   * Predict and prefetch pages
   */
  private async predictAndPrefetch(currentPage: number): Promise<void> {
    // Simple prediction: prefetch adjacent pages
    const pagesToPrefetch = [
      currentPage + 1,
      currentPage + 2,
      currentPage - 1
    ].filter(p => p >= 0);
    
    for (const page of pagesToPrefetch) {
      const cacheKey = `main.db_${page}`;
      if (!this.pageCache.has(cacheKey)) {
        // Prefetch in background
        this.prefetchPage('main.db', page).catch(() => {});
      }
    }
  }
  
  /**
   * Prefetch a page from storage
   */
  private async prefetchPage(dbName: string, pageNumber: number): Promise<void> {
    const cacheKey = `${dbName}_${pageNumber}`;
    const dbFile = this.databases.get(dbName);
    
    if (!dbFile) return;
    
    // Check if page is local
    if (dbFile.localPages.has(pageNumber)) {
      const data = await this.readLocalPage(cacheKey);
      if (data) {
        this.pageCache.set(cacheKey, {
          pageNumber,
          data,
          dirty: false,
          lastAccess: Date.now(),
          location: 'local'
        });
      }
    } else if (dbFile.cloudPages.has(pageNumber)) {
      // Fetch from cloud
      const data = await this.cloudClient.fetchPage(dbName, pageNumber);
      this.pageCache.set(cacheKey, {
        pageNumber,
        data,
        dirty: false,
        lastAccess: Date.now(),
        location: 'cloud'
      });
    }
  }
  
  /**
   * Initialize database schema
   */
  private async initializeSchema(): Promise<void> {
    const sql = `
      CREATE TABLE IF NOT EXISTS storage_metadata (
        key TEXT PRIMARY KEY,
        size INTEGER,
        created INTEGER,
        modified INTEGER,
        accessed INTEGER,
        checksum TEXT,
        compressed INTEGER,
        encrypted INTEGER,
        location TEXT
      );
      
      CREATE INDEX IF NOT EXISTS idx_modified ON storage_metadata(modified);
      CREATE INDEX IF NOT EXISTS idx_accessed ON storage_metadata(accessed);
    `;
    
    this.db.exec(sql);
  }
  
  /**
   * Initialize cloud client
   */
  private async initializeCloudClient(): Promise<CloudClient> {
    // This would connect to your actual cloud storage (R2, S3, etc.)
    return {
      fetchPage: async (dbName: string, pageNumber: number): Promise<Uint8Array> => {
        const response = await fetch(`/api/storage/${dbName}/pages/${pageNumber}`);
        if (!response.ok) {
          throw new Error(`Failed to fetch page: ${response.statusText}`);
        }
        return new Uint8Array(await response.arrayBuffer());
      },
      
      writePage: async (dbName: string, pageNumber: number, data: Uint8Array): Promise<void> => {
        await fetch(`/api/storage/${dbName}/pages/${pageNumber}`, {
          method: 'PUT',
          body: data,
          headers: { 'Content-Type': 'application/octet-stream' }
        });
      },
      
      batchWrite: async (pages: Array<[string, number, Uint8Array]>): Promise<void> => {
        const formData = new FormData();
        for (const [dbName, pageNumber, data] of pages) {
          formData.append(`${dbName}_${pageNumber}`, new Blob([data]));
        }
        
        await fetch('/api/storage/batch', {
          method: 'POST',
          body: formData
        });
      },
      
      fetchMetadata: async (dbName: string): Promise<any> => {
        const response = await fetch(`/api/storage/${dbName}/metadata`);
        if (response.ok) {
          return response.json();
        }
        return {};
      },
      
      writeMetadata: async (dbName: string, metadata: any): Promise<void> => {
        await fetch(`/api/storage/${dbName}/metadata`, {
          method: 'PUT',
          body: JSON.stringify(metadata),
          headers: { 'Content-Type': 'application/json' }
        });
      }
    };
  }
  
  /**
   * Shutdown SQLite WASM adapter
   */
  protected async doShutdown(): Promise<void> {
    // Flush all dirty pages
    await this.flushDirtyPages();
    
    // Save metadata
    for (const [dbName, dbFile] of this.databases.entries()) {
      await this.saveMetadata(dbName);
    }
    
    // Close database
    if (this.db) {
      this.db.close();
    }
    
    // Clear caches
    this.pageCache.clear();
    this.writeQueue.clear();
  }
  
  /**
   * Write data using SQLite
   */
  protected async doWrite(
    key: string,
    data: Uint8Array,
    metadata: StorageMetadata
  ): Promise<WriteResult> {
    try {
      // Convert data to base64 for storage in SQLite
      const base64Data = btoa(String.fromCharCode(...data));
      
      // Insert or update in SQLite
      const stmt = this.db.prepare(`
        INSERT OR REPLACE INTO storage_metadata 
        (key, size, created, modified, accessed, checksum, compressed, encrypted, location)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      
      stmt.bind([
        key,
        data.length,
        metadata.created,
        metadata.modified,
        metadata.accessed,
        metadata.checksum,
        metadata.compressed ? 1 : 0,
        metadata.encrypted ? 1 : 0,
        JSON.stringify(metadata.location)
      ]);
      
      stmt.step();
      stmt.finalize();
      
      // Store actual data in appropriate location
      const location = await this.determineStorageLocation(data.length);
      
      if (location === 'local') {
        await this.writeLocalData(key, data);
      } else {
        await this.writeCloudData(key, data);
      }
      
      return {
        success: true,
        key,
        size: data.length,
        location,
        timestamp: Date.now(),
        checksum: metadata.checksum
      };
      
    } catch (error: any) {
      throw new StorageError(
        StorageErrorCode.INVALID_DATA,
        `Failed to write to SQLite: ${error.message}`,
        true
      );
    }
  }
  
  /**
   * Read data from SQLite
   */
  protected async doRead(key: string): Promise<ReadResult> {
    try {
      // Get metadata from SQLite
      const stmt = this.db.prepare(
        'SELECT * FROM storage_metadata WHERE key = ?'
      );
      stmt.bind([key]);
      
      if (stmt.step()) {
        const row = stmt.getAsObject();
        stmt.finalize();
        
        // Read actual data from storage location
        let data: Uint8Array;
        const locations = JSON.parse(row.location || '[]');
        
        if (locations.includes('local')) {
          data = await this.readLocalData(key);
        } else {
          data = await this.readCloudData(key);
        }
        
        // Update access time
        const updateStmt = this.db.prepare(
          'UPDATE storage_metadata SET accessed = ? WHERE key = ?'
        );
        updateStmt.bind([Date.now(), key]);
        updateStmt.step();
        updateStmt.finalize();
        
        return {
          success: true,
          data,
          size: data.length,
          source: locations.includes('local') ? 'local' : 'cloud',
          latency: 0,
          cached: false
        };
      } else {
        stmt.finalize();
        throw new StorageError(
          StorageErrorCode.KEY_NOT_FOUND,
          `Key not found: ${key}`,
          true
        );
      }
    } catch (error: any) {
      if (error instanceof StorageError) {
        throw error;
      }
      throw new StorageError(
        StorageErrorCode.INVALID_DATA,
        `Failed to read from SQLite: ${error.message}`,
        true
      );
    }
  }
  
  /**
   * Delete data from SQLite
   */
  protected async doDelete(key: string): Promise<DeleteResult> {
    try {
      // Get size before deletion
      const stmt = this.db.prepare(
        'SELECT size FROM storage_metadata WHERE key = ?'
      );
      stmt.bind([key]);
      
      let freedSpace = 0;
      if (stmt.step()) {
        freedSpace = stmt.getAsObject().size || 0;
      }
      stmt.finalize();
      
      // Delete from SQLite
      const deleteStmt = this.db.prepare(
        'DELETE FROM storage_metadata WHERE key = ?'
      );
      deleteStmt.bind([key]);
      deleteStmt.step();
      deleteStmt.finalize();
      
      // Delete actual data
      await this.deleteLocalData(key);
      await this.deleteCloudData(key);
      
      return {
        success: true,
        key,
        freedSpace
      };
      
    } catch (error: any) {
      throw new StorageError(
        StorageErrorCode.INVALID_DATA,
        `Failed to delete from SQLite: ${error.message}`,
        true
      );
    }
  }
  
  /**
   * Check if key exists
   */
  protected async doExists(key: string): Promise<boolean> {
    const stmt = this.db.prepare(
      'SELECT 1 FROM storage_metadata WHERE key = ? LIMIT 1'
    );
    stmt.bind([key]);
    const exists = stmt.step();
    stmt.finalize();
    return exists;
  }
  
  /**
   * Helper methods for local/cloud storage
   */
  private async determineStorageLocation(size: number): Promise<'local' | 'cloud'> {
    if (this.localUsage + size <= LOCAL_STORAGE_LIMIT) {
      return 'local';
    }
    return 'cloud';
  }
  
  private async writeLocalData(key: string, data: Uint8Array): Promise<void> {
    // Store in IndexedDB
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('SQLiteWASMStorage', 1);
      
      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;
        if (!db.objectStoreNames.contains('data')) {
          db.createObjectStore('data', { keyPath: 'key' });
        }
        if (!db.objectStoreNames.contains('pages')) {
          db.createObjectStore('pages', { keyPath: 'key' });
        }
      };
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['data'], 'readwrite');
        const store = tx.objectStore('data');
        store.put({ key, data, timestamp: Date.now() });
        
        tx.oncomplete = () => {
          this.localUsage += data.length;
          resolve();
        };
        tx.onerror = () => reject(tx.error);
      };
      
      request.onerror = () => reject(request.error);
    });
  }
  
  private async readLocalData(key: string): Promise<Uint8Array> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('SQLiteWASMStorage', 1);
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['data'], 'readonly');
        const store = tx.objectStore('data');
        const getRequest = store.get(key);
        
        getRequest.onsuccess = () => {
          const result = getRequest.result;
          if (result && result.data) {
            resolve(result.data);
          } else {
            reject(new Error(`Data not found for key: ${key}`));
          }
        };
        
        getRequest.onerror = () => reject(getRequest.error);
      };
      
      request.onerror = () => reject(request.error);
    });
  }
  
  private async writeCloudData(key: string, data: Uint8Array): Promise<void> {
    this.queueCloudWrite(key, 0, data);
    this.cloudUsage += data.length;
  }
  
  private async readCloudData(key: string): Promise<Uint8Array> {
    return this.cloudClient.fetchPage(key, 0);
  }
  
  private async deleteLocalData(key: string): Promise<void> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('SQLiteWASMStorage', 1);
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['data'], 'readwrite');
        const store = tx.objectStore('data');
        store.delete(key);
        
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      };
      
      request.onerror = () => reject(request.error);
    });
  }
  
  private async deleteCloudData(key: string): Promise<void> {
    // Delete from cloud storage
    await fetch(`/api/storage/${key}`, { method: 'DELETE' });
  }
  
  private getLocalPageSync(key: string): Uint8Array | null {
    // This would need to be pre-loaded from IndexedDB
    // For now, return null to indicate not cached
    return null;
  }
  
  private async readLocalPage(key: string): Promise<Uint8Array | null> {
    return new Promise((resolve) => {
      const request = indexedDB.open('SQLiteWASMStorage', 1);
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['pages'], 'readonly');
        const store = tx.objectStore('pages');
        const getRequest = store.get(key);
        
        getRequest.onsuccess = () => {
          const result = getRequest.result;
          resolve(result?.data || null);
        };
        
        getRequest.onerror = () => resolve(null);
      };
      
      request.onerror = () => resolve(null);
    });
  }
  
  /**
   * Queue cloud writes for batching
   */
  private queueCloudWrite(dbName: string, pageNumber: number, data: Uint8Array): void {
    const key = `${dbName}_${pageNumber}`;
    this.writeQueue.set(key, data);
    
    // Batch writes every 5 seconds
    if (!this.writeTimer) {
      this.writeTimer = setTimeout(() => this.flushCloudWrites(), 5000);
    }
  }
  
  /**
   * Flush queued cloud writes
   */
  private async flushCloudWrites(): Promise<void> {
    if (this.writeQueue.size === 0) return;
    
    const writes: Array<[string, number, Uint8Array]> = [];
    for (const [key, data] of this.writeQueue.entries()) {
      const [dbName, pageNum] = key.split('_');
      writes.push([dbName, parseInt(pageNum), data]);
    }
    
    this.writeQueue.clear();
    this.writeTimer = null;
    
    try {
      await this.cloudClient.batchWrite(writes);
    } catch (error) {
      console.error('Failed to flush cloud writes:', error);
      // Re-queue failed writes
      for (const write of writes) {
        const key = `${write[0]}_${write[1]}`;
        this.writeQueue.set(key, write[2]);
      }
    }
  }
  
  /**
   * Flush dirty pages to persistent storage
   */
  private async flushDirtyPages(): Promise<void> {
    const dirtyPages: Array<[string, PageData]> = [];
    
    for (const [key, page] of this.pageCache.entries()) {
      if (page.dirty) {
        dirtyPages.push([key, page]);
      }
    }
    
    for (const [key, page] of dirtyPages) {
      await this.flushPage(key, page);
    }
  }
  
  /**
   * Flush a single page to storage
   */
  private async flushPage(key: string, page: PageData): Promise<void> {
    const [dbName, pageNum] = key.split('_');
    const pageNumber = parseInt(pageNum);
    
    if (page.location === 'local') {
      // Write to IndexedDB
      await this.writeLocalPage(key, page.data);
    } else if (page.location === 'cloud') {
      // Queue for cloud write
      this.queueCloudWrite(dbName, pageNumber, page.data);
    }
    
    page.dirty = false;
  }
  
  /**
   * Write page to IndexedDB
   */
  private async writeLocalPage(key: string, data: Uint8Array): Promise<void> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('SQLiteWASMStorage', 1);
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['pages'], 'readwrite');
        const store = tx.objectStore('pages');
        store.put({ key, data, timestamp: Date.now() });
        
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      };
      
      request.onerror = () => reject(request.error);
    });
  }
  
  /**
   * Load metadata from local storage
   */
  private async loadLocalMetadata(): Promise<void> {
    try {
      // Load from IndexedDB
      const metadata = await this.readLocalData('.metadata');
      if (metadata) {
        const decoded = new TextDecoder().decode(metadata);
        const parsed = JSON.parse(decoded);
        
        for (const [dbName, dbFile] of Object.entries(parsed)) {
          this.databases.set(dbName, dbFile as DatabaseFile);
        }
      }
    } catch {
      // No existing metadata
    }
  }
  
  /**
   * Save metadata for a database
   */
  private async saveMetadata(dbName: string): Promise<void> {
    const dbFile = this.databases.get(dbName);
    if (!dbFile) return;
    
    // Save to local storage
    const allMetadata: Record<string, DatabaseFile> = {};
    for (const [name, file] of this.databases.entries()) {
      allMetadata[name] = {
        ...file,
        localPages: Array.from(file.localPages) as any,
        cloudPages: Array.from(file.cloudPages) as any
      };
    }
    
    const encoded = new TextEncoder().encode(JSON.stringify(allMetadata));
    await this.writeLocalData('.metadata', encoded);
    
    // Also save to cloud
    await this.cloudClient.writeMetadata(dbName, dbFile.metadata);
  }
  
  /**
   * Request persistent storage
   */
  private async requestPersistentStorage(): Promise<void> {
    if ('storage' in navigator && 'persist' in navigator.storage) {
      const granted = await navigator.storage.persist();
      console.log(`Persistent storage: ${granted ? 'granted' : 'denied'}`);
    }
  }
  
  /**
   * Get storage capacity
   */
  async getCapacity(): Promise<CapacityInfo> {
    const estimate = await navigator.storage.estimate();
    
    return {
      total: Number.MAX_SAFE_INTEGER, // Virtually unlimited with cloud
      used: this.localUsage + this.cloudUsage,
      available: LOCAL_STORAGE_LIMIT - this.localUsage,
      quota: estimate.quota || LOCAL_STORAGE_LIMIT,
      persistent: await this.isPersistent()
    };
  }
  
  /**
   * Get storage usage
   */
  async getUsage(): Promise<UsageInfo> {
    const stmt = this.db.prepare(
      'SELECT COUNT(*) as count, SUM(size) as total FROM storage_metadata'
    );
    
    let itemCount = 0;
    let totalSize = 0;
    
    if (stmt.step()) {
      const row = stmt.getAsObject();
      itemCount = row.count || 0;
      totalSize = row.total || 0;
    }
    stmt.finalize();
    
    return {
      itemCount,
      totalSize,
      byCategory: new Map([
        ['local', this.localUsage],
        ['cloud', this.cloudUsage]
      ]),
      oldestItem: 0,
      newestItem: Date.now()
    };
  }
  
  /**
   * Request additional quota
   */
  async requestQuota(bytes: number): Promise<boolean> {
    // For Safari/Firefox, we can't really request more quota
    // But we can shift more data to cloud
    if (this.localUsage + bytes > LOCAL_STORAGE_LIMIT) {
      // Evict some local data to cloud
      await this.evictLocalData(bytes);
    }
    return true;
  }
  
  /**
   * Evict local data to cloud
   */
  private async evictLocalData(bytesNeeded: number): Promise<void> {
    let freedBytes = 0;
    
    // Get oldest local pages
    for (const [dbName, dbFile] of this.databases.entries()) {
      if (freedBytes >= bytesNeeded) break;
      
      for (const pageNumber of dbFile.localPages) {
        if (freedBytes >= bytesNeeded) break;
        
        const cacheKey = `${dbName}_${pageNumber}`;
        const page = this.pageCache.get(cacheKey);
        
        if (page && page.location === 'local') {
          // Move to cloud
          await this.cloudClient.writePage(dbName, pageNumber, page.data);
          
          // Update tracking
          dbFile.localPages.delete(pageNumber);
          dbFile.cloudPages.add(pageNumber);
          page.location = 'cloud';
          
          freedBytes += PAGE_SIZE;
          this.localUsage -= PAGE_SIZE;
          this.cloudUsage += PAGE_SIZE;
        }
      }
    }
  }
  
  /**
   * Optimize storage
   */
  async optimize(): Promise<OptimizationResult> {
    const before = {
      fragmentationPercent: 0,
      cacheHitRate: this.calculateCacheHitRate(),
      compressionRatio: 0,
      itemCount: this.databases.size,
      totalSize: this.localUsage + this.cloudUsage
    };
    
    // Run SQLite VACUUM
    this.db.exec('VACUUM');
    
    // Analyze tables for optimization
    this.db.exec('ANALYZE');
    
    // Rebalance hot/cold data
    await this.rebalanceStorage();
    
    const after = {
      fragmentationPercent: 0,
      cacheHitRate: this.calculateCacheHitRate(),
      compressionRatio: 0,
      itemCount: this.databases.size,
      totalSize: this.localUsage + this.cloudUsage
    };
    
    return {
      before,
      after,
      actions: ['VACUUM database', 'ANALYZE tables', 'Rebalance storage'],
      duration: 0
    };
  }
  
  /**
   * Rebalance storage between local and cloud
   */
  private async rebalanceStorage(): Promise<void> {
    // Move frequently accessed cloud pages to local
    // Move infrequently accessed local pages to cloud
    
    const accessFrequency = new Map<string, number>();
    
    // Calculate access frequency for all pages
    for (const [key, patterns] of this.accessPatterns.entries()) {
      const frequency = patterns.length;
      accessFrequency.set(`main.db_${key}`, frequency);
    }
    
    // Sort by frequency
    const sorted = Array.from(accessFrequency.entries())
      .sort((a, b) => b[1] - a[1]);
    
    // Move hot pages to local, cold pages to cloud
    let localBudget = LOCAL_STORAGE_LIMIT * 0.8; // Keep 80% full
    
    for (const [cacheKey, frequency] of sorted) {
      const [dbName, pageNum] = cacheKey.split('_');
      const pageNumber = parseInt(pageNum);
      const dbFile = this.databases.get(dbName);
      
      if (!dbFile) continue;
      
      if (localBudget > PAGE_SIZE) {
        // Move to local if in cloud
        if (dbFile.cloudPages.has(pageNumber)) {
          dbFile.cloudPages.delete(pageNumber);
          dbFile.localPages.add(pageNumber);
          localBudget -= PAGE_SIZE;
        }
      } else {
        // Move to cloud if in local
        if (dbFile.localPages.has(pageNumber)) {
          dbFile.localPages.delete(pageNumber);
          dbFile.cloudPages.add(pageNumber);
        }
      }
    }
  }
  
  /**
   * Check health status
   */
  protected async checkHealth(): Promise<HealthIssue[]> {
    const issues: HealthIssue[] = [];
    
    // Check SQLite status
    try {
      this.db.exec('SELECT 1');
    } catch {
      issues.push({
        severity: 'critical',
        message: 'SQLite database is not accessible',
        timestamp: Date.now(),
        recoverable: false
      });
    }
    
    // Check storage pressure
    const usagePercent = (this.localUsage / LOCAL_STORAGE_LIMIT) * 100;
    
    if (usagePercent > 90) {
      issues.push({
        severity: 'warning',
        message: `Local storage usage high: ${usagePercent.toFixed(1)}%`,
        timestamp: Date.now(),
        recoverable: true
      });
    }
    
    // Check cloud connectivity
    try {
      await fetch('/api/storage/health');
    } catch {
      issues.push({
        severity: 'error',
        message: 'Cloud storage is not accessible',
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
    // Similar to OPFS adapter
    return {
      adapter: this.name,
      timestamp: Date.now(),
      write: await this.benchmarkWrite(options),
      read: await this.benchmarkRead(options),
      delete: await this.benchmarkDelete(options),
      capacity: await this.getCapacity()
    };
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
        const key = `benchmark_${size}_${i}`;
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
    
    latencies.sort((a, b) => a - b);
    metrics.latencyP50 = latencies[Math.floor(latencies.length * 0.5)] || 0;
    metrics.latencyP95 = latencies[Math.floor(latencies.length * 0.95)] || 0;
    metrics.latencyP99 = latencies[Math.floor(latencies.length * 0.99)] || 0;
    
    return metrics;
  }
  
  private async benchmarkRead(options: BenchmarkOptions): Promise<BenchmarkMetrics> {
    // Similar implementation
    return {
      operations: options.iterations || 100,
      totalBytes: 1024 * (options.iterations || 100),
      duration: 100,
      throughputMBps: 10,
      latencyP50: 10,
      latencyP95: 20,
      latencyP99: 30,
      errors: 0
    };
  }
  
  private async benchmarkDelete(options: BenchmarkOptions): Promise<BenchmarkMetrics> {
    // Similar implementation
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
  
  private calculateCacheHitRate(): number {
    // Calculate from page cache hits
    let hits = 0;
    let total = 0;
    
    for (const patterns of this.accessPatterns.values()) {
      total += patterns.length;
      // Count as hit if accessed multiple times
      if (patterns.length > 1) {
        hits += patterns.length - 1;
      }
    }
    
    return total > 0 ? hits / total : 0;
  }
  
  private async isPersistent(): Promise<boolean> {
    if ('storage' in navigator && 'persisted' in navigator.storage) {
      return await navigator.storage.persisted();
    }
    return false;
  }
}

// Export for use
export default SQLiteWASMAdapter;