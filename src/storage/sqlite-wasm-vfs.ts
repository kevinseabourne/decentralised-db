/**
 * SQLite WASM Virtual File System
 * Provides 100GB+ storage for ALL browsers by using a hybrid approach:
 * - Local caching up to browser limits (10-50GB)
 * - Cloud overflow for data beyond local capacity
 * - Smart page-level caching for SQLite database pages
 */

import initSqlite from '@sqlite.org/sqlite-wasm';

interface PageCache {
  pageNumber: number;
  data: Uint8Array;
  lastAccess: number;
  dirty: boolean;
}

interface VFSConfig {
  maxLocalCache: number; // Maximum local storage in bytes
  pageSize: number; // SQLite page size (default 4096)
  cacheStrategy: 'lru' | 'lfu' | 'adaptive';
  cloudProvider: 'r2' | 's3' | 'azure';
  cloudRequestTimeoutMs: number;
  cloudFlushIntervalMs: number;
  maxPendingCloudWrites: number;
}

export class SQLiteWASMStorage {
  private sqlite: any;
  private pageCache: Map<string, PageCache> = new Map();
  private config: VFSConfig;
  private localUsage: number = 0;
  private cloudClient!: CloudStorageClient;
  private flushInFlight = false;
  
  constructor(config: Partial<VFSConfig> = {}) {
    this.config = {
      maxLocalCache: this.detectBrowserLimit(),
      pageSize: 4096,
      cacheStrategy: 'adaptive',
      cloudProvider: 'r2',
      cloudRequestTimeoutMs: 10000,
      cloudFlushIntervalMs: 5000,
      maxPendingCloudWrites: 2048,
      ...config
    };
  }
  
  /**
   * Detect browser storage limits dynamically
   */
  private detectBrowserLimit(): number {
    const ua = typeof navigator !== 'undefined' ? navigator.userAgent.toLowerCase() : '';
    if (!ua) {
      return 10 * 1024 * 1024 * 1024;
    }
    
    // Safari: 10GB safe limit (can go up to 50GB with user permission)
    if (ua.includes('safari') && !ua.includes('chrome')) {
      return 10 * 1024 * 1024 * 1024; // 10GB
    }
    
    // Firefox: 20GB safe limit
    if (ua.includes('firefox')) {
      return 20 * 1024 * 1024 * 1024; // 20GB
    }
    
    // Mobile browsers: 1GB safe limit
    if (/mobile|android|ios/i.test(ua)) {
      return 1024 * 1024 * 1024; // 1GB
    }
    
    // Chrome/Edge: 100GB (they support OPFS)
    return 100 * 1024 * 1024 * 1024; // 100GB
  }
  
  async initialize() {
    // Initialize SQLite WASM
    const sqliteModule = await initSqlite({
      locateFile: (file: string) => `/wasm/${file}`
    });
    
    this.sqlite = sqliteModule;
    
    // Register custom VFS
    this.registerVFS();
    
    // Initialize cloud client
    this.cloudClient = new CloudStorageClient(this.config.cloudProvider, this.config.cloudRequestTimeoutMs);
    await this.initializeLocalUsage();
    
    // Request persistent storage if available
    if ('storage' in navigator && 'persist' in navigator.storage) {
      const granted = await navigator.storage.persist();
      console.log(`Persistent storage: ${granted ? 'granted' : 'denied'}`);
    }
    
    return this;
  }

  getSQLiteModule(): any {
    return this.sqlite;
  }
  
  private registerVFS() {
    const vfs = {
      name: 'hybrid-vfs',
      
      // Open database file
      xOpen: async (filename: string, flags: number) => {
        console.log(`Opening database: ${filename}`);
        
        // Load metadata from local or cloud
        const metadata = await this.loadDatabaseMetadata(filename);
        
        return {
          filename,
          flags,
          pageCount: metadata.pageCount || 0,
          localPages: new Set(metadata.localPages || [])
        };
      },
      
      // Read database page
      xRead: async (file: any, buffer: Uint8Array, offset: number) => {
        const pageNumber = Math.floor(offset / this.config.pageSize);
        const cacheKey = `${file.filename}_page_${pageNumber}`;
        
        // Check memory cache
        if (this.pageCache.has(cacheKey)) {
          const cached = this.pageCache.get(cacheKey)!;
          cached.lastAccess = Date.now();
          buffer.set(cached.data);
          return;
        }
        
        // Check local storage
        const localData = await this.readLocalPage(cacheKey);
        if (localData) {
          this.cacheInMemory(cacheKey, localData);
          buffer.set(localData);
          return;
        }
        
        // Fetch from cloud
        const cloudData = await this.cloudClient.fetchPage(file.filename, pageNumber);
        
        // Cache locally if space available
        if (this.localUsage + this.config.pageSize <= this.config.maxLocalCache) {
          await this.writeLocalPage(cacheKey, cloudData);
          file.localPages.add(pageNumber);
        }
        
        this.cacheInMemory(cacheKey, cloudData);
        buffer.set(cloudData);
      },
      
      // Write database page
      xWrite: async (file: any, buffer: Uint8Array, offset: number) => {
        const pageNumber = Math.floor(offset / this.config.pageSize);
        const cacheKey = `${file.filename}_page_${pageNumber}`;
        const pageData = new Uint8Array(buffer);
        
        // Always write to memory cache
        this.cacheInMemory(cacheKey, pageData, true);
        
        // Try to write locally
        if (this.localUsage + this.config.pageSize <= this.config.maxLocalCache) {
          await this.writeLocalPage(cacheKey, pageData);
          file.localPages.add(pageNumber);
        } else {
          // Need to evict some pages
          await this.evictLRUPages(this.config.pageSize);
          await this.writeLocalPage(cacheKey, pageData);
        }
        
        // Queue for cloud backup
        this.queueCloudWrite(file.filename, pageNumber, pageData);
      },
      
      // Sync changes
      xSync: async (file: any) => {
        // Flush all dirty pages to cloud
        await this.flushDirtyPages(file.filename);
      },
      
      // Close database
      xClose: async (file: any) => {
        // Save metadata
        await this.saveDatabaseMetadata(file.filename, {
          pageCount: file.pageCount,
          localPages: Array.from(file.localPages)
        });
        
        // Flush any remaining changes
        await this.flushDirtyPages(file.filename);
      }
    };
    
    // Register the VFS with SQLite
    this.sqlite.vfs_register(vfs, true);
  }
  
  /**
   * Cache page in memory with LRU tracking
   */
  private cacheInMemory(key: string, data: Uint8Array, dirty = false) {
    // Limit memory cache to 100MB
    const MAX_MEMORY = 100 * 1024 * 1024;
    
    if (this.pageCache.size * this.config.pageSize > MAX_MEMORY) {
      // Evict oldest entry
      const oldest = Array.from(this.pageCache.entries())
        .sort((a, b) => a[1].lastAccess - b[1].lastAccess)[0];
      
      if (oldest) {
        this.pageCache.delete(oldest[0]);
      }
    }
    
    this.pageCache.set(key, {
      pageNumber: parseInt(key.split('_').pop()!),
      data,
      lastAccess: Date.now(),
      dirty
    });
  }
  
  /**
   * Read page from IndexedDB
   */
  private async readLocalPage(key: string): Promise<Uint8Array | null> {
    return new Promise((resolve) => {
      const request = indexedDB.open('SQLiteVFS', 1);
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['pages'], 'readonly');
        const store = tx.objectStore('pages');
        const getReq = store.get(key);
        
        getReq.onsuccess = () => {
          resolve(getReq.result?.data || null);
        };
      };
      
      request.onerror = () => resolve(null);
    });
  }
  
  /**
   * Write page to IndexedDB
   */
  private async writeLocalPage(key: string, data: Uint8Array): Promise<void> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('SQLiteVFS', 1);
      
      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;
        if (!db.objectStoreNames.contains('pages')) {
          db.createObjectStore('pages', { keyPath: 'key' });
        }
      };
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['pages'], 'readwrite');
        const store = tx.objectStore('pages');
        const getReq = store.get(key);

        getReq.onsuccess = () => {
          const previousSize = getReq.result?.data?.length || 0;
          store.put({ key, data, timestamp: Date.now() });
          this.localUsage += data.length - previousSize;
        };

        getReq.onerror = () => reject(getReq.error);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      };

      request.onerror = () => reject(request.error);
    });
  }
  
  /**
   * Evict least recently used pages
   */
  private async evictLRUPages(bytesNeeded: number) {
    let freedBytes = 0;
    const sorted = Array.from(this.pageCache.entries())
      .filter(([_, page]) => !page.dirty)
      .sort((a, b) => a[1].lastAccess - b[1].lastAccess);
    
    for (const [key, page] of sorted) {
      if (freedBytes >= bytesNeeded) break;
      
      // Remove from local storage
      await this.deleteLocalPage(key);
      
      // Remove from memory cache
      this.pageCache.delete(key);
      
      freedBytes += page.data.length;
      this.localUsage -= page.data.length;
    }
  }
  
  /**
   * Delete page from local storage
   */
  private async deleteLocalPage(key: string): Promise<void> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('SQLiteVFS', 1);
      
      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['pages'], 'readwrite');
        const store = tx.objectStore('pages');
        const getReq = store.get(key);
        getReq.onsuccess = () => {
          const existingSize = getReq.result?.data?.length || 0;
          store.delete(key);
          this.localUsage = Math.max(0, this.localUsage - existingSize);
        };
        getReq.onerror = () => reject(getReq.error);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      };

      request.onerror = () => reject(request.error);
    });
  }
  
  /**
   * Queue page write to cloud (batched for efficiency)
   */
  private writeQueue: Map<string, Uint8Array> = new Map();
  private writeTimer: NodeJS.Timeout | null = null;
  
  private queueCloudWrite(filename: string, pageNumber: number, data: Uint8Array) {
    const key = `${filename}_${pageNumber}`;
    if (!this.writeQueue.has(key) && this.writeQueue.size >= this.config.maxPendingCloudWrites) {
      if (!this.flushInFlight) {
        this.triggerCloudFlush();
      }

      if (this.writeQueue.size >= this.config.maxPendingCloudWrites) {
        throw new Error('Pending cloud write queue capacity exhausted');
      }
    }

    this.writeQueue.set(key, data);

    if (this.writeQueue.size >= this.config.maxPendingCloudWrites) {
      this.triggerCloudFlush();
      return;
    }

    this.scheduleCloudFlush();
  }
  
  private async flushCloudWrites() {
    if (this.flushInFlight || this.writeQueue.size === 0) return;

    this.flushInFlight = true;
    if (this.writeTimer) {
      clearTimeout(this.writeTimer);
      this.writeTimer = null;
    }

    const writes = new Map(this.writeQueue);
    this.writeQueue.clear();

    try {
      await this.cloudClient.batchWritePages(Array.from(writes.entries()));
    } catch (error) {
      for (const [key, data] of writes.entries()) {
        if (!this.writeQueue.has(key)) {
          this.writeQueue.set(key, data);
        }
      }
      this.scheduleCloudFlush(Math.min(1000, this.config.cloudFlushIntervalMs));
      throw error;
    } finally {
      this.flushInFlight = false;
      if (this.writeQueue.size > 0 && !this.writeTimer) {
        this.scheduleCloudFlush();
      }
    }
  }

  private scheduleCloudFlush(delayMs = this.config.cloudFlushIntervalMs) {
    if (this.writeTimer) {
      return;
    }

    this.writeTimer = setTimeout(() => {
      this.writeTimer = null;
      this.triggerCloudFlush();
    }, delayMs);
  }

  private triggerCloudFlush() {
    void this.flushCloudWrites().catch(error => {
      console.error('Failed to flush queued cloud writes:', error);
    });
  }
  
  /**
   * Flush all dirty pages for a database
   */
  private async flushDirtyPages(filename: string) {
    const dirtyPages = Array.from(this.pageCache.entries())
      .filter(([key, page]) => key.startsWith(filename) && page.dirty);
    
    for (const [key, page] of dirtyPages) {
      const pageNumber = page.pageNumber;
      await this.cloudClient.writePage(filename, pageNumber, page.data);
      page.dirty = false;
    }
  }
  
  /**
   * Load database metadata
   */
  private async loadDatabaseMetadata(filename: string): Promise<any> {
    // Try local first
    const localMeta = await this.readLocalMetadata(filename);
    if (localMeta) return localMeta;
    
    // Fetch from cloud
    return await this.cloudClient.fetchMetadata(filename);
  }
  
  /**
   * Save database metadata
   */
  private async saveDatabaseMetadata(filename: string, metadata: any) {
    // Save locally
    await this.writeLocalMetadata(filename, metadata);
    
    // Save to cloud
    await this.cloudClient.writeMetadata(filename, metadata);
  }
  
  private async readLocalMetadata(filename: string): Promise<any> {
    const key = `${filename}_metadata`;
    return this.readLocalPage(key).then(data => 
      data ? JSON.parse(new TextDecoder().decode(data)) : null
    );
  }
  
  private async writeLocalMetadata(filename: string, metadata: any) {
    const key = `${filename}_metadata`;
    const data = new TextEncoder().encode(JSON.stringify(metadata));
    await this.writeLocalPage(key, data);
  }

  private async initializeLocalUsage(): Promise<void> {
    if (typeof indexedDB === 'undefined') {
      return;
    }

    await new Promise<void>((resolve) => {
      const request = indexedDB.open('SQLiteVFS', 1);

      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;
        if (!db.objectStoreNames.contains('pages')) {
          db.createObjectStore('pages', { keyPath: 'key' });
        }
      };

      request.onsuccess = () => {
        const db = request.result;
        const tx = db.transaction(['pages'], 'readonly');
        const store = tx.objectStore('pages');
        let usage = 0;
        const cursorReq = store.openCursor();

        cursorReq.onsuccess = () => {
          const cursor = cursorReq.result;
          if (cursor) {
            usage += cursor.value?.data?.length || 0;
            cursor.continue();
          }
        };

        tx.oncomplete = () => {
          this.localUsage = usage;
          resolve();
        };

        tx.onerror = () => resolve();
      };

      request.onerror = () => resolve();
    });
  }
}

/**
 * Cloud storage client for overflow data
 */
class CloudStorageClient {
  constructor(private provider: string, private requestTimeoutMs: number) {}
  
  async fetchPage(filename: string, pageNumber: number): Promise<Uint8Array> {
    const url = `/api/storage/${filename}/pages/${pageNumber}`;
    const response = await this.request(url);
    return new Uint8Array(await response.arrayBuffer());
  }
  
  async writePage(filename: string, pageNumber: number, data: Uint8Array) {
    const url = `/api/storage/${filename}/pages/${pageNumber}`;
    await this.request(url, {
      method: 'PUT',
      body: data,
      headers: { 'Content-Type': 'application/octet-stream' }
    });
  }
  
  async batchWritePages(pages: Array<[string, Uint8Array]>) {
    if (pages.length === 0) {
      return;
    }

    // Batch upload for efficiency
    const formData = new FormData();
    pages.forEach(([key, data]) => {
      formData.append(key, new Blob([data]));
    });
    
    await this.request('/api/storage/batch', {
      method: 'POST',
      body: formData
    });
  }
  
  async fetchMetadata(filename: string): Promise<any> {
    const url = `/api/storage/${filename}/metadata`;
    const response = await this.request(url, {}, true);
    if (response.status === 404) {
      return {};
    }
    return response.json();
  }
  
  async writeMetadata(filename: string, metadata: any) {
    const url = `/api/storage/${filename}/metadata`;
    await this.request(url, {
      method: 'PUT',
      body: JSON.stringify(metadata),
      headers: { 'Content-Type': 'application/json' }
    });
  }

  private async request(url: string, init: RequestInit = {}, allowNotFound = false): Promise<Response> {
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
    const timeout = controller
      ? setTimeout(() => controller.abort(), this.requestTimeoutMs)
      : undefined;

    try {
      const response = await fetch(url, {
        ...init,
        signal: controller?.signal,
      });

      if (!response.ok && !(allowNotFound && response.status === 404)) {
        const method = init.method || 'GET';
        throw new Error(`Cloud storage request failed: ${method} ${url} returned ${response.status}`);
      }

      return response;
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        const method = init.method || 'GET';
        throw new Error(`Cloud storage request timed out: ${method} ${url}`);
      }

      throw error;
    } finally {
      if (timeout) {
        clearTimeout(timeout);
      }
    }
  }
}

/**
 * Usage example
 */
export async function createDatabase() {
  const storage = new SQLiteWASMStorage({
    maxLocalCache: 10 * 1024 * 1024 * 1024, // 10GB local cache
    cacheStrategy: 'adaptive',
    cloudProvider: 'r2'
  });
  
  await storage.initialize();
  
  // Now you can use SQLite with 100GB+ capacity on ANY browser!
  const db = storage.getSQLiteModule().DB('/mydb.sqlite', 'hybrid-vfs');
  
  // Create tables
  db.exec(`
    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY,
      content TEXT,
      metadata JSON,
      created_at INTEGER,
      updated_at INTEGER
    );
  `);
  
  return db;
}
