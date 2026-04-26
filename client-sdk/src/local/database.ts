/**
 * Local Database Layer (IndexedDB for browsers, SQLite for Node.js)
 */

import type { AsyncKeyValueStorage } from '../storage/async-key-value';
import type {
  PlatformDocumentStore,
  PlatformIdentityStore,
  PlatformRuntimeSettingsStore,
  PlatformSessionStore,
} from '../platform/runtime';
import { generateRuntimeUuid } from '../utils/runtime-crypto';
import { getSessionSortRank, nextSessionUpdatedAt } from '../utils/session-recency';

const SYNC_QUEUE_RUNTIME_STORAGE_KEY_PREFIX = 'runtime-sync-queue:queue:';

export interface LocalDatabaseConfig {
  name: string;
  version?: number;
}

export interface StoredIdentity {
  id: string;
  publicKey: string;
  encryptedPrivateKey: string;
  recoveryPhraseHash: string;
  createdAt: number;
  displayName?: string;
  lastUpdated?: number;
  devices: Device[];
}

export interface Device {
  id: string;
  name: string;
  publicKey: string;
  addedAt: number;
  lastSeen: number;
}

export interface Session {
  userId: string;
  token?: string;
  sessionId?: string;
  sealedToken?: string;
  sealedSessionId?: string;
  encryptionKey?: string;
  expiresAt: number;
  updatedAt?: number;
}

function assertNoPlaintextSessionSecrets(session: Session): void {
  if (session.token || session.sessionId || session.encryptionKey) {
    throw new Error('LocalDatabase refuses to persist plaintext session secrets; store sealed session values instead');
  }
}

export class LocalDatabase implements
  PlatformIdentityStore<StoredIdentity>,
  PlatformSessionStore<Session>,
  PlatformRuntimeSettingsStore,
  PlatformDocumentStore<any> {
  private dbName: string;
  private db: IDBDatabase | null = null;

  constructor(name: string = 'decentralised-db') {
    this.dbName = name;
  }

  /**
   * Initialize IndexedDB
   */
  async init(): Promise<void> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(this.dbName, 4);

      request.onerror = () => reject(new Error('Failed to open database'));
      
      request.onsuccess = () => {
        this.db = request.result;
        resolve();
      };

      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;

        // Create object stores
        if (!db.objectStoreNames.contains('identities')) {
          db.createObjectStore('identities', { keyPath: 'id' });
        }
        if (!db.objectStoreNames.contains('sessions')) {
          db.createObjectStore('sessions', { keyPath: 'userId' });
        }
        if (!db.objectStoreNames.contains('documents')) {
          const docStore = db.createObjectStore('documents', { keyPath: 'id' });
          docStore.createIndex('collection', 'collection', { unique: false });
          docStore.createIndex('ownerUserId', 'ownerUserId', { unique: false });
        } else {
          const docStore = request.transaction!.objectStore('documents');
          if (!docStore.indexNames.contains('ownerUserId')) {
            docStore.createIndex('ownerUserId', 'ownerUserId', { unique: false });
          }
        }
        if (!db.objectStoreNames.contains('keys')) {
          db.createObjectStore('keys', { keyPath: 'userId' });
        }
        if (!db.objectStoreNames.contains('settings')) {
          db.createObjectStore('settings', { keyPath: 'key' });
        }
      };
    });
  }

  createRuntimeStorage(namespace = 'runtime'): AsyncKeyValueStorage {
    return {
      getItem: (key: string) => this.getRuntimeSetting(`${namespace}:${key}`),
      setItem: (key: string, value: string) => this.setRuntimeSetting(`${namespace}:${key}`, value),
      removeItem: (key: string) => this.removeRuntimeSetting(`${namespace}:${key}`),
    };
  }

  /**
   * Store identity (Web3 style - no email/password)
   */
  async storeIdentity(identity: StoredIdentity): Promise<void> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['identities'], 'readwrite');
      const store = transaction.objectStore('identities');
      const request = store.put(identity);

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to store identity'));
    });
  }

  /**
   * Load identity by ID
   */
  async loadIdentity(id: string): Promise<StoredIdentity | null> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['identities'], 'readonly');
      const store = transaction.objectStore('identities');
      const request = store.get(id);

      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(new Error('Failed to load identity'));
    });
  }

  /**
   * Load all identities stored on this device
   */
  async listIdentities(): Promise<StoredIdentity[]> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['identities'], 'readonly');
      const store = transaction.objectStore('identities');
      const request = store.getAll();

      request.onsuccess = () => resolve((request.result || []) as StoredIdentity[]);
      request.onerror = () => reject(new Error('Failed to list identities'));
    });
  }

  /**
   * Find an identity by recovery phrase hash
   */
  async findIdentityByRecoveryPhraseHash(recoveryPhraseHash: string): Promise<StoredIdentity | null> {
    const identities = await this.listIdentities();
    return identities.find(identity => identity.recoveryPhraseHash === recoveryPhraseHash) || null;
  }

  /**
   * Check if identity exists
   */
  async hasIdentity(): Promise<boolean> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['identities'], 'readonly');
      const store = transaction.objectStore('identities');
      const request = store.count();

      request.onsuccess = () => resolve(request.result > 0);
      request.onerror = () => reject(new Error('Failed to check identity'));
    });
  }

  /**
   * Store encryption keys
   */
  async storeKeys(userId: string, keys: any): Promise<void> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['keys'], 'readwrite');
      const store = transaction.objectStore('keys');
      const request = store.put({ userId, ...keys });

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to store keys'));
    });
  }

  /**
   * Load encryption keys
   */
  async loadKeys(userId: string): Promise<any> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['keys'], 'readonly');
      const store = transaction.objectStore('keys');
      const request = store.get(userId);

      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(new Error('Failed to load keys'));
    });
  }

  /**
   * Store session
   */
  async storeSession(session: Session): Promise<void> {
    if (!this.db) await this.init();
    assertNoPlaintextSessionSecrets(session);
    const now = Date.now();
    const currentActiveSession = await this.getSession();

    const persistedSession: Session = {
      ...session,
      updatedAt: nextSessionUpdatedAt(session, currentActiveSession, now),
    };
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['sessions'], 'readwrite');
      const store = transaction.objectStore('sessions');
      const request = store.put(persistedSession);

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to store session'));
    });
  }

  /**
   * Get active session
   */
  async getSession(userId?: string): Promise<Session | null> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['sessions'], 'readonly');
      const store = transaction.objectStore('sessions');
      const now = Date.now();

      if (userId) {
        const request = store.get(userId);
        request.onsuccess = async () => {
          try {
            const session = request.result as Session | undefined;
            if (!session || session.expiresAt <= now) {
              resolve(null);
              return;
            }

            const identity = await this.loadIdentity(session.userId);
            resolve(identity ? session : null);
          } catch (error) {
            reject(error instanceof Error ? error : new Error('Failed to validate session identity'));
          }
        };
        request.onerror = () => reject(new Error('Failed to get session'));
        return;
      }

      const request = store.getAll();

      request.onsuccess = async () => {
        const activeSessions = ((request.result || []) as Session[])
          .filter(session => session.expiresAt > now)
          .sort((left, right) => getSessionSortRank(right, now) - getSessionSortRank(left, now));

        try {
          for (const session of activeSessions) {
            const identity = await this.loadIdentity(session.userId);
            if (identity) {
              resolve(session);
              return;
            }
          }

          resolve(null);
        } catch (error) {
          reject(error instanceof Error ? error : new Error('Failed to validate active session identities'));
        }
      };
      request.onerror = () => reject(new Error('Failed to get session'));
    });
  }

  private async getMostRecentStoredSession(): Promise<Session | null> {
    if (!this.db) await this.init();
    const now = Date.now();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['sessions'], 'readonly');
      const store = transaction.objectStore('sessions');
      const request = store.getAll();

      request.onsuccess = async () => {
        const sessions = ((request.result || []) as Session[])
          .filter(session => session.expiresAt > now)
          .sort((left, right) => getSessionSortRank(right, now) - getSessionSortRank(left, now));

        try {
          for (const session of sessions) {
            const identity = await this.loadIdentity(session.userId);
            if (identity) {
              resolve(session);
              return;
            }
          }

          resolve(null);
        } catch (error) {
          reject(error instanceof Error ? error : new Error('Failed to validate stored session identities'));
        }
      };
      request.onerror = () => reject(new Error('Failed to get stored session'));
    });
  }

  /**
   * Clear session (logout)
   */
  async clearSession(userId?: string): Promise<void> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['sessions'], 'readwrite');
      const store = transaction.objectStore('sessions');
      const request = userId ? store.delete(userId) : store.clear();

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to clear session'));
    });
  }

  async getRuntimeSetting(key: string): Promise<string | null> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['settings'], 'readonly');
      const store = transaction.objectStore('settings');
      const request = store.get(key);

      request.onsuccess = () => resolve((request.result?.value as string | undefined) ?? null);
      request.onerror = () => reject(new Error('Failed to get runtime setting'));
    });
  }

  async setRuntimeSetting(key: string, value: string): Promise<void> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['settings'], 'readwrite');
      const store = transaction.objectStore('settings');
      const request = store.put({
        key,
        value,
        updatedAt: Date.now(),
      });

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to set runtime setting'));
    });
  }

  async removeRuntimeSetting(key: string): Promise<void> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['settings'], 'readwrite');
      const store = transaction.objectStore('settings');
      const request = store.delete(key);

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to remove runtime setting'));
    });
  }

  /**
   * List all account IDs
   */
  async listAccountIds(): Promise<string[]> {
    if (!this.db) await this.init();
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['identities'], 'readonly');
      const store = transaction.objectStore('identities');
      const request = store.getAllKeys();

      request.onsuccess = () => resolve(request.result as string[]);
      request.onerror = () => reject(new Error('Failed to list accounts'));
    });
  }

  /**
   * Load account data
   */
  async loadAccount(id: string): Promise<StoredIdentity | null> {
    return this.loadIdentity(id);
  }

  async deleteIdentity(id: string): Promise<void> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['identities'], 'readwrite');
      const store = transaction.objectStore('identities');
      const request = store.delete(id);

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to delete identity'));
    });
  }

  async deleteKeys(userId: string): Promise<void> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['keys'], 'readwrite');
      const store = transaction.objectStore('keys');
      const request = store.delete(userId);

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to delete keys'));
    });
  }

  /**
   * Delete account
   */
  async deleteAccount(id: string): Promise<void> {
    await this.deleteDocumentsForAccount(id);
    await this.deleteSession(id);
    await this.removeRuntimeSetting(`${SYNC_QUEUE_RUNTIME_STORAGE_KEY_PREFIX}${id}`);
    await this.deleteIdentity(id);
    await this.deleteKeys(id);
  }

  /**
   * Set current account
   */
  async setCurrentAccount(accountId: string): Promise<void> {
    const identity = await this.loadIdentity(accountId);
    if (!identity) {
      throw new Error('Account not found');
    }

    await this.storeSession({
      userId: accountId,
      expiresAt: Date.now() + (24 * 3600 * 1000) // 24 hours
    });
  }

  /**
   * Store document data
   */
  async storeDocument(id: string, collection: string, data: any): Promise<void> {
    if (!this.db) await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(ownerUserId);

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readwrite');
      const store = transaction.objectStore('documents');
      let settled = false;

      const fail = (error: Error) => {
        if (!settled) {
          settled = true;
          reject(error);
        }
      };

      transaction.oncomplete = () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      transaction.onerror = () => fail(new Error('Failed to store document'));
      transaction.onabort = () => fail(new Error('Failed to store document'));

      const getRequest = store.get(id);
      getRequest.onsuccess = () => {
        const existing = getRequest.result;
        if (existing && !this.documentOwnedByAccount(existing, ownerUserId, allowLegacyDocuments)) {
          fail(new Error('Document not found'));
          transaction.abort();
          return;
        }

        const record = {
          ...existing,
          id,
          collection,
          ownerUserId: existing ? existing.ownerUserId : ownerUserId,
          data,
          updatedAt: Date.now()
        };
        if (existing && !existing.ownerUserId) {
          delete record.ownerUserId;
        }

        const putRequest = store.put(record);
        putRequest.onerror = () => fail(new Error('Failed to store document'));
      };
      getRequest.onerror = () => fail(new Error('Failed to store document'));
    });
  }

  /**
   * Get document data
   */
  async getDocument(id: string): Promise<any> {
    const record = await this.getDocumentRecord(id);
    return record?.data || null;
  }

  /**
   * Get the full stored document record by ID
   */
  async getDocumentRecord(id: string): Promise<any | null> {
    if (!this.db) await this.init();
    const currentAccountId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(currentAccountId);

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readonly');
      const store = transaction.objectStore('documents');
      const request = store.get(id);

      request.onsuccess = () => {
        const record = request.result;
        if (!record) {
          resolve(null);
          return;
        }

        if (this.documentOwnedByAccount(record, currentAccountId, allowLegacyDocuments)) {
          resolve(record);
          return;
        }

        resolve(null);
      };
      request.onerror = () => reject(new Error('Failed to get document record'));
    });
  }

  /**
   * Create document with full metadata
   */
  async create(collection: string, document: any): Promise<any> {
    if (!this.db) await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    
    const doc = {
      ...document,
      id: document.id || generateRuntimeUuid(),
      collection,
      ownerUserId,
      createdAt: document.createdAt || Date.now(),
      updatedAt: Date.now(),
      version: document.version || 1,
      _deleted: false,
      _sync: document._sync || { pending: true }
    };

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readwrite');
      const store = transaction.objectStore('documents');
      let settled = false;

      const fail = (error: Error) => {
        if (!settled) {
          settled = true;
          reject(error);
        }
      };

      transaction.oncomplete = () => {
        if (!settled) {
          settled = true;
          resolve(doc);
        }
      };
      transaction.onerror = () => fail(new Error('Failed to create document'));
      transaction.onabort = () => fail(new Error('Failed to create document'));

      const request = store.add(doc);
      request.onerror = () => fail(new Error('Document already exists'));
    });
  }

  /**
   * Find documents by collection and query
   */
  async find(collection: string, query: any = {}): Promise<any[]> {
    if (!this.db) await this.init();
    const currentAccountId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(currentAccountId);
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readonly');
      const store = transaction.objectStore('documents');
      const index = store.index('collection');
      const request = index.getAll(collection);

      request.onsuccess = () => {
        let results = request.result || [];

        results = results.filter((doc) =>
          this.documentOwnedByAccount(doc, currentAccountId, allowLegacyDocuments),
        );
        
        // Filter out deleted documents
        results = results.filter(doc => !doc._deleted);
        
        // Apply query filters
        if (Object.keys(query).length > 0) {
          results = results.filter(doc => this.matchesQuery(doc, query));
        }
        
        resolve(results);
      };
      request.onerror = () => reject(new Error('Failed to find documents'));
    });
  }

  /**
   * Update document by ID
   */
  async update(collection: string, id: string, updates: any): Promise<any> {
    if (!this.db) await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(ownerUserId);
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readwrite');
      const store = transaction.objectStore('documents');
      let updated: any | null = null;
      let settled = false;

      const fail = (error: Error) => {
        if (!settled) {
          settled = true;
          reject(error);
        }
      };

      transaction.oncomplete = () => {
        if (!settled && updated) {
          settled = true;
          resolve(updated);
        }
      };
      transaction.onerror = () => fail(new Error('Failed to update document'));
      transaction.onabort = () => fail(new Error('Failed to update document'));

      const getRequest = store.get(id);
      getRequest.onsuccess = () => {
        const existing = getRequest.result;

        if (
          !existing
          || existing.collection !== collection
          || !this.documentOwnedByAccount(existing, ownerUserId, allowLegacyDocuments)
        ) {
          fail(new Error('Document not found'));
          transaction.abort();
          return;
        }

        const nextData =
          updates.data === undefined
            ? existing.data
            : typeof existing.data === 'string' || typeof updates.data === 'string'
              ? updates.data
              : { ...existing.data, ...updates.data };

        updated = {
          ...existing,
          data: nextData,
          updatedAt: Date.now(),
          version: (existing.version || 1) + 1,
          _sync: { pending: true }
        };

        const putRequest = store.put(updated);
        putRequest.onerror = () => fail(new Error('Failed to update document'));
      };
      getRequest.onerror = () => fail(new Error('Failed to get document'));
    });
  }

  /**
   * Bulk update multiple documents
   */
  async bulkUpdate(collection: string, documents: any[]): Promise<void> {
    if (!this.db) await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(ownerUserId);

    if (documents.length === 0) {
      return;
    }

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readwrite');
      const store = transaction.objectStore('documents');
      let settled = false;

      const fail = () => {
        if (!settled) {
          settled = true;
          reject(new Error('Failed to bulk update'));
        }
      };

      transaction.oncomplete = () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      transaction.onerror = fail;
      transaction.onabort = fail;

      documents.forEach(doc => {
        const getRequest = store.get(doc.id);
        getRequest.onsuccess = () => {
          try {
            const existing = getRequest.result;
            if (existing && !this.documentOwnedByAccount(existing, ownerUserId, allowLegacyDocuments)) {
              return;
            }

            const record = {
              ...doc,
              collection,
              ownerUserId: existing ? existing.ownerUserId : ownerUserId,
              createdAt: typeof doc.createdAt === 'number'
                ? doc.createdAt
                : typeof existing?.createdAt === 'number'
                  ? existing.createdAt
                  : Date.now(),
              updatedAt: typeof doc.updatedAt === 'number' ? doc.updatedAt : Date.now()
            };
            if (existing && !existing.ownerUserId) {
              delete record.ownerUserId;
            }

            const putRequest = store.put(record);
            putRequest.onerror = fail;
          } catch {
            fail();
          }
        };
        getRequest.onerror = fail;
      });
    });
  }

  /**
   * Soft delete document (mark as deleted)
   */
  async softDelete(collection: string, id: string): Promise<void> {
    if (!this.db) await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(ownerUserId);
    
    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readwrite');
      const store = transaction.objectStore('documents');
      let settled = false;

      const fail = (error: Error) => {
        if (!settled) {
          settled = true;
          reject(error);
        }
      };

      transaction.oncomplete = () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      transaction.onerror = () => fail(new Error('Failed to delete document'));
      transaction.onabort = () => fail(new Error('Failed to delete document'));

      const getRequest = store.get(id);
      getRequest.onsuccess = () => {
        const existing = getRequest.result;

        if (
          !existing
          || existing.collection !== collection
          || !this.documentOwnedByAccount(existing, ownerUserId, allowLegacyDocuments)
        ) {
          fail(new Error('Document not found'));
          transaction.abort();
          return;
        }

        const deleted = {
          ...existing,
          _deleted: true,
          deletedAt: Date.now(),
          _sync: { pending: true }
        };

        const putRequest = store.put(deleted);
        putRequest.onerror = () => fail(new Error('Failed to delete document'));
      };
      getRequest.onerror = () => fail(new Error('Failed to get document'));
    });
  }

  /**
   * Subscribe to collection changes
   */
  private subscribers: Map<string, Set<(doc: any) => void>> = new Map();

  subscribe(collection: string, callback: (doc: any) => void): () => void {
    if (!this.subscribers.has(collection)) {
      this.subscribers.set(collection, new Set());
    }
    
    this.subscribers.get(collection)!.add(callback);
    
    // Return unsubscribe function
    return () => {
      this.subscribers.get(collection)?.delete(callback);
      if (this.subscribers.get(collection)?.size === 0) {
        this.subscribers.delete(collection);
      }
    };
  }

  /**
   * Notify subscribers of changes (call this after updates)
   */
  notifySubscribers(collection: string, document: any): void {
    const callbacks = this.subscribers.get(collection);
    if (callbacks) {
      callbacks.forEach(callback => callback(document));
    }
  }

  /**
   * Query matching helper
   */
  private matchesQuery(doc: any, query: any): boolean {
    for (const [key, value] of Object.entries(query)) {
      // Support nested properties
      const docValue = this.getNestedValue(doc.data, key);
      
      if (typeof value === 'object' && value !== null) {
        // Support operators like { $gt: 5 }, { $eq: 'test' }
        const operators = value as {
          $gt?: unknown;
          $lt?: unknown;
          $gte?: unknown;
          $lte?: unknown;
          $eq?: unknown;
          $ne?: unknown;
        };
        if (operators.$gt !== undefined && operators.$gt !== null && docValue <= operators.$gt) return false;
        if (operators.$lt !== undefined && operators.$lt !== null && docValue >= operators.$lt) return false;
        if (operators.$gte !== undefined && operators.$gte !== null && docValue < operators.$gte) return false;
        if (operators.$lte !== undefined && operators.$lte !== null && docValue > operators.$lte) return false;
        if (operators.$eq !== undefined && docValue !== operators.$eq) return false;
        if (operators.$ne !== undefined && docValue === operators.$ne) return false;
      } else {
        // Simple equality check
        if (docValue !== value) return false;
      }
    }
    return true;
  }

  /**
   * Get nested property value
   */
  private getNestedValue(obj: any, path: string): any {
    const keys = path.split('.');
    let value = obj;
    
    for (const key of keys) {
      if (value === null || value === undefined) return undefined;
      value = value[key];
    }
    
    return value;
  }

  /**
   * Close database connection
   */
  close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  private async deleteSession(userId: string): Promise<void> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['sessions'], 'readwrite');
      const store = transaction.objectStore('sessions');
      const request = store.delete(userId);

      request.onsuccess = () => resolve();
      request.onerror = () => reject(new Error('Failed to delete session'));
    });
  }

  private async requireCurrentAccountId(): Promise<string> {
    const session = await this.getMostRecentStoredSession();
    if (!session?.userId) {
      throw new Error('No active account session');
    }

    return session.userId;
  }

  private async shouldAllowLegacyDocuments(accountId: string): Promise<boolean> {
    const accountIds = await this.listAccountIds();
    return accountIds.length <= 1 && (accountIds.length === 0 || accountIds[0] === accountId);
  }

  private documentOwnedByAccount(document: any, accountId: string, allowLegacyDocuments: boolean): boolean {
    if (typeof document?.ownerUserId === 'string' && document.ownerUserId.length > 0) {
      return document.ownerUserId === accountId;
    }

    return allowLegacyDocuments;
  }

  private async deleteDocumentsForAccount(accountId: string): Promise<void> {
    if (!this.db) await this.init();

    return new Promise((resolve, reject) => {
      const transaction = this.db!.transaction(['documents'], 'readwrite');
      const store = transaction.objectStore('documents');
      const cursorRequest = store.openCursor();

      cursorRequest.onsuccess = () => {
        const cursor = cursorRequest.result;
        if (!cursor) {
          return;
        }

        const document = cursor.value;
        if (document?.ownerUserId === accountId) {
          cursor.delete();
        }
        cursor.continue();
      };
      cursorRequest.onerror = () => reject(new Error('Failed to delete account documents'));

      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(new Error('Failed to delete account documents'));
      transaction.onabort = () => reject(new Error('Failed to delete account documents'));
    });
  }
}
