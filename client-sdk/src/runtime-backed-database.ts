/**
 * Shared local-first database client that can run on top of browser, mobile,
 * or desktop runtimes that implement the platform storage contract.
 */

import { AuthManager, type AuthDatabase } from './auth/auth-manager';
import { Encryption } from './crypto/encryption';
import type { Session as StoredSession, StoredIdentity } from './local/database';
import type { PlatformLocalRuntime } from './platform/runtime';
import type { AsyncKeyValueStorage } from './storage/async-key-value';
import { RealtimeSync } from './sync/realtime';
import { CloudSync, type UploadableFile } from './sync/cloud-sync';
import { generateRuntimeUuid } from './utils/runtime-crypto';

export interface DecentralizedDBConfig {
  name?: string;
  encryption?: boolean;
  cloudSync?: boolean;
  cloudEndpoint?: string;
}

export interface RuntimeBackedDatabaseConfig<
  TRuntime extends AuthDatabase & PlatformLocalRuntime<StoredIdentity, any, StoredSession>,
> extends DecentralizedDBConfig {
  runtime: TRuntime;
  isOnline?: () => boolean;
}

export interface User {
  id: string;
  publicKey: string;
  recoveryPhrase: string;
  syncEnabled: boolean;
}

export interface Session {
  userId: string;
  publicKey: string;
  isOnline: boolean;
  syncEnabled: boolean;
}

export interface Document {
  id: string;
  collection: string;
  data: any;
  createdAt: number;
  updatedAt: number;
  version: number;
  _deleted?: boolean;
  _sync?: {
    pending: boolean;
    lastSynced?: number;
  };
}

interface ActiveSessionRecord {
  userId: string;
  token?: string;
  sessionId?: string;
  expiresAt: number;
}

interface SyncOperation {
  operation: 'create' | 'update' | 'delete';
  data: any;
  timestamp: number;
  attempts: number;
  nextAttemptAt: number;
}

const SYNC_QUEUE_STORAGE_NAMESPACE = 'runtime-sync-queue';
const SYNC_QUEUE_STORAGE_KEY_PREFIX = 'queue';
const SYNC_QUEUE_FLUSH_INTERVAL_MS = 5_000;
const SYNC_QUEUE_RETRY_BASE_DELAY_MS = 5_000;
const SYNC_QUEUE_RETRY_MAX_DELAY_MS = 5 * 60 * 1_000;

export function validateCloudSyncConfig(config: DecentralizedDBConfig): DecentralizedDBConfig {
  if (config.cloudSync && !config.cloudEndpoint) {
    throw new Error('cloudEndpoint is required when cloudSync is enabled');
  }

  return config;
}

export class RuntimeBackedDatabase<
  TRuntime extends AuthDatabase & PlatformLocalRuntime<StoredIdentity, any, StoredSession>,
> {
  protected readonly runtime: TRuntime;
  protected readonly config: DecentralizedDBConfig;
  protected readonly auth: AuthManager;
  protected readonly encryption: Encryption;
  protected readonly cloud?: CloudSync;
  protected readonly realtime?: RealtimeSync;
  private readonly syncStateStorage: AsyncKeyValueStorage;
  private readonly onlineDetector?: () => boolean;
  private initialized = false;
  private activeSessionCache: ActiveSessionRecord | null = null;
  private readonly subscribers = new Map<string, Set<(doc: Document) => void>>();
  private readonly realtimeSubscriptions = new Map<string, () => void>();
  private syncQueue: SyncOperation[] = [];
  private syncQueueUserId: string | null = null;
  private syncInterval?: NodeJS.Timeout;
  private syncInFlight = false;

  constructor(config: RuntimeBackedDatabaseConfig<TRuntime>) {
    this.config = validateCloudSyncConfig(config);
    this.runtime = config.runtime;
    this.auth = new AuthManager(this.runtime, this.config);
    this.encryption = new Encryption();
    this.syncStateStorage = this.runtime.createRuntimeStorage(SYNC_QUEUE_STORAGE_NAMESPACE);
    this.onlineDetector = config.isOnline;

    if (this.config.cloudSync && this.config.cloudEndpoint) {
      this.cloud = new CloudSync(this.config.cloudEndpoint, {
        deviceIdStorage: this.runtime.createRuntimeStorage('cloud-sync'),
        deviceIdStorageKey: 'device-id',
        isOnline: () => this.isOnline(),
      });
      this.realtime = new RealtimeSync(this.config.cloudEndpoint);
    }
  }

  async connect(): Promise<void> {
    if (this.initialized) {
      return;
    }

    await this.runtime.init();
    this.initialized = true;
  }

  async createIdentity(passphrase: string): Promise<User> {
    await this.connect();
    const validation = this.auth.validatePassphrase(passphrase);
    if (!validation.valid) {
      throw new Error(`Weak passphrase: ${validation.suggestions.join(', ')}`);
    }

    const identity = await this.auth.createIdentity(passphrase);
    await this.prepareTransportForIdentity(identity.id);
    await this.persistLocalSession(identity.id);
    await this.restoreSyncQueue(identity.id);
    await this.establishCloudSession(identity.id, identity.publicKey);

    return {
      id: identity.id,
      publicKey: identity.publicKey,
      recoveryPhrase: identity.recoveryPhrase,
      syncEnabled: !!this.cloud,
    };
  }

  async recoverIdentity(recoveryPhrase: string, newPassphrase: string): Promise<User> {
    await this.connect();
    const identity = await this.auth.recoverIdentity(recoveryPhrase, newPassphrase);
    await this.prepareTransportForIdentity(identity.id);
    await this.persistLocalSession(identity.id);
    await this.restoreSyncQueue(identity.id);
    await this.establishCloudSession(identity.id, identity.publicKey);

    return {
      id: identity.id,
      publicKey: identity.publicKey,
      recoveryPhrase: '',
      syncEnabled: !!this.cloud,
    };
  }

  async loadIdentity(passphrase: string, identityId?: string): Promise<Session> {
    await this.connect();
    const identity = await this.auth.loadIdentity(passphrase, identityId);
    if (!identity) {
      throw new Error('No identity found - create one first');
    }

    await this.prepareTransportForIdentity(identity.id);
    const existingSession = await this.runtime.getSession(identity.id);
    await this.persistLocalSession(identity.id, { existingSession });
    await this.restoreSyncQueue(identity.id);
    await this.establishCloudSession(identity.id, identity.publicKey);
    const activeSession = await this.getActiveSession(identity.id);

    return {
      userId: identity.id,
      publicKey: identity.publicKey,
      isOnline: !!(activeSession?.token && this.isOnline()),
      syncEnabled: !!this.cloud,
    };
  }

  async hasIdentity(): Promise<boolean> {
    await this.connect();
    return this.auth.hasIdentity();
  }

  async listIdentities() {
    await this.connect();
    return this.auth.listIdentities();
  }

  async create(collection: string, data: any): Promise<Document> {
    await this.connect();

    let encryptedData = data;
    if (this.config.encryption) {
      encryptedData = await this.encrypt(data);
    }

    const doc = await this.runtime.create(collection, {
      id: generateRuntimeUuid(),
      data: encryptedData,
      createdAt: Date.now(),
      version: 1,
      _sync: { pending: true },
    });

    const materializedDoc = await this.materializeDocument(doc);
    this.notifySubscribers(collection, materializedDoc);

    if (this.cloud) {
      await this.queueSync('create', doc);
    }
    await this.publishRealtimeOperation('create', doc);

    return materializedDoc;
  }

  async find(collection: string, query: any = {}): Promise<Document[]> {
    await this.connect();

    const session = await this.ensureCloudSession();
    const localDocs = await this.runtime.find(collection, query);
    if (this.cloud && this.isOnline() && session?.token) {
      try {
        const cloudDocs = await this.cloud.find(collection, query, session.token);
        const merged = this.mergeCRDT(localDocs, cloudDocs);
        await this.persistMergedDocumentsIfChanged(collection, localDocs, merged);
        return this.materializeDocuments(merged);
      } catch {
        // Stay local-first when cloud refresh fails.
      }
    }

    return this.materializeDocuments(localDocs);
  }

  async update(collection: string, id: string, updates: any): Promise<Document> {
    await this.connect();

    let encryptedUpdates = updates;
    if (this.config.encryption && updates.data) {
      const existingDocument = await this.runtime.getDocumentRecord(id);
      if (!existingDocument || existingDocument.collection !== collection) {
        throw new Error('Document not found');
      }

      const materializedExistingDocument = await this.materializeDocument(existingDocument);
      const mergedData =
        typeof materializedExistingDocument.data === 'object' &&
        materializedExistingDocument.data !== null &&
        typeof updates.data === 'object' &&
        updates.data !== null
          ? { ...materializedExistingDocument.data, ...updates.data }
          : updates.data;

      encryptedUpdates = { ...updates, data: await this.encrypt(mergedData) };
    }

    const doc = await this.runtime.update(collection, id, encryptedUpdates);
    const materializedDoc = await this.materializeDocument(doc);
    this.notifySubscribers(collection, materializedDoc);

    if (this.cloud) {
      await this.queueSync('update', doc);
    }
    await this.publishRealtimeOperation('update', doc);

    return materializedDoc;
  }

  async delete(collection: string, id: string): Promise<boolean> {
    await this.connect();
    await this.runtime.softDelete(collection, id);
    this.notifySubscribers(collection, {
      id,
      collection,
      data: null,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      version: 0,
      _deleted: true,
    });

    if (this.cloud) {
      await this.queueSync('delete', { collection, id });
    }
    await this.publishRealtimeOperation('delete', {
      id,
      collection,
      data: null,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      version: 0,
      _deleted: true,
    });

    return true;
  }

  async uploadFile(file: UploadableFile): Promise<string> {
    if (!this.cloud) {
      throw new Error('Cloud sync not enabled');
    }

    const session = await this.ensureCloudSession();
    if (!session?.token) {
      throw new Error('Not authenticated');
    }

    return this.cloud.uploadFile(file, session.token);
  }

  subscribe(collection: string, callback: (doc: Document) => void): () => void {
    if (!this.initialized) {
      this.connect().catch((error) => console.error('Failed to initialize database:', error));
    }

    if (!this.subscribers.has(collection)) {
      this.subscribers.set(collection, new Set());
    }

    this.subscribers.get(collection)!.add(callback);
    this.ensureRealtimeSubscription(collection);

    return () => {
      const callbacks = this.subscribers.get(collection);
      if (!callbacks) {
        return;
      }

      callbacks.delete(callback);
      if (callbacks.size === 0) {
        this.subscribers.delete(collection);
        this.realtimeSubscriptions.get(collection)?.();
        this.realtimeSubscriptions.delete(collection);
      }
    };
  }

  async logout(identityId?: string): Promise<void> {
    const targetUserId = identityId ?? this.activeSessionCache?.userId ?? (await this.runtime.getSession())?.userId;
    await this.resetTransportState();
    if (!targetUserId) {
      return;
    }

    await this.runtime.clearSession(targetUserId);
    if (this.activeSessionCache?.userId === targetUserId) {
      this.activeSessionCache = null;
    }
    this.auth.clearRuntimeSecrets(targetUserId);
  }

  protected isOnline(): boolean {
    return this.onlineDetector ? this.onlineDetector() : typeof navigator === 'undefined' ? true : navigator.onLine;
  }

  private ensureRealtimeSubscription(collection: string): void {
    if (!this.realtime || this.realtimeSubscriptions.has(collection)) {
      return;
    }

    const unsubscribe = this.realtime.subscribe(collection, async (cloudDoc) => {
      const normalizedCloudDoc = {
        ...cloudDoc,
        collection,
        _deleted: cloudDoc.deleted === true || cloudDoc._deleted === true,
      };
      await this.runtime.bulkUpdate(collection, [normalizedCloudDoc]);
      const materializedCloudDoc = await this.materializeDocument(normalizedCloudDoc);
      this.notifySubscribers(collection, materializedCloudDoc);
    });

    this.realtimeSubscriptions.set(collection, unsubscribe);
  }

  private notifySubscribers(collection: string, document: Document): void {
    const callbacks = this.subscribers.get(collection);
    if (!callbacks) {
      return;
    }

    callbacks.forEach((callback) => callback(document));
  }

  private async queueSync(operation: SyncOperation['operation'], data: any): Promise<void> {
    await this.ensureSyncQueueLoaded();

    const nextOperation: SyncOperation = {
      operation,
      data,
      timestamp: Date.now(),
      attempts: 0,
      nextAttemptAt: Date.now(),
    };
    const operationKey = this.getSyncOperationKey(nextOperation.data);

    if (operationKey) {
      const existingIndex = this.syncQueue.findIndex(
        (queuedOperation) => this.getSyncOperationKey(queuedOperation.data) === operationKey,
      );

      if (existingIndex >= 0) {
        this.syncQueue[existingIndex] = this.mergeSyncOperations(
          this.syncQueue[existingIndex],
          nextOperation,
        );
      } else {
        this.syncQueue.push(nextOperation);
      }
    } else {
      this.syncQueue.push(nextOperation);
    }

    await this.persistSyncQueue();
    this.startSyncInterval();
  }

  private async processSyncQueue(): Promise<void> {
    if (this.syncInFlight || !this.isOnline() || this.syncQueue.length === 0 || !this.cloud) {
      if (this.syncQueue.length === 0) {
        this.stopSyncInterval();
      }
      return;
    }

    this.syncInFlight = true;
    try {
      const session = await this.ensureCloudSession();
      if (!session?.token) {
        return;
      }

      await this.ensureSyncQueueLoaded(session.userId);

      let queueChanged = false;
      while (this.syncQueue.length > 0) {
        const readyIndex = this.findNextReadySyncOperationIndex();
        if (readyIndex < 0) {
          break;
        }

        const [operation] = this.syncQueue.splice(readyIndex, 1);
        if (!operation) {
          break;
        }
        queueChanged = true;

        try {
          switch (operation.operation) {
            case 'create':
              await this.cloud.create(operation.data, session.token);
              break;
            case 'update':
              await this.cloud.update(operation.data, session.token);
              break;
            case 'delete':
              await this.cloud.delete(operation.data, session.token);
              break;
          }

          if (operation.data.id) {
            await this.runtime.update(
              operation.data.collection || 'default',
              operation.data.id,
              { _sync: { pending: false, lastSynced: Date.now() } },
            );
          }
        } catch {
          this.syncQueue.splice(readyIndex, 0, this.scheduleSyncRetry(operation));
        }
      }

      if (queueChanged) {
        await this.persistSyncQueue();
      }
    } finally {
      this.syncInFlight = false;
      if (this.syncQueue.length === 0) {
        this.stopSyncInterval();
      }
    }
  }

  private stopSyncInterval(): void {
    if (this.syncInterval) {
      clearInterval(this.syncInterval);
      this.syncInterval = undefined;
    }
  }

  private startSyncInterval(): void {
    if (this.syncInterval) {
      return;
    }

    this.syncInterval = setInterval(() => {
      void this.processSyncQueue();
    }, SYNC_QUEUE_FLUSH_INTERVAL_MS);
  }

  private async encrypt(data: any): Promise<string> {
    const session = await this.getActiveSession();
    const key = session ? await this.loadLocalEncryptionKey(session.userId) : null;
    if (!key) {
      throw new Error('Encryption key unavailable for local encryption');
    }

    return this.encryption.encrypt(data, key);
  }

  private async decrypt(encrypted: string): Promise<any> {
    const session = await this.getActiveSession();
    const key = session ? await this.loadLocalEncryptionKey(session.userId) : null;
    if (!key) {
      throw new Error('Encryption key unavailable for local decryption');
    }

    return this.encryption.decrypt(encrypted, key);
  }

  private mergeCRDT(local: Document[], cloud: Document[]): Document[] {
    const merged = new Map<string, Document>();
    local.forEach((doc) => merged.set(doc.id, doc));

    cloud.forEach((cloudDoc) => {
      const localDoc = merged.get(cloudDoc.id);

      if (!localDoc) {
        merged.set(cloudDoc.id, cloudDoc);
        return;
      }

      if (cloudDoc.version > localDoc.version) {
        merged.set(cloudDoc.id, cloudDoc);
        return;
      }

      if (
        cloudDoc.version === localDoc.version &&
        (cloudDoc.updatedAt ?? 0) > (localDoc.updatedAt ?? 0)
      ) {
        merged.set(cloudDoc.id, cloudDoc);
      }
    });

    return Array.from(merged.values());
  }

  private async materializeDocuments(documents: Document[]): Promise<Document[]> {
    return Promise.all(documents.map((document) => this.materializeDocument(document)));
  }

  private async materializeDocument(document: Document): Promise<Document> {
    if (!this.config.encryption || !this.isEncryptedPayload(document.data)) {
      return document;
    }

    return {
      ...document,
      data: await this.decrypt(document.data),
    };
  }

  private isEncryptedPayload(data: unknown): data is string {
    return typeof data === 'string' && data.includes(':');
  }

  private getSyncOperationKey(data: any): string | null {
    const collection = typeof data?.collection === 'string' ? data.collection : null;
    const id = typeof data?.id === 'string' ? data.id : null;

    return collection && id ? `${collection}:${id}` : null;
  }

  private mergeSyncOperations(existing: SyncOperation, incoming: SyncOperation): SyncOperation {
    if (existing.operation === 'create' && incoming.operation === 'update') {
      return {
        ...incoming,
        operation: 'create',
        timestamp: existing.timestamp,
        attempts: 0,
        nextAttemptAt: Date.now(),
      };
    }

    return {
      ...incoming,
      timestamp: existing.timestamp,
      attempts: 0,
      nextAttemptAt: Date.now(),
    };
  }

  private async persistMergedDocumentsIfChanged(
    collection: string,
    localDocs: Document[],
    mergedDocs: Document[],
  ): Promise<void> {
    if (!this.haveDocumentsChanged(localDocs, mergedDocs)) {
      return;
    }

    await this.runtime.bulkUpdate(collection, mergedDocs);
  }

  private haveDocumentsChanged(current: Document[], next: Document[]): boolean {
    if (current.length !== next.length) {
      return true;
    }

    const currentById = new Map(current.map((document) => [document.id, document]));
    for (const nextDocument of next) {
      const currentDocument = currentById.get(nextDocument.id);
      if (!currentDocument || !this.documentsMatch(currentDocument, nextDocument)) {
        return true;
      }
    }

    return false;
  }

  private documentsMatch(left: Document, right: Document): boolean {
    return left.collection === right.collection
      && left.createdAt === right.createdAt
      && left.updatedAt === right.updatedAt
      && left.version === right.version
      && !!left._deleted === !!right._deleted
      && this.serializeComparableValue(left.data) === this.serializeComparableValue(right.data)
      && this.serializeComparableValue(left._sync ?? null) === this.serializeComparableValue(right._sync ?? null);
  }

  private serializeComparableValue(value: unknown): string {
    return JSON.stringify(this.normalizeComparableValue(value)) ?? 'undefined';
  }

  private normalizeComparableValue(value: unknown): unknown {
    if (Array.isArray(value)) {
      return value.map((entry) => this.normalizeComparableValue(entry));
    }

    if (value && typeof value === 'object') {
      return Object.keys(value as Record<string, unknown>)
        .sort()
        .reduce<Record<string, unknown>>((normalized, key) => {
          normalized[key] = this.normalizeComparableValue((value as Record<string, unknown>)[key]);
          return normalized;
        }, {});
    }

    return value;
  }

  private async syncFromCloud(userId: string): Promise<void> {
    if (!this.cloud) {
      return;
    }

    const session = await this.ensureCloudSession();
    if (!session?.token) {
      return;
    }

    try {
      const remoteDocs = await this.cloud.getAllUserData(userId, session.token);

      for (const collection of Object.keys(remoteDocs)) {
        const localDocs = await this.runtime.find(collection, {});
        const merged = this.mergeCRDT(localDocs, remoteDocs[collection]);
        await this.persistMergedDocumentsIfChanged(collection, localDocs, merged);
      }
    } catch {
      // Stay local-first and retry on the next healthy cloud cycle.
    }
  }

  private async establishCloudSession(userId: string, publicKey: string): Promise<void> {
    if (!this.cloud || !this.isOnline()) {
      return;
    }

    try {
      const existingSession = await this.getActiveSession(userId);
      const existingToken =
        existingSession?.userId === userId &&
        typeof existingSession.token === 'string' &&
        existingSession.expiresAt > Date.now()
          ? existingSession.token
          : undefined;
      const authPublicKey = await this.auth.getCloudAuthPublicKey(userId);
      const cloudResponse = await this.cloud.register(
        { userId, publicKey, authPublicKey },
        (challenge) => this.auth.signCloudChallenge(userId, challenge),
        existingToken,
      );

      await this.persistLocalSession(userId, {
        token: cloudResponse.token,
        sessionId: cloudResponse.sessionId,
        expiresAt: Date.now() + (60 * 60 * 1000),
      });

      await this.realtime?.connect({ token: cloudResponse.token });
      this.restoreRealtimeSubscriptions();
      await this.syncFromCloud(userId);
      if (this.syncQueueUserId === userId && this.syncQueue.length > 0) {
        void this.processSyncQueue();
      }
    } catch {
      // Clients should stay usable offline if the cloud lane is unavailable.
    }
  }

  private async loadLocalEncryptionKey(userId: string): Promise<string> {
    const activeKey = this.auth.getLocalEncryptionKey(userId);
    if (activeKey) {
      return activeKey;
    }

    throw new Error('Local encryption key is unavailable for this identity');
  }

  private async persistLocalSession(
    userId: string,
    options: {
      existingSession?: StoredSession | ActiveSessionRecord | null;
      token?: string;
      sessionId?: string;
      expiresAt?: number;
    } = {},
  ): Promise<StoredSession> {
    const reusableSession = options.existingSession?.userId === userId ? options.existingSession : null;
    const token = options.token;
    const sessionId = options.sessionId;
    const expiresAt = options.expiresAt ?? reusableSession?.expiresAt ?? Date.now() + (24 * 60 * 60 * 1000);
    const sessionKey = this.auth.getLocalEncryptionKey(userId);
    const persistedSession = reusableSession as StoredSession | null;
    const sealedToken = persistedSession?.sealedToken;
    const sealedSessionId = persistedSession?.sealedSessionId;

    const resolvedToken = token ?? (
      sessionKey && typeof sealedToken === 'string'
        ? await this.unsealSessionValue(sealedToken, sessionKey).catch(() => undefined)
        : undefined
    );
    const resolvedSessionId = sessionId ?? (
      sessionKey && typeof sealedSessionId === 'string'
        ? await this.unsealSessionValue(sealedSessionId, sessionKey).catch(() => undefined)
        : undefined
    );

    if (!sessionKey && (resolvedToken || resolvedSessionId)) {
      throw new Error('Authenticated session cannot be persisted without a local session sealing key');
    }

    const session: StoredSession = {
      userId,
      expiresAt,
    };

    if (sessionKey && resolvedToken) {
      session.sealedToken = await this.sealSessionValue(resolvedToken, sessionKey);
    }
    if (sessionKey && resolvedSessionId) {
      session.sealedSessionId = await this.sealSessionValue(resolvedSessionId, sessionKey);
    }

    await this.runtime.storeSession(session);
    this.activeSessionCache = {
      userId,
      token: resolvedToken,
      sessionId: resolvedSessionId,
      expiresAt,
    };
    return session;
  }

  private async getActiveSession(userId?: string): Promise<ActiveSessionRecord | null> {
    const cachedSession = this.resolveRuntimeSession(this.activeSessionCache);
    const storedSession = await this.runtime.getSession(userId);
    if (storedSession) {
      const resolvedSession = this.resolveRuntimeSession(await this.resolveStoredSession(storedSession));
      if (resolvedSession) {
        const mergedSession = cachedSession
          && cachedSession.userId === resolvedSession.userId
          ? {
              ...resolvedSession,
              token: resolvedSession.token ?? cachedSession.token,
              sessionId: resolvedSession.sessionId ?? cachedSession.sessionId,
            }
          : resolvedSession;
        this.activeSessionCache = mergedSession;
        if (!userId || mergedSession.userId === userId) {
          return mergedSession;
        }
      }
    }

    if (cachedSession) {
      this.activeSessionCache = cachedSession;
      if (!userId || cachedSession.userId === userId) {
        return cachedSession;
      }
    }

    if (!storedSession && !userId) {
      this.activeSessionCache = null;
    }

    return null;
  }

  private resolveRuntimeSession(session: ActiveSessionRecord | null): ActiveSessionRecord | null {
    if (!session || session.expiresAt <= Date.now()) {
      return null;
    }

    return session;
  }

  private async ensureCloudSession(): Promise<ActiveSessionRecord | null> {
    const cachedSessionBeforeLookup = this.activeSessionCache;
    let session = await this.getActiveSession();
    const now = Date.now();
    const expiredUnlockedSession = !session
      && cachedSessionBeforeLookup
      && cachedSessionBeforeLookup.expiresAt <= now
      && this.auth.getLocalEncryptionKey(cachedSessionBeforeLookup.userId)
        ? cachedSessionBeforeLookup
        : null;

    if (expiredUnlockedSession) {
      await this.persistLocalSession(expiredUnlockedSession.userId, {
        expiresAt: now + (24 * 60 * 60 * 1000),
      });
      session = this.activeSessionCache;
    }

    if (!this.cloud || !this.isOnline()) {
      return session;
    }

    if (session?.token && session.expiresAt > Date.now()) {
      return session;
    }

    const userId = session?.userId;
    if (!userId || !this.auth.getLocalEncryptionKey(userId)) {
      return session;
    }

    const identity = await this.runtime.loadIdentity(userId);
    if (!identity) {
      return session;
    }

    await this.establishCloudSession(identity.id, identity.publicKey);
    return this.getActiveSession();
  }

  private async ensureSyncQueueLoaded(userId?: string): Promise<void> {
    const resolvedUserId = userId ?? this.activeSessionCache?.userId;
    if (!resolvedUserId || this.syncQueueUserId === resolvedUserId) {
      return;
    }

    await this.restoreSyncQueue(resolvedUserId);
  }

  private async restoreSyncQueue(userId: string): Promise<void> {
    try {
      const rawQueue = await this.syncStateStorage.getItem(this.getSyncQueueStorageKey(userId));
      this.syncQueue = this.parseSyncQueue(rawQueue);
      this.syncQueueUserId = userId;

      if (this.syncQueue.length > 0) {
        this.startSyncInterval();
      } else {
        this.stopSyncInterval();
      }
    } catch (error) {
      console.error('Failed to restore sync queue:', error);
      this.syncQueue = [];
      this.syncQueueUserId = userId;
      this.stopSyncInterval();
    }
  }

  private async persistSyncQueue(): Promise<void> {
    const userId = this.syncQueueUserId ?? this.activeSessionCache?.userId;
    if (!userId) {
      return;
    }

    try {
      const storageKey = this.getSyncQueueStorageKey(userId);
      if (this.syncQueue.length === 0) {
        await this.syncStateStorage.removeItem(storageKey);
        return;
      }

      await this.syncStateStorage.setItem(storageKey, JSON.stringify(this.syncQueue));
    } catch (error) {
      console.error('Failed to persist sync queue:', error);
    }
  }

  private getSyncQueueStorageKey(userId: string): string {
    return `${SYNC_QUEUE_STORAGE_KEY_PREFIX}:${userId}`;
  }

  private parseSyncQueue(rawQueue: string | null): SyncOperation[] {
    if (!rawQueue) {
      return [];
    }

    try {
      const restoredAt = Date.now();
      const parsed = JSON.parse(rawQueue);
      if (!Array.isArray(parsed)) {
        return [];
      }

      return parsed.flatMap((entry) => {
        if (!entry || typeof entry !== 'object') {
          return [];
        }

        const operation = (entry as SyncOperation).operation;
        if (operation !== 'create' && operation !== 'update' && operation !== 'delete') {
          return [];
        }

        const timestamp = Number((entry as SyncOperation).timestamp);
        if (!Number.isFinite(timestamp) || timestamp <= 0) {
          return [];
        }

        const attempts = Number((entry as SyncOperation).attempts);
        const nextAttemptAt = Number((entry as SyncOperation).nextAttemptAt);
        return [{
          operation,
          data: (entry as SyncOperation).data,
          timestamp,
          attempts: Number.isInteger(attempts) && attempts >= 0 ? attempts : 0,
          nextAttemptAt: Math.min(
            Number.isFinite(nextAttemptAt) ? nextAttemptAt : timestamp,
            restoredAt,
          ),
        }];
      });
    } catch {
      return [];
    }
  }

  private findNextReadySyncOperationIndex(): number {
    const now = Date.now();
    return this.syncQueue.findIndex((operation) => operation.nextAttemptAt <= now);
  }

  private scheduleSyncRetry(operation: SyncOperation): SyncOperation {
    const attempts = operation.attempts + 1;
    const retryDelayMs = Math.min(
      SYNC_QUEUE_RETRY_BASE_DELAY_MS * (2 ** Math.max(0, attempts - 1)),
      SYNC_QUEUE_RETRY_MAX_DELAY_MS,
    );

    return {
      ...operation,
      attempts,
      nextAttemptAt: Date.now() + retryDelayMs,
    };
  }

  private async resolveStoredSession(storedSession: StoredSession): Promise<ActiveSessionRecord> {
    const sessionKey = this.auth.getLocalEncryptionKey(storedSession.userId);
    let token: string | undefined;
    let sessionId: string | undefined;

    if (sessionKey) {
      if (storedSession.sealedToken) {
        token = await this.unsealSessionValue(storedSession.sealedToken, sessionKey).catch(() => undefined);
      }
      if (storedSession.sealedSessionId) {
        sessionId = await this.unsealSessionValue(storedSession.sealedSessionId, sessionKey).catch(() => undefined);
      }
    }

    return {
      userId: storedSession.userId,
      token,
      sessionId,
      expiresAt: storedSession.expiresAt,
    };
  }

  private async sealSessionValue(value: string, sessionKey: string): Promise<string> {
    return this.encryption.encrypt(value, sessionKey);
  }

  private async unsealSessionValue(value: string, sessionKey: string): Promise<string> {
    const unsealed = await this.encryption.decrypt(value, sessionKey);
    if (typeof unsealed !== 'string') {
      throw new Error('Sealed session value did not decrypt to a string');
    }
    return unsealed;
  }

  private async publishRealtimeOperation(
    operation: SyncOperation['operation'],
    document: Pick<Document, 'id' | 'collection' | 'data' | 'createdAt' | 'updatedAt' | 'version' | '_deleted'>,
  ): Promise<void> {
    if (!this.realtime || !this.realtime.connected || !this.isOnline()) {
      return;
    }

    const session = await this.getActiveSession();
    if (!session?.userId) {
      return;
    }

    this.realtime.sendOperation({
      type: operation === 'create' ? 'insert' : operation,
      documentId: document.id,
      data: {
        ...document,
        deleted: document._deleted === true,
      },
      timestamp: document.updatedAt ?? Date.now(),
      userId: session.userId,
    });
  }

  protected async clearActiveRuntimeState(identityId?: string): Promise<void> {
    await this.resetTransportState();
    if (!identityId || this.activeSessionCache?.userId === identityId) {
      this.activeSessionCache = null;
    }
    this.auth.clearRuntimeSecrets(identityId);
  }

  private async prepareTransportForIdentity(identityId: string): Promise<void> {
    const currentIdentityId = this.activeSessionCache?.userId;
    if (!currentIdentityId || currentIdentityId === identityId) {
      return;
    }

    await this.resetTransportState();
    this.activeSessionCache = null;
    this.auth.clearRuntimeSecrets(currentIdentityId);
  }

  private async resetTransportState(): Promise<void> {
    await this.realtime?.disconnect();

    if (this.syncInterval) {
      clearInterval(this.syncInterval);
      this.syncInterval = undefined;
    }

    this.syncQueue = [];
    this.syncQueueUserId = null;
    this.syncInFlight = false;
    this.realtimeSubscriptions.clear();
  }

  private restoreRealtimeSubscriptions(): void {
    for (const collection of this.subscribers.keys()) {
      this.ensureRealtimeSubscription(collection);
    }
  }
}
