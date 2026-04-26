import { describe, expect, it, vi } from 'vitest';

import type { AuthDatabase } from './auth/auth-manager';
import { DesktopDatabase } from './desktop';
import { ExpoDatabase, configureExpoCrypto } from './expo';
import type { Session, StoredIdentity } from './local/database';
import type { PlatformDocumentRecord, PlatformLocalRuntime } from './platform/runtime';
import { RuntimeBackedDatabase } from './runtime-backed-database';
import type { AsyncKeyValueStorage } from './storage/async-key-value';
import { configureRuntimeCryptoProvider } from './utils/runtime-crypto';

class InMemoryRuntime
  implements AuthDatabase, PlatformLocalRuntime<StoredIdentity, any, Session, PlatformDocumentRecord>
{
  private readonly identities = new Map<string, StoredIdentity>();
  private readonly keys = new Map<string, any>();
  private readonly sessions = new Map<string, Session>();
  private readonly documents = new Map<string, PlatformDocumentRecord>();
  private readonly settings = new Map<string, string>();
  bulkUpdateCalls = 0;

  async init(): Promise<void> {}

  async storeIdentity(identity: StoredIdentity): Promise<void> {
    this.identities.set(identity.id, identity);
  }

  async loadIdentity(id: string): Promise<StoredIdentity | null> {
    return this.identities.get(id) ?? null;
  }

  async deleteIdentity(id: string): Promise<void> {
    this.identities.delete(id);
    this.sessions.delete(id);
  }

  async listIdentities(): Promise<StoredIdentity[]> {
    return Array.from(this.identities.values());
  }

  async findIdentityByRecoveryPhraseHash(recoveryPhraseHash: string): Promise<StoredIdentity | null> {
    return this.listIdentities().then(
      (identities) => identities.find((identity) => identity.recoveryPhraseHash === recoveryPhraseHash) ?? null,
    );
  }

  async hasIdentity(): Promise<boolean> {
    return this.identities.size > 0;
  }

  async storeKeys(userId: string, keys: any): Promise<void> {
    this.keys.set(userId, { userId, ...keys });
  }

  async loadKeys(userId: string): Promise<any> {
    return this.keys.get(userId) ?? null;
  }

  async deleteKeys(userId: string): Promise<void> {
    this.keys.delete(userId);
  }

  async storeSession(session: Session): Promise<void> {
    this.sessions.set(session.userId, {
      ...session,
      updatedAt: session.updatedAt ?? Date.now(),
    });
  }

  async getSession(userId?: string): Promise<Session | null> {
    const now = Date.now();
    if (userId) {
      const session = this.sessions.get(userId);
      return session && session.expiresAt > now ? session : null;
    }

    return Array.from(this.sessions.values())
      .filter((session) => session.expiresAt > now)
      .sort((left, right) => (right.updatedAt ?? right.expiresAt) - (left.updatedAt ?? left.expiresAt))[0] ?? null;
  }

  async clearSession(userId?: string): Promise<void> {
    if (userId) {
      this.sessions.delete(userId);
      return;
    }

    this.sessions.clear();
  }

  createRuntimeStorage(namespace = 'runtime'): AsyncKeyValueStorage {
    return {
      getItem: async (key) => this.getRuntimeSetting(`${namespace}:${key}`),
      setItem: async (key, value) => this.setRuntimeSetting(`${namespace}:${key}`, value),
      removeItem: async (key) => this.removeRuntimeSetting(`${namespace}:${key}`),
    };
  }

  async getRuntimeSetting(key: string): Promise<string | null> {
    return this.settings.get(key) ?? null;
  }

  async setRuntimeSetting(key: string, value: string): Promise<void> {
    this.settings.set(key, value);
  }

  async removeRuntimeSetting(key: string): Promise<void> {
    this.settings.delete(key);
  }

  async getDocumentRecord(id: string): Promise<PlatformDocumentRecord | null> {
    return this.documents.get(id) ?? null;
  }

  async create(
    collection: string,
    document: Partial<PlatformDocumentRecord> & Pick<PlatformDocumentRecord, 'id' | 'data'>,
  ): Promise<PlatformDocumentRecord> {
    const created: PlatformDocumentRecord = {
      ...document,
      collection,
      createdAt: document.createdAt ?? Date.now(),
      updatedAt: Date.now(),
      version: document.version ?? 1,
      _deleted: false,
      _sync: document._sync ?? { pending: true },
    };
    this.documents.set(created.id, created);
    return created;
  }

  async find(collection: string, query: Record<string, unknown> = {}): Promise<PlatformDocumentRecord[]> {
    return Array.from(this.documents.values()).filter((document) => {
      if (document.collection !== collection || document._deleted) {
        return false;
      }

      return Object.entries(query).every(([key, value]) => {
        if (typeof document.data !== 'object' || document.data === null) {
          return false;
        }

        return (document.data as Record<string, unknown>)[key] === value;
      });
    });
  }

  async update(collection: string, id: string, updates: Partial<PlatformDocumentRecord>): Promise<PlatformDocumentRecord> {
    const existing = this.documents.get(id);
    if (!existing || existing.collection !== collection) {
      throw new Error('Document not found');
    }

    const nextData =
      updates.data === undefined
        ? existing.data
        : typeof existing.data === 'string' || typeof updates.data === 'string'
          ? updates.data
          : { ...(existing.data as Record<string, unknown>), ...(updates.data as Record<string, unknown>) };

    const updated: PlatformDocumentRecord = {
      ...existing,
      ...updates,
      data: nextData,
      updatedAt: Date.now(),
      version: (existing.version ?? 1) + 1,
      _sync: updates._sync
        ? { ...existing._sync, ...updates._sync }
        : { pending: true, lastSynced: existing._sync?.lastSynced },
    };
    this.documents.set(id, updated);
    return updated;
  }

  async bulkUpdate(collection: string, documents: PlatformDocumentRecord[]): Promise<void> {
    this.bulkUpdateCalls += 1;
    documents.forEach((document) => {
      this.documents.set(document.id, {
        ...document,
        collection,
        createdAt: typeof document.createdAt === 'number' ? document.createdAt : Date.now(),
        updatedAt: typeof document.updatedAt === 'number' ? document.updatedAt : Date.now(),
      });
    });
  }

  async softDelete(collection: string, id: string): Promise<void> {
    const existing = this.documents.get(id);
    if (!existing || existing.collection !== collection) {
      throw new Error('Document not found');
    }

    this.documents.set(id, {
      ...existing,
      _deleted: true,
      _sync: { pending: true },
      updatedAt: Date.now(),
    });
  }
}

describe('RuntimeBackedDatabase', () => {
  async function exerciseEntrypoint(
    db: RuntimeBackedDatabase<InMemoryRuntime>,
    passphrase: string,
    expectedName: string,
  ): Promise<void> {
    await db.connect();
    const user = await db.createIdentity(passphrase);
    await db.loadIdentity(passphrase, user.id);
    await db.create('projects', { name: expectedName });

    const docs = await db.find('projects');
    expect(docs).toHaveLength(1);
    expect(docs[0]?.data).toEqual({ name: expectedName });
  }

  it('supports local-first identity and CRUD flows on a runtime adapter', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'native-runtime',
      encryption: true,
      runtime,
    });

    await db.connect();

    const user = await db.createIdentity('correct horse battery staple galaxy lantern');
    expect(user.recoveryPhrase.split(' ')).toHaveLength(24);

    const session = await db.loadIdentity('correct horse battery staple galaxy lantern', user.id);
    expect(session.userId).toBe(user.id);
    expect(session.syncEnabled).toBe(false);

    const created = await db.create('notes', { title: 'Hello', status: 'draft' });
    expect(created.data).toEqual({ title: 'Hello', status: 'draft' });

    const updated = await db.update('notes', created.id, { data: { status: 'ready' } });
    expect(updated.data).toEqual({ title: 'Hello', status: 'ready' });

    const docs = await db.find('notes');
    expect(docs).toHaveLength(1);
    expect(docs[0].id).toBe(created.id);
    expect(docs[0].data).toEqual({ title: 'Hello', status: 'ready' });

    await db.delete('notes', created.id);
    expect(await db.find('notes')).toHaveLength(0);
  });

  it('prefers the persisted active session over a stale in-memory cache after an account switch', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'session-cache-runtime',
      encryption: false,
      runtime,
    });

    await runtime.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
    });

    const dbInternal = db as any;
    dbInternal.activeSessionCache = {
      userId: 'user-a',
      token: 'stale-token',
      expiresAt: Date.now() + 60_000,
    };

    await expect(dbInternal.getActiveSession()).resolves.toMatchObject({ userId: 'user-b' });
  });

  it('does not resurrect expired in-memory sessions just because the local key is unlocked', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'expired-cache-runtime',
      encryption: false,
      runtime,
      isOnline: () => true,
    });
    const passphrase = 'correct horse battery staple galaxy lantern';
    const user = await db.createIdentity(passphrase);
    await runtime.clearSession(user.id);

    const sendOperation = vi.fn();
    const dbInternal = db as any;
    dbInternal.realtime = {
      connected: true,
      sendOperation,
    };
    dbInternal.activeSessionCache = {
      userId: user.id,
      token: 'expired-token',
      expiresAt: Date.now() - 1,
    };

    await expect(dbInternal.getActiveSession(user.id)).resolves.toBeNull();
    await db.create('notes', { title: 'Local only' });

    expect(sendOperation).not.toHaveBeenCalled();
  });

  it('ignores legacy plaintext session secrets even when an identity is unlocked', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'runtime-plaintext-session-ignore',
      encryption: true,
      runtime,
    });
    const passphrase = 'storm lantern harbor signal ember atlas';
    const user = await db.createIdentity(passphrase);
    (db as any).activeSessionCache = null;

    await runtime.storeSession({
      userId: user.id,
      token: 'legacy-plaintext-token',
      sessionId: 'legacy-plaintext-session',
      expiresAt: Date.now() + 60_000,
    });

    const session = await (db as any).getActiveSession(user.id);

    expect(session).toMatchObject({ userId: user.id });
    expect(session.token).toBeUndefined();
    expect(session.sessionId).toBeUndefined();
  });

  it('switches accounts through the runtime owner and clears previous runtime transport state', async () => {
    const runtime = new InMemoryRuntime();
    const db = new DesktopDatabase({
      name: 'account-switch-runtime',
      encryption: true,
      runtime,
    });

    await db.connect();
    const passphraseA = 'correct horse battery staple galaxy lantern';
    const passphraseB = 'mercury atlas signal canopy ember willow';
    const userA = await db.createIdentity(passphraseA);
    const userB = await db.createIdentity(passphraseB);
    await db.loadIdentity(passphraseA, userA.id);

    const dbInternal = db as any;
    const disconnect = vi.fn(async () => undefined);
    dbInternal.realtime = { disconnect };
    dbInternal.syncQueue = [{
      operation: 'create',
      data: { id: 'queued-a' },
      timestamp: Date.now(),
      attempts: 0,
      nextAttemptAt: Date.now(),
    }];
    dbInternal.syncQueueUserId = userA.id;

    expect(dbInternal.auth.getLocalEncryptionKey(userA.id)).toEqual(expect.any(String));

    await db.accounts.switchToAccount(userB.id, passphraseB);

    await expect(dbInternal.getActiveSession()).resolves.toMatchObject({ userId: userB.id });
    expect(dbInternal.auth.getLocalEncryptionKey(userA.id)).toBeNull();
    expect(dbInternal.auth.getLocalEncryptionKey(userB.id)).toEqual(expect.any(String));
    expect(dbInternal.syncQueue).toEqual([]);
    expect(dbInternal.syncQueueUserId).toBe(userB.id);
    expect(disconnect).toHaveBeenCalledTimes(1);
  }, 60_000);

  it('logs out one runtime identity without clearing another identity session', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'identity-scoped-logout-runtime',
      encryption: false,
      runtime,
    });

    await runtime.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
    });
    await runtime.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
    });
    (db as any).activeSessionCache = {
      userId: 'user-a',
      token: 'user-a-token',
      expiresAt: Date.now() + 60_000,
    };

    await db.logout('user-a');

    expect(await runtime.getSession('user-a')).toBeNull();
    expect(await runtime.getSession('user-b')).toEqual(expect.objectContaining({ userId: 'user-b' }));
    expect((db as any).activeSessionCache).toBeNull();
  });

  it('publishes realtime operations with the document id, not the collection name', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'runtime-realtime-document-id',
      encryption: false,
      runtime,
      isOnline: () => true,
    });
    const sendOperation = vi.fn();
    (db as any).realtime = {
      connected: true,
      sendOperation,
    };
    (db as any).activeSessionCache = {
      userId: 'user-a',
      token: 'token-1',
      expiresAt: Date.now() + 60_000,
    };

    const created = await db.create('notes', { title: 'Realtime doc' });

    expect(sendOperation).toHaveBeenCalledWith(expect.objectContaining({
      type: 'insert',
      documentId: created.id,
      userId: 'user-a',
      data: expect.objectContaining({
        id: created.id,
        collection: 'notes',
      }),
    }));
  });

  it('keeps queued sync operations pending when a cloud write fails', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'sync-runtime-failure',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await db.connect();
    const passphrase = 'storm lantern harbor signal ember atlas';
    const user = await db.createIdentity(passphrase);
    await db.loadIdentity(passphrase, user.id);

    const cloudCreate = vi.fn().mockRejectedValue(new Error('upstream unavailable'));
    (db as any).cloud = { create: cloudCreate };
    (db as any).activeSessionCache = {
      userId: user.id,
      token: 'token-1',
      sessionId: 'session-1',
      expiresAt: Date.now() + 60_000,
    };

    const created = await db.create('notes', { title: 'Queued' });
    if ((db as any).syncInterval) {
      clearInterval((db as any).syncInterval);
      (db as any).syncInterval = undefined;
    }

    await (db as any).processSyncQueue();

    const stored = await runtime.getDocumentRecord(created.id);
    expect(stored?._sync?.pending).toBe(true);
    expect((db as any).syncQueue).toHaveLength(1);
    expect(cloudCreate).toHaveBeenCalledTimes(1);
  });

  it('prevents overlapping sync queue flushes', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'sync-runtime-overlap',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await db.connect();
    const passphrase = 'mercury atlas signal canopy ember willow';
    const user = await db.createIdentity(passphrase);
    await db.loadIdentity(passphrase, user.id);

    let resolveCreate: (() => void) | undefined;
    const cloudCreate = vi.fn().mockImplementation(() => new Promise<void>((resolve) => {
      resolveCreate = resolve;
    }));
    (db as any).cloud = { create: cloudCreate };
    (db as any).activeSessionCache = {
      userId: user.id,
      token: 'token-1',
      sessionId: 'session-1',
      expiresAt: Date.now() + 60_000,
    };

    const created = await db.create('notes', { title: 'Queued once' });
    if ((db as any).syncInterval) {
      clearInterval((db as any).syncInterval);
      (db as any).syncInterval = undefined;
    }

    const firstFlush = (db as any).processSyncQueue();
    const secondFlush = (db as any).processSyncQueue();
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(cloudCreate).toHaveBeenCalledTimes(1);

    resolveCreate?.();
    await Promise.all([firstFlush, secondFlush]);

    const stored = await runtime.getDocumentRecord(created.id);
    expect(stored?._sync?.pending).toBe(false);
    expect(stored?._sync?.lastSynced).toEqual(expect.any(Number));
    expect((db as any).syncQueue).toHaveLength(0);
  });

  it('coalesces queued sync operations for the same document', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'sync-runtime-coalesce',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await db.connect();
    const passphrase = 'cedar ember atlas signal harbor willow';
    const user = await db.createIdentity(passphrase);
    await db.loadIdentity(passphrase, user.id);

    const cloudCreate = vi.fn().mockResolvedValue(undefined);
    const cloudUpdate = vi.fn().mockResolvedValue(undefined);
    (db as any).cloud = {
      create: cloudCreate,
      update: cloudUpdate,
      delete: vi.fn().mockResolvedValue(undefined),
    };
    (db as any).activeSessionCache = {
      userId: user.id,
      token: 'token-1',
      sessionId: 'session-1',
      expiresAt: Date.now() + 60_000,
    };

    const created = await db.create('notes', { title: 'Draft' });
    await db.update('notes', created.id, { data: { title: 'Published' } });

    expect((db as any).syncQueue).toHaveLength(1);
    expect((db as any).syncQueue[0]).toMatchObject({
      operation: 'create',
      data: {
        id: created.id,
        collection: 'notes',
        data: { title: 'Published' },
      },
    });

    if ((db as any).syncInterval) {
      clearInterval((db as any).syncInterval);
      (db as any).syncInterval = undefined;
    }

    await (db as any).processSyncQueue();

    expect(cloudCreate).toHaveBeenCalledTimes(1);
    expect(cloudCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        id: created.id,
        collection: 'notes',
        data: { title: 'Published' },
      }),
      'token-1',
    );
    expect(cloudUpdate).not.toHaveBeenCalled();
  });

  it('restores a persisted sync queue for the same identity after reloading the runtime', async () => {
    const runtime = new InMemoryRuntime();
    const passphrase = 'aurora ember atlas signal willow harbor';
    const initialDb = new RuntimeBackedDatabase({
      name: 'sync-runtime-persisted-queue',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await initialDb.connect();
    const user = await initialDb.createIdentity(passphrase);
    await initialDb.loadIdentity(passphrase, user.id);

    const failingCloudCreate = vi.fn().mockRejectedValue(new Error('temporary outage'));
    (initialDb as any).cloud = {
      create: failingCloudCreate,
      update: vi.fn().mockResolvedValue(undefined),
      delete: vi.fn().mockResolvedValue(undefined),
    };
    (initialDb as any).activeSessionCache = {
      userId: user.id,
      token: 'token-1',
      sessionId: 'session-1',
      expiresAt: Date.now() + 60_000,
    };

    const created = await initialDb.create('notes', { title: 'Persist me' });
    if ((initialDb as any).syncInterval) {
      clearInterval((initialDb as any).syncInterval);
      (initialDb as any).syncInterval = undefined;
    }

    await (initialDb as any).processSyncQueue();

    const persistedQueue = await runtime.getRuntimeSetting(`runtime-sync-queue:queue:${user.id}`);
    expect(persistedQueue).toContain(created.id);
    expect((initialDb as any).syncQueue).toHaveLength(1);

    const reloadedDb = new RuntimeBackedDatabase({
      name: 'sync-runtime-persisted-queue',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await reloadedDb.connect();
    await reloadedDb.loadIdentity(passphrase, user.id);

    const replayCloudCreate = vi.fn().mockResolvedValue(undefined);
    (reloadedDb as any).cloud = {
      create: replayCloudCreate,
      update: vi.fn().mockResolvedValue(undefined),
      delete: vi.fn().mockResolvedValue(undefined),
    };
    (reloadedDb as any).activeSessionCache = {
      userId: user.id,
      token: 'token-2',
      sessionId: 'session-2',
      expiresAt: Date.now() + 60_000,
    };

    if ((reloadedDb as any).syncInterval) {
      clearInterval((reloadedDb as any).syncInterval);
      (reloadedDb as any).syncInterval = undefined;
    }

    expect((reloadedDb as any).syncQueue).toHaveLength(1);
    expect((reloadedDb as any).syncQueue[0]?.data.id).toBe(created.id);

    await (reloadedDb as any).processSyncQueue();

    expect(replayCloudCreate).toHaveBeenCalledTimes(1);
    expect((reloadedDb as any).syncQueue).toHaveLength(0);
    expect(await runtime.getRuntimeSetting(`runtime-sync-queue:queue:${user.id}`)).toBeNull();
  });

  it('continues flushing other ready sync operations when one document enters retry backoff', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'sync-runtime-backoff-bypass',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await db.connect();
    const passphrase = 'signal harbor ember atlas willow cedar';
    const user = await db.createIdentity(passphrase);
    await db.loadIdentity(passphrase, user.id);

    let firstDocumentId = '';
    const cloudCreate = vi.fn().mockImplementation(async (document: { id: string }) => {
      if (document.id === firstDocumentId) {
        throw new Error('first document still failing');
      }
    });
    (db as any).cloud = {
      create: cloudCreate,
      update: vi.fn().mockResolvedValue(undefined),
      delete: vi.fn().mockResolvedValue(undefined),
    };
    (db as any).activeSessionCache = {
      userId: user.id,
      token: 'token-1',
      sessionId: 'session-1',
      expiresAt: Date.now() + 60_000,
    };

    const first = await db.create('notes', { title: 'First queued' });
    firstDocumentId = first.id;
    const second = await db.create('notes', { title: 'Second queued' });

    if ((db as any).syncInterval) {
      clearInterval((db as any).syncInterval);
      (db as any).syncInterval = undefined;
    }

    await (db as any).processSyncQueue();

    expect(cloudCreate).toHaveBeenCalledTimes(2);
    expect(cloudCreate.mock.calls.map(([document]) => document.id)).toEqual([first.id, second.id]);

    const firstStored = await runtime.getDocumentRecord(first.id);
    const secondStored = await runtime.getDocumentRecord(second.id);
    expect(firstStored?._sync?.pending).toBe(true);
    expect(secondStored?._sync?.pending).toBe(false);

    expect((db as any).syncQueue).toHaveLength(1);
    expect((db as any).syncQueue[0]).toMatchObject({
      operation: 'create',
      attempts: 1,
      data: {
        id: first.id,
        collection: 'notes',
      },
    });
    expect((db as any).syncQueue[0].nextAttemptAt).toBeGreaterThan(Date.now());
  });

  it('clears live runtime state when deleting the current account through the wrapper account manager', async () => {
    const runtime = new InMemoryRuntime();
    const db = new DesktopDatabase({
      name: 'runtime-delete-current-account',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await db.connect();
    const passphrase = 'atlas ember willow harbor signal cedar';
    const user = await db.createIdentity(passphrase);
    await db.loadIdentity(passphrase, user.id);

    (db as any).activeSessionCache = {
      userId: user.id,
      token: 'token-1',
      sessionId: 'session-1',
      expiresAt: Date.now() + 60_000,
    };
    (db as any).syncQueue = [{
      operation: 'create',
      data: { id: 'doc-1', collection: 'notes' },
      timestamp: Date.now(),
      attempts: 0,
      nextAttemptAt: Date.now(),
    }];
    (db as any).syncQueueUserId = user.id;
    (db as any).syncInFlight = true;

    await db.accounts.deleteAccount(user.id);

    expect((db as any).activeSessionCache).toBeNull();
    expect((db as any).syncQueue).toEqual([]);
    expect((db as any).syncQueueUserId).toBeNull();
    expect((db as any).syncInFlight).toBe(false);
    expect((db as any).auth.getLocalEncryptionKey(user.id)).toBeNull();
    expect(await runtime.getSession(user.id)).toBeNull();
    expect(await runtime.loadIdentity(user.id)).toBeNull();
  });

  it('skips bulk persistence when the cloud merge does not change local state', async () => {
    const runtime = new InMemoryRuntime();
    const db = new RuntimeBackedDatabase({
      name: 'sync-runtime-merge-noop',
      encryption: false,
      runtime,
      isOnline: () => true,
    });

    await db.connect();
    const passphrase = 'harbor cedar signal willow ember atlas';
    const user = await db.createIdentity(passphrase);
    await db.loadIdentity(passphrase, user.id);

    const created = await db.create('notes', { title: 'Stable' });
    const stored = await runtime.getDocumentRecord(created.id);
    const cloudFind = vi.fn().mockResolvedValue([stored!]);
    (db as any).cloud = { find: cloudFind };
    (db as any).activeSessionCache = {
      userId: user.id,
      token: 'token-1',
      sessionId: 'session-1',
      expiresAt: Date.now() + 60_000,
    };

    const docs = await db.find('notes');

    expect(docs).toHaveLength(1);
    expect(runtime.bulkUpdateCalls).toBe(0);
    expect(cloudFind).toHaveBeenCalledTimes(1);
  });

  it('powers the expo entrypoint through the shared runtime contract', async () => {
    const expoDb = new ExpoDatabase({
      name: 'expo-runtime',
      encryption: true,
      runtime: new InMemoryRuntime(),
      isOnline: () => false,
    });

    await exerciseEntrypoint(expoDb, 'aurora lantern battery correct horse staple', 'Mobile');
  });

  it('powers the desktop entrypoint through the shared runtime contract', async () => {
    const desktopDb = new DesktopDatabase({
      name: 'desktop-runtime',
      encryption: true,
      runtime: new InMemoryRuntime(),
      isOnline: () => true,
    });

    await exerciseEntrypoint(desktopDb, 'solstice velvet mercury branch harbor ember', 'Desktop');
  });

  it('supports the expo runtime path without browser crypto globals', async () => {
    const originalCrypto = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
    let uuidCounter = 0;

    Object.defineProperty(globalThis, 'crypto', {
      value: undefined,
      configurable: true,
    });

    configureExpoCrypto({
      getRandomValues<T extends Uint8Array>(typedArray: T): T {
        for (let index = 0; index < typedArray.length; index += 1) {
          typedArray[index] = (index + 17) & 0xff;
        }
        return typedArray;
      },
      randomUUID(): string {
        uuidCounter += 1;
        return `00000000-0000-4000-8000-${String(uuidCounter).padStart(12, '0')}`;
      },
    });

    try {
      const expoDb = new ExpoDatabase({
        name: 'expo-no-browser-crypto',
        encryption: true,
        runtime: new InMemoryRuntime(),
        isOnline: () => false,
      });

      await expoDb.connect();
      const user = await expoDb.createIdentity('ember harbor lantern quartz velvet aurora');
      await expoDb.loadIdentity('ember harbor lantern quartz velvet aurora', user.id);
      await expoDb.create('notes', { title: 'Native-safe' });

      const docs = await expoDb.find('notes');
      expect(docs).toHaveLength(1);
      expect(docs[0]?.data).toEqual({ title: 'Native-safe' });
    } finally {
      configureRuntimeCryptoProvider(null);
      if (originalCrypto) {
        Object.defineProperty(globalThis, 'crypto', originalCrypto);
      } else {
        delete (globalThis as Record<string, unknown>).crypto;
      }
    }
  });
});
