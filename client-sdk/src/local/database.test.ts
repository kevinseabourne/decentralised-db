import 'fake-indexeddb/auto';

import { afterEach, describe, expect, it } from 'vitest';

import { LocalDatabase } from './database';

async function deleteDatabase(name: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => resolve();
  });
}

async function storeLegacyDocument(
  db: LocalDatabase,
  document: {
    id: string;
    collection: string;
    data: unknown;
    createdAt?: number;
    updatedAt?: number;
    version?: number;
  },
): Promise<void> {
  const rawDb = (db as unknown as { db?: IDBDatabase | null }).db;
  if (!rawDb) {
    throw new Error('Expected IndexedDB handle to be initialized');
  }

  await new Promise<void>((resolve, reject) => {
    const transaction = rawDb.transaction(['documents'], 'readwrite');
    const store = transaction.objectStore('documents');
    const request = store.put({
      id: document.id,
      collection: document.collection,
      data: document.data,
      createdAt: document.createdAt ?? Date.now(),
      updatedAt: document.updatedAt ?? Date.now(),
      version: document.version ?? 1,
    });

    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    transaction.onerror = () => reject(transaction.error);
    transaction.onabort = () => reject(transaction.error);
  });
}

async function storeRawSession(
  db: LocalDatabase,
  session: { userId: string; expiresAt: number; updatedAt?: number },
): Promise<void> {
  const rawDb = (db as unknown as { db?: IDBDatabase | null }).db;
  if (!rawDb) {
    throw new Error('Expected IndexedDB handle to be initialized');
  }

  await new Promise<void>((resolve, reject) => {
    const transaction = rawDb.transaction(['sessions'], 'readwrite');
    const store = transaction.objectStore('sessions');
    const request = store.put(session);

    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    transaction.onerror = () => reject(transaction.error);
    transaction.onabort = () => reject(transaction.error);
  });
}

describe('LocalDatabase account isolation', () => {
  const createdDatabases: string[] = [];

  afterEach(async () => {
    while (createdDatabases.length > 0) {
      const name = createdDatabases.pop();
      if (name) {
        await deleteDatabase(name);
      }
    }
  });

  it('partitions local documents by active account and removes owned documents on account deletion', async () => {
    const dbName = `local-db-${crypto.randomUUID()}`;
    createdDatabases.push(dbName);

    const db = new LocalDatabase(dbName);
    await db.init();

    await db.storeIdentity({
      id: 'user-a',
      publicKey: 'public-a',
      encryptedPrivateKey: 'encrypted-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await db.storeIdentity({
      id: 'user-b',
      publicKey: 'public-b',
      encryptedPrivateKey: 'encrypted-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });

    await db.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
    });
    const firstDocument = await db.create('notes', {
      data: { title: 'account-a' },
    });

    await db.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
    });
    const secondDocument = await db.create('notes', {
      data: { title: 'account-b' },
    });

    const userBDocuments = await db.find('notes');
    expect(userBDocuments.map((document) => document.id)).toEqual([secondDocument.id]);
    expect(await db.getDocument(firstDocument.id)).toBeNull();

    await db.setRuntimeSetting('runtime-sync-queue:queue:user-a', JSON.stringify([{ id: 'stale-op' }]));

    await db.deleteAccount('user-a');

    const remainingDocuments = await db.find('notes');
    expect(remainingDocuments.map((document) => document.id)).toEqual([secondDocument.id]);
    expect(await db.getDocument(firstDocument.id)).toBeNull();
    expect(await db.getSession('user-a')).toBeNull();
    expect(await db.getRuntimeSetting('runtime-sync-queue:queue:user-a')).toBeNull();
  });

  it('does not let bulkUpdate overwrite documents owned by another account', async () => {
    const dbName = `local-db-${crypto.randomUUID()}`;
    createdDatabases.push(dbName);

    const db = new LocalDatabase(dbName);
    await db.init();

    await db.storeIdentity({
      id: 'user-a',
      publicKey: 'public-a',
      encryptedPrivateKey: 'encrypted-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await db.storeIdentity({
      id: 'user-b',
      publicKey: 'public-b',
      encryptedPrivateKey: 'encrypted-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });

    await db.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 1,
    });
    await db.create('notes', {
      id: 'shared-id',
      data: { title: 'account-a' },
    });

    await db.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
      updatedAt: 2,
    });
    await db.bulkUpdate('notes', [
      {
        id: 'shared-id',
        data: { title: 'account-b-takeover' },
        createdAt: 3,
        updatedAt: 4,
        version: 99,
      },
    ]);

    expect(await db.getDocument('shared-id')).toBeNull();

    await db.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 3,
    });
    expect(await db.getDocument('shared-id')).toEqual({ title: 'account-a' });
  });

  it('does not let create overwrite a document ID owned by another account', async () => {
    const dbName = `local-db-${crypto.randomUUID()}`;
    createdDatabases.push(dbName);

    const db = new LocalDatabase(dbName);
    await db.init();

    await db.storeIdentity({
      id: 'user-a',
      publicKey: 'public-a',
      encryptedPrivateKey: 'encrypted-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await db.storeIdentity({
      id: 'user-b',
      publicKey: 'public-b',
      encryptedPrivateKey: 'encrypted-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });

    await db.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 1,
    });
    await db.create('notes', {
      id: 'shared-id',
      data: { title: 'account-a' },
    });

    await db.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
      updatedAt: 2,
    });
    await expect(db.create('notes', {
      id: 'shared-id',
      data: { title: 'account-b-takeover' },
    })).rejects.toThrow();
    await expect(db.storeDocument('shared-id', 'notes', { title: 'account-b-takeover' })).rejects.toThrow();
    expect(await db.getDocument('shared-id')).toBeNull();

    await db.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 3,
    });
    expect(await db.getDocument('shared-id')).toEqual({ title: 'account-a' });
  });

  it('ignores orphaned stored sessions when resolving the current document owner', async () => {
    const dbName = `local-db-${crypto.randomUUID()}`;
    createdDatabases.push(dbName);

    const db = new LocalDatabase(dbName);
    await db.init();

    await db.storeIdentity({
      id: 'user-live',
      publicKey: 'public-live',
      encryptedPrivateKey: 'encrypted-live',
      recoveryPhraseHash: 'hash-live',
      createdAt: 1,
      devices: [],
    });

    await db.storeSession({
      userId: 'user-live',
      expiresAt: Date.now() + 60_000,
      updatedAt: 1,
    });
    await db.storeSession({
      userId: 'user-ghost',
      expiresAt: Date.now() + 60_000,
      updatedAt: 2,
    });

    const created = await db.create('notes', {
      data: { title: 'kept-with-live-user' },
    });

    expect(created.ownerUserId).toBe('user-live');
  });

  it('ignores expired stored sessions when resolving the current document owner', async () => {
    const dbName = `local-db-${crypto.randomUUID()}`;
    createdDatabases.push(dbName);

    const db = new LocalDatabase(dbName);
    await db.init();

    await db.storeIdentity({
      id: 'user-live',
      publicKey: 'public-live',
      encryptedPrivateKey: 'encrypted-live',
      recoveryPhraseHash: 'hash-live',
      createdAt: 1,
      devices: [],
    });
    await db.storeIdentity({
      id: 'user-expired',
      publicKey: 'public-expired',
      encryptedPrivateKey: 'encrypted-expired',
      recoveryPhraseHash: 'hash-expired',
      createdAt: 2,
      devices: [],
    });

    await db.storeSession({
      userId: 'user-live',
      expiresAt: Date.now() + 60_000,
      updatedAt: 1,
    });
    await db.storeSession({
      userId: 'user-expired',
      expiresAt: Date.now() - 60_000,
      updatedAt: 2,
    });

    const created = await db.create('notes', {
      data: { title: 'kept-with-live-user' },
    });

    expect(created.ownerUserId).toBe('user-live');
  });

  it('does not let future-dated stored sessions win current-account selection', async () => {
    const dbName = `local-db-${crypto.randomUUID()}`;
    createdDatabases.push(dbName);

    const db = new LocalDatabase(dbName);
    await db.init();

    await db.storeIdentity({
      id: 'user-live',
      publicKey: 'public-live',
      encryptedPrivateKey: 'encrypted-live',
      recoveryPhraseHash: 'hash-live',
      createdAt: 1,
      devices: [],
    });
    await db.storeIdentity({
      id: 'user-future',
      publicKey: 'public-future',
      encryptedPrivateKey: 'encrypted-future',
      recoveryPhraseHash: 'hash-future',
      createdAt: 2,
      devices: [],
    });

    const now = Date.now();
    await storeRawSession(db, {
      userId: 'user-future',
      expiresAt: now + 60_000,
      updatedAt: now + 3_600_000,
    });
    await storeRawSession(db, {
      userId: 'user-live',
      expiresAt: now + 60_000,
      updatedAt: now - 1,
    });

    const created = await db.create('notes', {
      data: { title: 'kept-with-live-user' },
    });

    expect(created.ownerUserId).toBe('user-live');
  });

  it('preserves ownerless legacy documents when deleting another account', async () => {
    const dbName = `local-db-${crypto.randomUUID()}`;
    createdDatabases.push(dbName);

    const db = new LocalDatabase(dbName);
    await db.init();

    await db.storeIdentity({
      id: 'user-a',
      publicKey: 'public-a',
      encryptedPrivateKey: 'encrypted-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await db.storeIdentity({
      id: 'user-b',
      publicKey: 'public-b',
      encryptedPrivateKey: 'encrypted-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });
    await db.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
      updatedAt: 10,
    });

    await storeLegacyDocument(db, {
      id: 'legacy-doc',
      collection: 'notes',
      data: { title: 'legacy' },
    });

    await db.deleteAccount('user-a');

    expect(await db.getDocument('legacy-doc')).toEqual({ title: 'legacy' });
  });
});
