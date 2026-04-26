import { afterEach, describe, expect, it, vi } from 'vitest';

import { createDesktopSqliteRuntime } from '../desktop';
import { createExpoSqliteRuntime } from '../expo';
import type { AsyncKeyValueStorage } from '../storage/async-key-value';
import type { AsyncSqliteDatabase } from './sqlite-runtime';

type RowRecord = Record<string, unknown>;

class MemorySecretStore implements AsyncKeyValueStorage {
  private readonly values = new Map<string, string>();

  async getItem(key: string): Promise<string | null> {
    return this.values.get(key) ?? null;
  }

  async setItem(key: string, value: string): Promise<void> {
    this.values.set(key, value);
  }

  async removeItem(key: string): Promise<void> {
    this.values.delete(key);
  }
}

class FakeSqliteDatabase implements AsyncSqliteDatabase {
  readonly identities = new Map<string, RowRecord>();
  readonly keysStore = new Map<string, RowRecord>();
  readonly sessions = new Map<string, RowRecord>();
  readonly runtimeSettings = new Map<string, RowRecord>();
  readonly documents = new Map<string, RowRecord>();

  async execAsync(_sql: string): Promise<void> {}

  async runAsync(sql: string, params: unknown[] = []): Promise<void> {
    const normalized = this.normalize(sql);

    if (normalized.startsWith('INSERT INTO identities')) {
      this.identities.set(String(params[0]), {
        id: params[0],
        public_key: params[1],
        encrypted_private_key: params[2],
        recovery_phrase_hash: params[3],
        created_at: params[4],
        display_name: params[5],
        last_updated: params[6],
        devices_json: params[7],
      });
      return;
    }

    if (normalized.startsWith('INSERT INTO keys_store')) {
      this.keysStore.set(String(params[0]), {
        user_id: params[0],
        salt: params[1],
        encrypted_private_key: params[2],
        encrypted_data_key: params[3],
        local_key: params[4],
      });
      return;
    }

    if (normalized === 'DELETE FROM identities WHERE id = ?') {
      this.identities.delete(String(params[0]));
      return;
    }

    if (normalized === 'DELETE FROM keys_store WHERE user_id = ?') {
      this.keysStore.delete(String(params[0]));
      return;
    }

    if (normalized.startsWith('INSERT INTO sessions')) {
      this.sessions.set(String(params[0]), {
        user_id: params[0],
        expires_at: params[1],
        updated_at: params[2],
      });
      return;
    }

    if (normalized === 'DELETE FROM sessions') {
      this.sessions.clear();
      return;
    }

    if (normalized === 'DELETE FROM sessions WHERE user_id = ?') {
      this.sessions.delete(String(params[0]));
      return;
    }

    if (normalized.startsWith('INSERT INTO runtime_settings')) {
      this.runtimeSettings.set(String(params[0]), {
        key: params[0],
        value: params[1],
        updated_at: params[2],
      });
      return;
    }

    if (normalized.startsWith('DELETE FROM runtime_settings WHERE key = ?')) {
      this.runtimeSettings.delete(String(params[0]));
      return;
    }

    if (normalized.startsWith('INSERT INTO documents') && normalized.includes('ON CONFLICT(id) DO UPDATE SET')) {
      const id = String(params[0]);
      const existing = this.documents.get(id);
      this.documents.set(id, {
        id: params[0],
        collection_name: params[1],
        owner_user_id: existing?.owner_user_id ?? params[2],
        data_json: params[3],
        created_at: params[4],
        updated_at: params[5],
        version: params[6],
        deleted_flag: params[7],
        sync_pending: params[8],
        last_synced: params[9],
      });
      return;
    }

    if (normalized.startsWith('INSERT INTO documents')) {
      const id = String(params[0]);
      if (this.documents.has(id)) {
        throw new Error('UNIQUE constraint failed: documents.id');
      }
      this.documents.set(id, {
        id: params[0],
        collection_name: params[1],
        owner_user_id: params[2],
        data_json: params[3],
        created_at: params[4],
        updated_at: params[5],
        version: params[6],
        deleted_flag: params[7],
        sync_pending: params[8],
        last_synced: params[9],
      });
      return;
    }

    if (normalized.startsWith('UPDATE documents SET collection_name = ?')) {
      const id = String(params[7]);
      const existing = this.documents.get(id);
      if (!existing) {
        throw new Error('Document not found');
      }

      this.documents.set(id, {
        ...existing,
        collection_name: params[0],
        data_json: params[1],
        updated_at: params[2],
        version: params[3],
        deleted_flag: params[4],
        sync_pending: params[5],
        last_synced: params[6],
      });
      return;
    }

    if (normalized.startsWith('UPDATE documents SET deleted_flag = 1')) {
      const id = String(params[1]);
      const existing = this.documents.get(id);
      if (!existing) {
        throw new Error('Document not found');
      }

      this.documents.set(id, {
        ...existing,
        deleted_flag: 1,
        updated_at: params[0],
        sync_pending: 1,
      });
      return;
    }

    if (normalized === 'DELETE FROM documents WHERE owner_user_id = ?') {
      for (const [id, row] of this.documents.entries()) {
        if (row.owner_user_id === params[0]) {
          this.documents.delete(id);
        }
      }
      return;
    }

    if (normalized === 'DELETE FROM documents WHERE owner_user_id IS NULL') {
      for (const [id, row] of this.documents.entries()) {
        if (row.owner_user_id == null) {
          this.documents.delete(id);
        }
      }
      return;
    }

    throw new Error(`Unsupported SQL in test fake: ${normalized}`);
  }

  async getFirstAsync<T>(sql: string, params: unknown[] = []): Promise<T | null> {
    const normalized = this.normalize(sql);

    if (normalized === 'SELECT * FROM identities WHERE id = ?') {
      return (this.identities.get(String(params[0])) as T | undefined) ?? null;
    }

    if (normalized === 'SELECT * FROM identities WHERE recovery_phrase_hash = ?') {
      return (
        Array.from(this.identities.values()).find(
          (row) => row.recovery_phrase_hash === params[0],
        ) as T | undefined
      ) ?? null;
    }

    if (normalized === 'SELECT COUNT(*) AS count FROM identities') {
      return ({ count: this.identities.size } as T) ?? null;
    }

    if (normalized === 'SELECT * FROM keys_store WHERE user_id = ?') {
      return (this.keysStore.get(String(params[0])) as T | undefined) ?? null;
    }

    if (normalized === 'SELECT * FROM sessions WHERE user_id = ?') {
      return (this.sessions.get(String(params[0])) as T | undefined) ?? null;
    }

    if (normalized.includes('FROM sessions') && normalized.includes('ORDER BY')) {
      const now = Number(params[0]);
      return (
        Array.from(this.sessions.values())
          .filter((row) => Number(row.expires_at) > now)
          .sort((left, right) => Number(right.updated_at ?? right.expires_at) - Number(left.updated_at ?? left.expires_at))[0] as
          | T
          | undefined
      ) ?? null;
    }

    if (normalized === 'SELECT * FROM runtime_settings WHERE key = ?') {
      return (this.runtimeSettings.get(String(params[0])) as T | undefined) ?? null;
    }

    if (normalized === 'SELECT * FROM documents WHERE id = ?') {
      return (this.documents.get(String(params[0])) as T | undefined) ?? null;
    }

    throw new Error(`Unsupported SQL in test fake: ${normalized}`);
  }

  async getAllAsync<T>(sql: string, params: unknown[] = []): Promise<T[]> {
    const normalized = this.normalize(sql);

    if (normalized === 'SELECT * FROM identities ORDER BY COALESCE(last_updated, created_at) DESC') {
      return Array.from(this.identities.values()) as T[];
    }

    if (normalized === 'SELECT * FROM sessions') {
      return Array.from(this.sessions.values()) as T[];
    }

    if (normalized.includes('FROM sessions') && normalized.includes('WHERE expires_at > ?')) {
      const now = Number(params[0]);
      return Array.from(this.sessions.values())
        .filter((row) => Number(row.expires_at) > now)
        .sort((left, right) => Number(right.updated_at ?? right.expires_at) - Number(left.updated_at ?? left.expires_at)) as T[];
    }

    if (normalized === 'SELECT * FROM documents WHERE collection_name = ? AND deleted_flag = 0 ORDER BY updated_at DESC') {
      return Array.from(this.documents.values()).filter(
        (row) => row.collection_name === params[0] && Number(row.deleted_flag) === 0,
      ) as T[];
    }

    throw new Error(`Unsupported SQL in test fake: ${normalized}`);
  }

  private normalize(sql: string): string {
    return sql.replace(/\s+/g, ' ').trim();
  }
}

describe('SqlitePlatformRuntime', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('persists identities, documents, and runtime settings in SQLite-backed storage', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createExpoSqliteRuntime({ database });

    await runtime.init();

    await runtime.storeIdentity({
      id: 'user-1',
      publicKey: 'pubkey',
      encryptedPrivateKey: 'cipher',
      recoveryPhraseHash: 'hash',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeKeys('user-1', {
      salt: 'salt',
      encryptedPrivateKey: 'cipher',
      encryptedDataKey: 'data-key',
    });
    await runtime.storeSession({
      userId: 'user-1',
      expiresAt: Date.now() + 60_000,
      updatedAt: 10,
    });
    await runtime.setRuntimeSetting('device-id', 'device-1');

    const created = await runtime.create('notes', {
      id: 'doc-1',
      data: { title: 'Hello' },
    });
    expect(created.collection).toBe('notes');

    const updated = await runtime.update('notes', 'doc-1', {
      data: { status: 'draft' },
    });
    expect(updated.data).toEqual({ title: 'Hello', status: 'draft' });

    const docs = await runtime.find('notes', { status: 'draft' });
    expect(docs).toHaveLength(1);

    await runtime.update('notes', 'doc-1', {
      data: { details: { rank: 2 } },
    });
    const nestedDocs = await runtime.find('notes', { 'details.rank': { $gte: 2 } });
    expect(nestedDocs.map((document) => document.id)).toEqual(['doc-1']);

    const immutableFieldAttempt = await runtime.update('notes', 'doc-1', {
      id: 'evil-id',
      collection: 'other',
      createdAt: 999,
      data: { status: 'reviewed' },
    });
    expect(immutableFieldAttempt.id).toBe('doc-1');
    expect(immutableFieldAttempt.collection).toBe('notes');
    expect(immutableFieldAttempt.createdAt).toBe(created.createdAt);

    expect(await runtime.getRuntimeSetting('device-id')).toBe('device-1');
    expect((await runtime.loadIdentity('user-1'))?.publicKey).toBe('pubkey');
    expect((await runtime.loadKeys('user-1'))?.salt).toBe('salt');
  });

  it('keeps session secrets out of SQLite rows when a secure store is supplied', async () => {
    const database = new FakeSqliteDatabase();
    const secretStorage = new MemorySecretStore();
    const runtime = createDesktopSqliteRuntime({
      database,
      secretStorage,
    });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-1',
      publicKey: 'pubkey',
      encryptedPrivateKey: 'cipher',
      recoveryPhraseHash: 'hash',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeSession({
      userId: 'user-1',
      sealedToken: 'sealed-token',
      sealedSessionId: 'sealed-session-id',
      expiresAt: Date.now() + 60_000,
    });

    const rawSessionRow = database.sessions.get('user-1');
    expect(rawSessionRow).toBeDefined();
    expect(rawSessionRow).not.toHaveProperty('sealedToken');
    expect(await secretStorage.getItem('decentralised-db-desktop:session:user-1:sealed-token')).toBe('sealed-token');

    const session = await runtime.getSession('user-1');
    expect(session?.sealedToken).toBe('sealed-token');
    expect(session?.sealedSessionId).toBe('sealed-session-id');

    await runtime.clearSession();
    expect(await runtime.getSession('user-1')).toBeNull();
    expect(await secretStorage.getItem('decentralised-db-desktop:session:user-1:sealed-token')).toBeNull();
  });

  it('rejects plaintext session secrets before they reach SQLite or secret storage', async () => {
    const database = new FakeSqliteDatabase();
    const secretStorage = new MemorySecretStore();
    const runtime = createDesktopSqliteRuntime({
      database,
      secretStorage,
    });

    await runtime.init();
    await expect(runtime.storeSession({
      userId: 'user-1',
      token: 'plain-token',
      sessionId: 'plain-session',
      expiresAt: Date.now() + 60_000,
    })).rejects.toThrow('SQLite runtime refuses to persist plaintext session secrets');

    expect(database.sessions.has('user-1')).toBe(false);
    expect(await secretStorage.getItem('decentralised-db-desktop:session:user-1:token')).toBeNull();
  });

  it('isolates document rows per account and removes owned rows on deleteAccount', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-a',
      publicKey: 'pub-a',
      encryptedPrivateKey: 'cipher-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeIdentity({
      id: 'user-b',
      publicKey: 'pub-b',
      encryptedPrivateKey: 'cipher-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });

    await runtime.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 10,
    });
    await runtime.create('records', {
      id: 'doc-a',
      data: { label: 'record-a' },
    });

    await runtime.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
      updatedAt: 20,
    });
    await runtime.setRuntimeSetting('runtime-sync-queue:queue:user-b', JSON.stringify([{ id: 'pending-op' }]));
    await runtime.create('records', {
      id: 'doc-b',
      data: { label: 'record-b' },
    });

    await expect(runtime.getDocumentRecord('doc-a')).resolves.toBeNull();
    await expect(runtime.find('records')).resolves.toEqual([
      expect.objectContaining({ id: 'doc-b' }),
    ]);

    await runtime.deleteAccount('user-b');
    expect(database.documents.has('doc-b')).toBe(false);
    expect(database.documents.has('doc-a')).toBe(true);
    expect(await runtime.getSession('user-b')).toBeNull();
    expect(await runtime.getRuntimeSetting('runtime-sync-queue:queue:user-b')).toBeNull();
  });

  it('does not let SQLite bulkUpdate overwrite documents owned by another account', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-a',
      publicKey: 'pub-a',
      encryptedPrivateKey: 'cipher-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeIdentity({
      id: 'user-b',
      publicKey: 'pub-b',
      encryptedPrivateKey: 'cipher-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });

    await runtime.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 10,
    });
    await runtime.create('records', {
      id: 'shared-id',
      data: { label: 'record-a' },
    });

    await runtime.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
      updatedAt: 20,
    });
    await runtime.bulkUpdate('records', [
      {
        id: 'shared-id',
        collection: 'records',
        data: { label: 'record-b-takeover' },
        createdAt: 3,
        updatedAt: 4,
        version: 99,
      },
    ]);

    const rawDocument = database.documents.get('shared-id');
    expect(rawDocument?.owner_user_id).toBe('user-a');
    expect(JSON.parse(String(rawDocument?.data_json))).toEqual({ label: 'record-a' });
    await expect(runtime.getDocumentRecord('shared-id')).resolves.toBeNull();

    await runtime.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 30,
    });
    await expect(runtime.getDocumentRecord('shared-id')).resolves.toEqual(
      expect.objectContaining({ data: { label: 'record-a' } }),
    );
  });

  it('does not let SQLite create overwrite a document ID owned by another account', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-a',
      publicKey: 'pub-a',
      encryptedPrivateKey: 'cipher-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeIdentity({
      id: 'user-b',
      publicKey: 'pub-b',
      encryptedPrivateKey: 'cipher-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });

    await runtime.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 10,
    });
    await runtime.create('records', {
      id: 'shared-id',
      data: { label: 'record-a' },
    });

    await runtime.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
      updatedAt: 20,
    });
    await expect(runtime.create('records', {
      id: 'shared-id',
      data: { label: 'record-b-takeover' },
    })).rejects.toThrow();
    await expect(runtime.getDocumentRecord('shared-id')).resolves.toBeNull();

    await runtime.storeSession({
      userId: 'user-a',
      expiresAt: Date.now() + 60_000,
      updatedAt: 30,
    });
    await expect(runtime.getDocumentRecord('shared-id')).resolves.toEqual(
      expect.objectContaining({ data: { label: 'record-a' } }),
    );
  });

  it('orders SQLite sessions by logical recency when writes share the same millisecond', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    const now = Date.now();
    vi.spyOn(Date, 'now').mockReturnValue(now);
    await runtime.storeIdentity({
      id: 'user-a',
      publicKey: 'pub-a',
      encryptedPrivateKey: 'cipher-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: now,
      devices: [],
    });
    await runtime.storeIdentity({
      id: 'user-b',
      publicKey: 'pub-b',
      encryptedPrivateKey: 'cipher-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: now,
      devices: [],
    });

    await runtime.storeSession({
      userId: 'user-a',
      expiresAt: now + 60_000,
      updatedAt: now,
    });
    await runtime.storeSession({
      userId: 'user-b',
      expiresAt: now + 60_000,
      updatedAt: now,
    });

    expect((await runtime.getSession())?.userId).toBe('user-b');
  });

  it('ignores orphaned stored sessions when resolving SQLite document ownership', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-live',
      publicKey: 'pub-live',
      encryptedPrivateKey: 'cipher-live',
      recoveryPhraseHash: 'hash-live',
      createdAt: 1,
      devices: [],
    });

    await runtime.storeSession({
      userId: 'user-live',
      expiresAt: Date.now() + 60_000,
      updatedAt: 1,
    });
    await runtime.storeSession({
      userId: 'user-ghost',
      expiresAt: Date.now() + 60_000,
      updatedAt: 2,
    });

    const created = await runtime.create('records', {
      id: 'doc-live',
      data: { label: 'safe-owner' },
    });

    expect(database.documents.get(created.id)?.owner_user_id).toBe('user-live');
  });

  it('ignores expired stored sessions when resolving SQLite document ownership', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-live',
      publicKey: 'pub-live',
      encryptedPrivateKey: 'cipher-live',
      recoveryPhraseHash: 'hash-live',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeIdentity({
      id: 'user-expired',
      publicKey: 'pub-expired',
      encryptedPrivateKey: 'cipher-expired',
      recoveryPhraseHash: 'hash-expired',
      createdAt: 2,
      devices: [],
    });

    await runtime.storeSession({
      userId: 'user-live',
      expiresAt: Date.now() + 60_000,
      updatedAt: 1,
    });
    await runtime.storeSession({
      userId: 'user-expired',
      expiresAt: Date.now() - 60_000,
      updatedAt: 2,
    });

    const created = await runtime.create('records', {
      id: 'doc-live',
      data: { label: 'safe-owner' },
    });

    expect(database.documents.get(created.id)?.owner_user_id).toBe('user-live');
  });

  it('does not let future-dated SQLite sessions win current-account selection', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-live',
      publicKey: 'pub-live',
      encryptedPrivateKey: 'cipher-live',
      recoveryPhraseHash: 'hash-live',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeIdentity({
      id: 'user-future',
      publicKey: 'pub-future',
      encryptedPrivateKey: 'cipher-future',
      recoveryPhraseHash: 'hash-future',
      createdAt: 2,
      devices: [],
    });

    const now = Date.now();
    database.sessions.set('user-future', {
      user_id: 'user-future',
      expires_at: now + 60_000,
      updated_at: now + 3_600_000,
    });
    database.sessions.set('user-live', {
      user_id: 'user-live',
      expires_at: now + 60_000,
      updated_at: now - 1,
    });

    const created = await runtime.create('records', {
      id: 'doc-live',
      data: { label: 'safe-owner' },
    });

    expect(database.documents.get(created.id)?.owner_user_id).toBe('user-live');
  });

  it('preserves ownerless legacy SQLite rows when deleting another account', async () => {
    const database = new FakeSqliteDatabase();
    const runtime = createDesktopSqliteRuntime({ database });

    await runtime.init();
    await runtime.storeIdentity({
      id: 'user-a',
      publicKey: 'pub-a',
      encryptedPrivateKey: 'cipher-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: 1,
      devices: [],
    });
    await runtime.storeIdentity({
      id: 'user-b',
      publicKey: 'pub-b',
      encryptedPrivateKey: 'cipher-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: 2,
      devices: [],
    });
    await runtime.storeSession({
      userId: 'user-b',
      expiresAt: Date.now() + 60_000,
      updatedAt: 10,
    });

    database.documents.set('legacy-doc', {
      id: 'legacy-doc',
      collection_name: 'records',
      owner_user_id: null,
      data_json: JSON.stringify({ label: 'legacy' }),
      created_at: 1,
      updated_at: 1,
      version: 1,
      deleted_flag: 0,
      sync_pending: 0,
      last_synced: null,
    });

    await runtime.deleteAccount('user-a');

    expect(database.documents.has('legacy-doc')).toBe(true);
  });
});
