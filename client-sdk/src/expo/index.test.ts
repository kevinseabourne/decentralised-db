import { describe, expect, it } from 'vitest';

import {
  createExpoAuthSessionClient,
  createExpoDatabaseAsync,
  createExpoSecureStoreAdapter,
} from './index';
import type { AsyncSqliteDatabase } from '../native/sqlite-runtime';

type RowRecord = Record<string, unknown>;

class FakeSecureStoreModule {
  private readonly values = new Map<string, string>();

  async getItemAsync(key: string): Promise<string | null> {
    return this.values.get(key) ?? null;
  }

  async setItemAsync(key: string, value: string): Promise<void> {
    this.values.set(key, value);
  }

  async deleteItemAsync(key: string): Promise<void> {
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

    if (normalized.startsWith('INSERT INTO documents')) {
      this.documents.set(String(params[0]), {
        id: params[0],
        collection_name: params[1],
        data_json: params[2],
        created_at: params[3],
        updated_at: params[4],
        version: params[5],
        deleted_flag: params[6],
        sync_pending: params[7],
        last_synced: params[8],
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

    if (normalized === 'SELECT * FROM documents WHERE collection_name = ? AND deleted_flag = 0 ORDER BY updated_at DESC') {
      return Array.from(this.documents.values()).filter(
        (row) => row.collection_name === params[0] && row.deleted_flag === 0,
      ) as T[];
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

    throw new Error(`Unsupported SQL in test fake: ${normalized}`);
  }

  private normalize(sql: string): string {
    return sql.replace(/\s+/g, ' ').trim();
  }
}

describe('Expo native adapters', () => {
  it('creates a secure-store backed auth client', async () => {
    const secureStore = new FakeSecureStoreModule();
    const auth = createExpoAuthSessionClient({
      secureStore,
      name: 'expo-auth',
      cryptoModule: {
        getRandomValues<T extends Uint8Array>(typedArray: T): T {
          typedArray.fill(7);
          return typedArray;
        },
        randomUUID(): string {
          return '11111111-1111-4111-8111-111111111111';
        },
      },
    });

    await auth.connect();
    const user = await auth.createIdentity('correct horse battery staple galaxy lantern');
    const session = await auth.loadIdentity('correct horse battery staple galaxy lantern', user.id);
    const persistedState = await secureStore.getItemAsync('expo-auth:auth-state:v1');

    expect(user.id).toMatch(/^id_/);
    expect(session.userId).toBe(user.id);
    expect(persistedState).not.toBeNull();
    expect(JSON.parse(persistedState!)).toMatchObject({
      identities: {
        [user.id]: expect.objectContaining({ id: user.id }),
      },
      sessions: {
        [user.id]: expect.objectContaining({ userId: user.id }),
      },
    });
  });

  it('builds an ExpoDatabase from Expo modules', async () => {
    const secureStore = new FakeSecureStoreModule();
    const sqlite = new FakeSqliteDatabase();
    const opened: Array<{ name: string; options: unknown; directory: unknown }> = [];

    const db = await createExpoDatabaseAsync({
      name: 'expo-db',
      encryption: true,
      sqliteModule: {
        async openDatabaseAsync(name: string, options?: unknown, directory?: string) {
          opened.push({ name, options, directory });
          return sqlite;
        },
      },
      databaseName: 'expo-test.db',
      secureStore,
      cryptoModule: {
        getRandomValues<T extends Uint8Array>(typedArray: T): T {
          typedArray.fill(9);
          return typedArray;
        },
        randomUUID(): string {
          return '22222222-2222-4222-8222-222222222222';
        },
      },
    });

    await db.connect();
    const user = await db.createIdentity('correct horse battery staple galaxy lantern');
    await db.loadIdentity('correct horse battery staple galaxy lantern', user.id);
    const created = await db.create('notes', { title: 'Hello from Expo' });

    expect(opened).toEqual([{ name: 'expo-test.db', options: undefined, directory: undefined }]);
    expect(created.id).toBe('22222222-2222-4222-8222-222222222222');
    expect(created.data).toEqual({ title: 'Hello from Expo' });
  });

  it('creates a direct secure store adapter', async () => {
    const secureStore = new FakeSecureStoreModule();
    const adapter = createExpoSecureStoreAdapter(secureStore);

    await adapter.setItem('token', 'value');
    expect(await adapter.getItem('token')).toBe('value');
    await adapter.removeItem('token');
    expect(await adapter.getItem('token')).toBeNull();
  });
});
