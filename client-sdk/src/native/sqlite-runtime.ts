import type { Session, StoredIdentity } from '../local/database';
import type {
  PlatformDocumentRecord,
  PlatformKeysRecord,
  PlatformLocalRuntime,
} from '../platform/runtime';
import type { AsyncKeyValueStorage } from '../storage/async-key-value';
import { getSessionSortRank, nextSessionUpdatedAt } from '../utils/session-recency';

const SYNC_QUEUE_RUNTIME_STORAGE_KEY_PREFIX = 'runtime-sync-queue:queue:';

function assertNoPlaintextSessionSecrets(session: Session): void {
  if (session.token || session.sessionId || session.encryptionKey) {
    throw new Error('SQLite runtime refuses to persist plaintext session secrets; store sealed session values instead');
  }
}

export interface AsyncSqliteDatabase {
  execAsync(sql: string): Promise<void>;
  runAsync(sql: string, params?: unknown[]): Promise<void>;
  getFirstAsync<T>(sql: string, params?: unknown[]): Promise<T | null>;
  getAllAsync<T>(sql: string, params?: unknown[]): Promise<T[]>;
}

export interface SqlitePlatformRuntimeConfig {
  database: AsyncSqliteDatabase;
  namespace?: string;
  secretStorage?: AsyncKeyValueStorage;
}

interface IdentityRow {
  id: string;
  public_key: string;
  encrypted_private_key: string;
  recovery_phrase_hash: string;
  created_at: number;
  display_name: string | null;
  last_updated: number | null;
  devices_json: string;
}

interface KeysRow {
  user_id: string;
  salt: string;
  encrypted_private_key: string;
  encrypted_data_key: string | null;
  local_key: string | null;
}

interface SessionRow {
  user_id: string;
  expires_at: number;
  updated_at: number | null;
}

interface SettingRow {
  key: string;
  value: string;
  updated_at: number;
}

interface DocumentRow {
  id: string;
  collection_name: string;
  owner_user_id: string | null;
  data_json: string;
  created_at: number;
  updated_at: number;
  version: number;
  deleted_flag: number;
  sync_pending: number;
  last_synced: number | null;
}

export class SqlitePlatformRuntime
  implements PlatformLocalRuntime<StoredIdentity, PlatformKeysRecord, Session, PlatformDocumentRecord>
{
  private readonly database: AsyncSqliteDatabase;
  private readonly namespace: string;
  private readonly secretStorage?: AsyncKeyValueStorage;
  private initialized = false;

  constructor(config: SqlitePlatformRuntimeConfig) {
    this.database = config.database;
    this.namespace = config.namespace ?? 'decentralised-db-native';
    this.secretStorage = config.secretStorage;
  }

  async init(): Promise<void> {
    if (this.initialized) {
      return;
    }

    await this.database.execAsync(`
      CREATE TABLE IF NOT EXISTS identities (
        id TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        encrypted_private_key TEXT NOT NULL,
        recovery_phrase_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        display_name TEXT,
        last_updated INTEGER,
        devices_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS keys_store (
        user_id TEXT PRIMARY KEY,
        salt TEXT NOT NULL,
        encrypted_private_key TEXT NOT NULL,
        encrypted_data_key TEXT,
        local_key TEXT
      );
      CREATE TABLE IF NOT EXISTS sessions (
        user_id TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL,
        updated_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS runtime_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS documents (
        id TEXT PRIMARY KEY,
        collection_name TEXT NOT NULL,
        owner_user_id TEXT,
        data_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        version INTEGER NOT NULL,
        deleted_flag INTEGER NOT NULL DEFAULT 0,
        sync_pending INTEGER NOT NULL DEFAULT 1,
        last_synced INTEGER
      );
      CREATE INDEX IF NOT EXISTS idx_documents_collection ON documents(collection_name);
      CREATE INDEX IF NOT EXISTS idx_documents_collection_deleted ON documents(collection_name, deleted_flag);
      CREATE INDEX IF NOT EXISTS idx_runtime_settings_updated_at ON runtime_settings(updated_at);
    `);

    try {
      await this.database.runAsync('ALTER TABLE documents ADD COLUMN owner_user_id TEXT');
    } catch {
      // Existing databases may already have the column; SQLite duplicate-column errors are safe to ignore.
    }

    await this.database.execAsync('CREATE INDEX IF NOT EXISTS idx_documents_owner ON documents(owner_user_id);');

    this.initialized = true;
  }

  async storeIdentity(identity: StoredIdentity): Promise<void> {
    await this.init();
    await this.database.runAsync(
      `
        INSERT INTO identities (
          id,
          public_key,
          encrypted_private_key,
          recovery_phrase_hash,
          created_at,
          display_name,
          last_updated,
          devices_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          public_key = excluded.public_key,
          encrypted_private_key = excluded.encrypted_private_key,
          recovery_phrase_hash = excluded.recovery_phrase_hash,
          created_at = excluded.created_at,
          display_name = excluded.display_name,
          last_updated = excluded.last_updated,
          devices_json = excluded.devices_json
      `,
      [
        identity.id,
        identity.publicKey,
        identity.encryptedPrivateKey,
        identity.recoveryPhraseHash,
        identity.createdAt,
        identity.displayName ?? null,
        identity.lastUpdated ?? null,
        JSON.stringify(identity.devices ?? []),
      ],
    );
  }

  async loadIdentity(id: string): Promise<StoredIdentity | null> {
    await this.init();
    const row = await this.database.getFirstAsync<IdentityRow>(
      'SELECT * FROM identities WHERE id = ?',
      [id],
    );
    return row ? this.deserializeIdentity(row) : null;
  }

  async listIdentities(): Promise<StoredIdentity[]> {
    await this.init();
    const rows = await this.database.getAllAsync<IdentityRow>(
      'SELECT * FROM identities ORDER BY COALESCE(last_updated, created_at) DESC',
    );
    return rows.map((row) => this.deserializeIdentity(row));
  }

  async findIdentityByRecoveryPhraseHash(recoveryPhraseHash: string): Promise<StoredIdentity | null> {
    await this.init();
    const row = await this.database.getFirstAsync<IdentityRow>(
      'SELECT * FROM identities WHERE recovery_phrase_hash = ?',
      [recoveryPhraseHash],
    );
    return row ? this.deserializeIdentity(row) : null;
  }

  async hasIdentity(): Promise<boolean> {
    await this.init();
    const row = await this.database.getFirstAsync<{ count: number }>(
      'SELECT COUNT(*) AS count FROM identities',
    );
    return (row?.count ?? 0) > 0;
  }

  async storeKeys(userId: string, keys: Omit<PlatformKeysRecord, 'userId'> | PlatformKeysRecord): Promise<void> {
    await this.init();
    const normalizedKeys = 'userId' in keys ? keys : { userId, ...keys };
    await this.database.runAsync(
      `
        INSERT INTO keys_store (
          user_id,
          salt,
          encrypted_private_key,
          encrypted_data_key,
          local_key
        ) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
          salt = excluded.salt,
          encrypted_private_key = excluded.encrypted_private_key,
          encrypted_data_key = excluded.encrypted_data_key,
          local_key = excluded.local_key
      `,
      [
        normalizedKeys.userId,
        normalizedKeys.salt,
        normalizedKeys.encryptedPrivateKey,
        normalizedKeys.encryptedDataKey ?? null,
        normalizedKeys.localKey ?? null,
      ],
    );
  }

  async loadKeys(userId: string): Promise<PlatformKeysRecord | null> {
    await this.init();
    const row = await this.database.getFirstAsync<KeysRow>(
      'SELECT * FROM keys_store WHERE user_id = ?',
      [userId],
    );
    if (!row) {
      return null;
    }

    return {
      userId: row.user_id,
      salt: row.salt,
      encryptedPrivateKey: row.encrypted_private_key,
      encryptedDataKey: row.encrypted_data_key ?? undefined,
      localKey: row.local_key ?? undefined,
    };
  }

  async deleteIdentity(id: string): Promise<void> {
    await this.init();
    await this.database.runAsync('DELETE FROM identities WHERE id = ?', [id]);
  }

  async deleteKeys(userId: string): Promise<void> {
    await this.init();
    await this.database.runAsync('DELETE FROM keys_store WHERE user_id = ?', [userId]);
  }

  async storeSession(session: Session): Promise<void> {
    await this.init();
    assertNoPlaintextSessionSecrets(session);
    const now = Date.now();
    const currentActiveSession = await this.getSession();
    const persistedSession: Session = {
      ...session,
      updatedAt: nextSessionUpdatedAt(session, currentActiveSession, now),
    };

    await this.database.runAsync(
      `
        INSERT INTO sessions (user_id, expires_at, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
          expires_at = excluded.expires_at,
          updated_at = excluded.updated_at
      `,
      [
        persistedSession.userId,
        persistedSession.expiresAt,
        persistedSession.updatedAt ?? null,
      ],
    );

    await this.persistSessionSecrets(persistedSession);
  }

  async getSession(userId?: string): Promise<Session | null> {
    await this.init();
    const now = Date.now();

    if (userId) {
      const row = await this.database.getFirstAsync<SessionRow>(
        'SELECT * FROM sessions WHERE user_id = ?',
        [userId],
      );
      if (!row || row.expires_at <= now) {
        return null;
      }

      const identity = await this.loadIdentity(row.user_id);
      return identity ? this.hydrateSession(row) : null;
    }

    const rows = await this.database.getAllAsync<SessionRow>(
      `
        SELECT *
        FROM sessions
        WHERE expires_at > ?
      `,
      [now],
    );
    rows.sort((left, right) => (
      getSessionSortRank({ updatedAt: right.updated_at ?? undefined }, now) -
      getSessionSortRank({ updatedAt: left.updated_at ?? undefined }, now)
    ));
    for (const row of rows) {
      const identity = await this.loadIdentity(row.user_id);
      if (identity) {
        return this.hydrateSession(row);
      }
    }

    return null;
  }

  async clearSession(userId?: string): Promise<void> {
    await this.init();
    if (userId) {
      await this.database.runAsync('DELETE FROM sessions WHERE user_id = ?', [userId]);
      await this.clearSessionSecrets(userId);
      return;
    }

    const rows = await this.database.getAllAsync<SessionRow>('SELECT * FROM sessions');
    await this.database.runAsync('DELETE FROM sessions');
    await Promise.all(rows.map((row) => this.clearSessionSecrets(row.user_id)));
  }

  async getRuntimeSetting(key: string): Promise<string | null> {
    await this.init();
    const row = await this.database.getFirstAsync<SettingRow>(
      'SELECT * FROM runtime_settings WHERE key = ?',
      [key],
    );
    return row?.value ?? null;
  }

  async setRuntimeSetting(key: string, value: string): Promise<void> {
    await this.init();
    await this.database.runAsync(
      `
        INSERT INTO runtime_settings (key, value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET
          value = excluded.value,
          updated_at = excluded.updated_at
      `,
      [key, value, Date.now()],
    );
  }

  async removeRuntimeSetting(key: string): Promise<void> {
    await this.init();
    await this.database.runAsync('DELETE FROM runtime_settings WHERE key = ?', [key]);
  }

  createRuntimeStorage(namespace = 'runtime'): AsyncKeyValueStorage {
    return {
      getItem: (key) => this.getRuntimeSetting(`${namespace}:${key}`),
      setItem: (key, value) => this.setRuntimeSetting(`${namespace}:${key}`, value),
      removeItem: (key) => this.removeRuntimeSetting(`${namespace}:${key}`),
    };
  }

  async getDocumentRecord(id: string): Promise<PlatformDocumentRecord | null> {
    await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(ownerUserId);
    const row = await this.database.getFirstAsync<DocumentRow>(
      'SELECT * FROM documents WHERE id = ?',
      [id],
    );
    if (!row || !this.documentOwnedByAccount(row, ownerUserId, allowLegacyDocuments)) {
      return null;
    }
    return this.deserializeDocument(row);
  }

  async create(
    collection: string,
    document: Partial<PlatformDocumentRecord> & Pick<PlatformDocumentRecord, 'id' | 'data'>,
  ): Promise<PlatformDocumentRecord> {
    await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const created: PlatformDocumentRecord = {
      ...document,
      id: document.id,
      collection,
      data: document.data,
      createdAt: document.createdAt ?? Date.now(),
      updatedAt: Date.now(),
      version: document.version ?? 1,
      _deleted: false,
      _sync: document._sync ?? { pending: true },
    };

    await this.database.runAsync(
      `
        INSERT INTO documents (
          id,
          collection_name,
          owner_user_id,
          data_json,
          created_at,
          updated_at,
          version,
          deleted_flag,
          sync_pending,
          last_synced
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `,
      [
        created.id,
        created.collection,
        ownerUserId,
        JSON.stringify(created.data),
        created.createdAt,
        created.updatedAt,
        created.version,
        created._deleted ? 1 : 0,
        created._sync?.pending === false ? 0 : 1,
        created._sync?.lastSynced ?? null,
      ],
    );

    return created;
  }

  async find(collection: string, query: Record<string, unknown> = {}): Promise<PlatformDocumentRecord[]> {
    await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(ownerUserId);
    const rows = await this.database.getAllAsync<DocumentRow>(
      'SELECT * FROM documents WHERE collection_name = ? AND deleted_flag = 0 ORDER BY updated_at DESC',
      [collection],
    );

    const documents = rows
      .filter((row) => this.documentOwnedByAccount(row, ownerUserId, allowLegacyDocuments))
      .map((row) => this.deserializeDocument(row));
    if (Object.keys(query).length === 0) {
      return documents;
    }

    return documents.filter((document) => this.matchesQuery(document, query));
  }

  async update(
    collection: string,
    id: string,
    updates: Partial<PlatformDocumentRecord>,
  ): Promise<PlatformDocumentRecord> {
    await this.init();
    const existing = await this.getDocumentRecord(id);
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
      collection,
      data: nextData,
      updatedAt: Date.now(),
      version: (existing.version ?? 1) + 1,
      _sync: { pending: true, lastSynced: existing._sync?.lastSynced },
    };

    await this.database.runAsync(
      `
        UPDATE documents
        SET collection_name = ?,
            data_json = ?,
            updated_at = ?,
            version = ?,
            deleted_flag = ?,
            sync_pending = ?,
            last_synced = ?
        WHERE id = ?
      `,
      [
        updated.collection,
        JSON.stringify(updated.data),
        updated.updatedAt,
        updated.version,
        updated._deleted ? 1 : 0,
        updated._sync?.pending === false ? 0 : 1,
        updated._sync?.lastSynced ?? null,
        id,
      ],
    );

    return updated;
  }

  async bulkUpdate(collection: string, documents: PlatformDocumentRecord[]): Promise<void> {
    await this.init();
    const ownerUserId = await this.requireCurrentAccountId();
    const allowLegacyDocuments = await this.shouldAllowLegacyDocuments(ownerUserId);

    if (documents.length === 0) {
      return;
    }

    await this.database.execAsync('BEGIN IMMEDIATE TRANSACTION');
    try {
      for (const document of documents) {
        const existing = await this.database.getFirstAsync<DocumentRow>(
          'SELECT * FROM documents WHERE id = ?',
          [document.id],
        );
        if (existing && !this.documentOwnedByAccount(existing, ownerUserId, allowLegacyDocuments)) {
          continue;
        }

        await this.database.runAsync(
          `
            INSERT INTO documents (
              id,
              collection_name,
              owner_user_id,
              data_json,
              created_at,
              updated_at,
              version,
              deleted_flag,
              sync_pending,
              last_synced
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
              collection_name = excluded.collection_name,
              data_json = excluded.data_json,
              created_at = excluded.created_at,
              updated_at = excluded.updated_at,
              version = excluded.version,
              deleted_flag = excluded.deleted_flag,
              sync_pending = excluded.sync_pending,
              last_synced = excluded.last_synced
          `,
          [
            document.id,
            collection,
            ownerUserId,
            JSON.stringify(document.data),
            document.createdAt,
            document.updatedAt,
            document.version,
            document._deleted ? 1 : 0,
            document._sync?.pending === false ? 0 : 1,
            document._sync?.lastSynced ?? null,
          ],
        );
      }
      await this.database.execAsync('COMMIT');
    } catch (error) {
      await this.database.execAsync('ROLLBACK');
      throw error;
    }
  }

  async softDelete(collection: string, id: string): Promise<void> {
    await this.init();
    const existing = await this.getDocumentRecord(id);
    if (!existing || existing.collection !== collection) {
      throw new Error('Document not found');
    }

    await this.database.runAsync(
      `
        UPDATE documents
        SET deleted_flag = 1,
            updated_at = ?,
            sync_pending = 1
        WHERE id = ?
      `,
      [Date.now(), id],
    );
  }

  async deleteAccount(accountId: string): Promise<void> {
    await this.init();

    await this.deleteIdentity(accountId);
    await this.deleteKeys(accountId);
    await this.deleteSession(accountId);
    await this.removeRuntimeSetting(`${SYNC_QUEUE_RUNTIME_STORAGE_KEY_PREFIX}${accountId}`);
    await this.database.runAsync('DELETE FROM documents WHERE owner_user_id = ?', [accountId]);
  }

  private deserializeIdentity(row: IdentityRow): StoredIdentity {
    return {
      id: row.id,
      publicKey: row.public_key,
      encryptedPrivateKey: row.encrypted_private_key,
      recoveryPhraseHash: row.recovery_phrase_hash,
      createdAt: row.created_at,
      displayName: row.display_name ?? undefined,
      lastUpdated: row.last_updated ?? undefined,
      devices: JSON.parse(row.devices_json) as StoredIdentity['devices'],
    };
  }

  private deserializeDocument(row: DocumentRow): PlatformDocumentRecord {
    return {
      id: row.id,
      collection: row.collection_name,
      data: JSON.parse(row.data_json),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      version: row.version,
      _deleted: row.deleted_flag === 1,
      _sync: {
        pending: row.sync_pending === 1,
        lastSynced: row.last_synced ?? undefined,
      },
    };
  }

  private matchesQuery(document: PlatformDocumentRecord, query: Record<string, unknown>): boolean {
    return Object.entries(query).every(([key, value]) => {
      const documentValue = this.getNestedValue(document.data, key);

      if (typeof value === 'object' && value !== null) {
        const operators = value as {
          $gt?: unknown;
          $lt?: unknown;
          $gte?: unknown;
          $lte?: unknown;
          $eq?: unknown;
          $ne?: unknown;
        };
        const comparableValue = documentValue as string | number | boolean | undefined;
        if (operators.$gt !== undefined && operators.$gt !== null && (comparableValue === undefined || comparableValue <= (operators.$gt as string | number | boolean))) return false;
        if (operators.$lt !== undefined && operators.$lt !== null && (comparableValue === undefined || comparableValue >= (operators.$lt as string | number | boolean))) return false;
        if (operators.$gte !== undefined && operators.$gte !== null && (comparableValue === undefined || comparableValue < (operators.$gte as string | number | boolean))) return false;
        if (operators.$lte !== undefined && operators.$lte !== null && (comparableValue === undefined || comparableValue > (operators.$lte as string | number | boolean))) return false;
        if (operators.$eq !== undefined && documentValue !== operators.$eq) return false;
        if (operators.$ne !== undefined && documentValue === operators.$ne) return false;
        return true;
      }

      return documentValue === value;
    });
  }

  private getNestedValue(data: unknown, path: string): unknown {
    return path.split('.').reduce<unknown>((value, key) => {
      if (typeof value !== 'object' || value === null) {
        return undefined;
      }

      return (value as Record<string, unknown>)[key];
    }, data);
  }

  private async hydrateSession(row: SessionRow): Promise<Session> {
    const session: Session = {
      userId: row.user_id,
      expiresAt: row.expires_at,
      updatedAt: row.updated_at ?? undefined,
    };

    if (!this.secretStorage) {
      return session;
    }

    const [sealedToken, sealedSessionId] = await Promise.all([
      this.secretStorage.getItem(this.secretKey(row.user_id, 'sealed-token')),
      this.secretStorage.getItem(this.secretKey(row.user_id, 'sealed-session-id')),
    ]);

    return {
      ...session,
      sealedToken: sealedToken ?? undefined,
      sealedSessionId: sealedSessionId ?? undefined,
    };
  }

  private async persistSessionSecrets(session: Session): Promise<void> {
    if (!this.secretStorage) {
      return;
    }

    await this.storeOptionalSecret(session.userId, 'token', undefined);
    await this.storeOptionalSecret(session.userId, 'session-id', undefined);
    await this.storeOptionalSecret(session.userId, 'sealed-token', session.sealedToken);
    await this.storeOptionalSecret(session.userId, 'sealed-session-id', session.sealedSessionId);
    await this.storeOptionalSecret(session.userId, 'encryption-key', undefined);
  }

  private async clearSessionSecrets(userId: string): Promise<void> {
    if (!this.secretStorage) {
      return;
    }

    await Promise.all([
      this.secretStorage.removeItem(this.secretKey(userId, 'token')),
      this.secretStorage.removeItem(this.secretKey(userId, 'session-id')),
      this.secretStorage.removeItem(this.secretKey(userId, 'sealed-token')),
      this.secretStorage.removeItem(this.secretKey(userId, 'sealed-session-id')),
      this.secretStorage.removeItem(this.secretKey(userId, 'encryption-key')),
    ]);
  }

  private async storeOptionalSecret(userId: string, field: string, value: string | undefined): Promise<void> {
    if (!this.secretStorage) {
      return;
    }

    const key = this.secretKey(userId, field);
    if (typeof value === 'string' && value.length > 0) {
      await this.secretStorage.setItem(key, value);
      return;
    }

    await this.secretStorage.removeItem(key);
  }

  private secretKey(userId: string, field: string): string {
    return `${this.namespace}:session:${userId}:${field}`;
  }

  private async requireCurrentAccountId(): Promise<string> {
    const activeSession = await this.getSession();
    if (activeSession?.userId) {
      return activeSession.userId;
    }

    const storedSession = await this.getMostRecentStoredSession();
    if (storedSession?.userId) {
      return storedSession.userId;
    }

    throw new Error('No active account available for document access');
  }

  private async getMostRecentStoredSession(): Promise<Session | null> {
    await this.init();
    const now = Date.now();
    const rows = await this.database.getAllAsync<SessionRow>(
      `
        SELECT *
        FROM sessions
        WHERE expires_at > ?
        ORDER BY COALESCE(updated_at, expires_at) DESC
      `,
      [now],
    );
    if (rows.length === 0) {
      return null;
    }

    for (const row of rows) {
      const identity = await this.loadIdentity(row.user_id);
      if (identity) {
        return this.hydrateSession(row);
      }
    }

    return null;
  }

  private async shouldAllowLegacyDocuments(accountId: string): Promise<boolean> {
    const identities = await this.listIdentities();
    return identities.length <= 1 && identities.some((identity) => identity.id === accountId);
  }

  private documentOwnedByAccount(
    row: Pick<DocumentRow, 'owner_user_id'>,
    accountId: string,
    allowLegacyDocuments: boolean,
  ): boolean {
    if (typeof row.owner_user_id === 'string' && row.owner_user_id.length > 0) {
      return row.owner_user_id === accountId;
    }

    return allowLegacyDocuments;
  }

  private async deleteSession(userId: string): Promise<void> {
    await this.database.runAsync('DELETE FROM sessions WHERE user_id = ?', [userId]);
    await this.clearSessionSecrets(userId);
  }
}
