import {
  AccountManager,
  type AccountManagerStorage,
} from '../account-manager';
import type { AuthDatabase } from '../auth/auth-manager';
import type { Session as StoredSession, StoredIdentity } from '../local/database';
import {
  SqlitePlatformRuntime,
  type AsyncSqliteDatabase,
  type SqlitePlatformRuntimeConfig,
} from '../native/sqlite-runtime';
import type { PlatformLocalRuntime } from '../platform/runtime';
import {
  RuntimeBackedDatabase,
  type DecentralizedDBConfig,
  type Document,
  type Session,
  type User,
} from '../runtime-backed-database';
import type { AsyncKeyValueStorage } from '../storage/async-key-value';
import type { UploadableFile } from '../sync/cloud-sync';

type MaybePromise<T> = T | Promise<T>;

export interface DesktopDatabaseConfig<
  TRuntime extends AuthDatabase & PlatformLocalRuntime<StoredIdentity, any, StoredSession> & AccountManagerStorage,
> extends DecentralizedDBConfig {
  runtime: TRuntime;
  isOnline?: () => boolean;
}

export interface DesktopSqliteRuntimeConfig extends Omit<SqlitePlatformRuntimeConfig, 'database' | 'namespace'> {
  database: AsyncSqliteDatabase;
  namespace?: string;
}

export interface DesktopCredentialStoreLike {
  getPassword(service: string, account: string): MaybePromise<string | null>;
  setPassword(service: string, account: string, password: string): MaybePromise<unknown>;
  deletePassword(service: string, account: string): MaybePromise<boolean | unknown>;
}

export interface DesktopCredentialStoreAdapterOptions {
  service?: string;
  accountPrefix?: string;
}

export interface DesktopSqliteDatabaseLike {
  exec(sql: string): MaybePromise<unknown>;
  run(sql: string, params?: unknown[] | Record<string, unknown>): MaybePromise<unknown>;
  get?<T>(sql: string, params?: unknown[] | Record<string, unknown>): MaybePromise<T | undefined>;
  getFirst?<T>(sql: string, params?: unknown[] | Record<string, unknown>): MaybePromise<T | null | undefined>;
  all?<T>(sql: string, params?: unknown[] | Record<string, unknown>): MaybePromise<T[]>;
  getAll?<T>(sql: string, params?: unknown[] | Record<string, unknown>): MaybePromise<T[]>;
}

export interface NodeSqliteStatementLike<T = Record<string, unknown>> {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): T | undefined;
  all(...params: unknown[]): T[];
}

export interface NodeSqliteDatabaseSyncLike {
  exec(sql: string): unknown;
  prepare(sql: string): NodeSqliteStatementLike;
}

export class DesktopDatabase<
  TRuntime extends AuthDatabase & PlatformLocalRuntime<StoredIdentity, any, StoredSession> & AccountManagerStorage,
> extends RuntimeBackedDatabase<TRuntime> {
  public readonly accounts: AccountManager;

  constructor(config: DesktopDatabaseConfig<TRuntime>) {
    super({
      ...config,
      runtime: config.runtime,
      isOnline: config.isOnline,
    });

    this.accounts = new AccountManager(config.runtime, {
      onDeleteCurrentAccount: async (accountId) => {
        await this.clearActiveRuntimeState(accountId);
      },
      onSwitchAccount: async (accountId, passphrase) => {
        await this.loadIdentity(passphrase, accountId);
      },
    });
  }
}

export class DesktopSqliteRuntime extends SqlitePlatformRuntime {
  constructor(config: DesktopSqliteRuntimeConfig) {
    super({
      ...config,
      namespace: config.namespace ?? 'decentralised-db-desktop',
    });
  }
}

export function createDesktopSqliteRuntime(config: DesktopSqliteRuntimeConfig): DesktopSqliteRuntime {
  return new DesktopSqliteRuntime(config);
}

export function createDesktopCredentialStoreAdapter(
  credentialStore: DesktopCredentialStoreLike,
  options: DesktopCredentialStoreAdapterOptions = {},
): AsyncKeyValueStorage {
  const service = options.service ?? 'decentralised-db';
  const accountPrefix = options.accountPrefix ?? '';
  const toAccount = (key: string) => `${accountPrefix}${key}`;

  return {
    async getItem(key: string): Promise<string | null> {
      return credentialStore.getPassword(service, toAccount(key));
    },
    async setItem(key: string, value: string): Promise<void> {
      await credentialStore.setPassword(service, toAccount(key), value);
    },
    async removeItem(key: string): Promise<void> {
      await credentialStore.deletePassword(service, toAccount(key));
    },
  };
}

export function createDesktopSqliteDriver(
  database: DesktopSqliteDatabaseLike,
): AsyncSqliteDatabase {
  return {
    async execAsync(sql: string): Promise<void> {
      await database.exec(sql);
    },
    async runAsync(sql: string, params: unknown[] = []): Promise<void> {
      await database.run(sql, params);
    },
    async getFirstAsync<T>(sql: string, params: unknown[] = []): Promise<T | null> {
      if (database.getFirst) {
        return (await database.getFirst<T>(sql, params)) ?? null;
      }

      if (database.get) {
        return (await database.get<T>(sql, params)) ?? null;
      }

      throw new Error('Desktop SQLite driver requires getFirst() or get() support');
    },
    async getAllAsync<T>(sql: string, params: unknown[] = []): Promise<T[]> {
      if (database.getAll) {
        return database.getAll<T>(sql, params);
      }

      if (database.all) {
        return database.all<T>(sql, params);
      }

      throw new Error('Desktop SQLite driver requires getAll() or all() support');
    },
  };
}

export function createNodeSqliteSyncDriver(
  database: NodeSqliteDatabaseSyncLike,
): AsyncSqliteDatabase {
  const toArgs = (params: unknown[] = []) => params;

  return {
    async execAsync(sql: string): Promise<void> {
      database.exec(sql);
    },
    async runAsync(sql: string, params: unknown[] = []): Promise<void> {
      database.prepare(sql).run(...toArgs(params));
    },
    async getFirstAsync<T>(sql: string, params: unknown[] = []): Promise<T | null> {
      return (database.prepare(sql).get(...toArgs(params)) as T | undefined) ?? null;
    },
    async getAllAsync<T>(sql: string, params: unknown[] = []): Promise<T[]> {
      return database.prepare(sql).all(...toArgs(params)) as T[];
    },
  };
}

export type {
  AsyncSqliteDatabase,
  AsyncKeyValueStorage,
  DecentralizedDBConfig,
  Document,
  Session,
  SqlitePlatformRuntimeConfig,
  UploadableFile,
  User,
};
