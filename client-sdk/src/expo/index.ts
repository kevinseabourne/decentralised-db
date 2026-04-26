import {
  AccountManager,
  type AccountManagerStorage,
} from '../account-manager';
import type { AuthDatabase } from '../auth/auth-manager';
import {
  ExpoAuthSessionClient,
  type ExpoAuthSession,
  type ExpoAuthSessionClientConfig,
  type ExpoAuthUser,
} from '../auth/expo-auth-session';
import {
  configureExpoCrypto,
  createExpoCryptoProvider,
  type ExpoCryptoModuleLike,
} from './crypto';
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

export interface ExpoDatabaseConfig<
  TRuntime extends AuthDatabase & PlatformLocalRuntime<StoredIdentity, any, StoredSession> & AccountManagerStorage,
> extends DecentralizedDBConfig {
  runtime: TRuntime;
  isOnline?: () => boolean;
}

export interface ExpoSqliteRuntimeConfig extends Omit<SqlitePlatformRuntimeConfig, 'database' | 'namespace'> {
  database: AsyncSqliteDatabase;
  namespace?: string;
}

export interface ExpoSecureStoreModuleLike {
  getItemAsync(key: string): Promise<string | null>;
  setItemAsync(key: string, value: string): Promise<void>;
  deleteItemAsync(key: string): Promise<void>;
}

export interface ExpoSqliteModuleLike {
  openDatabaseAsync(
    databaseName: string,
    options?: unknown,
    directory?: string,
  ): Promise<AsyncSqliteDatabase>;
}

export interface CreateExpoAuthSessionClientConfig
  extends Omit<ExpoAuthSessionClientConfig, 'storage'> {
  secureStore: ExpoSecureStoreModuleLike;
  cryptoModule?: ExpoCryptoModuleLike;
}

export interface CreateExpoDatabaseConfig
  extends Omit<ExpoDatabaseConfig<ExpoSqliteRuntime>, 'runtime'> {
  sqliteModule: ExpoSqliteModuleLike;
  databaseName?: string;
  sqliteOptions?: unknown;
  sqliteDirectory?: string;
  secureStore?: ExpoSecureStoreModuleLike;
  secretStorage?: AsyncKeyValueStorage;
  cryptoModule?: ExpoCryptoModuleLike;
  namespace?: string;
}

export class ExpoDatabase<
  TRuntime extends AuthDatabase & PlatformLocalRuntime<StoredIdentity, any, StoredSession> & AccountManagerStorage,
> extends RuntimeBackedDatabase<TRuntime> {
  public readonly accounts: AccountManager;

  constructor(config: ExpoDatabaseConfig<TRuntime>) {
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

export class ExpoSqliteRuntime extends SqlitePlatformRuntime {
  constructor(config: ExpoSqliteRuntimeConfig) {
    super({
      ...config,
      namespace: config.namespace ?? 'decentralised-db-expo',
    });
  }
}

export function createExpoSqliteRuntime(config: ExpoSqliteRuntimeConfig): ExpoSqliteRuntime {
  return new ExpoSqliteRuntime(config);
}

export function createExpoSecureStoreAdapter(
  secureStore: ExpoSecureStoreModuleLike,
): AsyncKeyValueStorage {
  return {
    getItem: (key) => secureStore.getItemAsync(key),
    setItem: (key, value) => secureStore.setItemAsync(key, value),
    removeItem: (key) => secureStore.deleteItemAsync(key),
  };
}

export function createExpoAuthSessionClient(
  config: CreateExpoAuthSessionClientConfig,
): ExpoAuthSessionClient {
  if (config.cryptoModule) {
    configureExpoCrypto(config.cryptoModule);
  }

  return new ExpoAuthSessionClient({
    ...config,
    storage: createExpoSecureStoreAdapter(config.secureStore),
  });
}

export async function createExpoDatabaseAsync(
  config: CreateExpoDatabaseConfig,
): Promise<ExpoDatabase<ExpoSqliteRuntime>> {
  if (config.cryptoModule) {
    configureExpoCrypto(config.cryptoModule);
  }

  const database = await config.sqliteModule.openDatabaseAsync(
    config.databaseName ?? `${config.name ?? 'decentralised-db'}.db`,
    config.sqliteOptions,
    config.sqliteDirectory,
  );

  const runtime = createExpoSqliteRuntime({
    database,
    namespace: config.namespace,
    secretStorage: config.secretStorage ?? (config.secureStore
      ? createExpoSecureStoreAdapter(config.secureStore)
      : undefined),
  });

  return new ExpoDatabase({
    name: config.name,
    encryption: config.encryption,
    cloudSync: config.cloudSync,
    cloudEndpoint: config.cloudEndpoint,
    isOnline: config.isOnline,
    runtime,
  });
}

export { ExpoAuthSessionClient };
export { configureExpoCrypto, createExpoCryptoProvider };
export type {
  AsyncSqliteDatabase,
  AsyncKeyValueStorage,
  DecentralizedDBConfig,
  Document,
  ExpoAuthSession,
  ExpoAuthSessionClientConfig,
  ExpoAuthUser,
  ExpoCryptoModuleLike,
  UploadableFile,
  Session,
  SqlitePlatformRuntimeConfig,
  User,
};
