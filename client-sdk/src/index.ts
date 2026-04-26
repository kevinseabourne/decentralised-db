/**
 * Browser-facing DecentralizedDB client.
 *
 * The shared local-first logic lives in RuntimeBackedDatabase; this wrapper
 * preserves the existing browser SDK contract and wires it to IndexedDB.
 */

import { AccountManager } from './account-manager';
import { type AuthDatabase, AuthManager } from './auth/auth-manager';
import { Encryption } from './crypto/encryption';
import { LocalDatabase } from './local/database';
import type {
  PlatformAttachmentMetadata,
  PlatformAttachmentStore,
  PlatformDevice,
  PlatformDocumentRecord,
  PlatformDocumentStore,
  PlatformIdentityRecord,
  PlatformIdentityStore,
  PlatformKeysRecord,
  PlatformLocalRuntime,
  PlatformNetworkStatus,
  PlatformRuntimeSettingRecord,
  PlatformRuntimeSettingsStore,
  PlatformSessionRecord,
  PlatformSessionStore,
  PlatformSyncQueueEntry,
  PlatformSyncQueueStore,
} from './platform/runtime';
import { RealtimeSync } from './sync/realtime';
import {
  RuntimeBackedDatabase,
  type DecentralizedDBConfig,
  type Document,
  type Session,
  type User,
  validateCloudSyncConfig,
} from './runtime-backed-database';
import type { UploadableFile } from './sync/cloud-sync';
import type { AsyncKeyValueStorage } from './storage/async-key-value';

export class DecentralizedDB extends RuntimeBackedDatabase<LocalDatabase> {
  public readonly accounts: AccountManager;

  constructor(config: DecentralizedDBConfig = {}) {
    const validatedConfig = validateCloudSyncConfig({
      name: 'decentralizeddb',
      encryption: true,
      cloudSync: false,
      ...config,
    });
    const local = new LocalDatabase(validatedConfig.name);

    super({
      ...validatedConfig,
      runtime: local,
    });

    this.accounts = new AccountManager(local, {
      estimateStorageSize: async () => (await navigator.storage?.estimate?.())?.usage ?? 0,
      onDeleteCurrentAccount: async (accountId) => {
        await this.clearActiveRuntimeState(accountId);
      },
      onSwitchAccount: async (accountId, passphrase) => {
        await this.loadIdentity(passphrase, accountId);
      },
    });
  }
}

export { DecentralizedDB as default };
export type { DecentralizedDBConfig, Document, Session, UploadableFile, User };

export { RuntimeBackedDatabase, validateCloudSyncConfig };

// Re-export utilities
export { AuthManager } from './auth/auth-manager';
export { Encryption } from './crypto/encryption';
export { LocalDatabase } from './local/database';
export { RealtimeSync } from './sync/realtime';
export type { AsyncKeyValueStorage } from './storage/async-key-value';
export type { AuthDatabase } from './auth/auth-manager';
export type {
  PlatformAttachmentMetadata,
  PlatformAttachmentStore,
  PlatformDevice,
  PlatformDocumentRecord,
  PlatformDocumentStore,
  PlatformIdentityRecord,
  PlatformIdentityStore,
  PlatformKeysRecord,
  PlatformLocalRuntime,
  PlatformNetworkStatus,
  PlatformRuntimeSettingRecord,
  PlatformRuntimeSettingsStore,
  PlatformSessionRecord,
  PlatformSessionStore,
  PlatformSyncQueueEntry,
  PlatformSyncQueueStore,
} from './platform/runtime';
