import type { AsyncKeyValueStorage } from '../storage/async-key-value';

export interface PlatformDevice {
  id: string;
  name: string;
  publicKey: string;
  addedAt: number;
  lastSeen: number;
}

export interface PlatformIdentityRecord {
  id: string;
  publicKey: string;
  encryptedPrivateKey: string;
  recoveryPhraseHash: string;
  createdAt: number;
  displayName?: string;
  lastUpdated?: number;
  devices: PlatformDevice[];
}

export interface PlatformKeysRecord {
  userId: string;
  salt: string;
  encryptedPrivateKey: string;
  encryptedDataKey?: string;
  localKey?: string;
}

export interface PlatformSessionRecord {
  userId: string;
  token?: string;
  sessionId?: string;
  sealedToken?: string;
  sealedSessionId?: string;
  encryptionKey?: string;
  expiresAt: number;
  updatedAt?: number;
}

export interface PlatformRuntimeSettingRecord {
  key: string;
  value: string;
  updatedAt: number;
}

export interface PlatformDocumentRecord<TData = unknown> {
  id: string;
  collection: string;
  data: TData;
  createdAt: number;
  updatedAt: number;
  version: number;
  _deleted?: boolean;
  _sync?: {
    pending: boolean;
    lastSynced?: number;
  };
}

export interface PlatformIdentityStore<
  TIdentity extends PlatformIdentityRecord = PlatformIdentityRecord,
  TKeys extends PlatformKeysRecord = PlatformKeysRecord,
> {
  storeIdentity(identity: TIdentity): Promise<void>;
  loadIdentity(id: string): Promise<TIdentity | null>;
  listIdentities(): Promise<TIdentity[]>;
  findIdentityByRecoveryPhraseHash(recoveryPhraseHash: string): Promise<TIdentity | null>;
  hasIdentity(): Promise<boolean>;
  storeKeys(userId: string, keys: Omit<TKeys, 'userId'> | TKeys): Promise<void>;
  loadKeys(userId: string): Promise<TKeys | null>;
}

export interface PlatformSessionStore<TSession extends PlatformSessionRecord = PlatformSessionRecord> {
  storeSession(session: TSession): Promise<void>;
  getSession(userId?: string): Promise<TSession | null>;
  clearSession(userId?: string): Promise<void>;
}

export interface PlatformRuntimeSettingsStore {
  getRuntimeSetting(key: string): Promise<string | null>;
  setRuntimeSetting(key: string, value: string): Promise<void>;
  removeRuntimeSetting(key: string): Promise<void>;
  createRuntimeStorage(namespace?: string): AsyncKeyValueStorage;
}

export interface PlatformDocumentStore<TDocument extends PlatformDocumentRecord = PlatformDocumentRecord> {
  getDocumentRecord(id: string): Promise<TDocument | null>;
  create(collection: string, document: Partial<TDocument> & Pick<TDocument, 'id' | 'data'>): Promise<TDocument>;
  find(collection: string, query?: Record<string, unknown>): Promise<TDocument[]>;
  update(collection: string, id: string, updates: Partial<TDocument>): Promise<TDocument>;
  bulkUpdate(collection: string, documents: TDocument[]): Promise<void>;
  softDelete(collection: string, id: string): Promise<void>;
}

export interface PlatformAttachmentMetadata {
  id: string;
  contentType: string;
  size: number;
  checksum?: string;
  path?: string;
  createdAt: number;
  updatedAt: number;
}

export interface PlatformAttachmentStore {
  putAttachment(metadata: PlatformAttachmentMetadata, bytes: Uint8Array): Promise<void>;
  getAttachment(id: string): Promise<{ metadata: PlatformAttachmentMetadata; bytes: Uint8Array } | null>;
  deleteAttachment(id: string): Promise<void>;
}

export interface PlatformSyncQueueEntry {
  id: string;
  operation: 'create' | 'update' | 'delete';
  collection: string;
  documentId: string;
  payload: unknown;
  queuedAt: number;
  attempts: number;
}

export interface PlatformSyncQueueStore {
  enqueueSyncOperation(entry: PlatformSyncQueueEntry): Promise<void>;
  listQueuedSyncOperations(limit?: number): Promise<PlatformSyncQueueEntry[]>;
  completeSyncOperation(id: string): Promise<void>;
  failSyncOperation(id: string): Promise<void>;
}

export interface PlatformNetworkStatus {
  isOnline(): boolean;
}

export interface PlatformLocalRuntime<
  TIdentity extends PlatformIdentityRecord = PlatformIdentityRecord,
  TKeys extends PlatformKeysRecord = PlatformKeysRecord,
  TSession extends PlatformSessionRecord = PlatformSessionRecord,
  TDocument extends PlatformDocumentRecord = PlatformDocumentRecord,
> extends
  PlatformIdentityStore<TIdentity, TKeys>,
  PlatformSessionStore<TSession>,
  PlatformRuntimeSettingsStore,
  PlatformDocumentStore<TDocument> {
  init(): Promise<void>;
}
