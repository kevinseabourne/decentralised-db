export interface NodeIdentity {
  nodeId: string;
  publicKey: string;
  privateKey: string;
}

export interface RegistrationChallenge {
  challenge: string;
  issuedAt: number;
  expiresAt: number;
}

export interface RegistrationProofPayload {
  nodeId: string;
  publicKey: string;
  challenge: string;
  challengeIssuedAt: number;
  challengeExpiresAt: number;
}

const REGISTRATION_PAYLOAD_VERSION = 'signaling-registration-v1';
const DETACHED_PAYLOAD_VERSION = 'signaling-detached-payload-v1';
const NODE_ID_PREFIX = 'node_';
const DEFAULT_CHALLENGE_TTL_MS = 30_000;
const DEFAULT_IDENTITY_STORAGE_PREFIX = 'decentraliseddb:p2p-signaling-identity';
const PRIVATE_KEY_HANDLE_SUFFIX = ':private-key';
const PRIVATE_KEY_DB_NAME = 'decentraliseddb:p2p-signaling-private-keys';
const PRIVATE_KEY_DB_STORE = 'private-keys';
const PRIVATE_KEY_DB_VERSION = 1;

type BufferValue = Uint8Array & { toString(encoding?: string): string };
type BufferConstructorLike = {
  from(data: Uint8Array | ArrayBuffer): BufferValue;
  from(data: string, encoding: string): BufferValue;
};

interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

interface PersistedNodeIdentityV2 {
  version: 2;
  nodeId: string;
  publicKey: string;
  privateKeyRef: string;
}

interface LegacyPersistedNodeIdentity {
  nodeId: string;
  publicKey: string;
  privateKey: string;
}

const inMemoryPrivateKeys = new Map<string, CryptoKey>();
let privateKeyDatabasePromise: Promise<IDBDatabase> | null = null;

function getCrypto(): Crypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto API is unavailable in this runtime');
  }

  return globalThis.crypto;
}

function getBuffer(): BufferConstructorLike | undefined {
  return (globalThis as typeof globalThis & { Buffer?: BufferConstructorLike }).Buffer;
}

function getStorage(): StorageLike | undefined {
  return (globalThis as typeof globalThis & { localStorage?: StorageLike }).localStorage;
}

function createPrivateKeyRef(storageKey: string): string {
  return `${storageKey}${PRIVATE_KEY_HANDLE_SUFFIX}`;
}

function isPrivateKeyRef(value: string): boolean {
  return value.endsWith(PRIVATE_KEY_HANDLE_SUFFIX) && value.startsWith(DEFAULT_IDENTITY_STORAGE_PREFIX);
}

function toUint8Array(data: ArrayBuffer | Uint8Array): Uint8Array {
  return data instanceof Uint8Array ? data : new Uint8Array(data);
}

function encodeBase64(data: Uint8Array): string {
  const buffer = getBuffer();
  if (buffer) {
    return buffer.from(data).toString('base64');
  }

  let binary = '';
  for (const byte of data) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

function decodeBase64(value: string): Uint8Array {
  const buffer = getBuffer();
  if (buffer) {
    return Uint8Array.from(buffer.from(value, 'base64'));
  }

  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

function toBase64Url(data: Uint8Array): string {
  return encodeBase64(data).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/u, '');
}

function fromBase64Url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padding = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return decodeBase64(`${normalized}${padding}`);
}

function toHex(data: Uint8Array): string {
  return Array.from(data, byte => byte.toString(16).padStart(2, '0')).join('');
}

async function digestSha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await getCrypto().subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

function buildRegistrationMessage(payload: RegistrationProofPayload): Uint8Array {
  return new TextEncoder().encode(
    [
      REGISTRATION_PAYLOAD_VERSION,
      payload.nodeId,
      payload.publicKey,
      payload.challenge,
      String(payload.challengeIssuedAt),
      String(payload.challengeExpiresAt),
    ].join('\n')
  );
}

function buildDetachedPayloadMessage(payload: string): Uint8Array {
  return new TextEncoder().encode([DETACHED_PAYLOAD_VERSION, payload].join('\n'));
}

async function importPrivateKey(privateKey: string): Promise<CryptoKey> {
  return getCrypto().subtle.importKey(
    'pkcs8',
    fromBase64Url(privateKey),
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    false,
    ['sign']
  );
}

async function importPublicKey(publicKey: string): Promise<CryptoKey> {
  return getCrypto().subtle.importKey(
    'spki',
    fromBase64Url(publicKey),
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    false,
    ['verify']
  );
}

async function storePrivateKey(privateKeyRef: string, privateKey: CryptoKey): Promise<void> {
  inMemoryPrivateKeys.set(privateKeyRef, privateKey);

  const indexedDb = (globalThis as typeof globalThis & { indexedDB?: IDBFactory }).indexedDB;
  if (!indexedDb) {
    return;
  }

  try {
    const db = await openPrivateKeyDatabase(indexedDb);
    await new Promise<void>((resolve, reject) => {
      const transaction = db.transaction(PRIVATE_KEY_DB_STORE, 'readwrite');
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error ?? new Error('Failed to store private key'));
      transaction.onabort = () => reject(transaction.error ?? new Error('Private key storage was aborted'));
      transaction.objectStore(PRIVATE_KEY_DB_STORE).put(privateKey, privateKeyRef);
    });
  } catch {
    // Best-effort persistence. The in-memory copy keeps the current runtime functional.
  }
}

async function loadPrivateKey(privateKeyRef: string): Promise<CryptoKey | null> {
  const cached = inMemoryPrivateKeys.get(privateKeyRef);
  if (cached) {
    return cached;
  }

  const indexedDb = (globalThis as typeof globalThis & { indexedDB?: IDBFactory }).indexedDB;
  if (!indexedDb) {
    return null;
  }

  try {
    const db = await openPrivateKeyDatabase(indexedDb);
    const privateKey = await new Promise<CryptoKey | null>((resolve, reject) => {
      const transaction = db.transaction(PRIVATE_KEY_DB_STORE, 'readonly');
      const request = transaction.objectStore(PRIVATE_KEY_DB_STORE).get(privateKeyRef);

      request.onsuccess = () => resolve((request.result as CryptoKey | undefined) ?? null);
      request.onerror = () => reject(request.error ?? new Error('Failed to load private key'));
      transaction.onerror = () => reject(transaction.error ?? new Error('Private key lookup failed'));
      transaction.onabort = () => reject(transaction.error ?? new Error('Private key lookup was aborted'));
    });

    if (privateKey) {
      inMemoryPrivateKeys.set(privateKeyRef, privateKey);
    }

    return privateKey;
  } catch {
    return null;
  }
}

async function openPrivateKeyDatabase(indexedDb: IDBFactory): Promise<IDBDatabase> {
  if (!privateKeyDatabasePromise) {
    privateKeyDatabasePromise = new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDb.open(PRIVATE_KEY_DB_NAME, PRIVATE_KEY_DB_VERSION);

      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(PRIVATE_KEY_DB_STORE)) {
          db.createObjectStore(PRIVATE_KEY_DB_STORE);
        }
      };

      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error ?? new Error('Failed to open private key database'));
      request.onblocked = () => reject(new Error('Private key database open request was blocked'));
    }).catch(error => {
      privateKeyDatabasePromise = null;
      throw error;
    });
  }

  return privateKeyDatabasePromise!;
}

async function resolvePrivateKeyMaterial(privateKey: string): Promise<CryptoKey> {
  if (isPrivateKeyRef(privateKey)) {
    const storedPrivateKey = await loadPrivateKey(privateKey);
    if (!storedPrivateKey) {
      throw new Error(`Private key handle not found: ${privateKey}`);
    }

    return storedPrivateKey;
  }

  return importPrivateKey(privateKey);
}

function isPersistedNodeIdentityV2(value: unknown): value is PersistedNodeIdentityV2 {
  return (
    typeof value === 'object' &&
    value !== null &&
    (value as PersistedNodeIdentityV2).version === 2 &&
    typeof (value as PersistedNodeIdentityV2).nodeId === 'string' &&
    typeof (value as PersistedNodeIdentityV2).publicKey === 'string' &&
    typeof (value as PersistedNodeIdentityV2).privateKeyRef === 'string'
  );
}

function isLegacyPersistedNodeIdentity(value: unknown): value is LegacyPersistedNodeIdentity {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as LegacyPersistedNodeIdentity).nodeId === 'string' &&
    typeof (value as LegacyPersistedNodeIdentity).publicKey === 'string' &&
    typeof (value as LegacyPersistedNodeIdentity).privateKey === 'string'
  );
}

async function isValidPersistedNodeIdentity(
  nodeId: string,
  publicKey: string,
  privateKey: string
): Promise<boolean> {
  return isValidNodeIdentity({
    nodeId,
    publicKey,
    privateKey,
  });
}

async function isValidNodeIdentity(identity: NodeIdentity): Promise<boolean> {
  try {
    return (await deriveNodeId(identity.publicKey)) === identity.nodeId;
  } catch {
    return false;
  }
}

export function createNodeIdentityStorageKey(scope: string = 'default'): string {
  return `${DEFAULT_IDENTITY_STORAGE_PREFIX}:${scope}`;
}

export function createRegistrationChallenge(
  now: number = Date.now(),
  ttlMs: number = DEFAULT_CHALLENGE_TTL_MS
): RegistrationChallenge {
  const nonce = new Uint8Array(32);
  getCrypto().getRandomValues(nonce);

  return {
    challenge: toHex(nonce),
    issuedAt: now,
    expiresAt: now + ttlMs,
  };
}

export async function deriveNodeId(publicKey: string): Promise<string> {
  const keyDigest = await digestSha256(fromBase64Url(publicKey));
  return `${NODE_ID_PREFIX}${toHex(keyDigest)}`;
}

export async function generateNodeIdentity(): Promise<NodeIdentity> {
  const keyPair = (await getCrypto().subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    false,
    ['sign', 'verify']
  )) as CryptoKeyPair;

  const publicKey = toBase64Url(toUint8Array(await getCrypto().subtle.exportKey('spki', keyPair.publicKey)));
  const nodeId = await deriveNodeId(publicKey);
  const privateKey = createPrivateKeyRef(`${DEFAULT_IDENTITY_STORAGE_PREFIX}:ephemeral:${nodeId}`);
  await storePrivateKey(privateKey, keyPair.privateKey);

  return {
    nodeId,
    publicKey,
    privateKey,
  };
}

export async function getOrCreateNodeIdentity(storageKey?: string): Promise<NodeIdentity> {
  const resolvedStorageKey = storageKey ?? createNodeIdentityStorageKey();
  const storage = getStorage();

  if (storage) {
    const rawIdentity = storage.getItem(resolvedStorageKey);
    if (rawIdentity) {
      try {
        const parsedIdentity = JSON.parse(rawIdentity) as unknown;
        if (
          isPersistedNodeIdentityV2(parsedIdentity) &&
          (await isValidPersistedNodeIdentity(
            parsedIdentity.nodeId,
            parsedIdentity.publicKey,
            parsedIdentity.privateKeyRef
          ))
        ) {
          if (await loadPrivateKey(parsedIdentity.privateKeyRef)) {
            return {
              nodeId: parsedIdentity.nodeId,
              publicKey: parsedIdentity.publicKey,
              privateKey: parsedIdentity.privateKeyRef,
            };
          }
        }

        if (
          isLegacyPersistedNodeIdentity(parsedIdentity) &&
          (await isValidPersistedNodeIdentity(parsedIdentity.nodeId, parsedIdentity.publicKey, parsedIdentity.privateKey))
        ) {
          const privateKeyRef = createPrivateKeyRef(resolvedStorageKey);
          await storePrivateKey(privateKeyRef, await importPrivateKey(parsedIdentity.privateKey));

          const migratedIdentity: PersistedNodeIdentityV2 = {
            version: 2,
            nodeId: parsedIdentity.nodeId,
            publicKey: parsedIdentity.publicKey,
            privateKeyRef,
          };

          storage.setItem(resolvedStorageKey, JSON.stringify(migratedIdentity));

          return {
            nodeId: migratedIdentity.nodeId,
            publicKey: migratedIdentity.publicKey,
            privateKey: migratedIdentity.privateKeyRef,
          };
        }
      } catch {
        // Ignore invalid persisted state and mint a fresh keypair.
      }
    }
  }

  const identity = await generateNodeIdentity();

  if (storage) {
    const persistedIdentity: PersistedNodeIdentityV2 = {
      version: 2,
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      privateKeyRef: identity.privateKey,
    };

    storage.setItem(resolvedStorageKey, JSON.stringify(persistedIdentity));
  }

  return identity;
}

export async function signRegistrationProof(
  privateKey: string,
  payload: RegistrationProofPayload
): Promise<string> {
  const signature = await getCrypto().subtle.sign(
    {
      name: 'ECDSA',
      hash: 'SHA-256',
    },
    await resolvePrivateKeyMaterial(privateKey),
    buildRegistrationMessage(payload)
  );

  return toBase64Url(toUint8Array(signature));
}

export async function verifyRegistrationProof(
  signature: string,
  payload: RegistrationProofPayload
): Promise<boolean> {
  if ((await deriveNodeId(payload.publicKey)) !== payload.nodeId) {
    return false;
  }

  return getCrypto().subtle.verify(
    {
      name: 'ECDSA',
      hash: 'SHA-256',
    },
    await importPublicKey(payload.publicKey),
    fromBase64Url(signature),
    buildRegistrationMessage(payload)
  );
}

export async function signDetachedPayload(
  privateKey: string,
  payload: string
): Promise<string> {
  const signature = await getCrypto().subtle.sign(
    {
      name: 'ECDSA',
      hash: 'SHA-256',
    },
    await resolvePrivateKeyMaterial(privateKey),
    buildDetachedPayloadMessage(payload)
  );

  return toBase64Url(toUint8Array(signature));
}

export async function verifyDetachedPayload(
  publicKey: string,
  payload: string,
  signature: string
): Promise<boolean> {
  return getCrypto().subtle.verify(
    {
      name: 'ECDSA',
      hash: 'SHA-256',
    },
    await importPublicKey(publicKey),
    fromBase64Url(signature),
    buildDetachedPayloadMessage(payload)
  );
}
