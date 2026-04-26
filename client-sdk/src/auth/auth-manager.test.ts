import 'fake-indexeddb/auto';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { Encryption } from '../crypto/encryption';
import { LocalDatabase } from '../local/database';
import { bytesToBase64 } from '../utils/base64';
import { AuthManager } from './auth-manager';

const AUTH_RECOVERY_TEST_TIMEOUT_MS = 60_000;

function uniqueDbName(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

async function storeIdentityFixture(db: LocalDatabase, id: string, now = Date.now()): Promise<void> {
  await db.storeIdentity({
    id,
    publicKey: `${id}-public-key`,
    encryptedPrivateKey: `${id}-encrypted-private-key`,
    recoveryPhraseHash: `${id}-recovery-hash`,
    createdAt: now,
    lastUpdated: now,
    devices: [],
  });
}

async function deleteDatabase(name: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => resolve();
  });
}

describe('AuthManager recovery flow', () => {
  const databaseNames: string[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    await Promise.all(databaseNames.splice(0).map(deleteDatabase));
  });

  it('recovers the same identity from the 24-word recovery phrase', async () => {
    const dbName = uniqueDbName('auth-recovery');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const auth = new AuthManager(db, { name: dbName });
    const original = await auth.createIdentity('correct horse battery staple alpha bravo');

    expect(original.recoveryPhrase.split(' ')).toHaveLength(24);

    const recovered = await auth.recoverIdentity(
      original.recoveryPhrase,
      'new horse battery staple alpha bravo charlie'
    );

    expect(recovered.id).toBe(original.id);
    expect(recovered.publicKey).toBe(original.publicKey);

    const reloaded = await auth.loadIdentity('new horse battery staple alpha bravo charlie');
    expect(reloaded?.id).toBe(original.id);
    expect(reloaded?.publicKey).toBe(original.publicKey);
  }, AUTH_RECOVERY_TEST_TIMEOUT_MS);

  it('lists identities and requires identityId when multiple accounts exist', async () => {
    const dbName = uniqueDbName('auth-multi');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const auth = new AuthManager(db, { name: dbName });
    const first = await auth.createIdentity('personal alpha bravo charlie delta echo');
    const second = await auth.createIdentity('work alpha bravo charlie delta echo foxtrot');

    expect(await auth.hasIdentity()).toBe(true);

    const identities = await auth.listIdentities();
    expect(identities.map(identity => identity.id).sort()).toEqual([first.id, second.id].sort());

    await expect(auth.loadIdentity('personal alpha bravo charlie delta echo')).rejects.toThrow(
      'Multiple identities found'
    );

    const loaded = await auth.loadIdentity('personal alpha bravo charlie delta echo', first.id);
    expect(loaded?.id).toBe(first.id);
  }, AUTH_RECOVERY_TEST_TIMEOUT_MS);

  it('derives a stable cloud auth key and signature from the recovery-backed secret', async () => {
    const dbName = uniqueDbName('auth-cloud-proof');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const auth = new AuthManager(db, { name: dbName });
    const original = await auth.createIdentity('cloud alpha bravo charlie delta echo foxtrot');

    const originalAuthPublicKey = await auth.getCloudAuthPublicKey(original.id);
    const originalSignature = await auth.signCloudChallenge(original.id, 'challenge-one');

    const recovered = await auth.recoverIdentity(
      original.recoveryPhrase,
      'cloud alpha bravo charlie delta echo foxtrot golf'
    );

    const recoveredAuthPublicKey = await auth.getCloudAuthPublicKey(recovered.id);
    const recoveredSignature = await auth.signCloudChallenge(recovered.id, 'challenge-one');

    expect(recovered.id).toBe(original.id);
    expect(recoveredAuthPublicKey).toBe(originalAuthPublicKey);
    expect(recoveredSignature).toBe(originalSignature);
  });

  it('stores new passphrase-wrapped keys with an Argon2id salt descriptor', async () => {
    const dbName = uniqueDbName('auth-argon2id');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const auth = new AuthManager(db, { name: dbName });
    const created = await auth.createIdentity('argon2id alpha bravo charlie delta echo foxtrot');
    const storedKeys = await db.loadKeys(created.id);

    expect(storedKeys?.salt).toMatch(/^argon2id\$v=1\$m=\d+,t=\d+,p=\d+\$/);
  });

  it('preserves login compatibility for legacy PBKDF2-wrapped local keys', async () => {
    const dbName = uniqueDbName('auth-legacy-pbkdf2');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const auth = new AuthManager(db, { name: dbName });
    const encryption = new Encryption();
    const passphrase = 'legacy alpha bravo charlie delta echo foxtrot';
    const created = await auth.createIdentity(passphrase);
    const storedKeys = await db.loadKeys(created.id);

    if (!storedKeys?.encryptedDataKey) {
      throw new Error('Expected encrypted data key to exist');
    }

    const argonKeys = await encryption.deriveKeys(passphrase, storedKeys.salt);
    const decryptedPrivateKey = await encryption.decrypt(storedKeys.encryptedPrivateKey, argonKeys.localKey);
    const decryptedDataKey = await encryption.decrypt(storedKeys.encryptedDataKey, argonKeys.localKey);

    const legacySalt = 'legacy-pbkdf2-salt';
    const legacyDerivedBytes = await (encryption as any).deriveLegacyPbkdf2Keys(passphrase, legacySalt);
    const legacyLocalKey = bytesToBase64(legacyDerivedBytes.slice(0, 32));

    await db.storeKeys(created.id, {
      salt: legacySalt,
      encryptedPrivateKey: await encryption.encrypt(decryptedPrivateKey, legacyLocalKey),
      encryptedDataKey: await encryption.encrypt(decryptedDataKey, legacyLocalKey),
    });

    const reloaded = await auth.loadIdentity(passphrase, created.id);
    expect(reloaded?.id).toBe(created.id);
    expect(reloaded?.publicKey).toBe(created.publicKey);
  }, AUTH_RECOVERY_TEST_TIMEOUT_MS);

  it('returns the most recently updated non-expired session', async () => {
    const dbName = uniqueDbName('auth-session-selection');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const now = Date.now();
    await storeIdentityFixture(db, 'expired-user', now - 10_000);
    await storeIdentityFixture(db, 'older-user', now - 1_000);
    await storeIdentityFixture(db, 'current-user', now);
    await db.storeSession({
      userId: 'expired-user',
      expiresAt: now - 5_000,
      updatedAt: now - 10_000,
    });
    await db.storeSession({
      userId: 'older-user',
      expiresAt: now + 60_000,
      updatedAt: now - 1_000,
    });
    await db.storeSession({
      userId: 'current-user',
      expiresAt: now + 60_000,
      updatedAt: now,
    });

    const session = await db.getSession();
    expect(session?.userId).toBe('current-user');
  });

  it('orders IndexedDB sessions by logical recency when writes share the same millisecond', async () => {
    const dbName = uniqueDbName('auth-session-same-ms');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const now = Date.now();
    vi.spyOn(Date, 'now').mockReturnValue(now);
    await storeIdentityFixture(db, 'user-a', now);
    await storeIdentityFixture(db, 'user-b', now);

    await db.storeSession({
      userId: 'user-a',
      expiresAt: now + 60_000,
      updatedAt: now,
    });
    await db.storeSession({
      userId: 'user-b',
      expiresAt: now + 60_000,
      updatedAt: now,
    });

    const session = await db.getSession();
    expect(session?.userId).toBe('user-b');
  });

  it('refuses to persist plaintext session secrets in IndexedDB', async () => {
    const dbName = uniqueDbName('auth-session-plaintext');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);

    await expect(db.storeSession({
      userId: 'sensitive-user',
      token: 'plaintext-token',
      sessionId: 'plaintext-session',
      expiresAt: Date.now() + 60_000,
    })).rejects.toThrow('LocalDatabase refuses to persist plaintext session secrets');
  });

  it('returns a specific active session when an identity id is provided', async () => {
    const dbName = uniqueDbName('auth-session-lookup');
    databaseNames.push(dbName);

    const db = new LocalDatabase(dbName);
    const now = Date.now();
    await storeIdentityFixture(db, 'older-user', now - 1_000);
    await storeIdentityFixture(db, 'current-user', now);
    await storeIdentityFixture(db, 'expired-user', now + 1_000);
    await db.storeSession({
      userId: 'older-user',
      expiresAt: now + 60_000,
      updatedAt: now - 1_000,
    });
    await db.storeSession({
      userId: 'current-user',
      expiresAt: now + 60_000,
      updatedAt: now,
    });
    await db.storeSession({
      userId: 'expired-user',
      expiresAt: now - 5_000,
      updatedAt: now + 1_000,
    });

    expect((await db.getSession('older-user'))?.userId).toBe('older-user');
    expect(await db.getSession('expired-user')).toBeNull();
  });
});
