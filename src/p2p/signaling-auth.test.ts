import { afterEach, describe, expect, it } from 'vitest';

import {
  createNodeIdentityStorageKey,
  createRegistrationChallenge,
  deriveNodeId,
  getOrCreateNodeIdentity,
  signDetachedPayload,
  signRegistrationProof,
  verifyDetachedPayload,
  verifyRegistrationProof,
} from './signaling-auth';

class MemoryStorage {
  private values = new Map<string, string>();

  get length(): number {
    return this.values.size;
  }

  clear(): void {
    this.values.clear();
  }

  getItem(key: string): string | null {
    return this.values.get(key) ?? null;
  }

  key(index: number): string | null {
    return Array.from(this.values.keys())[index] ?? null;
  }

  removeItem(key: string): void {
    this.values.delete(key);
  }

  setItem(key: string, value: string): void {
    this.values.set(key, value);
  }
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/u, '');
}

async function createLegacyNodeIdentity(): Promise<{
  nodeId: string;
  publicKey: string;
  privateKey: string;
}> {
  const keyPair = (await globalThis.crypto.subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;

  const publicKey = toBase64Url(new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey)));
  const privateKey = toBase64Url(new Uint8Array(await globalThis.crypto.subtle.exportKey('pkcs8', keyPair.privateKey)));

  return {
    nodeId: await deriveNodeId(publicKey),
    publicKey,
    privateKey,
  };
}

afterEach(() => {
  Reflect.deleteProperty(globalThis, 'localStorage');
});

describe('signaling auth', () => {
  it('binds the registration proof to the derived node identity', async () => {
    const identity = await getOrCreateNodeIdentity(createNodeIdentityStorageKey('proof-roundtrip'));
    const challenge = createRegistrationChallenge(1_700_000_000_000, 30_000);
    const payload = {
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.issuedAt,
      challengeExpiresAt: challenge.expiresAt,
    };

    const signature = await signRegistrationProof(identity.privateKey, payload);
    await expect(verifyRegistrationProof(signature, payload)).resolves.toBe(true);
    await expect(
      verifyRegistrationProof(signature, {
        ...payload,
        challenge: `${payload.challenge}ff`,
      })
    ).resolves.toBe(false);
  });

  it('signs and verifies detached payloads with the same node identity', async () => {
    const identity = await getOrCreateNodeIdentity(createNodeIdentityStorageKey('detached-payload'));
    const payload = JSON.stringify({
      type: 'data_update',
      data: { recordId: 'txn-1', amount: 42 },
      timestamp: 1_700_000_000_000,
      deviceId: identity.nodeId,
    });

    const signature = await signDetachedPayload(identity.privateKey, payload);
    await expect(verifyDetachedPayload(identity.publicKey, payload, signature)).resolves.toBe(true);
    await expect(
      verifyDetachedPayload(identity.publicKey, `${payload}tampered`, signature)
    ).resolves.toBe(false);
  });

  it('reuses a persisted node identity when storage is available', async () => {
    const storage = new MemoryStorage();
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: storage,
    });

    const storageKey = createNodeIdentityStorageKey('persisted-node');
    const firstIdentity = await getOrCreateNodeIdentity(storageKey);
    const secondIdentity = await getOrCreateNodeIdentity(storageKey);

    expect(secondIdentity).toEqual(firstIdentity);

    const persisted = JSON.parse(storage.getItem(storageKey) ?? '{}') as {
      privateKey?: string;
      privateKeyRef?: string;
    };
    expect(persisted.privateKey).toBeUndefined();
    expect(persisted.privateKeyRef).toBe(firstIdentity.privateKey);
  });

  it('migrates legacy persisted private keys out of localStorage', async () => {
    const storage = new MemoryStorage();
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: storage,
    });

    const storageKey = createNodeIdentityStorageKey('legacy-node');
    const legacyIdentity = await createLegacyNodeIdentity();
    storage.setItem(storageKey, JSON.stringify(legacyIdentity));

    const migratedIdentity = await getOrCreateNodeIdentity(storageKey);
    const persisted = JSON.parse(storage.getItem(storageKey) ?? '{}') as {
      nodeId?: string;
      publicKey?: string;
      privateKey?: string;
      privateKeyRef?: string;
    };
    const challenge = createRegistrationChallenge(1_700_000_000_000, 30_000);
    const payload = {
      nodeId: migratedIdentity.nodeId,
      publicKey: migratedIdentity.publicKey,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.issuedAt,
      challengeExpiresAt: challenge.expiresAt,
    };

    expect(migratedIdentity.nodeId).toBe(legacyIdentity.nodeId);
    expect(migratedIdentity.publicKey).toBe(legacyIdentity.publicKey);
    expect(persisted.privateKey).toBeUndefined();
    expect(persisted.privateKeyRef).toBe(migratedIdentity.privateKey);
    expect(JSON.stringify(persisted)).not.toContain(legacyIdentity.privateKey);
    await expect(signRegistrationProof(migratedIdentity.privateKey, payload)).resolves.toEqual(expect.any(String));
    await expect(verifyRegistrationProof(await signRegistrationProof(migratedIdentity.privateKey, payload), payload)).resolves.toBe(true);
  });

  it('rejects unknown private key handles', async () => {
    const identity = await getOrCreateNodeIdentity(createNodeIdentityStorageKey('unknown-handle'));
    const challenge = createRegistrationChallenge(1_700_000_000_000, 30_000);
    const payload = {
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.issuedAt,
      challengeExpiresAt: challenge.expiresAt,
    };

    await expect(
      signRegistrationProof(
        `${createNodeIdentityStorageKey('missing-handle')}:private-key`,
        payload
      )
    ).rejects.toThrow('Private key handle not found');
  });

  it('recovers from malformed persisted input without keeping raw private key material', async () => {
    const storage = new MemoryStorage();
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: storage,
    });

    const storageKey = createNodeIdentityStorageKey('malformed-node');
    storage.setItem(storageKey, 'not-json');

    const identity = await getOrCreateNodeIdentity(storageKey);
    const persisted = JSON.parse(storage.getItem(storageKey) ?? '{}') as {
      privateKey?: string;
      privateKeyRef?: string;
    };

    expect(identity.nodeId).toMatch(/^node_/);
    expect(persisted.privateKey).toBeUndefined();
    expect(persisted.privateKeyRef).toBe(identity.privateKey);
  });
});
