import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ExpoAuthSessionClient } from './expo-auth-session';
import { KeyValueAuthDatabase } from './key-value-auth-database';
import type { AsyncKeyValueStorage } from '../storage/async-key-value';

class MemoryStorage implements AsyncKeyValueStorage {
  private values = new Map<string, string>();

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

describe('ExpoAuthSessionClient', () => {
  const originalFetch = globalThis.fetch;
  const globalObject = globalThis as typeof globalThis & {
    indexedDB?: unknown;
    localStorage?: unknown;
  };
  const originalIndexedDb = globalObject.indexedDB;
  const originalLocalStorage = globalObject.localStorage;

  beforeEach(() => {
    Reflect.deleteProperty(globalObject, 'indexedDB');
    Reflect.deleteProperty(globalObject, 'localStorage');
  });

  afterEach(() => {
    vi.useRealTimers();

    if (originalFetch) {
      globalThis.fetch = originalFetch;
    } else {
      Reflect.deleteProperty(globalThis as typeof globalThis & { fetch?: typeof fetch }, 'fetch');
    }

    if (originalIndexedDb === undefined) {
      Reflect.deleteProperty(globalObject, 'indexedDB');
    } else {
      globalObject.indexedDB = originalIndexedDb;
    }

    if (originalLocalStorage === undefined) {
      Reflect.deleteProperty(globalObject, 'localStorage');
    } else {
      globalObject.localStorage = originalLocalStorage;
    }

    vi.restoreAllMocks();
  });

  it('creates identities and seals cloud sessions without IndexedDB or localStorage', async () => {
    const storage = new MemoryStorage();
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({
          challengeId: 'expo-challenge',
          challenge: 'expo-challenge-payload',
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        const body = JSON.parse(String(init?.body ?? '{}'));
        expect(body.deviceId).toMatch(/^device_/);
        return new Response(JSON.stringify({
          token: 'expo-session-token',
          sessionId: 'expo-session-id',
          userId: body.userId,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch url: ${url}`);
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new ExpoAuthSessionClient({
      storage,
      cloudEndpoint: 'https://api.decentralised-db.com',
    });

    const user = await client.createIdentity('correct horse battery staple galaxy lantern');
    const session = await client.getSession(user.id);
    const rawState = JSON.parse(String(await storage.getItem('decentralised-db:auth-state:v1')));

    expect(user.id).toMatch(/^id_/);
    expect(session).toEqual(expect.objectContaining({
      userId: user.id,
      publicKey: user.publicKey,
      token: 'expo-session-token',
      sessionId: 'expo-session-id',
      syncEnabled: true,
    }));
    expect(rawState.sessions[user.id].sealedToken).toEqual(expect.any(String));
    expect(rawState.sessions[user.id].sealedSessionId).toEqual(expect.any(String));
    expect(rawState.sessions[user.id].token).toBeUndefined();
    expect(rawState.sessions[user.id].sessionId).toBeUndefined();
    expect(await storage.getItem('decentralised-db:device-id')).toMatch(/^device_/);
  });

  it('refuses to persist plaintext session secrets in key-value auth storage', async () => {
    const storage = new MemoryStorage();
    const database = new KeyValueAuthDatabase({ storage });

    await expect(database.storeSession({
      userId: 'expo-user',
      token: 'plaintext-token',
      sessionId: 'plaintext-session',
      expiresAt: Date.now() + 60_000,
    })).rejects.toThrow('KeyValueAuthDatabase refuses to persist plaintext session secrets');
  });

  it('orders key-value sessions by logical recency when writes share the same millisecond', async () => {
    const storage = new MemoryStorage();
    const database = new KeyValueAuthDatabase({ storage });
    const now = Date.now();
    vi.spyOn(Date, 'now').mockReturnValue(now);

    await database.storeIdentity({
      id: 'user-a',
      publicKey: 'pub-a',
      encryptedPrivateKey: 'cipher-a',
      recoveryPhraseHash: 'hash-a',
      createdAt: now,
      devices: [],
    });
    await database.storeIdentity({
      id: 'user-b',
      publicKey: 'pub-b',
      encryptedPrivateKey: 'cipher-b',
      recoveryPhraseHash: 'hash-b',
      createdAt: now,
      devices: [],
    });

    await database.storeSession({
      userId: 'user-a',
      expiresAt: now + 60_000,
      updatedAt: now,
    });
    await database.storeSession({
      userId: 'user-b',
      expiresAt: now + 60_000,
      updatedAt: now,
    });

    expect((await database.getSession())?.userId).toBe('user-b');
  });

  it('does not treat an expired Expo session as active just because local keys remain unlocked', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-04-24T00:00:00.000Z'));
    const storage = new MemoryStorage();
    let registerCount = 0;
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({
          challengeId: `expiry-challenge-${registerCount + 1}`,
          challenge: `expiry-challenge-payload-${registerCount + 1}`,
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        registerCount += 1;
        const body = JSON.parse(String(init?.body ?? '{}'));
        return new Response(JSON.stringify({
          token: `expiry-session-token-${registerCount}`,
          sessionId: `expiry-session-${registerCount}`,
          userId: body.userId,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch url: ${url}`);
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new ExpoAuthSessionClient({
      storage,
      cloudEndpoint: 'https://api.decentralised-db.com',
    });
    const user = await client.createIdentity('correct horse battery staple galaxy lantern');

    expect(await client.getSession(user.id)).toEqual(expect.objectContaining({ userId: user.id }));

    vi.setSystemTime(new Date('2026-04-24T02:00:00.000Z'));

    expect(await client.getSession(user.id)).toBeNull();
    expect(await client.refreshSession(user.id)).toBeNull();
    expect(registerCount).toBe(1);
  });

  it('clears only the requested Expo identity on logout without deleting another live session', async () => {
    const storage = new MemoryStorage();
    let registerCount = 0;
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({
          challengeId: `challenge-${registerCount + 1}`,
          challenge: `challenge-payload-${registerCount + 1}`,
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        registerCount += 1;
        const body = JSON.parse(String(init?.body ?? '{}'));
        return new Response(JSON.stringify({
          token: `session-token-${registerCount}`,
          sessionId: `session-${registerCount}`,
          userId: body.userId,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch url: ${url}`);
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const client = new ExpoAuthSessionClient({
      storage,
      cloudEndpoint: 'https://api.decentralised-db.com',
    });

    const first = await client.createIdentity('correct horse battery staple galaxy lantern');
    const second = await client.createIdentity('second correct horse battery staple galaxy lantern');
    expect(await client.getSession(second.id)).toEqual(expect.objectContaining({ userId: second.id }));

    await client.logout(first.id);

    expect(await client.getSession(first.id)).toBeNull();
    expect(await client.getSession(second.id)).toEqual(expect.objectContaining({ userId: second.id }));
    expect(registerCount).toBe(2);
  });

  it('reuses a stored sealed session token when refreshing the same Expo identity', async () => {
    const storage = new MemoryStorage();
    const challengeHeaders: string[] = [];
    const registerHeaders: string[] = [];
    let registerCount = 0;
    const fetchMock = vi.fn().mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.endsWith('/api/auth/challenge')) {
        challengeHeaders.push(new Headers(init?.headers).get('Authorization') ?? 'none');
        return new Response(JSON.stringify({
          challengeId: `challenge-${registerCount + 1}`,
          challenge: `challenge-payload-${registerCount + 1}`,
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        registerHeaders.push(new Headers(init?.headers).get('Authorization') ?? 'none');
        registerCount += 1;
        const body = JSON.parse(String(init?.body ?? '{}'));
        return new Response(JSON.stringify({
          token: registerCount === 1 ? 'initial-session-token' : 'renewed-session-token',
          sessionId: `session-${registerCount}`,
          userId: body.userId,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch url: ${url}`);
    });
    globalThis.fetch = fetchMock as typeof fetch;

    const firstClient = new ExpoAuthSessionClient({
      storage,
      cloudEndpoint: 'https://api.decentralised-db.com',
    });
    const created = await firstClient.createIdentity('correct horse battery staple galaxy lantern');

    const secondClient = new ExpoAuthSessionClient({
      storage,
      cloudEndpoint: 'https://api.decentralised-db.com',
    });
    const session = await secondClient.loadIdentity('correct horse battery staple galaxy lantern', created.id);

    expect(session.token).toBe('renewed-session-token');
    expect(challengeHeaders).toEqual(['none', 'Bearer initial-session-token']);
    expect(registerHeaders).toEqual(['none', 'Bearer initial-session-token']);
  });
});
