import 'fake-indexeddb/auto';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { DecentralizedDB, LocalDatabase } from './index';

const RECOVERY_TEST_TIMEOUT_MS = 15_000;

class MemoryStorage {
  getItem(): string | null {
    throw new Error('localStorage should not be used by the browser auth/session path');
  }

  setItem(): void {
    throw new Error('localStorage should not be used by the browser auth/session path');
  }

  removeItem(): void {
    throw new Error('localStorage should not be used by the browser auth/session path');
  }

  clear(): void {
    throw new Error('localStorage should not be used by the browser auth/session path');
  }
}

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];

  onopen?: (event: unknown) => void | Promise<void>;
  onmessage?: (event: { data: string }) => void | Promise<void>;
  onerror?: (event: unknown) => void;
  onclose?: (event: unknown) => void;
  readonly sentMessages: string[] = [];

  constructor(public readonly url: string) {
    FakeWebSocket.instances.push(this);
    queueMicrotask(() => {
      void this.onopen?.({ type: 'open' });
    });
  }

  send(message: string): void {
    this.sentMessages.push(message);
  }

  async emitOpen(): Promise<void> {
    await this.onopen?.({ type: 'open' });
  }

  close(): void {
    this.onclose?.({ type: 'close' });
  }
}

function uniqueDbName(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

async function deleteDatabase(name: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => resolve();
  });
}

describe('DecentralizedDB recovery and login flow', () => {
  const databaseNames: string[] = [];
  const activeDatabases: DecentralizedDB[] = [];
  const originalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    FakeWebSocket.instances = [];
    vi.stubGlobal('localStorage', new MemoryStorage());
    vi.stubGlobal('navigator', { onLine: true });
    vi.stubGlobal('WebSocket', FakeWebSocket as unknown as typeof WebSocket);
  });

  afterEach(async () => {
    vi.restoreAllMocks();

    if (originalWebSocket) {
      globalThis.WebSocket = originalWebSocket;
    } else {
      delete (globalThis as { WebSocket?: typeof WebSocket }).WebSocket;
    }

    await Promise.allSettled(
      activeDatabases.splice(0).map(async (database) => {
        await database.logout().catch(() => undefined);
      }),
    );

    await Promise.all(databaseNames.splice(0).map(deleteDatabase));
  });

  it('re-registers a recovered identity on a new device and restores the same user id', async () => {
    const firstDbName = uniqueDbName('device-a');
    const secondDbName = uniqueDbName('device-b');
    databaseNames.push(firstDbName, secondDbName);

    const originalDb = new DecentralizedDB({ name: firstDbName, encryption: true });
    await originalDb.connect();
    const originalIdentity = await originalDb.createIdentity('correct horse battery staple alpha bravo');

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();

      if (url.endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({
          challengeId: 'challenge-123',
          challenge: 'register-challenge',
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        const body = JSON.parse(init?.body as string);
        expect(body.authPublicKey).toEqual(expect.any(String));
        expect(body.signature).toEqual(expect.any(String));
        expect(body.challengeId).toBe('challenge-123');
        return new Response(JSON.stringify({
          token: 'recovered-session-token',
          sessionId: 'session-123',
          userId: originalIdentity.id,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith(`/api/crdt/user/${encodeURIComponent(originalIdentity.id)}`)) {
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch: ${url}`);
    });

    vi.stubGlobal('fetch', fetchMock);

    const recoveredDb = new DecentralizedDB({
      name: secondDbName,
      encryption: true,
      cloudSync: true,
      cloudEndpoint: 'https://cloud.example.com',
    });
    await recoveredDb.connect();

    const recoveryPromise = recoveredDb.recoverIdentity(
      originalIdentity.recoveryPhrase,
      'new horse battery staple alpha bravo charlie'
    );
    const recoveredIdentity = await recoveryPromise;

    expect(recoveredIdentity.id).toBe(originalIdentity.id);
    expect(recoveredIdentity.publicKey).toBe(originalIdentity.publicKey);
    expect(FakeWebSocket.instances).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);

    const registerCallBody = JSON.parse((fetchMock.mock.calls[1]?.[1] as RequestInit).body as string);
    expect(registerCallBody.userId).toBe(originalIdentity.id);
    expect(registerCallBody.publicKey).toBe(originalIdentity.publicKey);
    expect(registerCallBody.authPublicKey).toEqual(expect.any(String));
    expect(registerCallBody.signature).toEqual(expect.any(String));
  });

  it('loads the only local identity without requiring identityId and refreshes the cloud session', async () => {
    const dbName = uniqueDbName('device-single');
    databaseNames.push(dbName);

    const setupDb = new DecentralizedDB({ name: dbName, encryption: true });
    await setupDb.connect();
    const originalIdentity = await setupDb.createIdentity('single alpha bravo charlie delta echo');
    await setupDb.logout();

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();

      if (url.endsWith('/api/auth/challenge')) {
        return new Response(JSON.stringify({
          challengeId: 'challenge-456',
          challenge: 'login-challenge',
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        const body = JSON.parse(init?.body as string);
        expect(body.authPublicKey).toEqual(expect.any(String));
        expect(body.signature).toEqual(expect.any(String));
        expect(body.challengeId).toBe('challenge-456');
        return new Response(JSON.stringify({
          token: 'fresh-session-token',
          sessionId: 'session-456',
          userId: originalIdentity.id,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith(`/api/crdt/user/${encodeURIComponent(originalIdentity.id)}`)) {
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch: ${url}`);
    });

    vi.stubGlobal('fetch', fetchMock);

    const loginDb = new DecentralizedDB({
      name: dbName,
      encryption: true,
      cloudSync: true,
      cloudEndpoint: 'https://cloud.example.com',
    });
    await loginDb.connect();

    const loadPromise = loginDb.loadIdentity('single alpha bravo charlie delta echo');
    const session = await loadPromise;

    expect(session.userId).toBe(originalIdentity.id);
    expect(session.isOnline).toBe(true);
    expect(FakeWebSocket.instances).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('forwards an existing cloud session token when refreshing the same device', async () => {
    const dbName = uniqueDbName('device-refresh');
    databaseNames.push(dbName);

    let phase: 'create' | 'refresh' = 'create';
    let identityId = '';
    let publicKey = '';
    let initialDeviceId = '';

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      const headers = new Headers(init?.headers);

      if (url.endsWith('/api/auth/challenge')) {
        if (phase === 'create') {
          expect(headers.get('Authorization')).toBeNull();
          return new Response(JSON.stringify({
            challengeId: 'challenge-create',
            challenge: 'create-challenge',
            expiresAt: Date.now() + 60_000,
          }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        expect(headers.get('Authorization')).toBe('Bearer initial-session-token');
        return new Response(JSON.stringify({
          challengeId: 'challenge-refresh',
          challenge: 'refresh-challenge',
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        const body = JSON.parse(init?.body as string);
        if (phase === 'create') {
          expect(headers.get('Authorization')).toBeNull();
          identityId = body.userId;
          publicKey = body.publicKey;
          initialDeviceId = body.deviceId;
          expect(initialDeviceId).toMatch(/^device_/);
          return new Response(JSON.stringify({
            token: 'initial-session-token',
            sessionId: 'session-create',
            userId: body.userId,
          }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        }

        expect(headers.get('Authorization')).toBe('Bearer initial-session-token');
        expect(body.userId).toBe(identityId);
        expect(body.publicKey).toBe(publicKey);
        expect(body.deviceId).toBe(initialDeviceId);
        return new Response(JSON.stringify({
          token: 'refreshed-session-token',
          sessionId: 'session-refresh',
          userId: identityId,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (identityId && url.endsWith(`/api/crdt/user/${encodeURIComponent(identityId)}`)) {
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch: ${url}`);
    });

    vi.stubGlobal('fetch', fetchMock);

    const createDb = new DecentralizedDB({
      name: dbName,
      encryption: true,
      cloudSync: true,
      cloudEndpoint: 'https://cloud.example.com',
    });
    await createDb.connect();
    await createDb.createIdentity('refresh alpha bravo charlie delta echo');

    const persistedDb = new LocalDatabase(dbName);
    await persistedDb.init();
    const rawSession = await persistedDb.getSession();
    expect(rawSession?.token).toBeUndefined();
    expect(rawSession?.sessionId).toBeUndefined();
    expect(rawSession?.encryptionKey).toBeUndefined();
    expect(rawSession?.sealedToken).toEqual(expect.any(String));
    expect(rawSession?.sealedSessionId).toEqual(expect.any(String));
    expect(JSON.stringify(rawSession)).not.toContain('initial-session-token');

    phase = 'refresh';

    const reloadDb = new DecentralizedDB({
      name: dbName,
      encryption: true,
      cloudSync: true,
      cloudEndpoint: 'https://cloud.example.com',
    });
    await reloadDb.connect();
    const session = await reloadDb.loadIdentity('refresh alpha bravo charlie delta echo');

    expect(session.userId).toBe(identityId);
    expect(session.isOnline).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(6);
  });

  it('reuses the requested identity session when multiple local accounts exist', async () => {
    const dbName = uniqueDbName('device-multi-refresh');
    databaseNames.push(dbName);

    const challengeAuthHeaders: string[] = [];
    const registerAuthHeaders: string[] = [];
    const identityByPassphrase = new Map<string, { id: string; publicKey: string; token: string; sessionId: string }>();
    let phase: 'setup' | 'reload' = 'setup';

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      const headers = new Headers(init?.headers);
      const body = init?.body ? JSON.parse(init.body as string) : null;

      if (url.endsWith('/api/auth/challenge')) {
        challengeAuthHeaders.push(headers.get('Authorization') ?? 'none');
        const userId = body?.userId ?? 'unknown-user';
        return new Response(JSON.stringify({
          challengeId: `challenge-${userId}-${phase}`,
          challenge: `challenge-payload-${userId}-${phase}`,
          expiresAt: Date.now() + 60_000,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/auth/register')) {
        registerAuthHeaders.push(headers.get('Authorization') ?? 'none');
        const userId = body.userId as string;
        const existingIdentity = Array.from(identityByPassphrase.values()).find(identity => identity.id === userId);
        const publicKey = existingIdentity?.publicKey ?? body.publicKey;
        const token = `${userId}-${phase}-token`;
        const sessionId = `${userId}-${phase}-session`;

        if (!existingIdentity) {
          identityByPassphrase.set(body.publicKey as string, { id: userId, publicKey, token, sessionId });
        } else {
          existingIdentity.token = token;
          existingIdentity.sessionId = sessionId;
        }

        return new Response(JSON.stringify({
          token,
          sessionId,
          userId,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.includes('/api/crdt/user/')) {
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch: ${url}`);
    });

    vi.stubGlobal('fetch', fetchMock);

    const setupDb = new DecentralizedDB({
      name: dbName,
      encryption: true,
      cloudSync: true,
      cloudEndpoint: 'https://cloud.example.com',
    });
    activeDatabases.push(setupDb);
    await setupDb.connect();
    const first = await setupDb.createIdentity('multi alpha bravo charlie delta echo');
    const second = await setupDb.createIdentity('multi foxtrot golf hotel india juliet');

    phase = 'reload';

    const reloadDb = new DecentralizedDB({
      name: dbName,
      encryption: true,
      cloudSync: true,
      cloudEndpoint: 'https://cloud.example.com',
    });
    activeDatabases.push(reloadDb);
    await reloadDb.connect();
    const session = await reloadDb.loadIdentity('multi alpha bravo charlie delta echo', first.id);

    expect(session.userId).toBe(first.id);
    expect(session.isOnline).toBe(true);
    expect(challengeAuthHeaders.slice(-1)[0]).toBe(`Bearer ${first.id}-setup-token`);
    expect(registerAuthHeaders.slice(-1)[0]).toBe(`Bearer ${first.id}-setup-token`);
    expect(challengeAuthHeaders).not.toContain(`Bearer ${second.id}-setup-token`);
  }, RECOVERY_TEST_TIMEOUT_MS);

  it('preserves unlocked local access and re-establishes cloud auth after session expiry', async () => {
    const dbName = uniqueDbName('device-expiry');
    databaseNames.push(dbName);

    let identityId = '';
    let registerCount = 0;

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      const headers = new Headers(init?.headers);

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
        const body = JSON.parse(init?.body as string);
        identityId = body.userId;
        return new Response(JSON.stringify({
          token: registerCount === 1 ? 'initial-session-token' : 'renewed-session-token',
          sessionId: `session-${registerCount}`,
          userId: body.userId,
        }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (identityId && url.endsWith(`/api/crdt/user/${encodeURIComponent(identityId)}`)) {
        return new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (url.endsWith('/api/crdt/notes')) {
        expect(headers.get('Authorization')).toBe('Bearer renewed-session-token');
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      throw new Error(`Unexpected fetch: ${url}`);
    });

    vi.stubGlobal('fetch', fetchMock);

    const db = new DecentralizedDB({
      name: dbName,
      encryption: true,
      cloudSync: true,
      cloudEndpoint: 'https://cloud.example.com',
    });
    activeDatabases.push(db);
    await db.connect();
    await db.createIdentity('expiry alpha bravo charlie delta echo');

    const created = await db.create('notes', {
      title: 'stays unlocked',
      nested: { count: 1 },
    });
    expect(created.data).toEqual({
      title: 'stays unlocked',
      nested: { count: 1 },
    });

    const runtimeDbWithSync = db as unknown as {
      syncInterval?: ReturnType<typeof setInterval>;
      syncQueue?: unknown[];
    };
    if (runtimeDbWithSync.syncInterval) {
      clearInterval(runtimeDbWithSync.syncInterval);
      runtimeDbWithSync.syncInterval = undefined;
    }
    runtimeDbWithSync.syncQueue = [];

    const persistedDb = new LocalDatabase(dbName);
    await persistedDb.init();
    const rawSession = await persistedDb.getSession();
    expect(rawSession).not.toBeNull();
    await persistedDb.storeSession({
      ...rawSession!,
      expiresAt: Date.now() - 1_000,
    });

    const runtimeDb = db as unknown as {
      activeSessionCache: { userId: string; token?: string; sessionId?: string; expiresAt: number } | null;
    };
    runtimeDb.activeSessionCache = {
      ...runtimeDb.activeSessionCache!,
      expiresAt: Date.now() - 1_000,
    };

    const found = await db.find('notes');
    expect(found).toHaveLength(1);
    expect(found[0]?.data).toEqual({
      title: 'stays unlocked',
      nested: { count: 1 },
    });
    expect(registerCount).toBe(2);
    expect(fetchMock).toHaveBeenCalledTimes(7);
  }, RECOVERY_TEST_TIMEOUT_MS);
});
