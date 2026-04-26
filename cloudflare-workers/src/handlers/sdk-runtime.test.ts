import { describe, expect, it } from 'vitest';
import { getPublicKeyAsync, signAsync } from '@noble/ed25519';

import {
  handleSDKAuthChallenge,
  handleSDKCreateDocument,
  handleSDKDeleteDocument,
  handleSDKGetAllUserData,
  handleSDKQueryDocuments,
  handleSDKRegister,
  handleSDKVerify,
} from './sdk.js';
import { handleSDKMediaGet, handleSDKMediaUpload } from './sdk-media.js';
import { issueSession } from './sdk-security.js';

type StoredUser = {
  userId: string;
  publicKey: string;
  authPublicKey?: string;
  deviceId: string;
  createdAt: number;
  lastSeen: number;
};

type StoredSession = {
  sessionId: string;
  userId: string;
  deviceId: string;
  createdAt: number;
  expiresAt: number;
  revokedAt: number | null;
};

type StoredChallenge = {
  challengeId: string;
  action: 'register' | 'verify';
  userId: string;
  publicKey: string;
  authPublicKey: string;
  deviceId: string;
  challenge: string;
  createdAt: number;
  expiresAt: number;
  consumedAt: number | null;
};

type StoredDocument = {
  documentId: string;
  data: string;
  version: number;
  vectorClock: string;
  encrypted: number;
  createdAt: number;
  updatedAt: number;
  deleted: number;
};

class FakeD1 {
  users = new Map<string, StoredUser>();
  documents = new Map<string, StoredDocument>();
  sessions = new Map<string, StoredSession>();
  authChallenges = new Map<string, StoredChallenge>();
  batchCalls = 0;
  identityStateLookupCount = 0;
  documentQuerySqls: string[] = [];

  prepare(sql: string) {
    const database = this;

    return {
      bind(...args: unknown[]) {
        return {
          async first() {
            if (sql.includes('AS identity_public_key')) {
              database.identityStateLookupCount += 1;
              const [userId, , , deviceId] = args as [string, string, string, string, string, string];
              let existingIdentity: StoredUser | null = null;
              let existingDevice: StoredUser | null = null;

              for (const user of database.users.values()) {
                if (user.userId === userId) {
                  if (!existingIdentity || (!existingIdentity.authPublicKey && user.authPublicKey)) {
                    existingIdentity = user;
                  }
                  if (user.deviceId === deviceId) {
                    existingDevice = user;
                  }
                }
              }

              return {
                identity_public_key: existingIdentity?.publicKey ?? null,
                identity_auth_public_key: existingIdentity?.authPublicKey ?? null,
                device_public_key: existingDevice?.publicKey ?? null,
                device_auth_public_key: existingDevice?.authPublicKey ?? null,
              };
            }

            if (sql.includes('SELECT public_key, auth_public_key FROM sdk_users')) {
              database.identityStateLookupCount += 1;
              const [userId, deviceId] = args as [string, string];
              if (typeof deviceId === 'string') {
                const row = database.users.get(`${userId}:${deviceId}`);
                return row ? { public_key: row.publicKey, auth_public_key: row.authPublicKey ?? null } : null;
              }

              for (const user of database.users.values()) {
                if (user.userId === userId) {
                  if (user.authPublicKey) {
                    return { public_key: user.publicKey, auth_public_key: user.authPublicKey };
                  }
                }
              }
              for (const user of database.users.values()) {
                if (user.userId === userId) {
                  return { public_key: user.publicKey, auth_public_key: user.authPublicKey ?? null };
                }
              }
              return null;
            }

            if (sql.includes('SELECT user_id, public_key, auth_public_key FROM sdk_users')) {
              const [userId, deviceId] = args as [string, string];
              const row = database.users.get(`${userId}:${deviceId}`);
              return row ? { user_id: row.userId, public_key: row.publicKey, auth_public_key: row.authPublicKey ?? null } : null;
            }

            if (sql.includes('SELECT user_id, device_id, created_at, expires_at, revoked_at') && sql.includes('FROM sdk_sessions')) {
              const [sessionId] = args as [string];
              const row = database.sessions.get(sessionId);
              return row
                ? {
                    user_id: row.userId,
                    device_id: row.deviceId,
                    created_at: row.createdAt,
                    expires_at: row.expiresAt,
                    revoked_at: row.revokedAt,
                  }
                : null;
            }

            if (sql.includes('SELECT action, user_id, public_key, auth_public_key, device_id, challenge, expires_at, consumed_at') && sql.includes('FROM sdk_auth_challenges')) {
              const [challengeId] = args as [string];
              const row = database.authChallenges.get(challengeId);
              if (!row) {
                return null;
              }
              return {
                action: row.action,
                user_id: row.userId,
                public_key: row.publicKey,
                auth_public_key: row.authPublicKey,
                device_id: row.deviceId,
                challenge: row.challenge,
                expires_at: row.expiresAt,
                consumed_at: row.consumedAt,
              };
            }

            if (sql.includes('SELECT version FROM sdk_documents')) {
              const documentId = args[0] as string;
              const document = database.documents.get(documentId);
              return document && document.deleted === 0 ? { version: document.version } : null;
            }

            throw new Error(`Unhandled first() SQL: ${sql}`);
          },

          async run() {
            if (sql.includes('INSERT INTO sdk_users') && sql.includes('ON CONFLICT(user_id, device_id) DO UPDATE')) {
              const [userId, publicKey, authPublicKey, deviceId, createdAt, lastSeen, checkedUserId, expectedPublicKey, expectedAuthPublicKey] = args as [
                string,
                string,
                string,
                string,
                number,
                number,
                string,
                string,
                string,
              ];
              const hasConflict = Array.from(database.users.values()).some((user) => (
                user.userId === checkedUserId
                  && (
                    user.publicKey !== expectedPublicKey
                    || (user.authPublicKey != null && user.authPublicKey !== expectedAuthPublicKey)
                  )
              ));
              if (hasConflict) {
                return { success: true, meta: { changes: 0 } };
              }

              const key = `${userId}:${deviceId}`;
              const existing = database.users.get(key);
              if (existing && (
                existing.publicKey !== publicKey
                  || (existing.authPublicKey != null && existing.authPublicKey !== authPublicKey)
              )) {
                return { success: true, meta: { changes: 0 } };
              }

              database.users.set(key, {
                userId,
                publicKey,
                authPublicKey,
                deviceId,
                createdAt: existing?.createdAt ?? createdAt,
                lastSeen,
              });
              return { success: true, meta: { changes: 1 } };
            }

            if (sql.includes('UPDATE sdk_users')) {
              const [lastSeen, userId, deviceId] = args as [number, string, string];
              const existing = database.users.get(`${userId}:${deviceId}`);
              if (existing) {
                existing.lastSeen = lastSeen;
              }
              return { success: true };
            }

            if (sql.includes('INSERT INTO sdk_sessions')) {
              const [sessionId, userId, deviceId, createdAt, expiresAt] = args as [string, string, string, number, number];
              database.sessions.set(sessionId, {
                sessionId,
                userId,
                deviceId,
                createdAt,
                expiresAt,
                revokedAt: null,
              });
              return { success: true };
            }

            if (sql.includes('UPDATE sdk_sessions') && sql.includes('SET revoked_at = ?')) {
              const [revokedAt, , sessionId] = args as [number, string, string];
              const existing = database.sessions.get(sessionId);
              if (existing && existing.revokedAt === null) {
                existing.revokedAt = revokedAt;
              }
              return { success: true };
            }

            if (sql.includes('INSERT INTO sdk_auth_challenges')) {
              const [challengeId, action, userId, publicKey, authPublicKey, deviceId, challenge, createdAt, expiresAt] = args as [
                string,
                'register' | 'verify',
                string,
                string,
                string,
                string,
                string,
                number,
                number,
              ];
              database.authChallenges.set(challengeId, {
                challengeId,
                action,
                userId,
                publicKey,
                authPublicKey,
                deviceId,
                challenge,
                createdAt,
                expiresAt,
                consumedAt: null,
              });
              return { success: true };
            }

            if (sql.includes('UPDATE sdk_auth_challenges') && sql.includes('SET consumed_at = ?')) {
              const [consumedAt, challengeId, now] = args as [number, string, number];
              const existing = database.authChallenges.get(challengeId);
              const changes = existing && existing.consumedAt === null && existing.expiresAt > now ? 1 : 0;
              if (existing && changes === 1) {
                existing.consumedAt = consumedAt;
              }
              return { success: true, meta: { changes } };
            }

            if (sql.includes('INSERT OR REPLACE INTO sdk_documents')) {
              const [documentId, data, version, vectorClock, encrypted, createdAt, updatedAt, deleted] = args as [
                string,
                string,
                number,
                string,
                number,
                number,
                number,
                number,
              ];
              database.documents.set(documentId, {
                documentId,
                data,
                version,
                vectorClock,
                encrypted,
                createdAt,
                updatedAt,
                deleted,
              });
              return { success: true };
            }

            if (sql.includes('SET data = ?, version = ?, vector_clock = ?, updated_at = ?')) {
              const [data, version, vectorClock, updatedAt, documentId] = args as [string, number, string, number, string];
              const existing = database.documents.get(documentId);
              if (!existing) {
                return { success: false };
              }
              existing.data = data;
              existing.version = version;
              existing.vectorClock = vectorClock;
              existing.updatedAt = updatedAt;
              return { success: true };
            }

            if (sql.includes('SET deleted = 1, updated_at = ?')) {
              const [updatedAt, documentId] = args as [number, string];
              const existing = database.documents.get(documentId);
              if (existing) {
                existing.deleted = 1;
                existing.updatedAt = updatedAt;
              }
              return { success: true };
            }

            throw new Error(`Unhandled run() SQL: ${sql}`);
          },

          async all() {
            if (sql.includes('FROM sdk_documents')) {
              database.documentQuerySqls.push(sql);
              const prefix = sql.includes('document_id >= ? AND document_id < ?')
                ? String(args[0] ?? '')
                : sql.includes('substr(document_id, 1, ?) = ?')
                  ? String(args[1] ?? '')
                  : decodeLikePrefix(args[0] as string);
              const rows = Array.from(database.documents.values())
                .filter(document => document.deleted === 0 && document.documentId.startsWith(prefix))
                .sort((left, right) => left.updatedAt - right.updatedAt)
                .map(document => ({
                  document_id: document.documentId,
                  data: document.data,
                  version: document.version,
                  updated_at: document.updatedAt,
                }));

              return { results: rows };
            }

            throw new Error(`Unhandled all() SQL: ${sql}`);
          },
        };
      },
    };
  }

  async batch(statements: Array<{ run: () => Promise<unknown> }>) {
    this.batchCalls += 1;
    const results: unknown[] = [];
    for (const statement of statements) {
      results.push(await statement.run());
    }
    return results;
  }
}

class FakeKV {
  values = new Map<string, string>();

  async put(key: string, value: string): Promise<void> {
    this.values.set(key, value);
  }

  async get(key: string): Promise<string | null> {
    return this.values.get(key) ?? null;
  }

  async delete(key: string): Promise<void> {
    this.values.delete(key);
  }
}

class FakeR2 {
  objects = new Map<string, {
    body: Uint8Array;
    httpMetadata?: Record<string, string>;
    customMetadata?: Record<string, string>;
  }>();

  async put(key: string, value: unknown, options: { httpMetadata?: Record<string, string>; customMetadata?: Record<string, string> } = {}): Promise<void> {
    let bytes: Uint8Array;
    if (value instanceof ReadableStream) {
      bytes = new Uint8Array(await new Response(value).arrayBuffer());
    } else if (value instanceof Uint8Array) {
      bytes = value;
    } else if (value instanceof ArrayBuffer) {
      bytes = new Uint8Array(value);
    } else if (typeof value === 'string') {
      bytes = new TextEncoder().encode(value);
    } else if (value && typeof (value as Blob).arrayBuffer === 'function') {
      bytes = new Uint8Array(await (value as Blob).arrayBuffer());
    } else {
      throw new Error('Unsupported R2 object type in test');
    }

    this.objects.set(key, {
      body: bytes,
      httpMetadata: options.httpMetadata,
      customMetadata: options.customMetadata,
    });
  }

  async get(key: string) {
    const object = this.objects.get(key);
    if (!object) {
      return null;
    }

    return {
      body: object.body.slice(0),
      httpMetadata: object.httpMetadata,
      customMetadata: object.customMetadata,
    };
  }
}

class FakeRateLimiter {
  counts = new Map<string, number>();

  constructor(
    private readonly allowedPerKey = Number.POSITIVE_INFINITY,
    private readonly shouldThrow = false,
  ) {}

  async limit({ key }: { key: string }) {
    if (this.shouldThrow) {
      throw new Error('rate limiter unavailable');
    }
    const current = this.counts.get(key) ?? 0;
    if (current >= this.allowedPerKey) {
      return { success: false };
    }

    this.counts.set(key, current + 1);
    return { success: true };
  }
}

function decodeLikePrefix(value: string): string {
  const withoutWildcard = value.endsWith('%') ? value.slice(0, -1) : value;
  return withoutWildcard.replace(/\\([\\%_])/g, '$1');
}

function toBase64(input: string): string {
  return Buffer.from(input, 'utf8').toString('base64');
}

function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

function makePublicKey(seed: string): string {
  return toBase64(seed.repeat(12));
}

async function deriveAuthMaterial(seed: string): Promise<{ authPublicKey: string; signChallenge: (challenge: string) => Promise<string> }> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`auth:${seed}`));
  const privateSeed = new Uint8Array(digest);
  const publicKey = await getPublicKeyAsync(privateSeed);

  return {
    authPublicKey: bytesToBase64(publicKey),
    async signChallenge(challenge: string) {
      const signature = await signAsync(new TextEncoder().encode(challenge), privateSeed);
      return bytesToBase64(signature);
    },
  };
}

async function deriveUserId(publicKey: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`identity:${publicKey}`));
  const hex = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
  return `id_${hex.slice(0, 32)}`;
}

async function issueChallenge(
  env: ReturnType<typeof buildEnv>,
  body: Record<string, unknown>,
  token?: string,
): Promise<{ challengeId: string; challenge: string; expiresAt: number }> {
  const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: authHeaders(token),
  }), env);

  expect(response.status).toBe(200);
  return await response.json();
}

function buildEnv() {
  return {
    DB: new FakeD1(),
    CACHE: new FakeKV(),
    SESSIONS: new FakeKV(),
    JWT_SECRET: 'this-is-a-long-enough-test-secret-value-123456',
    SDK_MEDIA_ENCRYPTION_KEY: 'this-is-a-long-enough-media-encryption-test-key',
    SDK_AUTH_IP_RATE_LIMITER: new FakeRateLimiter(),
    SDK_AUTH_IDENTITY_RATE_LIMITER: new FakeRateLimiter(),
    SDK_MEDIA_UPLOAD_RATE_LIMITER: new FakeRateLimiter(),
    SDK_DOCUMENT_WRITE_RATE_LIMITER: new FakeRateLimiter(),
    SDK_DOCUMENT_READ_RATE_LIMITER: new FakeRateLimiter(),
  };
}

async function registerAndVerify(env: ReturnType<typeof buildEnv>, seed: string, deviceId: string) {
  const publicKey = makePublicKey(seed);
  const userId = await deriveUserId(publicKey);
  const auth = await deriveAuthMaterial(seed);
  const registerChallenge = await issueChallenge(env, {
    action: 'register',
    userId,
    publicKey,
    authPublicKey: auth.authPublicKey,
    deviceId,
  });
  const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
    method: 'POST',
    body: JSON.stringify({
      userId,
      publicKey,
      authPublicKey: auth.authPublicKey,
      challengeId: registerChallenge.challengeId,
      signature: await auth.signChallenge(registerChallenge.challenge),
      deviceId,
    }),
    headers: { 'Content-Type': 'application/json' },
  }), env);

  expect(registerResponse.status).toBe(201);

  const verifyChallenge = await issueChallenge(env, {
    action: 'verify',
    userId,
    authPublicKey: auth.authPublicKey,
    deviceId,
  });
  const verifyResponse = await handleSDKVerify(new Request('https://example.com/api/auth/verify', {
    method: 'POST',
    body: JSON.stringify({
      userId,
      authPublicKey: auth.authPublicKey,
      challengeId: verifyChallenge.challengeId,
      signature: await auth.signChallenge(verifyChallenge.challenge),
      deviceId,
    }),
    headers: { 'Content-Type': 'application/json' },
  }), env);

  expect(verifyResponse.status).toBe(200);
  const verified = await verifyResponse.json();
  return { userId, token: verified.token as string, authPublicKey: auth.authPublicKey };
}

function authHeaders(token?: string) {
  return token ? { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } : { 'Content-Type': 'application/json' };
}

describe('SDK live JS handlers', () => {
  it('supports the production-style DB binding and requires auth for document access', async () => {
    const env = buildEnv();
    const { userId, token } = await registerAndVerify(env, 'runtime-user-a', 'device-a');
    expect(env.DB.batchCalls).toBe(2);

    const unauthorizedResponse = await handleSDKQueryDocuments(
      'todos',
      new Request('https://example.com/api/crdt/todos', { method: 'GET' }),
      env,
    );
    expect(unauthorizedResponse.status).toBe(401);

    const createResponse = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'doc-1',
        collection: 'todos',
        data: { title: 'Secure doc' },
        encrypted: true,
      }),
      headers: authHeaders(token),
    }), env);

    expect(createResponse.status).toBe(201);

    const queryResponse = await handleSDKQueryDocuments(
      'todos',
      new Request('https://example.com/api/crdt/todos', {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(queryResponse.status).toBe(200);
    expect(await queryResponse.json()).toEqual([
      {
        id: 'doc-1',
        data: { title: 'Secure doc' },
        version: 1,
        updated_at: expect.any(Number),
      },
    ]);

    const bootstrapResponse = await handleSDKGetAllUserData(
      userId,
      new Request(`https://example.com/api/crdt/user/${encodeURIComponent(userId)}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(bootstrapResponse.status).toBe(200);
    expect(await bootstrapResponse.json()).toEqual({
      todos: [
        {
          id: 'doc-1',
          data: { title: 'Secure doc' },
          version: 1,
          updated_at: expect.any(Number),
        },
      ],
    });
    expect(env.DB.documentQuerySqls.some((sql) => sql.includes('document_id >= ? AND document_id < ?'))).toBe(true);
    expect(env.DB.documentQuerySqls.some((sql) => sql.includes('substr(document_id'))).toBe(false);

    const deleteResponse = await handleSDKDeleteDocument(
      'doc-1',
      new Request('https://example.com/api/crdt/doc-1?collection=todos', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(deleteResponse.status).toBe(204);

    const afterDeleteResponse = await handleSDKQueryDocuments(
      'todos',
      new Request('https://example.com/api/crdt/todos', {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(await afterDeleteResponse.json()).toEqual([]);
  });

  it('rate limits document writes before storage mutation', async () => {
    const env = buildEnv();
    env.SDK_DOCUMENT_WRITE_RATE_LIMITER = new FakeRateLimiter(0);
    const { token } = await registerAndVerify(env, 'runtime-user-write-limit', 'device-write-limit');

    const response = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'doc-write-rate-limit',
        collection: 'todos',
        data: { title: 'limited' },
        encrypted: true,
      }),
      headers: authHeaders(token),
    }), env);

    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({ error: 'Document write rate limit exceeded' });
    expect(env.DB.documents.size).toBe(0);
  });

  it('fails closed when the document write rate limiter binding errors', async () => {
    const env = buildEnv();
    env.SDK_DOCUMENT_WRITE_RATE_LIMITER = new FakeRateLimiter(Number.POSITIVE_INFINITY, true);
    const { token } = await registerAndVerify(env, 'runtime-user-write-limit-error', 'device-write-limit-error');

    const response = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'doc-write-rate-limit-error',
        collection: 'todos',
        data: { title: 'blocked' },
        encrypted: true,
      }),
      headers: authHeaders(token),
    }), env);

    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: 'Rate limit enforcement is unavailable' });
    expect(env.DB.documents.size).toBe(0);
  });

  it('fails closed in production when the document write rate limiter binding is missing', async () => {
    const env = buildEnv();
    env.ENVIRONMENT = 'production';
    delete (env as Record<string, unknown>).SDK_DOCUMENT_WRITE_RATE_LIMITER;
    const { token } = await registerAndVerify(env, 'runtime-user-missing-write-limit', 'device-missing-write-limit');

    const response = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'doc-write-rate-limit-missing',
        collection: 'todos',
        data: { title: 'blocked' },
        encrypted: true,
      }),
      headers: authHeaders(token),
    }), env);

    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: 'Rate limit enforcement is unavailable' });
    expect(env.DB.documents.size).toBe(0);
  });

  it('rejects oversized CRDT payloads before they reach storage', async () => {
    const env = buildEnv();
    env.SDK_MAX_DOCUMENT_BYTES = '64';
    const { token } = await registerAndVerify(env, 'runtime-user-large', 'device-large');

    const createResponse = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'doc-large',
        collection: 'todos',
        data: { title: 'x'.repeat(128) },
        encrypted: true,
      }),
      headers: authHeaders(token),
    }), env);

    expect(createResponse.status).toBe(413);
    expect(await createResponse.json()).toEqual({ error: 'Document payload too large' });
    expect(env.DB.documents.size).toBe(0);
  });

  it('rejects oversized CRDT request bodies before JSON parsing', async () => {
    const env = buildEnv();
    env.SDK_DOCUMENT_REQUEST_MAX_BYTES = '128';
    const { token } = await registerAndVerify(env, 'runtime-user-request-limit', 'device-request-limit');

    const createResponse = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'doc-request-limit',
        collection: 'todos',
        data: { title: 'safe title' },
        encrypted: true,
        padding: 'x'.repeat(4096),
      }),
      headers: authHeaders(token),
    }), env);

    expect(createResponse.status).toBe(413);
    expect(await createResponse.json()).toEqual({ error: 'Request body too large' });
    expect(env.DB.documents.size).toBe(0);
  });

  it('rate limits repeated auth challenge attempts before issuing a challenge', async () => {
    const env = buildEnv();
    env.SDK_AUTH_IP_RATE_LIMITER = new FakeRateLimiter(0);
    const auth = await deriveAuthMaterial('runtime-user-rate-limit');
    const publicKey = makePublicKey('runtime-user-rate-limit');
    const userId = await deriveUserId(publicKey);

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-rate-limit',
      }),
      headers: {
        'CF-Connecting-IP': '203.0.113.10',
        'Content-Type': 'application/json',
      },
    }), env);

    expect(response.status).toBe(429);
    expect(response.headers.get('Retry-After')).toBe('60');
    expect(await response.json()).toEqual({ error: 'Too many authentication attempts' });
    expect(env.DB.authChallenges.size).toBe(0);
    expect(env.DB.sessions.size).toBe(0);
  });

  it('rejects oversized auth request bodies before issuing a challenge', async () => {
    const env = buildEnv();
    env.SDK_AUTH_BODY_MAX_BYTES = '96';

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId: 'id_auth_request_limit',
        publicKey: makePublicKey('runtime-user-auth-limit'),
        authPublicKey: 'z'.repeat(256),
        deviceId: 'device-auth-request-limit',
        padding: 'x'.repeat(4096),
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(response.status).toBe(413);
    expect(await response.json()).toEqual({ error: 'Request body too large' });
    expect(env.DB.authChallenges.size).toBe(0);
    expect(env.DB.sessions.size).toBe(0);
  });

  it('reuses cached identity state for repeated register challenges on the same device', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('runtime-cache-key');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('runtime-cache-key');

    env.DB.users.set(`${userId}:device-runtime-cache`, {
      userId,
      publicKey,
      authPublicKey: auth.authPublicKey,
      deviceId: 'device-runtime-cache',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const buildRequest = () => new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-runtime-cache',
      }),
      headers: authHeaders(),
    });

    const firstResponse = await handleSDKAuthChallenge(buildRequest(), env);
    const secondResponse = await handleSDKAuthChallenge(buildRequest(), env);

    expect(firstResponse.status).toBe(200);
    expect(secondResponse.status).toBe(200);
    expect(env.DB.identityStateLookupCount).toBe(1);
    expect(env.DB.authChallenges.size).toBe(2);
  });

  it('refreshes stale cached identity state before rejecting a rotated auth key', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('runtime-stale-cache');
    const userId = await deriveUserId(publicKey);
    const originalAuth = await deriveAuthMaterial('runtime-stale-cache');
    const rotatedAuth = await deriveAuthMaterial('runtime-stale-cache-next');

    env.DB.users.set(`${userId}:device-runtime-refresh`, {
      userId,
      publicKey,
      authPublicKey: originalAuth.authPublicKey,
      deviceId: 'device-runtime-refresh',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const buildRequest = (authPublicKey: string) => new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey,
        deviceId: 'device-runtime-refresh',
      }),
      headers: authHeaders(),
    });

    const firstResponse = await handleSDKAuthChallenge(buildRequest(originalAuth.authPublicKey), env);
    expect(firstResponse.status).toBe(200);

    env.DB.users.set(`${userId}:device-runtime-refresh`, {
      userId,
      publicKey,
      authPublicKey: rotatedAuth.authPublicKey,
      deviceId: 'device-runtime-refresh',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const secondResponse = await handleSDKAuthChallenge(buildRequest(rotatedAuth.authPublicKey), env);

    expect(secondResponse.status).toBe(200);
    expect(env.DB.identityStateLookupCount).toBe(2);
    expect(env.DB.authChallenges.size).toBe(2);
  });

  it('scopes documents by authenticated user and blocks cross-user bootstrap access', async () => {
    const env = buildEnv();
    const firstUser = await registerAndVerify(env, 'runtime-user-b', 'device-b');
    const secondUser = await registerAndVerify(env, 'runtime-user-c', 'device-c');

    await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'shared-id',
        collection: 'portfolio',
        data: { owner: 'first' },
        encrypted: true,
      }),
      headers: authHeaders(firstUser.token),
    }), env);

    await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'shared-id',
        collection: 'portfolio',
        data: { owner: 'second' },
        encrypted: true,
      }),
      headers: authHeaders(secondUser.token),
    }), env);

    const firstQuery = await handleSDKQueryDocuments(
      'portfolio',
      new Request('https://example.com/api/crdt/portfolio', {
        method: 'GET',
        headers: { Authorization: `Bearer ${firstUser.token}` },
      }),
      env,
    );
    expect(await firstQuery.json()).toEqual([
      {
        id: 'shared-id',
        data: { owner: 'first' },
        version: 1,
        updated_at: expect.any(Number),
      },
    ]);

    const secondQuery = await handleSDKQueryDocuments(
      'portfolio',
      new Request('https://example.com/api/crdt/portfolio', {
        method: 'GET',
        headers: { Authorization: `Bearer ${secondUser.token}` },
      }),
      env,
    );
    expect(await secondQuery.json()).toEqual([
      {
        id: 'shared-id',
        data: { owner: 'second' },
        version: 1,
        updated_at: expect.any(Number),
      },
    ]);

    const forbiddenBootstrap = await handleSDKGetAllUserData(
      secondUser.userId,
      new Request(`https://example.com/api/crdt/user/${encodeURIComponent(secondUser.userId)}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${firstUser.token}` },
      }),
      env,
    );
    expect(forbiddenBootstrap.status).toBe(403);
    expect(await forbiddenBootstrap.json()).toEqual({ error: 'Token does not match requested user' });
  });

  it('verifies media uploads with signed sessions and serves KV fallback content', async () => {
    const env = buildEnv();
    env.ENVIRONMENT = 'production';
    const { token } = await registerAndVerify(env, 'runtime-user-media', 'device-media');
    const secondUser = await registerAndVerify(env, 'runtime-user-media-other', 'device-media-other');

    const unauthorizedUpload = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      body: new FormData(),
    }), env);
    expect(unauthorizedUpload.status).toBe(401);

    const formData = new FormData();
    formData.append('file', new File(['hello media'], 'note.txt', { type: 'text/plain' }));

    const uploadResponse = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: formData,
    }), env);
    expect(uploadResponse.status).toBe(201);

    const uploaded = await uploadResponse.json();
    expect(uploaded.url).toMatch(/^\/api\/media\//);
    expect(uploaded.encrypted).toBe(true);
    expect(uploaded.storedSize).toBeGreaterThan('hello media'.length);
    const rawBlob = await env.CACHE.get(`media:${uploaded.fileId}:blob`);
    expect(rawBlob).not.toContain('hello media');
    expect(JSON.parse(rawBlob as string).encryption).toMatchObject({
      encrypted: true,
      algorithm: 'AES-GCM',
      keyId: 'media-at-rest:v1',
    });

    const unauthorizedRead = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, { method: 'GET' }),
      env,
    );
    expect(unauthorizedRead.status).toBe(401);

    const forbiddenRead = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${secondUser.token}` },
      }),
      env,
    );
    expect(forbiddenRead.status).toBe(403);

    const mediaResponse = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(mediaResponse.status).toBe(200);
    expect(await mediaResponse.text()).toBe('hello media');

    await env.CACHE.delete(`media:${uploaded.fileId}:meta`);
    const missingMetadataRead = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(missingMetadataRead.status).toBe(200);
    expect(await missingMetadataRead.text()).toBe('hello media');

    const missingMetadataForbiddenRead = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${secondUser.token}` },
      }),
      env,
    );
    expect(missingMetadataForbiddenRead.status).toBe(403);
  });

  it('fails closed when media encryption key is missing', async () => {
    const env = buildEnv();
    delete (env as Partial<ReturnType<typeof buildEnv>>).SDK_MEDIA_ENCRYPTION_KEY;
    const { token } = await registerAndVerify(env, 'runtime-user-media-missing-key', 'device-media-missing-key');

    const formData = new FormData();
    formData.append('file', new File(['hello media'], 'note.txt', { type: 'text/plain' }));

    const uploadResponse = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: formData,
    }), env);
    expect(uploadResponse.status).toBe(503);
    expect(await uploadResponse.json()).toEqual({ error: 'Media encryption is not configured' });
  });

  it('keeps media reads authenticated even if a legacy auth toggle is set', async () => {
    const env = buildEnv();
    env.SDK_MEDIA_REQUIRE_AUTH_READS = 'false';
    const { token } = await registerAndVerify(env, 'runtime-user-media-auth-toggle', 'device-media-auth-toggle');

    const formData = new FormData();
    formData.append('file', new File(['hello media'], 'note.txt', { type: 'text/plain' }));

    const uploadResponse = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: formData,
    }), env);
    expect(uploadResponse.status).toBe(201);

    const uploaded = await uploadResponse.json();
    const unauthorizedRead = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, { method: 'GET' }),
      env,
    );
    expect(unauthorizedRead.status).toBe(401);
  });

  it('handles larger KV fallback uploads without stack overflows', async () => {
    const env = buildEnv();
    const { token } = await registerAndVerify(env, 'runtime-user-media-large-kv', 'device-media-large-kv');
    const largePayload = 'x'.repeat(256 * 1024);

    const formData = new FormData();
    formData.append('file', new File([largePayload], 'large.txt', { type: 'text/plain' }));

    const uploadResponse = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: formData,
    }), env);
    expect(uploadResponse.status).toBe(201);

    const uploaded = await uploadResponse.json();
    const rawBlob = await env.CACHE.get(`media:${uploaded.fileId}:blob`);
    expect(rawBlob).not.toBeNull();
    expect(rawBlob).not.toContain(largePayload.slice(0, 64));
    expect(JSON.parse(rawBlob as string).encryption?.encrypted).toBe(true);

    const mediaResponse = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(mediaResponse.status).toBe(200);
    expect(await mediaResponse.text()).toBe(largePayload);
  });

  it('fails closed for legacy KV media blobs without owner metadata', async () => {
    const env = buildEnv();
    const { token } = await registerAndVerify(env, 'runtime-user-media-legacy-blob', 'device-media-legacy-blob');

    const formData = new FormData();
    formData.append('file', new File(['hello media'], 'note.txt', { type: 'text/plain' }));

    const uploadResponse = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: formData,
    }), env);
    expect(uploadResponse.status).toBe(201);

    const uploaded = await uploadResponse.json();
    const legacyBlobKey = `media:${uploaded.fileId}:blob`;
    const rawBlob = await env.CACHE.get(legacyBlobKey);
    expect(rawBlob).not.toBeNull();
    const legacyBlob = JSON.parse(rawBlob as string);
    delete legacyBlob.owner;
    await env.CACHE.put(legacyBlobKey, JSON.stringify(legacyBlob));
    await env.CACHE.delete(`media:${uploaded.fileId}:meta`);

    const response = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(response.status).toBe(404);
  });

  it('serves owner-scoped R2 media reads even when cache metadata is missing', async () => {
    const env = buildEnv();
    env.STORAGE = new FakeR2();
    const { token } = await registerAndVerify(env, 'runtime-user-media-r2', 'device-media-r2');
    const secondUser = await registerAndVerify(env, 'runtime-user-media-r2-other', 'device-media-r2-other');

    const formData = new FormData();
    formData.append('file', new File(['hello media'], 'note.txt', { type: 'text/plain' }));

    const uploadResponse = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: formData,
    }), env);
    expect(uploadResponse.status).toBe(201);

    const uploaded = await uploadResponse.json();
    const storedObject = [...env.STORAGE.objects.values()][0];
    expect(storedObject.customMetadata).toMatchObject({
      encrypted: 'true',
      algorithm: 'AES-GCM',
      keyId: 'media-at-rest:v1',
      originalContentType: 'text/plain',
    });
    storedObject.customMetadata.keyid = storedObject.customMetadata.keyId;
    storedObject.customMetadata.originalcontenttype = storedObject.customMetadata.originalContentType;
    storedObject.customMetadata.originalsize = storedObject.customMetadata.originalSize;
    delete storedObject.customMetadata.keyId;
    delete storedObject.customMetadata.originalContentType;
    delete storedObject.customMetadata.originalSize;
    expect(new TextDecoder().decode(storedObject.body)).not.toContain('hello media');
    await env.CACHE.delete(`media:${uploaded.fileId}:meta`);

    const ownerRead = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${token}` },
      }),
      env,
    );
    expect(ownerRead.status).toBe(200);
    expect(await ownerRead.text()).toBe('hello media');

    const secondUserRead = await handleSDKMediaGet(
      uploaded.fileId,
      new Request(`https://example.com${uploaded.url}`, {
        method: 'GET',
        headers: { Authorization: `Bearer ${secondUser.token}` },
      }),
      env,
    );
    expect(secondUserRead.status).toBe(404);
  });

  it('rate limits media uploads before parsing the multipart body', async () => {
    const env = buildEnv();
    env.SDK_MEDIA_UPLOAD_RATE_LIMITER = new FakeRateLimiter(0);
    const { token } = await registerAndVerify(env, 'runtime-user-media-rate', 'device-media-rate');

    const formData = new FormData();
    formData.set('file', new File(['hello media'], 'note.txt', { type: 'text/plain' }));

    const response = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      body: formData,
      headers: { Authorization: `Bearer ${token}` },
    }), env);

    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({ error: 'Media upload rate limit exceeded' });
  });

  it('rejects oversized multipart requests before parsing upload form data', async () => {
    const env = buildEnv();
    env.SDK_MEDIA_MAX_BYTES = '64';
    env.SDK_MEDIA_REQUEST_MAX_BYTES = '80';
    const { token } = await registerAndVerify(env, 'runtime-user-media-body-limit', 'device-media-body-limit');

    const response = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      body: '--boundary--',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'multipart/form-data; boundary=boundary',
        'Content-Length': '128',
      },
    }), env);

    expect(response.status).toBe(413);
    expect(await response.json()).toEqual({ error: 'Request body too large' });
  });

  it('rejects oversized multipart requests even without a content-length header', async () => {
    const env = buildEnv();
    env.SDK_MEDIA_MAX_BYTES = '64';
    env.SDK_MEDIA_REQUEST_MAX_BYTES = '80';
    const { token } = await registerAndVerify(env, 'runtime-user-media-stream-limit', 'device-media-stream-limit');

    const response = await handleSDKMediaUpload(new Request('https://example.com/api/media/upload', {
      method: 'POST',
      body: '--boundary\r\n' + 'x'.repeat(256),
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'multipart/form-data; boundary=boundary',
      },
    }), env);

    expect(response.status).toBe(413);
    expect(await response.json()).toEqual({ error: 'Request body too large' });
  });

  it('rate limits document reads before querying storage', async () => {
    const env = buildEnv();
    const { token } = await registerAndVerify(env, 'runtime-user-read-limit', 'device-read-limit');

    const createResponse = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'doc-read-rate-limit',
        collection: 'todos',
        data: { title: 'read me' },
        encrypted: true,
      }),
      headers: authHeaders(token),
    }), env);
    expect(createResponse.status).toBe(201);

    env.SDK_DOCUMENT_READ_RATE_LIMITER = new FakeRateLimiter(0);

    const response = await handleSDKQueryDocuments(
      'todos',
      new Request('https://example.com/api/crdt/todos', {
        method: 'GET',
        headers: authHeaders(token),
      }),
      env,
    );

    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({ error: 'Document read rate limit exceeded' });
  });

  it('allows a legacy production-style device to migrate with an active bearer session', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('runtime-legacy-user');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('runtime-legacy-user');

    env.DB.users.set(`${userId}:device-legacy`, {
      userId,
      publicKey,
      deviceId: 'device-legacy',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const session = await issueSession(userId, 'device-legacy', env);
    const challenge = await issueChallenge(env, {
      action: 'register',
      userId,
      publicKey,
      authPublicKey: auth.authPublicKey,
      deviceId: 'device-legacy',
    }, session.token);

    const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        challengeId: challenge.challengeId,
        signature: await auth.signChallenge(challenge.challenge),
        deviceId: 'device-legacy',
      }),
      headers: authHeaders(session.token),
    }), env);

    expect(registerResponse.status).toBe(201);
    expect(env.DB.users.get(`${userId}:device-legacy`)?.authPublicKey).toBe(auth.authPublicKey);
  });

  it('rejects a legacy runtime migration when the bearer session is no longer active at register time', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('runtime-legacy-recheck');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('runtime-legacy-recheck');

    env.DB.users.set(`${userId}:device-legacy`, {
      userId,
      publicKey,
      deviceId: 'device-legacy',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const session = await issueSession(userId, 'device-legacy', env);
    const challenge = await issueChallenge(env, {
      action: 'register',
      userId,
      publicKey,
      authPublicKey: auth.authPublicKey,
      deviceId: 'device-legacy',
    }, session.token);

    const storedSession = env.DB.sessions.get(session.sessionId);
    if (storedSession) {
      storedSession.revokedAt = Date.now();
    }

    const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        challengeId: challenge.challengeId,
        signature: await auth.signChallenge(challenge.challenge),
        deviceId: 'device-legacy',
      }),
      headers: authHeaders(session.token),
    }), env);

    expect(registerResponse.status).toBe(401);
    expect(await registerResponse.json()).toEqual({
      error: 'Legacy identity migration requires an active session for this device',
    });
  });

  it('rejects a stale runtime register challenge if identity state changes before commit', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('runtime-stale-register');
    const userId = await deriveUserId(publicKey);
    const originalAuth = await deriveAuthMaterial('runtime-stale-register-original');
    const rotatedAuth = await deriveAuthMaterial('runtime-stale-register-rotated');

    const challenge = await issueChallenge(env, {
      action: 'register',
      userId,
      publicKey,
      authPublicKey: originalAuth.authPublicKey,
      deviceId: 'device-runtime-stale',
    });

    env.DB.users.set(`${userId}:device-runtime-stale`, {
      userId,
      publicKey,
      authPublicKey: rotatedAuth.authPublicKey,
      deviceId: 'device-runtime-stale',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: originalAuth.authPublicKey,
        challengeId: challenge.challengeId,
        signature: await originalAuth.signChallenge(challenge.challenge),
        deviceId: 'device-runtime-stale',
      }),
      headers: authHeaders(),
    }), env);

    expect(registerResponse.status).toBe(409);
    expect(await registerResponse.json()).toEqual({
      error: 'Identity state changed; request a new challenge',
    });
    expect(env.DB.users.get(`${userId}:device-runtime-stale`)?.authPublicKey).toBe(rotatedAuth.authPublicKey);
  });

  it('does not fall back to a stale KV copy when D1 has revoked the session', async () => {
    const env = buildEnv();
    const session = await issueSession('runtime-user-revoked', 'device-revoked', env);
    const storedSession = env.DB.sessions.get(session.sessionId);
    if (storedSession) {
      env.SESSIONS.values.set(`session:${session.sessionId}`, JSON.stringify({
        userId: storedSession.userId,
        deviceId: storedSession.deviceId,
        createdAt: storedSession.createdAt,
        expiresAt: storedSession.expiresAt,
      }));
      storedSession.revokedAt = Date.now();
    }

    const response = await handleSDKCreateDocument(new Request('https://example.com/api/crdt', {
      method: 'POST',
      body: JSON.stringify({
        document_id: 'revoked-session-doc',
        collection: 'todos',
        data: { title: 'should fail' },
      }),
      headers: authHeaders(session.token),
    }), env);

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Session expired' });
  });

  it('ignores KV-only legacy challenges once D1 auth state is available', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('runtime-legacy-kv-challenge');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('runtime-legacy-kv-challenge');
    const challengeId = 'runtime-legacy-kv-challenge-id';
    const challenge = 'runtime-legacy-kv-proof';

    env.SESSIONS.values.set(`auth-challenge:${challengeId}`, JSON.stringify({
      action: 'register',
      userId,
      publicKey,
      authPublicKey: auth.authPublicKey,
      deviceId: 'device-runtime-legacy-kv',
      challenge,
      expiresAt: Date.now() + 60_000,
    }));

    const response = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        challengeId,
        signature: await auth.signChallenge(challenge),
        deviceId: 'device-runtime-legacy-kv',
      }),
      headers: authHeaders(),
    }), env);

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Challenge is invalid or expired' });
  });

  it('rejects KV-only legacy sessions once D1 auth state is available', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('runtime-legacy-kv-session');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('runtime-legacy-kv-session');

    env.DB.users.set(`${userId}:device-legacy`, {
      userId,
      publicKey,
      deviceId: 'device-legacy',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const session = await issueSession(userId, 'device-legacy', env);
    const storedSession = env.DB.sessions.get(session.sessionId);
    expect(storedSession).toBeDefined();
    env.DB.sessions.delete(session.sessionId);
    env.SESSIONS.values.set(`session:${session.sessionId}`, JSON.stringify({
      userId: storedSession!.userId,
      deviceId: storedSession!.deviceId,
      createdAt: storedSession!.createdAt,
      expiresAt: storedSession!.expiresAt,
    }));

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-legacy',
      }),
      headers: authHeaders(session.token),
    }), env);

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({
      error: 'Legacy identity migration requires an active session for this device',
    });
  });
});
