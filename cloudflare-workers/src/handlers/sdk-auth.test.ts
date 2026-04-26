import { getPublicKeyAsync, signAsync } from '@noble/ed25519';
import { describe, expect, it } from 'vitest';

import { handleSDKAuthChallenge, handleSDKRegister, handleSDKVerify } from './sdk-auth';
import { issueSession } from './sdk-security';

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

class FakeD1 {
  users = new Map<string, StoredUser>();
  sessions = new Map<string, StoredSession>();
  authChallenges = new Map<string, StoredChallenge>();
  batchCalls = 0;
  identityStateLookupCount = 0;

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

            throw new Error(`Unhandled run() SQL: ${sql}`);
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

  async list(options: { prefix?: string; cursor?: string; limit?: number } = {}) {
    const prefix = options.prefix || '';
    const keys = Array.from(this.values.keys())
      .filter((key) => key.startsWith(prefix))
      .sort()
      .map((name) => ({ name }));
    return {
      keys,
      list_complete: true,
      cursor: undefined,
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

function toBase64(input: string): string {
  return Buffer.from(input, 'utf8').toString('base64');
}

function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

function makePublicKey(seed: string): string {
  return toBase64(seed.repeat(12));
}

async function deriveUserId(publicKey: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`identity:${publicKey}`));
  const hex = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
  return `id_${hex.slice(0, 32)}`;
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

function buildEnv() {
  return {
    DB: new FakeD1(),
    CACHE: new FakeKV(),
    SESSIONS: new FakeKV(),
    JWT_SECRET: 'this-is-a-long-enough-test-secret-value-123456',
    SDK_AUTH_IP_RATE_LIMITER: new FakeRateLimiter(),
    SDK_AUTH_IDENTITY_RATE_LIMITER: new FakeRateLimiter(),
  };
}

describe('SDK auth worker handlers', () => {
  it('rejects oversized auth bodies before parsing them', async () => {
    const env = buildEnv();
    env.SDK_AUTH_BODY_MAX_BYTES = '64';

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId: 'id_body_limit',
        publicKey: makePublicKey('oversized-auth-body'),
        authPublicKey: 'x'.repeat(256),
        deviceId: 'device-auth-limit',
        padding: 'y'.repeat(1024),
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(response.status).toBe(413);
    expect(await response.json()).toEqual({ error: 'Request body too large' });
  });

  it('rate limits challenge requests before issuing a proof', async () => {
    const env = buildEnv();
    env.SDK_AUTH_IP_RATE_LIMITER = new FakeRateLimiter(0);
    const publicKey = makePublicKey('public-key-rate-limit');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('public-key-rate-limit');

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
        'CF-Connecting-IP': '203.0.113.5',
        'Content-Type': 'application/json',
      },
    }), env);

    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({ error: 'Too many authentication attempts' });
    expect(env.DB.authChallenges.size).toBe(0);
    expect(env.DB.sessions.size).toBe(0);
  });

  it('fails closed when the auth rate limiter binding errors', async () => {
    const env = buildEnv();
    env.SDK_AUTH_IP_RATE_LIMITER = new FakeRateLimiter(Number.POSITIVE_INFINITY, true);
    const publicKey = makePublicKey('public-key-rate-limit-error');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('public-key-rate-limit-error');

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-rate-limit-error',
      }),
      headers: {
        'CF-Connecting-IP': '203.0.113.5',
        'Content-Type': 'application/json',
      },
    }), env);

    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: 'Rate limit enforcement is unavailable' });
    expect(env.DB.authChallenges.size).toBe(0);
  });

  it('fails closed in production when the auth rate limiter binding is missing', async () => {
    const env = buildEnv();
    env.ENVIRONMENT = 'production';
    delete (env as Record<string, unknown>).SDK_AUTH_IP_RATE_LIMITER;
    const publicKey = makePublicKey('public-key-missing-rate-limit');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('public-key-missing-rate-limit');

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-missing-rate-limit',
      }),
      headers: {
        'CF-Connecting-IP': '203.0.113.5',
        'Content-Type': 'application/json',
      },
    }), env);

    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: 'Rate limit enforcement is unavailable' });
    expect(env.DB.authChallenges.size).toBe(0);
  });

  it('rejects challenge requests with a userId that does not match the publicKey binding', async () => {
    const env = buildEnv();
    const auth = await deriveAuthMaterial('public-key-a');
    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId: 'id_not_the_right_binding',
        publicKey: makePublicKey('public-key-a'),
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-a',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: 'userId does not match publicKey binding' });
    expect(env.DB.authChallenges.size).toBe(0);
    expect(env.DB.sessions.size).toBe(0);
  });

  it('issues sessions only for a correctly bound identity with a signed challenge proof', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('public-key-b');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('public-key-b');

    const registerChallenge = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-b',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(registerChallenge.status).toBe(200);
    const registerChallengeBody = await registerChallenge.json();

    const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        challengeId: registerChallengeBody.challengeId,
        signature: await auth.signChallenge(registerChallengeBody.challenge),
        deviceId: 'device-b',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(registerResponse.status).toBe(201);
    const registeredBody = await registerResponse.json();
    expect(registeredBody.userId).toBe(userId);
    expect(typeof registeredBody.token).toBe('string');

    const verifyChallenge = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify',
        userId,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-b',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(verifyChallenge.status).toBe(200);
    const verifyChallengeBody = await verifyChallenge.json();

    const verifyResponse = await handleSDKVerify(new Request('https://example.com/api/auth/verify', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        authPublicKey: auth.authPublicKey,
        challengeId: verifyChallengeBody.challengeId,
        signature: await auth.signChallenge(verifyChallengeBody.challenge),
        deviceId: 'device-b',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(verifyResponse.status).toBe(200);
    const verifyBody = await verifyResponse.json();
    expect(verifyBody.userId).toBe(userId);
    expect(typeof verifyBody.token).toBe('string');
    expect(env.DB.authChallenges.size).toBe(2);
    expect(Array.from(env.DB.authChallenges.values()).every((challenge) => challenge.consumedAt !== null)).toBe(true);
    expect(env.DB.sessions.size).toBe(2);
    expect(env.DB.batchCalls).toBe(2);
  });

  it('reuses cached identity state for repeated register challenges on the same device', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('cached-register-challenge');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('cached-register-challenge');

    env.DB.users.set(`${userId}:device-cache`, {
      userId,
      publicKey,
      authPublicKey: auth.authPublicKey,
      deviceId: 'device-cache',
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
        deviceId: 'device-cache',
      }),
      headers: { 'Content-Type': 'application/json' },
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
    const publicKey = makePublicKey('stale-cache-rotate');
    const userId = await deriveUserId(publicKey);
    const originalAuth = await deriveAuthMaterial('stale-cache-rotate');
    const rotatedAuth = await deriveAuthMaterial('stale-cache-rotate-next');

    env.DB.users.set(`${userId}:device-cache-refresh`, {
      userId,
      publicKey,
      authPublicKey: originalAuth.authPublicKey,
      deviceId: 'device-cache-refresh',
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
        deviceId: 'device-cache-refresh',
      }),
      headers: { 'Content-Type': 'application/json' },
    });

    const firstResponse = await handleSDKAuthChallenge(buildRequest(originalAuth.authPublicKey), env);
    expect(firstResponse.status).toBe(200);

    env.DB.users.set(`${userId}:device-cache-refresh`, {
      userId,
      publicKey,
      authPublicKey: rotatedAuth.authPublicKey,
      deviceId: 'device-cache-refresh',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const secondResponse = await handleSDKAuthChallenge(buildRequest(rotatedAuth.authPublicKey), env);

    expect(secondResponse.status).toBe(200);
    expect(env.DB.identityStateLookupCount).toBe(2);
    expect(env.DB.authChallenges.size).toBe(2);
  });

  it('fails closed for legacy identities that do not have an auth public key yet', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('legacy-public-key');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('legacy-public-key');

    env.DB.users.set(`${userId}:device-legacy`, {
      userId,
      publicKey,
      deviceId: 'device-legacy',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-new',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(response.status).toBe(409);
    expect(await response.json()).toEqual({
      error: 'Legacy identities must be re-registered from the original device with an active session',
    });
  });

  it('allows a legacy device with an active session to bind an auth public key once', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('legacy-active-public-key');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('legacy-active-public-key');

    env.DB.users.set(`${userId}:device-legacy`, {
      userId,
      publicKey,
      deviceId: 'device-legacy',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const session = await issueSession(userId, 'device-legacy', env);
    const challengeResponse = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-legacy',
      }),
      headers: {
        'Authorization': `Bearer ${session.token}`,
        'Content-Type': 'application/json',
      },
    }), env);

    expect(challengeResponse.status).toBe(200);
    const challengeBody = await challengeResponse.json();

    const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        challengeId: challengeBody.challengeId,
        signature: await auth.signChallenge(challengeBody.challenge),
        deviceId: 'device-legacy',
      }),
      headers: {
        'Authorization': `Bearer ${session.token}`,
        'Content-Type': 'application/json',
      },
    }), env);

    expect(registerResponse.status).toBe(201);
    expect(env.DB.users.get(`${userId}:device-legacy`)?.authPublicKey).toBe(auth.authPublicKey);

    const verifyChallenge = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'verify',
        userId,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-legacy',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(verifyChallenge.status).toBe(200);
    const verifyChallengeBody = await verifyChallenge.json();

    const verifyResponse = await handleSDKVerify(new Request('https://example.com/api/auth/verify', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        authPublicKey: auth.authPublicKey,
        challengeId: verifyChallengeBody.challengeId,
        signature: await auth.signChallenge(verifyChallengeBody.challenge),
        deviceId: 'device-legacy',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(verifyResponse.status).toBe(200);
  });

  it('rejects legacy migration if the bearer session is no longer active when the challenge is redeemed', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('legacy-session-recheck');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('legacy-session-recheck');

    env.DB.users.set(`${userId}:device-legacy`, {
      userId,
      publicKey,
      deviceId: 'device-legacy',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const session = await issueSession(userId, 'device-legacy', env);
    const challengeResponse = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-legacy',
      }),
      headers: {
        Authorization: `Bearer ${session.token}`,
        'Content-Type': 'application/json',
      },
    }), env);

    expect(challengeResponse.status).toBe(200);
    const challengeBody = await challengeResponse.json();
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
        challengeId: challengeBody.challengeId,
        signature: await auth.signChallenge(challengeBody.challenge),
        deviceId: 'device-legacy',
      }),
      headers: {
        Authorization: `Bearer ${session.token}`,
        'Content-Type': 'application/json',
      },
    }), env);

    expect(registerResponse.status).toBe(401);
    expect(await registerResponse.json()).toEqual({
      error: 'Legacy identity migration requires an active session for this device',
    });
  });

  it('rejects a stale register challenge if identity state changes before the write commits', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('stale-register-key');
    const userId = await deriveUserId(publicKey);
    const originalAuth = await deriveAuthMaterial('stale-register-key-original');
    const rotatedAuth = await deriveAuthMaterial('stale-register-key-rotated');

    const challengeResponse = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: originalAuth.authPublicKey,
        deviceId: 'device-stale',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(challengeResponse.status).toBe(200);
    const challengeBody = await challengeResponse.json();

    env.DB.users.set(`${userId}:device-stale`, {
      userId,
      publicKey,
      authPublicKey: rotatedAuth.authPublicKey,
      deviceId: 'device-stale',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: originalAuth.authPublicKey,
        challengeId: challengeBody.challengeId,
        signature: await originalAuth.signChallenge(challengeBody.challenge),
        deviceId: 'device-stale',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(registerResponse.status).toBe(409);
    expect(await registerResponse.json()).toEqual({
      error: 'Identity state changed; request a new challenge',
    });
    expect(env.DB.users.get(`${userId}:device-stale`)).toMatchObject({
      authPublicKey: rotatedAuth.authPublicKey,
    });
    expect(Array.from(env.DB.sessions.values())).toHaveLength(1);
    expect(Array.from(env.DB.sessions.values())[0]?.revokedAt).not.toBeNull();
  });

  it('rejects legacy migration on the original device when there is no active session token', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('legacy-without-session');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('legacy-without-session');

    env.DB.users.set(`${userId}:device-legacy`, {
      userId,
      publicKey,
      deviceId: 'device-legacy',
      createdAt: Date.now(),
      lastSeen: Date.now(),
    });

    const response = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-legacy',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({
      error: 'Legacy identity migration requires an active session for this device',
    });
  });

  it('ignores KV-only legacy challenges once D1 auth state is available', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('legacy-kv-challenge');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('legacy-kv-challenge');
    const challengeId = 'legacy-kv-challenge-id';
    const challenge = 'legacy-kv-challenge-proof';

    env.SESSIONS.values.set(`auth-challenge:${challengeId}`, JSON.stringify({
      action: 'register',
      userId,
      publicKey,
      authPublicKey: auth.authPublicKey,
      deviceId: 'device-legacy-kv',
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
        deviceId: 'device-legacy-kv',
      }),
      headers: { 'Content-Type': 'application/json' },
    }), env);

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Challenge is invalid or expired' });
  });

  it('rejects KV-only legacy sessions once D1 auth state is available', async () => {
    const env = buildEnv();
    const publicKey = makePublicKey('legacy-kv-session');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('legacy-kv-session');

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
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
    }), env);

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({
      error: 'Legacy identity migration requires an active session for this device',
    });
  });

  it('records probe-scoped auth timing samples without exposing them on the public response', async () => {
    const env = {
      ...buildEnv(),
      METADATA: new FakeKV(),
    };
    const waitUntilTasks: Promise<unknown>[] = [];
    const executionContext = {
      waitUntil(promise: Promise<unknown>) {
        waitUntilTasks.push(promise);
      },
    };
    const publicKey = makePublicKey('timed-public-key');
    const userId = await deriveUserId(publicKey);
    const auth = await deriveAuthMaterial('timed-public-key');
    const runId = 'probe-run-42';

    const challengeResponse = await handleSDKAuthChallenge(new Request('https://example.com/api/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({
        action: 'register',
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        deviceId: 'device-timed',
      }),
      headers: {
        'Content-Type': 'application/json',
        'X-DecentralisedDB-Perf-Run': runId,
      },
    }), env, executionContext);

    expect(challengeResponse.status).toBe(200);
    expect(challengeResponse.headers.get('Server-Timing')).toBeNull();
    const challengeBody = await challengeResponse.json();

    const registerResponse = await handleSDKRegister(new Request('https://example.com/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        userId,
        publicKey,
        authPublicKey: auth.authPublicKey,
        challengeId: challengeBody.challengeId,
        signature: await auth.signChallenge(challengeBody.challenge),
        deviceId: 'device-timed',
      }),
      headers: {
        'Content-Type': 'application/json',
        'X-DecentralisedDB-Perf-Run': runId,
      },
    }), env, executionContext);

    expect(registerResponse.status).toBe(201);
    await Promise.all(waitUntilTasks);

    const telemetryKeys = Array.from(env.METADATA.values.keys()).filter((key) => key.startsWith(`auth-telemetry:${runId}:`));
    expect(telemetryKeys).toHaveLength(2);

    const samples = telemetryKeys
      .map((key) => JSON.parse(env.METADATA.values.get(key) || 'null'))
      .sort((left, right) => left.route.localeCompare(right.route));

    expect(samples[0]).toEqual({
      route: 'challenge_register',
      runId,
      recordedAt: expect.any(Number),
      success: true,
      totalMs: expect.any(Number),
      stages: expect.objectContaining({
        parse_body: expect.any(Number),
        rate_limit: expect.any(Number),
        derive_user_id: expect.any(Number),
        identity_lookup: expect.any(Number),
        challenge_issue: expect.any(Number),
      }),
    });
    expect(samples[1]).toEqual({
      route: 'register',
      runId,
      recordedAt: expect.any(Number),
      success: true,
      totalMs: expect.any(Number),
      stages: expect.objectContaining({
        parse_body: expect.any(Number),
        rate_limit: expect.any(Number),
        derive_user_id: expect.any(Number),
        challenge_lookup: expect.any(Number),
        challenge_verify: expect.any(Number),
        auth_state_batch: expect.any(Number),
        session_sign: expect.any(Number),
        session_store: expect.any(Number),
        session_issue: expect.any(Number),
      }),
    });
  });
});
