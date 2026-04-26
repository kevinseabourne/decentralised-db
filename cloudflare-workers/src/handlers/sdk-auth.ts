/**
 * SDK Authentication Handlers (Passphrase-based Web3)
 * Matches npm SDK expectations: POST /api/auth/challenge, /api/auth/register, /api/auth/verify
 */

import { verifyAsync } from '@noble/ed25519';

import {
  authenticateRequest,
  enforceRateLimit,
  getConfiguredMaxBytes,
  getRateLimitClientId,
  issueSession,
  jsonResponse,
  prepareSession,
  readJsonBody,
  revokeSession,
  validateIdentifier,
} from './sdk-security';
import type { SessionTimingRecorder } from './sdk-security';

interface ChallengeRequest {
  action: 'register' | 'verify';
  userId: string;
  publicKey?: string;
  authPublicKey: string;
  deviceId: string;
}

interface RegisterRequest {
  userId: string;
  publicKey: string;
  authPublicKey: string;
  challengeId: string;
  signature: string;
  deviceId: string;
}

interface VerifyRequest {
  userId: string;
  authPublicKey: string;
  challengeId: string;
  signature: string;
  deviceId: string;
}

interface ChallengeRecord {
  action: 'register' | 'verify';
  userId: string;
  publicKey: string;
  authPublicKey: string;
  deviceId: string;
  challenge: string;
  expiresAt: number;
}

interface StoredChallengeRow {
  action: ChallengeRequest['action'];
  user_id: string;
  public_key: string;
  auth_public_key: string;
  device_id: string;
  challenge: string;
  expires_at: number;
  consumed_at: number | null;
}

interface LoadedChallengeRecord {
  record: ChallengeRecord;
  store: 'd1' | 'kv';
}

const PUBLIC_KEY_PATTERN = /^[A-Za-z0-9+/=_-]{32,512}$/;
const AUTH_CHALLENGE_TTL_SECONDS = 5 * 60;
const AUTH_CHALLENGE_PREFIX = 'auth-challenge:';
const AUTH_ACTIONS = new Set(['register', 'verify']);
const DEFAULT_AUTH_BODY_MAX_BYTES = 16 * 1024;
const DEFAULT_RETRY_AFTER_SECONDS = 60;
const AUTH_TELEMETRY_KEY_PREFIX = 'auth-telemetry:';
const DEFAULT_AUTH_TELEMETRY_TTL_SECONDS = 4 * 60 * 60;
const AUTH_PERF_RUN_HEADER = 'X-DecentralisedDB-Perf-Run';
const PERF_RUN_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

interface ExecutionContextLike {
  waitUntil?(promise: Promise<unknown>): void;
}

interface AuthTimingSample {
  route: string;
  runId: string;
  recordedAt: number;
  success: boolean;
  totalMs: number;
  stages: Record<string, number>;
}

interface AuthTimingCollector extends SessionTimingRecorder {
  setRoute(route: string): void;
  measure<T>(stage: string, operation: () => Promise<T>): Promise<T>;
  finish(env: any, executionContext?: ExecutionContextLike, success?: boolean): Promise<void>;
}

interface IdentityRecord {
  public_key: string;
  auth_public_key: string | null;
}

interface IdentityStateRow {
  identity_public_key: string | null;
  identity_auth_public_key: string | null;
  device_public_key: string | null;
  device_auth_public_key: string | null;
}

interface IdentityState {
  existingIdentity: IdentityRecord | null;
  existingDevice: IdentityRecord | null;
  canonicalAuthPublicKey: string | null;
}

interface CachedIdentityStateEntry {
  expiresAt: number;
  state: IdentityState;
}

interface LoadIdentityStateOptions {
  skipCache?: boolean;
}

const IDENTITY_STATE_CACHE_TTL_MS = 10 * 60 * 1000;
const IDENTITY_STATE_CACHE_MAX_ENTRIES = 256;
const identityStateCacheByDatabase = new WeakMap<object, Map<string, CachedIdentityStateEntry>>();

function nowMs(): number {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now();
  }

  return Date.now();
}

function roundDurationMs(durationMs: number): number {
  return Number(durationMs.toFixed(2));
}

function getAuthTelemetryTtlSeconds(env: any): number {
  const parsed = Number.parseInt(String(env?.SDK_AUTH_TELEMETRY_TTL_SECONDS ?? ''), 10);
  if (Number.isFinite(parsed) && parsed > 0) {
    return parsed;
  }

  return DEFAULT_AUTH_TELEMETRY_TTL_SECONDS;
}

function readAuthPerfRunId(request: Request): string | null {
  const candidate = request.headers.get(AUTH_PERF_RUN_HEADER)?.trim() || '';
  return PERF_RUN_ID_PATTERN.test(candidate) ? candidate : null;
}

function createAuthTimingCollector(request: Request, initialRoute: string): AuthTimingCollector | null {
  const runId = readAuthPerfRunId(request);
  if (!runId) {
    return null;
  }

  let route = initialRoute;
  const startedAt = nowMs();
  const stages: Record<string, number> = {};

  return {
    setRoute(nextRoute: string) {
      route = nextRoute;
    },
    recordStage(stage: string, durationMs: number) {
      stages[stage] = roundDurationMs(durationMs);
    },
    async measure<T>(stage: string, operation: () => Promise<T>): Promise<T> {
      const stageStartedAt = nowMs();
      try {
        return await operation();
      } finally {
        stages[stage] = roundDurationMs(nowMs() - stageStartedAt);
      }
    },
    async finish(env: any, executionContext?: ExecutionContextLike, success = true): Promise<void> {
      if (!env?.METADATA || typeof env.METADATA.put !== 'function') {
        return;
      }

      const sample: AuthTimingSample = {
        route,
        runId,
        recordedAt: Date.now(),
        success,
        totalMs: roundDurationMs(nowMs() - startedAt),
        stages,
      };
      const writeTask = env.METADATA.put(
        `${AUTH_TELEMETRY_KEY_PREFIX}${runId}:${sample.recordedAt}:${crypto.randomUUID()}`,
        JSON.stringify(sample),
        { expirationTtl: getAuthTelemetryTtlSeconds(env) },
      );

      if (executionContext?.waitUntil) {
        executionContext.waitUntil(writeTask.catch((error: unknown) => {
          console.error('Auth timing sample write failed:', error);
        }));
        return;
      }

      try {
        await writeTask;
      } catch (error) {
        console.error('Auth timing sample write failed:', error);
      }
    },
  };
}

async function finalizeAuthResponse(
  response: Response,
  timings: AuthTimingCollector | null,
  env: any,
  executionContext?: ExecutionContextLike,
): Promise<Response> {
  if (timings) {
    const finishTask = timings.finish(env, executionContext, response.status < 400);
    if (executionContext?.waitUntil) {
      await finishTask;
    } else {
      void finishTask.catch((error) => {
        console.error('Auth timing sample write failed:', error);
      });
    }
  }

  return response;
}

function bytesToBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

function base64ToBytes(value: string): Uint8Array | null {
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  } catch {
    return null;
  }
}

function isValidPublicKey(publicKey: unknown): publicKey is string {
  return typeof publicKey === 'string' && PUBLIC_KEY_PATTERN.test(publicKey);
}

function isValidAuthPublicKey(publicKey: unknown): publicKey is string {
  const bytes = typeof publicKey === 'string' ? base64ToBytes(publicKey) : null;
  return typeof publicKey === 'string' && PUBLIC_KEY_PATTERN.test(publicKey) && !!bytes && bytes.length === 32;
}

function isValidSignature(signature: unknown): signature is string {
  const bytes = typeof signature === 'string' ? base64ToBytes(signature) : null;
  return typeof signature === 'string' && PUBLIC_KEY_PATTERN.test(signature) && !!bytes && bytes.length === 64;
}

function authChallengeKey(challengeId: string): string {
  return `${AUTH_CHALLENGE_PREFIX}${challengeId}`;
}

function hasD1AuthStateStore(env: any): boolean {
  return !!env?.DB && typeof env.DB.prepare === 'function';
}

function hasD1AuthStateBatchStore(env: any): boolean {
  return hasD1AuthStateStore(env) && typeof env.DB.batch === 'function';
}

function hasLegacyChallengeStore(env: any): boolean {
  return !!env?.SESSIONS
    && typeof env.SESSIONS.get === 'function'
    && typeof env.SESSIONS.put === 'function'
    && typeof env.SESSIONS.delete === 'function';
}

function isValidChallengeAction(action: unknown): action is ChallengeRequest['action'] {
  return typeof action === 'string' && AUTH_ACTIONS.has(action);
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

async function deriveUserIdFromPublicKey(publicKey: string): Promise<string> {
  return `id_${(await sha256Hex(`identity:${publicKey}`)).slice(0, 32)}`;
}

function getAuthBodyMaxBytes(env: any): number {
  return getConfiguredMaxBytes(env, 'SDK_AUTH_BODY_MAX_BYTES', DEFAULT_AUTH_BODY_MAX_BYTES);
}

async function enforceAuthActionRateLimits(
  request: Request,
  env: any,
  action: string | undefined,
  userId: unknown,
  deviceId: unknown,
  publicKey?: unknown,
): Promise<Response | null> {
  const checks: Array<Promise<Response | null>> = [
    enforceRateLimit(
      env,
      'SDK_AUTH_IP_RATE_LIMITER',
      ['auth', action || 'unknown', 'client', getRateLimitClientId(request)],
      {
        error: 'Too many authentication attempts',
        retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
      },
    ),
  ];

  if (validateIdentifier(userId) && validateIdentifier(deviceId)) {
    checks.push(
      enforceRateLimit(
        env,
        'SDK_AUTH_IDENTITY_RATE_LIMITER',
        ['auth', action || 'unknown', 'identity', userId, deviceId],
        {
          error: 'Too many authentication attempts',
          retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
        },
      ),
    );
  }

  if (action === 'register' && isValidPublicKey(publicKey)) {
    checks.push(
      enforceRateLimit(
        env,
        'SDK_AUTH_IDENTITY_RATE_LIMITER',
        ['auth', action, 'public-key', await sha256Hex(publicKey)],
        {
          error: 'Too many registration attempts',
          retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
        },
      ),
    );
  }

  const results = await Promise.all(checks);
  return results.find((result) => result) || null;
}

function cloneIdentityRecord(record: IdentityRecord | null): IdentityRecord | null {
  return record ? { ...record } : null;
}

function cloneIdentityState(state: IdentityState): IdentityState {
  return {
    existingIdentity: cloneIdentityRecord(state.existingIdentity),
    existingDevice: cloneIdentityRecord(state.existingDevice),
    canonicalAuthPublicKey: state.canonicalAuthPublicKey,
  };
}

function getIdentityStateCacheStore(database: object): Map<string, CachedIdentityStateEntry> {
  let store = identityStateCacheByDatabase.get(database);
  if (!store) {
    store = new Map<string, CachedIdentityStateEntry>();
    identityStateCacheByDatabase.set(database, store);
  }
  return store;
}

function buildIdentityStateCacheKey(userId: string, deviceId: string): string {
  return `${userId}\u0000${deviceId}`;
}

function readCachedIdentityState(database: object, userId: string, deviceId: string): IdentityState | null {
  const store = identityStateCacheByDatabase.get(database);
  if (!store) {
    return null;
  }

  const cacheKey = buildIdentityStateCacheKey(userId, deviceId);
  const cached = store.get(cacheKey);
  if (!cached) {
    return null;
  }
  if (cached.expiresAt <= Date.now()) {
    store.delete(cacheKey);
    if (store.size === 0) {
      identityStateCacheByDatabase.delete(database);
    }
    return null;
  }

  store.delete(cacheKey);
  store.set(cacheKey, cached);
  return cloneIdentityState(cached.state);
}

function writeCachedIdentityState(database: object, userId: string, deviceId: string, state: IdentityState): void {
  const store = getIdentityStateCacheStore(database);
  const cacheKey = buildIdentityStateCacheKey(userId, deviceId);
  store.delete(cacheKey);
  store.set(cacheKey, {
    expiresAt: Date.now() + IDENTITY_STATE_CACHE_TTL_MS,
    state: cloneIdentityState(state),
  });

  while (store.size > IDENTITY_STATE_CACHE_MAX_ENTRIES) {
    const oldestKey = store.keys().next().value;
    if (!oldestKey) {
      break;
    }
    store.delete(oldestKey);
  }
}

function invalidateCachedIdentityState(database: object, userId: string): void {
  const store = identityStateCacheByDatabase.get(database);
  if (!store) {
    return;
  }

  const keyPrefix = `${userId}\u0000`;
  for (const cacheKey of store.keys()) {
    if (cacheKey.startsWith(keyPrefix)) {
      store.delete(cacheKey);
    }
  }

  if (store.size === 0) {
    identityStateCacheByDatabase.delete(database);
  }
}

function buildRegisteredIdentityState(publicKey: string, authPublicKey: string): IdentityState {
  const identity = {
    public_key: publicKey,
    auth_public_key: authPublicKey,
  } satisfies IdentityRecord;

  return {
    existingIdentity: identity,
    existingDevice: { ...identity },
    canonicalAuthPublicKey: authPublicKey,
  };
}

async function readRegisteredIdentityStateCache(
  env: any,
  userId: string,
  deviceId: string,
  publicKey: string,
  authPublicKey: string,
): Promise<IdentityState | null> {
  const inMemoryState = readCachedIdentityState(env.DB as object, userId, deviceId);
  if (
    inMemoryState?.existingIdentity?.public_key === publicKey
    && inMemoryState.existingDevice?.public_key === publicKey
    && inMemoryState.canonicalAuthPublicKey === authPublicKey
  ) {
    return inMemoryState;
  }

  return null;
}

async function writeRegisteredIdentityStateCache(
  env: any,
  userId: string,
  deviceId: string,
  publicKey: string,
  authPublicKey: string,
): Promise<void> {
  writeCachedIdentityState(
    env.DB as object,
    userId,
    deviceId,
    buildRegisteredIdentityState(publicKey, authPublicKey),
  );
}

async function loadIdentityForDevice(env: any, userId: string, deviceId: string) {
  return env.DB.prepare(`
    SELECT public_key, auth_public_key FROM sdk_users
    WHERE user_id = ? AND device_id = ?
    LIMIT 1
  `).bind(userId, deviceId).first();
}

function toIdentityRecord(record: { public_key?: string | null; auth_public_key?: string | null } | null): IdentityRecord | null {
  if (!record?.public_key) {
    return null;
  }

  return {
    public_key: record.public_key,
    auth_public_key: record.auth_public_key ?? null,
  } satisfies IdentityRecord;
}

async function loadIdentityStateRow(env: any, userId: string, deviceId: string): Promise<IdentityStateRow> {
  const row = await env.DB.prepare(`
    SELECT
      (
        SELECT public_key
        FROM sdk_users
        WHERE user_id = ?
        ORDER BY CASE WHEN auth_public_key IS NULL THEN 1 ELSE 0 END, created_at ASC
        LIMIT 1
      ) AS identity_public_key,
      (
        SELECT auth_public_key
        FROM sdk_users
        WHERE user_id = ?
        ORDER BY CASE WHEN auth_public_key IS NULL THEN 1 ELSE 0 END, created_at ASC
        LIMIT 1
      ) AS identity_auth_public_key,
      (
        SELECT public_key
        FROM sdk_users
        WHERE user_id = ? AND device_id = ?
        LIMIT 1
      ) AS device_public_key,
      (
        SELECT auth_public_key
        FROM sdk_users
        WHERE user_id = ? AND device_id = ?
        LIMIT 1
      ) AS device_auth_public_key
  `).bind(
    userId,
    userId,
    userId,
    deviceId,
    userId,
    deviceId,
  ).first() as IdentityStateRow | null;

  return row ?? {
    identity_public_key: null,
    identity_auth_public_key: null,
    device_public_key: null,
    device_auth_public_key: null,
  };
}

function identityStateWouldBlockRegisterChallenge(
  state: IdentityState,
  publicKey: string,
  authPublicKey: string,
): boolean {
  if (state.existingIdentity && state.existingIdentity.public_key !== publicKey) {
    return true;
  }
  if (state.canonicalAuthPublicKey && state.canonicalAuthPublicKey !== authPublicKey) {
    return true;
  }
  return !state.canonicalAuthPublicKey && !!state.existingIdentity;
}

async function loadIdentityState(
  env: any,
  userId: string,
  deviceId: string,
  options: LoadIdentityStateOptions = {},
) {
  const database = env.DB as object;
  if (!options.skipCache) {
    const cachedState = readCachedIdentityState(database, userId, deviceId);
    if (cachedState) {
      return cachedState;
    }
  }

  const row = await loadIdentityStateRow(env, userId, deviceId);
  const existingDevice = toIdentityRecord({
    public_key: row.device_public_key,
    auth_public_key: row.device_auth_public_key,
  });
  const canonicalIdentity = toIdentityRecord({
    public_key: row.identity_public_key,
    auth_public_key: row.identity_auth_public_key,
  });

  const existingIdentity = existingDevice ?? canonicalIdentity;
  const canonicalAuthPublicKey = existingDevice?.auth_public_key ?? canonicalIdentity?.auth_public_key ?? null;

  const state = {
    existingIdentity,
    existingDevice,
    canonicalAuthPublicKey,
  } satisfies IdentityState;
  writeCachedIdentityState(database, userId, deviceId, state);
  return state;
}

async function upsertIdentityIfUnchanged(
  env: any,
  userId: string,
  publicKey: string,
  authPublicKey: string,
  deviceId: string,
  now: number,
): Promise<boolean> {
  const result = await env.DB.prepare(`
    INSERT INTO sdk_users (user_id, public_key, auth_public_key, device_id, created_at, last_seen)
    SELECT ?, ?, ?, ?, ?, ?
    WHERE NOT EXISTS (
      SELECT 1
      FROM sdk_users existing
      WHERE existing.user_id = ?
        AND (
          existing.public_key != ?
          OR (existing.auth_public_key IS NOT NULL AND existing.auth_public_key != ?)
        )
    )
    ON CONFLICT(user_id, device_id) DO UPDATE SET
      public_key = excluded.public_key,
      auth_public_key = excluded.auth_public_key
    WHERE sdk_users.public_key = excluded.public_key
      AND (sdk_users.auth_public_key IS NULL OR sdk_users.auth_public_key = excluded.auth_public_key)
  `).bind(
    userId,
    publicKey,
    authPublicKey,
    deviceId,
    now,
    now,
    userId,
    publicKey,
    authPublicKey,
  ).run();

  return Boolean((result as { meta?: { changes?: number } } | undefined)?.meta?.changes === 1);
}

async function requireLegacyMigrationSession(
  request: Request,
  env: any,
  userId: string,
  deviceId: string,
  publicKey: string,
  knownDevice?: IdentityRecord | null,
): Promise<Response | null> {
  const existingDevice = knownDevice ?? await loadIdentityForDevice(env, userId, deviceId);
  if (!existingDevice || existingDevice.public_key !== publicKey) {
    return jsonResponse({ error: 'Legacy identities must be re-registered from the original device with an active session' }, 409);
  }

  const auth = await authenticateRequest(request, env, {
    expectedUserId: userId,
    expectedDeviceId: deviceId,
  });
  if (auth.response) {
    if (auth.response.status >= 500) {
      return auth.response;
    }

    return jsonResponse({ error: 'Legacy identity migration requires an active session for this device' }, auth.response.status);
  }

  return null;
}

async function issueAuthChallenge(env: any, record: Omit<ChallengeRecord, 'challenge' | 'expiresAt'>): Promise<Response> {
  const challengeId = crypto.randomUUID();
  const challenge = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = Date.now() + (AUTH_CHALLENGE_TTL_SECONDS * 1000);
  await storeAuthChallenge(
    env,
    challengeId,
    {
      ...record,
      challenge,
      expiresAt,
    } satisfies ChallengeRecord,
  );

  return jsonResponse({ challengeId, challenge, expiresAt });
}

async function loadAuthChallenge(env: any, challengeId: string): Promise<LoadedChallengeRecord | null> {
  if (hasD1AuthStateStore(env)) {
    const challenge = await loadAuthChallengeFromD1(env, challengeId);
    return challenge
      ? {
          record: challenge,
          store: 'd1',
        }
      : null;
  }

  if (!hasLegacyChallengeStore(env)) {
    throw new Error('AUTH_CHALLENGE_STORE must be configured');
  }

  const challenge = await loadAuthChallengeFromKv(env, challengeId);
  if (!challenge) {
    return null;
  }

  return {
    record: challenge,
    store: 'kv',
  };
}

async function storeAuthChallenge(env: any, challengeId: string, record: ChallengeRecord): Promise<void> {
  if (hasD1AuthStateStore(env)) {
    await env.DB.prepare(`
      INSERT INTO sdk_auth_challenges (
        challenge_id,
        action,
        user_id,
        public_key,
        auth_public_key,
        device_id,
        challenge,
        created_at,
        expires_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      challengeId,
      record.action,
      record.userId,
      record.publicKey,
      record.authPublicKey,
      record.deviceId,
      record.challenge,
      Date.now(),
      record.expiresAt,
    ).run();
    return;
  }

  if (!hasLegacyChallengeStore(env)) {
    throw new Error('AUTH_CHALLENGE_STORE must be configured');
  }

  await env.SESSIONS.put(
    authChallengeKey(challengeId),
    JSON.stringify(record),
    { expirationTtl: AUTH_CHALLENGE_TTL_SECONDS },
  );
}

async function loadAuthChallengeFromD1(env: any, challengeId: string): Promise<ChallengeRecord | null> {
  const record = await env.DB.prepare(`
    SELECT action, user_id, public_key, auth_public_key, device_id, challenge, expires_at, consumed_at
    FROM sdk_auth_challenges
    WHERE challenge_id = ?
  `).bind(challengeId).first() as StoredChallengeRow | null;

  if (!record) {
    return null;
  }

  if ((record.consumed_at !== null && Number.isFinite(Number(record.consumed_at))) || Date.now() > Number(record.expires_at)) {
    return null;
  }

  return {
    action: record.action,
    userId: record.user_id,
    publicKey: record.public_key,
    authPublicKey: record.auth_public_key,
    deviceId: record.device_id,
    challenge: record.challenge,
    expiresAt: Number(record.expires_at),
  };
}

async function consumeAuthChallenge(env: any, challengeId: string, store: LoadedChallengeRecord['store'] | null): Promise<boolean> {
  if (store === 'd1') {
    return consumeAuthChallengeInD1(env, challengeId);
  }

  if (store === 'kv') {
    return consumeAuthChallengeInKv(env, challengeId);
  }

  return false;
}

async function consumeAuthChallengeInD1(env: any, challengeId: string): Promise<boolean> {
  const result = await env.DB.prepare(`
    UPDATE sdk_auth_challenges
    SET consumed_at = ?
    WHERE challenge_id = ?
      AND consumed_at IS NULL
      AND expires_at > ?
  `).bind(Date.now(), challengeId, Date.now()).run();

  return Boolean((result as { meta?: { changes?: number } } | undefined)?.meta?.changes === 1);
}

function readBatchChangeCount(result: unknown): number {
  const changes = (result as { meta?: { changes?: number } } | undefined)?.meta?.changes;
  return typeof changes === 'number' ? changes : 0;
}

function didBatchStatementSucceed(result: unknown): boolean {
  if ((result as { success?: boolean } | undefined)?.success === true) {
    return true;
  }

  return readBatchChangeCount(result) > 0;
}

async function finalizeRegisterInD1Batch(
  env: any,
  userId: string,
  publicKey: string,
  authPublicKey: string,
  deviceId: string,
  challengeId: string,
  now: number,
  timings?: AuthTimingCollector | null,
): Promise<
  | { status: 'ok'; session: { token: string; sessionId: string; userId: string } }
  | { status: 'challenge_invalid' }
  | { status: 'identity_conflict' }
> {
  const sessionStartedAt = nowMs();
  const preparedSession = await prepareSession(userId, deviceId, env, undefined, timings || undefined);
  const batchStartedAt = nowMs();
  const [challengeConsumeResult, userUpsertResult, sessionInsertResult] = await env.DB.batch([
    env.DB.prepare(`
      UPDATE sdk_auth_challenges
      SET consumed_at = ?
      WHERE challenge_id = ?
        AND consumed_at IS NULL
        AND expires_at > ?
    `).bind(now, challengeId, now),
    env.DB.prepare(`
      INSERT INTO sdk_users (user_id, public_key, auth_public_key, device_id, created_at, last_seen)
      SELECT ?, ?, ?, ?, ?, ?
      WHERE NOT EXISTS (
        SELECT 1
        FROM sdk_users existing
        WHERE existing.user_id = ?
          AND (
            existing.public_key != ?
            OR (existing.auth_public_key IS NOT NULL AND existing.auth_public_key != ?)
          )
      )
      ON CONFLICT(user_id, device_id) DO UPDATE SET
        public_key = excluded.public_key,
        auth_public_key = excluded.auth_public_key
      WHERE sdk_users.public_key = excluded.public_key
        AND (sdk_users.auth_public_key IS NULL OR sdk_users.auth_public_key = excluded.auth_public_key)
    `).bind(
      userId,
      publicKey,
      authPublicKey,
      deviceId,
      now,
      now,
      userId,
      publicKey,
      authPublicKey,
    ),
    env.DB.prepare(`
      INSERT INTO sdk_sessions (session_id, user_id, device_id, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      preparedSession.sessionId,
      preparedSession.record.userId,
      preparedSession.record.deviceId,
      preparedSession.record.createdAt,
      preparedSession.record.expiresAt,
    ),
  ]);
  const batchDurationMs = roundDurationMs(nowMs() - batchStartedAt);
  timings?.recordStage('auth_state_batch', batchDurationMs);
  timings?.recordStage('session_store', batchDurationMs);
  timings?.recordStage('session_issue', roundDurationMs(nowMs() - sessionStartedAt));

  const challengeConsumed = readBatchChangeCount(challengeConsumeResult) === 1;
  const userUpserted = readBatchChangeCount(userUpsertResult) === 1;
  const sessionInserted = didBatchStatementSucceed(sessionInsertResult);

  if (!challengeConsumed || !userUpserted || !sessionInserted) {
    if (userUpserted) {
      invalidateCachedIdentityState(env.DB as object, userId);
    }
    if (sessionInserted) {
      await revokeSession(preparedSession.sessionId, env);
    }
    if (!challengeConsumed) {
      return { status: 'challenge_invalid' };
    }
    if (!userUpserted) {
      invalidateCachedIdentityState(env.DB as object, userId);
      return { status: 'identity_conflict' };
    }
    throw new Error('Session insert failed');
  }

  invalidateCachedIdentityState(env.DB as object, userId);
  writeCachedIdentityState(
    env.DB as object,
    userId,
    deviceId,
    buildRegisteredIdentityState(publicKey, authPublicKey),
  );
  await writeRegisteredIdentityStateCache(env, userId, deviceId, publicKey, authPublicKey);

  return {
    status: 'ok',
    session: {
      token: preparedSession.token,
      sessionId: preparedSession.sessionId,
      userId: preparedSession.userId,
    },
  };
}

async function finalizeVerifyInD1Batch(
  env: any,
  userId: string,
  deviceId: string,
  challengeId: string,
  timings?: AuthTimingCollector | null,
): Promise<
  | { status: 'ok'; session: { token: string; sessionId: string; userId: string } }
  | { status: 'challenge_invalid' }
> {
  const sessionStartedAt = nowMs();
  const preparedSession = await prepareSession(userId, deviceId, env, undefined, timings || undefined);
  const now = Date.now();
  const batchStartedAt = nowMs();
  const [challengeConsumeResult, sessionInsertResult] = await env.DB.batch([
    env.DB.prepare(`
      UPDATE sdk_auth_challenges
      SET consumed_at = ?
      WHERE challenge_id = ?
        AND consumed_at IS NULL
        AND expires_at > ?
    `).bind(now, challengeId, now),
    env.DB.prepare(`
      INSERT INTO sdk_sessions (session_id, user_id, device_id, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      preparedSession.sessionId,
      preparedSession.record.userId,
      preparedSession.record.deviceId,
      preparedSession.record.createdAt,
      preparedSession.record.expiresAt,
    ),
  ]);
  const batchDurationMs = roundDurationMs(nowMs() - batchStartedAt);
  timings?.recordStage('auth_state_batch', batchDurationMs);
  timings?.recordStage('session_store', batchDurationMs);
  timings?.recordStage('session_issue', roundDurationMs(nowMs() - sessionStartedAt));

  const challengeConsumed = readBatchChangeCount(challengeConsumeResult) === 1;
  const sessionInserted = didBatchStatementSucceed(sessionInsertResult);
  if (!challengeConsumed || !sessionInserted) {
    if (sessionInserted) {
      await revokeSession(preparedSession.sessionId, env);
    }
    if (!challengeConsumed) {
      return { status: 'challenge_invalid' };
    }
    throw new Error('Session insert failed');
  }

  return {
    status: 'ok',
    session: {
      token: preparedSession.token,
      sessionId: preparedSession.sessionId,
      userId: preparedSession.userId,
    },
  };
}

async function loadAuthChallengeFromKv(env: any, challengeId: string): Promise<ChallengeRecord | null> {
  const key = authChallengeKey(challengeId);
  const raw = await env.SESSIONS.get(key);
  if (!raw) {
    return null;
  }

  return JSON.parse(raw) as ChallengeRecord;
}

async function consumeAuthChallengeInKv(env: any, challengeId: string): Promise<boolean> {
  const key = authChallengeKey(challengeId);
  const raw = await env.SESSIONS.get(key);
  if (!raw) {
    return false;
  }

  await env.SESSIONS.delete(key);
  return true;
}

async function verifyAuthChallenge(
  record: ChallengeRecord | null,
  request: { action: 'register' | 'verify'; userId: string; publicKey: string; authPublicKey: string; deviceId: string; signature: string },
): Promise<Response | null> {
  if (!record || record.action !== request.action || record.userId !== request.userId || record.deviceId !== request.deviceId) {
    return jsonResponse({ error: 'Challenge is invalid or expired' }, 401);
  }

  if (record.publicKey !== request.publicKey || record.authPublicKey !== request.authPublicKey || Date.now() > record.expiresAt) {
    return jsonResponse({ error: 'Challenge does not match the requested identity' }, 401);
  }

  const signatureBytes = base64ToBytes(request.signature);
  const authPublicKeyBytes = base64ToBytes(request.authPublicKey);
  if (!signatureBytes || !authPublicKeyBytes) {
    return jsonResponse({ error: 'Missing or invalid challenge proof' }, 400);
  }

  const verified = await verifyAsync(
    signatureBytes,
    new TextEncoder().encode(record.challenge),
    authPublicKeyBytes,
  );

  if (!verified) {
    return jsonResponse({ error: 'Challenge signature verification failed' }, 401);
  }

  return null;
}

/**
 * POST /api/auth/challenge
 * Issue a one-time challenge for registration or session refresh.
 */
export async function handleSDKAuthChallenge(
  request: Request,
  env: any,
  executionContext?: ExecutionContextLike,
): Promise<Response> {
  const timings = createAuthTimingCollector(request, 'challenge_unknown');
  try {
    const { body: parsedBody, response: bodyError } = await (timings
      ? timings.measure('parse_body', () => readJsonBody<ChallengeRequest>(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }))
      : readJsonBody<ChallengeRequest>(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }));
    if (bodyError) {
      return finalizeAuthResponse(bodyError, timings, env, executionContext);
    }
    const body = parsedBody as ChallengeRequest;
    if (isValidChallengeAction(body?.action)) {
      timings?.setRoute(body.action === 'register' ? 'challenge_register' : 'challenge_verify');
    }

    const rateLimitResponse = await (timings
      ? timings.measure('rate_limit', () => enforceAuthActionRateLimits(
        request,
        env,
        body?.action,
        body?.userId,
        body?.deviceId,
        body?.publicKey,
      ))
      : enforceAuthActionRateLimits(
        request,
        env,
        body?.action,
        body?.userId,
        body?.deviceId,
        body?.publicKey,
      ));
    if (rateLimitResponse) {
      return finalizeAuthResponse(rateLimitResponse, timings, env, executionContext);
    }

    if (!isValidChallengeAction(body.action) || !validateIdentifier(body.userId) || !validateIdentifier(body.deviceId) || !isValidAuthPublicKey(body.authPublicKey)) {
      return finalizeAuthResponse(jsonResponse({ error: 'Missing or invalid required fields' }, 400), timings, env, executionContext);
    }

    if (body.action === 'register') {
      if (!isValidPublicKey(body.publicKey)) {
        return finalizeAuthResponse(jsonResponse({ error: 'Missing or invalid required fields' }, 400), timings, env, executionContext);
      }

      const expectedUserId = await (timings
        ? timings.measure('derive_user_id', () => deriveUserIdFromPublicKey(body.publicKey))
        : deriveUserIdFromPublicKey(body.publicKey));
      if (body.userId !== expectedUserId) {
        return finalizeAuthResponse(jsonResponse({ error: 'userId does not match publicKey binding' }, 403), timings, env, executionContext);
      }

      const cachedIdentityState = await readRegisteredIdentityStateCache(
        env,
        body.userId,
        body.deviceId,
        body.publicKey,
        body.authPublicKey,
      );
      if (cachedIdentityState) {
        timings?.recordStage('identity_lookup', 0);
      }
      let identityState = cachedIdentityState ?? await (timings
        ? timings.measure('identity_lookup', () => loadIdentityState(
          env,
          body.userId,
          body.deviceId,
        ))
        : loadIdentityState(
          env,
          body.userId,
          body.deviceId,
        ));
      if (identityStateWouldBlockRegisterChallenge(identityState, body.publicKey, body.authPublicKey)) {
        identityState = await (timings
          ? timings.measure('identity_lookup_refresh', () => loadIdentityState(
            env,
            body.userId,
            body.deviceId,
            { skipCache: true },
          ))
          : loadIdentityState(
            env,
            body.userId,
            body.deviceId,
            { skipCache: true },
          ));
      }
      const { existingIdentity, existingDevice, canonicalAuthPublicKey } = identityState;

      if (existingIdentity && existingIdentity.public_key !== body.publicKey) {
        return finalizeAuthResponse(jsonResponse({ error: 'publicKey does not match existing identity' }, 409), timings, env, executionContext);
      }
      if (canonicalAuthPublicKey && canonicalAuthPublicKey !== body.authPublicKey) {
        return finalizeAuthResponse(jsonResponse({ error: 'authPublicKey does not match existing identity' }, 409), timings, env, executionContext);
      }
      if (!canonicalAuthPublicKey && existingIdentity) {
        const legacyMigrationError = await (timings
          ? timings.measure('legacy_session_auth', () => requireLegacyMigrationSession(
            request,
            env,
            body.userId,
            body.deviceId,
            body.publicKey,
            existingDevice,
          ))
          : requireLegacyMigrationSession(
            request,
            env,
            body.userId,
            body.deviceId,
            body.publicKey,
            existingDevice,
          ));
        if (legacyMigrationError) {
          return finalizeAuthResponse(legacyMigrationError, timings, env, executionContext);
        }
      }
      if (
        existingDevice?.public_key === body.publicKey
        && existingDevice.auth_public_key === body.authPublicKey
        && canonicalAuthPublicKey === body.authPublicKey
      ) {
        await writeRegisteredIdentityStateCache(
          env,
          body.userId,
          body.deviceId,
          body.publicKey,
          body.authPublicKey,
        );
      }

      const response = await (timings
        ? timings.measure('challenge_issue', () => issueAuthChallenge(env, {
          action: 'register',
          userId: body.userId,
          deviceId: body.deviceId,
          publicKey: body.publicKey,
          authPublicKey: body.authPublicKey,
        }))
        : issueAuthChallenge(env, {
          action: 'register',
          userId: body.userId,
          deviceId: body.deviceId,
          publicKey: body.publicKey,
          authPublicKey: body.authPublicKey,
        }));
      return finalizeAuthResponse(response, timings, env, executionContext);
    }

    const existingDevice = await (timings
      ? timings.measure('device_lookup', () => env.DB.prepare(`
        SELECT public_key, auth_public_key FROM sdk_users
        WHERE user_id = ? AND device_id = ?
        LIMIT 1
      `).bind(body.userId, body.deviceId).first())
      : env.DB.prepare(`
        SELECT public_key, auth_public_key FROM sdk_users
        WHERE user_id = ? AND device_id = ?
        LIMIT 1
      `).bind(body.userId, body.deviceId).first());

    if (!existingDevice) {
      return finalizeAuthResponse(jsonResponse({ error: 'User not found' }, 401), timings, env, executionContext);
    }
    if (!existingDevice.auth_public_key) {
      return finalizeAuthResponse(jsonResponse({ error: 'Identity must be re-registered with challenge auth before login' }, 409), timings, env, executionContext);
    }
    if (existingDevice.auth_public_key !== body.authPublicKey) {
      return finalizeAuthResponse(jsonResponse({ error: 'authPublicKey does not match existing identity' }, 403), timings, env, executionContext);
    }

    const response = await (timings
      ? timings.measure('challenge_issue', () => issueAuthChallenge(env, {
        action: 'verify',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: existingDevice.public_key,
        authPublicKey: existingDevice.auth_public_key,
      }))
      : issueAuthChallenge(env, {
        action: 'verify',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: existingDevice.public_key,
        authPublicKey: existingDevice.auth_public_key,
      }));
    return finalizeAuthResponse(response, timings, env, executionContext);
  } catch (error) {
    console.error('SDK Auth Challenge error:', error);
    return finalizeAuthResponse(jsonResponse({ error: 'Challenge issuance failed' }, 500), timings, env, executionContext);
  }
}

/**
 * POST /api/auth/register
 * Web3 passphrase-based registration (no email/password)
 */
export async function handleSDKRegister(
  request: Request,
  env: any,
  executionContext?: ExecutionContextLike,
): Promise<Response> {
  const timings = createAuthTimingCollector(request, 'register');
  try {
    const { body: parsedBody, response: bodyError } = await (timings
      ? timings.measure('parse_body', () => readJsonBody<RegisterRequest>(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }))
      : readJsonBody<RegisterRequest>(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }));
    if (bodyError) {
      return finalizeAuthResponse(bodyError, timings, env, executionContext);
    }
    const body = parsedBody as RegisterRequest;

    const rateLimitResponse = await (timings
      ? timings.measure('rate_limit', () => enforceAuthActionRateLimits(
        request,
        env,
        'register',
        body?.userId,
        body?.deviceId,
        body?.publicKey,
      ))
      : enforceAuthActionRateLimits(
        request,
        env,
        'register',
        body?.userId,
        body?.deviceId,
        body?.publicKey,
      ));
    if (rateLimitResponse) {
      return finalizeAuthResponse(rateLimitResponse, timings, env, executionContext);
    }
    
    if (
      !validateIdentifier(body.userId) ||
      !validateIdentifier(body.deviceId) ||
      !validateIdentifier(body.challengeId) ||
      !isValidPublicKey(body.publicKey) ||
      !isValidAuthPublicKey(body.authPublicKey) ||
      !isValidSignature(body.signature)
    ) {
      return finalizeAuthResponse(jsonResponse({ error: 'Missing or invalid required fields' }, 400), timings, env, executionContext);
    }

    const expectedUserId = await (timings
      ? timings.measure('derive_user_id', () => deriveUserIdFromPublicKey(body.publicKey))
      : deriveUserIdFromPublicKey(body.publicKey));
    if (body.userId !== expectedUserId) {
      return finalizeAuthResponse(jsonResponse({ error: 'userId does not match publicKey binding' }, 403), timings, env, executionContext);
    }

    const challengeLookupPromise = timings
      ? timings.measure('challenge_lookup', () => loadAuthChallenge(env, body.challengeId))
      : loadAuthChallenge(env, body.challengeId);
    const currentDeviceLookupPromise = loadIdentityForDevice(env, body.userId, body.deviceId);
    const challengeLookup = await challengeLookupPromise;

    const challengeError = await (timings
      ? timings.measure('challenge_verify', () => verifyAuthChallenge(challengeLookup?.record ?? null, {
        action: 'register',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: body.publicKey,
        authPublicKey: body.authPublicKey,
        signature: body.signature,
      }))
      : verifyAuthChallenge(challengeLookup?.record ?? null, {
        action: 'register',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: body.publicKey,
        authPublicKey: body.authPublicKey,
        signature: body.signature,
      }));
    if (challengeError) {
      return finalizeAuthResponse(challengeError, timings, env, executionContext);
    }

    const currentDeviceIdentity = await currentDeviceLookupPromise;
    if (currentDeviceIdentity && !currentDeviceIdentity.auth_public_key) {
      const legacyMigrationError = await (timings
        ? timings.measure('legacy_session_auth', () => requireLegacyMigrationSession(
          request,
          env,
          body.userId,
          body.deviceId,
          body.publicKey,
        ))
        : requireLegacyMigrationSession(
          request,
          env,
          body.userId,
          body.deviceId,
          body.publicKey,
        ));
      if (legacyMigrationError) {
        return finalizeAuthResponse(legacyMigrationError, timings, env, executionContext);
      }
    }

    const now = Date.now();
    if (challengeLookup?.store === 'd1' && hasD1AuthStateBatchStore(env)) {
      const batchResult = await finalizeRegisterInD1Batch(
        env,
        body.userId,
        body.publicKey,
        body.authPublicKey,
        body.deviceId,
        body.challengeId,
        now,
        timings,
      );
      if (batchResult.status === 'challenge_invalid') {
        return finalizeAuthResponse(jsonResponse({ error: 'Challenge is invalid or expired' }, 401), timings, env, executionContext);
      }
      if (batchResult.status === 'identity_conflict') {
        return finalizeAuthResponse(jsonResponse({ error: 'Identity state changed; request a new challenge' }, 409), timings, env, executionContext);
      }
      return finalizeAuthResponse(jsonResponse(batchResult.session, 201), timings, env, executionContext);
    }

    const challengeConsumePromise = (timings
      ? timings.measure('challenge_consume', () => consumeAuthChallenge(env, body.challengeId, challengeLookup?.store ?? null))
      : consumeAuthChallenge(env, body.challengeId, challengeLookup?.store ?? null));
    const userUpsertPromise = (timings
      ? timings.measure('user_upsert', () => upsertIdentityIfUnchanged(
        env,
        body.userId,
        body.publicKey,
        body.authPublicKey,
        body.deviceId,
        now,
      ))
      : upsertIdentityIfUnchanged(
        env,
        body.userId,
        body.publicKey,
        body.authPublicKey,
        body.deviceId,
        now,
      ));
    const sessionPromise = issueSession(body.userId, body.deviceId, env, undefined, timings || undefined);
    const [challengeConsumeResult, userUpsertResult, sessionResult] = await Promise.allSettled([
      challengeConsumePromise,
      userUpsertPromise,
      sessionPromise,
    ]);

    if (challengeConsumeResult.status === 'rejected') {
      if (sessionResult.status === 'fulfilled') {
        await revokeSession(sessionResult.value.sessionId, env);
      }
      throw challengeConsumeResult.reason;
    }

    if (!challengeConsumeResult.value) {
      if (sessionResult.status === 'fulfilled') {
        await revokeSession(sessionResult.value.sessionId, env);
      }
      return finalizeAuthResponse(jsonResponse({ error: 'Challenge is invalid or expired' }, 401), timings, env, executionContext);
    }

    if (userUpsertResult.status === 'rejected') {
      if (sessionResult.status === 'fulfilled') {
        await revokeSession(sessionResult.value.sessionId, env);
      }
      throw userUpsertResult.reason;
    }

    if (!userUpsertResult.value) {
      invalidateCachedIdentityState(env.DB as object, body.userId);
      if (sessionResult.status === 'fulfilled') {
        await revokeSession(sessionResult.value.sessionId, env);
      }
      return finalizeAuthResponse(jsonResponse({ error: 'Identity state changed; request a new challenge' }, 409), timings, env, executionContext);
    }

    if (sessionResult.status === 'rejected') {
      throw sessionResult.reason;
    }

    const session = sessionResult.value;
    invalidateCachedIdentityState(env.DB as object, body.userId);
    writeCachedIdentityState(
      env.DB as object,
      body.userId,
      body.deviceId,
      buildRegisteredIdentityState(body.publicKey, body.authPublicKey),
    );
    await writeRegisteredIdentityStateCache(env, body.userId, body.deviceId, body.publicKey, body.authPublicKey);
    return finalizeAuthResponse(jsonResponse(session, 201), timings, env, executionContext);
  } catch (error) {
    console.error('SDK Register error:', error);
    return finalizeAuthResponse(jsonResponse({ error: 'Registration failed' }, 500), timings, env, executionContext);
  }
}

/**
 * POST /api/auth/verify
 * Verify existing session/create new session
 */
export async function handleSDKVerify(
  request: Request,
  env: any,
  executionContext?: ExecutionContextLike,
): Promise<Response> {
  const timings = createAuthTimingCollector(request, 'verify');
  try {
    const { body: parsedBody, response: bodyError } = await (timings
      ? timings.measure('parse_body', () => readJsonBody<VerifyRequest>(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }))
      : readJsonBody<VerifyRequest>(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }));
    if (bodyError) {
      return finalizeAuthResponse(bodyError, timings, env, executionContext);
    }
    const body = parsedBody as VerifyRequest;

    const rateLimitResponse = await (timings
      ? timings.measure('rate_limit', () => enforceAuthActionRateLimits(
        request,
        env,
        'verify',
        body?.userId,
        body?.deviceId,
      ))
      : enforceAuthActionRateLimits(
        request,
        env,
        'verify',
        body?.userId,
        body?.deviceId,
      ));
    if (rateLimitResponse) {
      return finalizeAuthResponse(rateLimitResponse, timings, env, executionContext);
    }
    
    if (
      !validateIdentifier(body.userId) ||
      !validateIdentifier(body.deviceId) ||
      !validateIdentifier(body.challengeId) ||
      !isValidAuthPublicKey(body.authPublicKey) ||
      !isValidSignature(body.signature)
    ) {
      return finalizeAuthResponse(jsonResponse({ error: 'Missing or invalid required fields' }, 400), timings, env, executionContext);
    }

    const userLookupPromise = timings
      ? timings.measure('user_lookup', () => env.DB.prepare(`
        SELECT user_id, public_key, auth_public_key FROM sdk_users
        WHERE user_id = ? AND device_id = ?
      `).bind(body.userId, body.deviceId).first())
      : env.DB.prepare(`
        SELECT user_id, public_key, auth_public_key FROM sdk_users
        WHERE user_id = ? AND device_id = ?
      `).bind(body.userId, body.deviceId).first();
    const challengeLookupPromise = timings
      ? timings.measure('challenge_lookup', () => loadAuthChallenge(env, body.challengeId))
      : loadAuthChallenge(env, body.challengeId);
    const [result, challengeLookup] = await Promise.all([userLookupPromise, challengeLookupPromise]);

    if (!result) {
      return finalizeAuthResponse(jsonResponse({ error: 'User not found' }, 401), timings, env, executionContext);
    }
    if (!result.auth_public_key) {
      return finalizeAuthResponse(jsonResponse({ error: 'Identity must be re-registered with challenge auth before login' }, 409), timings, env, executionContext);
    }
    if (result.auth_public_key !== body.authPublicKey) {
      return finalizeAuthResponse(jsonResponse({ error: 'authPublicKey does not match existing identity' }, 403), timings, env, executionContext);
    }

    const challengeError = await (timings
      ? timings.measure('challenge_verify', () => verifyAuthChallenge(challengeLookup?.record ?? null, {
        action: 'verify',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: result.public_key,
        authPublicKey: body.authPublicKey,
        signature: body.signature,
      }))
      : verifyAuthChallenge(challengeLookup?.record ?? null, {
        action: 'verify',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: result.public_key,
        authPublicKey: body.authPublicKey,
        signature: body.signature,
      }));
    if (challengeError) {
      return finalizeAuthResponse(challengeError, timings, env, executionContext);
    }

    const now = Date.now();
    if (challengeLookup?.store === 'd1' && hasD1AuthStateBatchStore(env)) {
      const batchResult = await finalizeVerifyInD1Batch(
        env,
        body.userId,
        body.deviceId,
        body.challengeId,
        timings,
      );
      if (batchResult.status === 'challenge_invalid') {
        return finalizeAuthResponse(jsonResponse({ error: 'Challenge is invalid or expired' }, 401), timings, env, executionContext);
      }

      const lastSeenUpdate = env.DB.prepare(`
        UPDATE sdk_users
        SET last_seen = ?
        WHERE user_id = ? AND device_id = ?
      `).bind(now, body.userId, body.deviceId).run();
      if (executionContext?.waitUntil) {
        executionContext.waitUntil(lastSeenUpdate.catch((error: unknown) => {
          console.error('SDK Verify last_seen update failed:', error);
        }));
        return finalizeAuthResponse(jsonResponse(batchResult.session), timings, env, executionContext);
      }

      lastSeenUpdate.catch((error: unknown) => {
        console.error('SDK Verify last_seen update failed:', error);
      });
      return finalizeAuthResponse(jsonResponse(batchResult.session), timings, env, executionContext);
    }

    const challengeConsumePromise = (timings
      ? timings.measure('challenge_consume', () => consumeAuthChallenge(env, body.challengeId, challengeLookup?.store ?? null))
      : consumeAuthChallenge(env, body.challengeId, challengeLookup?.store ?? null));
    const sessionPromise = issueSession(body.userId, body.deviceId, env, undefined, timings || undefined);

    const [challengeConsumeResult, sessionResult] = await Promise.allSettled([challengeConsumePromise, sessionPromise]);
    if (challengeConsumeResult.status === 'rejected') {
      if (sessionResult.status === 'fulfilled') {
        await revokeSession(sessionResult.value.sessionId, env);
      }
      throw challengeConsumeResult.reason;
    }

    if (!challengeConsumeResult.value) {
      if (sessionResult.status === 'fulfilled') {
        await revokeSession(sessionResult.value.sessionId, env);
      }
      return finalizeAuthResponse(jsonResponse({ error: 'Challenge is invalid or expired' }, 401), timings, env, executionContext);
    }

    if (sessionResult.status === 'rejected') {
      throw sessionResult.reason;
    }
    const session = sessionResult.value;

    const lastSeenUpdate = env.DB.prepare(`
      UPDATE sdk_users
      SET last_seen = ?
      WHERE user_id = ? AND device_id = ?
    `).bind(now, body.userId, body.deviceId).run();
    if (executionContext?.waitUntil) {
      executionContext.waitUntil(lastSeenUpdate.catch((error: unknown) => {
        console.error('SDK Verify last_seen update failed:', error);
      }));
      return finalizeAuthResponse(jsonResponse(session), timings, env, executionContext);
    }

    lastSeenUpdate.catch((error: unknown) => {
      console.error('SDK Verify last_seen update failed:', error);
    });
    return finalizeAuthResponse(jsonResponse(session), timings, env, executionContext);
  } catch (error) {
    console.error('SDK Verify error:', error);
    return finalizeAuthResponse(jsonResponse({ error: 'Verification failed' }, 500), timings, env, executionContext);
  }
}
