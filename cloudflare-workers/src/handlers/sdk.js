// SDK-compatible handlers for npm package users
// Passphrase-based Web3 authentication (no email/password)

import { verifyAsync } from '@noble/ed25519';

import {
  authenticateRequest,
  buildScopedCollectionPrefix,
  buildScopedDocumentId,
  buildTextPrefixUpperBound,
  enforceRateLimit,
  getConfiguredMaxBytes,
  getRateLimitClientId,
  issueSession,
  jsonResponse,
  prepareSession,
  readJsonBody,
  revokeSession,
  stripScopedDocumentId,
  validateIdentifier,
} from './sdk-security.js';

const PUBLIC_KEY_PATTERN = /^[A-Za-z0-9+/=_-]{32,512}$/;
const AUTH_CHALLENGE_TTL_SECONDS = 5 * 60;
const AUTH_CHALLENGE_PREFIX = 'auth-challenge:';
const AUTH_ACTIONS = new Set(['register', 'verify']);
const DEFAULT_MAX_DOCUMENT_BYTES = 1024 * 1024;
const DEFAULT_AUTH_BODY_MAX_BYTES = 16 * 1024;
const DEFAULT_DOCUMENT_REQUEST_OVERHEAD_BYTES = 64 * 1024;
const DEFAULT_RETRY_AFTER_SECONDS = 60;
const AUTH_TELEMETRY_KEY_PREFIX = 'auth-telemetry:';
const DEFAULT_AUTH_TELEMETRY_TTL_SECONDS = 4 * 60 * 60;
const AUTH_PERF_RUN_HEADER = 'X-DecentralisedDB-Perf-Run';
const PERF_RUN_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const IDENTITY_STATE_CACHE_TTL_MS = 10 * 60 * 1000;
const IDENTITY_STATE_CACHE_MAX_ENTRIES = 256;
const textEncoder = new TextEncoder();
const identityStateCacheByDatabase = new WeakMap();

function nowMs() {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now();
  }

  return Date.now();
}

function roundDurationMs(durationMs) {
  return Number(durationMs.toFixed(2));
}

function isValidPublicKey(publicKey) {
  return typeof publicKey === 'string' && PUBLIC_KEY_PATTERN.test(publicKey);
}

function bytesToBase64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function base64ToBytes(value) {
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

function isValidAuthPublicKey(publicKey) {
  const bytes = typeof publicKey === 'string' ? base64ToBytes(publicKey) : null;
  return typeof publicKey === 'string' && PUBLIC_KEY_PATTERN.test(publicKey) && !!bytes && bytes.length === 32;
}

function isValidSignature(signature) {
  const bytes = typeof signature === 'string' ? base64ToBytes(signature) : null;
  return typeof signature === 'string' && PUBLIC_KEY_PATTERN.test(signature) && !!bytes && bytes.length === 64;
}

function isValidChallengeAction(action) {
  return typeof action === 'string' && AUTH_ACTIONS.has(action);
}

function authChallengeKey(challengeId) {
  return `${AUTH_CHALLENGE_PREFIX}${challengeId}`;
}

function hasD1AuthStateStore(env) {
  const database = env?.DB || env?.MASTER_DB;
  return !!database && typeof database.prepare === 'function';
}

function hasD1AuthStateBatchStore(env) {
  return hasD1AuthStateStore(env) && typeof getDatabase(env).batch === 'function';
}

function hasLegacyChallengeStore(env) {
  return !!env?.SESSIONS
    && typeof env.SESSIONS.get === 'function'
    && typeof env.SESSIONS.put === 'function'
    && typeof env.SESSIONS.delete === 'function';
}

function getDatabase(env) {
  const database = env.DB || env.MASTER_DB;
  if (!database) {
    throw new Error('Database binding is not configured');
  }

  return database;
}

function buildLogicalDocumentId(collection, documentId) {
  return `${collection}:${documentId}`;
}

function getMaxDocumentBytes(env) {
  const parsed = Number.parseInt(env.SDK_MAX_DOCUMENT_BYTES || '', 10);
  if (Number.isFinite(parsed) && parsed > 0) {
    return parsed;
  }

  return DEFAULT_MAX_DOCUMENT_BYTES;
}

function getAuthBodyMaxBytes(env) {
  return getConfiguredMaxBytes(env, 'SDK_AUTH_BODY_MAX_BYTES', DEFAULT_AUTH_BODY_MAX_BYTES);
}

function getDocumentRequestMaxBytes(env) {
  return getConfiguredMaxBytes(
    env,
    'SDK_DOCUMENT_REQUEST_MAX_BYTES',
    getMaxDocumentBytes(env) + DEFAULT_DOCUMENT_REQUEST_OVERHEAD_BYTES,
  );
}

function serializeDocumentPayload(env, data, vectorClock) {
  const dataJson = JSON.stringify(data);
  const vectorClockJson = JSON.stringify(vectorClock || {});
  const totalBytes = textEncoder.encode(dataJson).byteLength + textEncoder.encode(vectorClockJson).byteLength;

  if (totalBytes > getMaxDocumentBytes(env)) {
    return null;
  }

  return { dataJson, vectorClockJson };
}

function parseStoredDocumentId(userId, storedDocumentId) {
  const logicalDocumentId = stripScopedDocumentId(userId, storedDocumentId);
  if (!logicalDocumentId) {
    return null;
  }

  const separatorIndex = logicalDocumentId.indexOf(':');
  if (separatorIndex === -1) {
    return null;
  }

  return {
    collection: logicalDocumentId.slice(0, separatorIndex),
    id: logicalDocumentId.slice(separatorIndex + 1),
  };
}

async function sha256Hex(input) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

async function deriveUserIdFromPublicKey(publicKey) {
  return `id_${(await sha256Hex(`identity:${publicKey}`)).slice(0, 32)}`;
}

function getAuthTelemetryTtlSeconds(env) {
  const parsed = Number.parseInt(String(env?.SDK_AUTH_TELEMETRY_TTL_SECONDS || ''), 10);
  if (Number.isFinite(parsed) && parsed > 0) {
    return parsed;
  }

  return DEFAULT_AUTH_TELEMETRY_TTL_SECONDS;
}

function readAuthPerfRunId(request) {
  const candidate = request.headers.get(AUTH_PERF_RUN_HEADER)?.trim() || '';
  return PERF_RUN_ID_PATTERN.test(candidate) ? candidate : null;
}

function createAuthTimingCollector(request, initialRoute) {
  const runId = readAuthPerfRunId(request);
  if (!runId) {
    return null;
  }

  let route = initialRoute;
  const startedAt = nowMs();
  const stages = {};

  return {
    setRoute(nextRoute) {
      route = nextRoute;
    },
    recordStage(stage, durationMs) {
      stages[stage] = roundDurationMs(durationMs);
    },
    async measure(stage, operation) {
      const stageStartedAt = nowMs();
      try {
        return await operation();
      } finally {
        stages[stage] = roundDurationMs(nowMs() - stageStartedAt);
      }
    },
    async finish(env, executionContext, success = true) {
      if (!env?.METADATA || typeof env.METADATA.put !== 'function') {
        return;
      }

      const sample = {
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

      if (executionContext && typeof executionContext.waitUntil === 'function') {
        executionContext.waitUntil(writeTask.catch((error) => {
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

async function finalizeAuthResponse(response, timings, env, executionContext = null) {
  if (timings) {
    const finishTask = timings.finish(env, executionContext, response.status < 400);
    if (executionContext && typeof executionContext.waitUntil === 'function') {
      await finishTask;
    } else {
      void finishTask.catch((error) => {
        console.error('Auth timing sample write failed:', error);
      });
    }
  }

  return response;
}

async function enforceAuthActionRateLimits(request, env, action, userId, deviceId, publicKey) {
  const checks = [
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

function cloneIdentityRecord(record) {
  return record ? { ...record } : null;
}

function cloneIdentityState(state) {
  return {
    existingIdentity: cloneIdentityRecord(state.existingIdentity),
    existingDevice: cloneIdentityRecord(state.existingDevice),
    canonicalAuthPublicKey: state.canonicalAuthPublicKey,
  };
}

function getIdentityStateCacheStore(database) {
  let store = identityStateCacheByDatabase.get(database);
  if (!store) {
    store = new Map();
    identityStateCacheByDatabase.set(database, store);
  }
  return store;
}

function buildIdentityStateCacheKey(userId, deviceId) {
  return `${userId}\u0000${deviceId}`;
}

function readCachedIdentityState(database, userId, deviceId) {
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

function writeCachedIdentityState(database, userId, deviceId, state) {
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

function invalidateCachedIdentityState(database, userId) {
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

function buildRegisteredIdentityState(publicKey, authPublicKey) {
  const identity = {
    public_key: publicKey,
    auth_public_key: authPublicKey,
  };

  return {
    existingIdentity: identity,
    existingDevice: { ...identity },
    canonicalAuthPublicKey: authPublicKey,
  };
}

async function readRegisteredIdentityStateCache(env, db, userId, deviceId, publicKey, authPublicKey) {
  const inMemoryState = readCachedIdentityState(db, userId, deviceId);
  if (
    inMemoryState?.existingIdentity?.public_key === publicKey
    && inMemoryState.existingDevice?.public_key === publicKey
    && inMemoryState.canonicalAuthPublicKey === authPublicKey
  ) {
    return inMemoryState;
  }

  return null;
}

async function writeRegisteredIdentityStateCache(env, userId, deviceId, publicKey, authPublicKey) {
  const db = getDatabase(env);
  writeCachedIdentityState(db, userId, deviceId, buildRegisteredIdentityState(publicKey, authPublicKey));
}

function identityStateWouldBlockRegisterChallenge(state, publicKey, authPublicKey) {
  if (state.existingIdentity && state.existingIdentity.public_key !== publicKey) {
    return true;
  }
  if (state.canonicalAuthPublicKey && state.canonicalAuthPublicKey !== authPublicKey) {
    return true;
  }
  return !state.canonicalAuthPublicKey && !!state.existingIdentity;
}

async function enforceDocumentWriteRateLimit(env, userId) {
  return enforceRateLimit(
    env,
    'SDK_DOCUMENT_WRITE_RATE_LIMITER',
    ['documents', 'write', userId],
    {
      error: 'Document write rate limit exceeded',
      retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
    },
  );
}

async function enforceDocumentReadRateLimit(env, userId) {
  return enforceRateLimit(
    env,
    'SDK_DOCUMENT_READ_RATE_LIMITER',
    ['documents', 'read', userId],
    {
      error: 'Document read rate limit exceeded',
      retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
    },
  );
}

async function loadIdentityForDevice(db, userId, deviceId) {
  return db.prepare(`
    SELECT public_key, auth_public_key FROM sdk_users
    WHERE user_id = ? AND device_id = ?
    LIMIT 1
  `).bind(userId, deviceId).first();
}

function toIdentityRecord(record) {
  if (!record?.public_key) {
    return null;
  }

  return {
    public_key: record.public_key,
    auth_public_key: record.auth_public_key ?? null,
  };
}

async function loadCanonicalIdentityForUser(db, userId) {
  const canonicalWithAuth = await db.prepare(`
    SELECT public_key, auth_public_key FROM sdk_users
    WHERE user_id = ? AND auth_public_key IS NOT NULL
    ORDER BY created_at ASC
    LIMIT 1
  `).bind(userId).first();
  if (canonicalWithAuth?.public_key) {
    return canonicalWithAuth;
  }

  return db.prepare(`
    SELECT public_key, auth_public_key FROM sdk_users
    WHERE user_id = ?
    ORDER BY created_at ASC
    LIMIT 1
  `).bind(userId).first();
}

async function loadIdentityState(db, userId, deviceId, options = {}) {
  if (!options.skipCache) {
    const cachedState = readCachedIdentityState(db, userId, deviceId);
    if (cachedState) {
      return cachedState;
    }
  }

  const existingDevice = toIdentityRecord(await loadIdentityForDevice(db, userId, deviceId));
  let existingIdentity = existingDevice;
  let canonicalAuthPublicKey = existingDevice?.auth_public_key ?? null;

  if (!existingIdentity || !canonicalAuthPublicKey) {
    const canonicalIdentityRecord = await loadCanonicalIdentityForUser(db, userId);
    const canonicalIdentity = toIdentityRecord(canonicalIdentityRecord);
    if (canonicalIdentity) {
      existingIdentity = canonicalIdentity;
      canonicalAuthPublicKey = canonicalAuthPublicKey || canonicalIdentity.auth_public_key || null;
    }
  }

  const state = {
    existingIdentity,
    existingDevice,
    canonicalAuthPublicKey,
  };
  writeCachedIdentityState(db, userId, deviceId, state);
  return state;
}

async function upsertIdentityIfUnchanged(db, userId, publicKey, authPublicKey, deviceId, now) {
  const result = await db.prepare(`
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

  return Boolean(result?.meta?.changes === 1);
}

async function requireLegacyMigrationSession(request, env, db, userId, deviceId, publicKey, knownDevice = null) {
  const existingDevice = knownDevice || await loadIdentityForDevice(db, userId, deviceId);
  if (!existingDevice || existingDevice.public_key !== publicKey) {
    return jsonResponse({ error: 'Legacy identities must be re-registered from the original device with an active session' }, 409);
  }

  const auth = await authenticateRequest(request, env, {
    expectedUserId: userId,
    expectedDeviceId: deviceId,
  });
  if ('response' in auth) {
    if (auth.response.status >= 500) {
      return auth.response;
    }

    return jsonResponse({ error: 'Legacy identity migration requires an active session for this device' }, auth.response.status);
  }

  return null;
}

async function issueAuthChallenge(env, record) {
  const challengeId = crypto.randomUUID();
  const challenge = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = Date.now() + (AUTH_CHALLENGE_TTL_SECONDS * 1000);
  await storeAuthChallenge(env, challengeId, {
    ...record,
    challenge,
    expiresAt,
  });

  return jsonResponse({ challengeId, challenge, expiresAt });
}

async function loadAuthChallenge(challengeId, env) {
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

async function storeAuthChallenge(env, challengeId, record) {
  if (hasD1AuthStateStore(env)) {
    await getDatabase(env).prepare(`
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

async function loadAuthChallengeFromD1(env, challengeId) {
  const record = await getDatabase(env).prepare(`
    SELECT action, user_id, public_key, auth_public_key, device_id, challenge, expires_at, consumed_at
    FROM sdk_auth_challenges
    WHERE challenge_id = ?
  `).bind(challengeId).first();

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

async function consumeAuthChallenge(challengeId, env, store) {
  if (store === 'd1') {
    return consumeAuthChallengeInD1(env, challengeId);
  }

  if (store === 'kv') {
    return consumeAuthChallengeInKv(env, challengeId);
  }

  return false;
}

async function consumeAuthChallengeInD1(env, challengeId) {
  const result = await getDatabase(env).prepare(`
    UPDATE sdk_auth_challenges
    SET consumed_at = ?
    WHERE challenge_id = ?
      AND consumed_at IS NULL
      AND expires_at > ?
  `).bind(Date.now(), challengeId, Date.now()).run();

  return Boolean(result?.meta?.changes === 1);
}

function readBatchChangeCount(result) {
  const changes = result?.meta?.changes;
  return typeof changes === 'number' ? changes : 0;
}

function didBatchStatementSucceed(result) {
  if (result?.success === true) {
    return true;
  }

  return readBatchChangeCount(result) > 0;
}

async function finalizeRegisterInD1Batch(env, userId, publicKey, authPublicKey, deviceId, challengeId, now, timings = null) {
  const db = getDatabase(env);
  const sessionStartedAt = nowMs();
  const preparedSession = await prepareSession(userId, deviceId, env, undefined, timings || undefined);
  const batchStartedAt = nowMs();
  const [challengeConsumeResult, userUpsertResult, sessionInsertResult] = await db.batch([
    db.prepare(`
      UPDATE sdk_auth_challenges
      SET consumed_at = ?
      WHERE challenge_id = ?
        AND consumed_at IS NULL
        AND expires_at > ?
    `).bind(now, challengeId, now),
    db.prepare(`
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
    db.prepare(`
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
  timings?.recordStage?.('auth_state_batch', batchDurationMs);
  timings?.recordStage?.('session_store', batchDurationMs);
  timings?.recordStage?.('session_issue', roundDurationMs(nowMs() - sessionStartedAt));

  const challengeConsumed = readBatchChangeCount(challengeConsumeResult) === 1;
  const userUpserted = readBatchChangeCount(userUpsertResult) === 1;
  const sessionInserted = didBatchStatementSucceed(sessionInsertResult);
  if (!challengeConsumed || !userUpserted || !sessionInserted) {
    if (userUpserted) {
      invalidateCachedIdentityState(db, userId);
    }
    if (sessionInserted) {
      await revokeSession(preparedSession.sessionId, env);
    }
    if (!challengeConsumed) {
      return { status: 'challenge_invalid' };
    }
    if (!userUpserted) {
      invalidateCachedIdentityState(db, userId);
      return { status: 'identity_conflict' };
    }
    throw new Error('Session insert failed');
  }

  invalidateCachedIdentityState(db, userId);
  writeCachedIdentityState(
    db,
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

async function finalizeVerifyInD1Batch(env, userId, deviceId, challengeId, timings = null) {
  const db = getDatabase(env);
  const sessionStartedAt = nowMs();
  const preparedSession = await prepareSession(userId, deviceId, env, undefined, timings || undefined);
  const now = Date.now();
  const batchStartedAt = nowMs();
  const [challengeConsumeResult, sessionInsertResult] = await db.batch([
    db.prepare(`
      UPDATE sdk_auth_challenges
      SET consumed_at = ?
      WHERE challenge_id = ?
        AND consumed_at IS NULL
        AND expires_at > ?
    `).bind(now, challengeId, now),
    db.prepare(`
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
  timings?.recordStage?.('auth_state_batch', batchDurationMs);
  timings?.recordStage?.('session_store', batchDurationMs);
  timings?.recordStage?.('session_issue', roundDurationMs(nowMs() - sessionStartedAt));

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

async function loadAuthChallengeFromKv(env, challengeId) {
  const key = authChallengeKey(challengeId);
  const raw = await env.SESSIONS.get(key);
  if (!raw) {
    return null;
  }

  return JSON.parse(raw);
}

async function consumeAuthChallengeInKv(env, challengeId) {
  const key = authChallengeKey(challengeId);
  const raw = await env.SESSIONS.get(key);
  if (!raw) {
    return false;
  }

  await env.SESSIONS.delete(key);
  return true;
}

async function verifyAuthChallenge(record, { action, userId, deviceId, publicKey, authPublicKey, challengeId, signature }, env) {
  if (!record || record.action !== action || record.userId !== userId || record.deviceId !== deviceId) {
    return jsonResponse({ error: 'Challenge is invalid or expired' }, 401);
  }

  if (record.publicKey !== publicKey || record.authPublicKey !== authPublicKey || Date.now() > record.expiresAt) {
    return jsonResponse({ error: 'Challenge does not match the requested identity' }, 401);
  }

  const signatureBytes = base64ToBytes(signature);
  const authPublicKeyBytes = base64ToBytes(authPublicKey);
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
export async function handleSDKAuthChallenge(request, env, executionContext = null) {
  const timings = createAuthTimingCollector(request, 'challenge_unknown');
  try {
    const db = getDatabase(env);
    const { body, response: bodyError } = await (timings
      ? timings.measure('parse_body', () => readJsonBody(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }))
      : readJsonBody(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }));
    if (bodyError) {
      return finalizeAuthResponse(bodyError, timings, env, executionContext);
    }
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
        db,
        body.userId,
        body.deviceId,
        body.publicKey,
        body.authPublicKey,
      );
      if (cachedIdentityState) {
        timings?.recordStage?.('identity_lookup', 0);
      }
      let identityState = cachedIdentityState ?? await (timings
        ? timings.measure('identity_lookup', () => loadIdentityState(
          db,
          body.userId,
          body.deviceId,
        ))
        : loadIdentityState(
          db,
          body.userId,
          body.deviceId,
        ));
      if (identityStateWouldBlockRegisterChallenge(identityState, body.publicKey, body.authPublicKey)) {
        identityState = await (timings
          ? timings.measure('identity_lookup_refresh', () => loadIdentityState(
            db,
            body.userId,
            body.deviceId,
            { skipCache: true },
          ))
          : loadIdentityState(
            db,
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
            db,
            body.userId,
            body.deviceId,
            body.publicKey,
            existingDevice,
          ))
          : requireLegacyMigrationSession(
            request,
            env,
            db,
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
      ? timings.measure('device_lookup', () => db.prepare(`
        SELECT public_key, auth_public_key FROM sdk_users
        WHERE user_id = ? AND device_id = ?
        LIMIT 1
      `).bind(body.userId, body.deviceId).first())
      : db.prepare(`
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
 * Register new user with Web3 passphrase
 */
export async function handleSDKRegister(request, env, executionContext = null) {
  const timings = createAuthTimingCollector(request, 'register');
  try {
    const db = getDatabase(env);
    const { body, response: bodyError } = await (timings
      ? timings.measure('parse_body', () => readJsonBody(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }))
      : readJsonBody(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }));
    if (bodyError) {
      return finalizeAuthResponse(bodyError, timings, env, executionContext);
    }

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
      ? timings.measure('challenge_lookup', () => loadAuthChallenge(body.challengeId, env))
      : loadAuthChallenge(body.challengeId, env);
    const currentDeviceLookupPromise = loadIdentityForDevice(db, body.userId, body.deviceId);
    const challengeLookup = await challengeLookupPromise;

    const challengeError = await (timings
      ? timings.measure('challenge_verify', () => verifyAuthChallenge(challengeLookup?.record ?? null, {
        action: 'register',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: body.publicKey,
        authPublicKey: body.authPublicKey,
        challengeId: body.challengeId,
        signature: body.signature,
      }, env))
      : verifyAuthChallenge(challengeLookup?.record ?? null, {
        action: 'register',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: body.publicKey,
        authPublicKey: body.authPublicKey,
        challengeId: body.challengeId,
        signature: body.signature,
      }, env));
    if (challengeError) {
      return finalizeAuthResponse(challengeError, timings, env, executionContext);
    }

    const currentDeviceIdentity = await currentDeviceLookupPromise;
    if (currentDeviceIdentity && !currentDeviceIdentity.auth_public_key) {
      const legacyMigrationError = await (timings
        ? timings.measure('legacy_session_auth', () => requireLegacyMigrationSession(
          request,
          env,
          db,
          body.userId,
          body.deviceId,
          body.publicKey,
        ))
        : requireLegacyMigrationSession(
          request,
          env,
          db,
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
      ? timings.measure('challenge_consume', () => consumeAuthChallenge(body.challengeId, env, challengeLookup?.store ?? null))
      : consumeAuthChallenge(body.challengeId, env, challengeLookup?.store ?? null));
    const userUpsertPromise = (timings
      ? timings.measure('user_upsert', () => upsertIdentityIfUnchanged(
        db,
        body.userId,
        body.publicKey,
        body.authPublicKey,
        body.deviceId,
        now,
      ))
      : upsertIdentityIfUnchanged(
        db,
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
      invalidateCachedIdentityState(db, body.userId);
      if (sessionResult.status === 'fulfilled') {
        await revokeSession(sessionResult.value.sessionId, env);
      }
      return finalizeAuthResponse(jsonResponse({ error: 'Identity state changed; request a new challenge' }, 409), timings, env, executionContext);
    }

    if (sessionResult.status === 'rejected') {
      throw sessionResult.reason;
    }

    const session = sessionResult.value;
    invalidateCachedIdentityState(db, body.userId);
    writeCachedIdentityState(
      db,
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
 * Verify existing session
 */
export async function handleSDKVerify(request, env, executionContext = null) {
  const timings = createAuthTimingCollector(request, 'verify');
  try {
    const db = getDatabase(env);
    const { body, response: bodyError } = await (timings
      ? timings.measure('parse_body', () => readJsonBody(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }))
      : readJsonBody(request, {
        maxBytes: getAuthBodyMaxBytes(env),
        invalidBodyMessage: 'Invalid authentication request body',
      }));
    if (bodyError) {
      return finalizeAuthResponse(bodyError, timings, env, executionContext);
    }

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
      ? timings.measure('user_lookup', () => db.prepare(`
        SELECT user_id, public_key, auth_public_key FROM sdk_users
        WHERE user_id = ? AND device_id = ?
      `).bind(body.userId, body.deviceId).first())
      : db.prepare(`
        SELECT user_id, public_key, auth_public_key FROM sdk_users
        WHERE user_id = ? AND device_id = ?
      `).bind(body.userId, body.deviceId).first();
    const challengeLookupPromise = timings
      ? timings.measure('challenge_lookup', () => loadAuthChallenge(body.challengeId, env))
      : loadAuthChallenge(body.challengeId, env);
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
        challengeId: body.challengeId,
        signature: body.signature,
      }, env))
      : verifyAuthChallenge(challengeLookup?.record ?? null, {
        action: 'verify',
        userId: body.userId,
        deviceId: body.deviceId,
        publicKey: result.public_key,
        authPublicKey: body.authPublicKey,
        challengeId: body.challengeId,
        signature: body.signature,
      }, env));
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

      const lastSeenUpdate = db.prepare(`
        UPDATE sdk_users
        SET last_seen = ?
        WHERE user_id = ? AND device_id = ?
      `).bind(now, body.userId, body.deviceId).run();
      if (executionContext && typeof executionContext.waitUntil === 'function') {
        executionContext.waitUntil(lastSeenUpdate.catch((error) => {
          console.error('SDK Verify last_seen update failed:', error);
        }));
        return finalizeAuthResponse(jsonResponse(batchResult.session), timings, env, executionContext);
      }

      lastSeenUpdate.catch((error) => {
        console.error('SDK Verify last_seen update failed:', error);
      });
      return finalizeAuthResponse(jsonResponse(batchResult.session), timings, env, executionContext);
    }

    const challengeConsumePromise = (timings
      ? timings.measure('challenge_consume', () => consumeAuthChallenge(body.challengeId, env, challengeLookup?.store ?? null))
      : consumeAuthChallenge(body.challengeId, env, challengeLookup?.store ?? null));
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

    const lastSeenUpdate = db.prepare(`
      UPDATE sdk_users
      SET last_seen = ?
      WHERE user_id = ? AND device_id = ?
    `).bind(now, body.userId, body.deviceId).run();
    if (executionContext && typeof executionContext.waitUntil === 'function') {
      executionContext.waitUntil(lastSeenUpdate.catch((error) => {
        console.error('SDK Verify last_seen update failed:', error);
      }));
      return finalizeAuthResponse(jsonResponse(session), timings, env, executionContext);
    }

    lastSeenUpdate.catch((error) => {
      console.error('SDK Verify last_seen update failed:', error);
    });
    return finalizeAuthResponse(jsonResponse(session), timings, env, executionContext);

  } catch (error) {
    console.error('SDK Verify error:', error);
    return finalizeAuthResponse(jsonResponse({ error: 'Verification failed' }, 500), timings, env, executionContext);
  }
}

/**
 * POST /api/crdt
 * Create CRDT document
 */
export async function handleSDKCreateDocument(request, env, executionContext = null) {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentWriteRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const db = getDatabase(env);
    const { body, response: bodyError } = await readJsonBody(request, {
      maxBytes: getDocumentRequestMaxBytes(env),
      invalidBodyMessage: 'Invalid document payload',
    });
    if (bodyError) {
      return bodyError;
    }
    
    if (!validateIdentifier(body.document_id) || !validateIdentifier(body.collection)) {
      return jsonResponse({ error: 'Missing or invalid document_id/collection' }, 400);
    }

    const logicalDocumentId = buildLogicalDocumentId(body.collection, body.document_id);
    const scopedDocumentId = buildScopedDocumentId(auth.claims.sub, logicalDocumentId);
    const now = Date.now();
    const serialized = serializeDocumentPayload(env, body.data, body.vector_clock);
    if (!serialized) {
      return jsonResponse({ error: 'Document payload too large' }, 413);
    }
    const { dataJson, vectorClockJson } = serialized;

    await db.prepare(`
      INSERT OR REPLACE INTO sdk_documents 
      (document_id, data, version, vector_clock, encrypted, created_at, updated_at, deleted)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(scopedDocumentId, dataJson, 1, vectorClockJson, body.encrypted ? 1 : 0, now, now, 0).run();

    if (env.CACHE) {
      const cacheWrite = env.CACHE.put(`doc:${scopedDocumentId}`, dataJson, { expirationTtl: 300 });
      if (executionContext && typeof executionContext.waitUntil === 'function') {
        executionContext.waitUntil(cacheWrite.catch((error) => {
          console.error('SDK Create Document cache write failed:', error);
        }));
      } else {
        await cacheWrite;
      }
    }

    return jsonResponse({
      id: body.document_id,
      data: body.data,
      version: 1,
      updated_at: now
    }, 201);

  } catch (error) {
    console.error('SDK Create Document error:', error);
    return jsonResponse({ error: 'Document creation failed' }, 500);
  }
}

/**
 * PUT /api/crdt/:id
 * Update CRDT document
 */
export async function handleSDKUpdateDocument(documentId, request, env, executionContext = null) {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentWriteRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const db = getDatabase(env);
    const { body, response: bodyError } = await readJsonBody(request, {
      maxBytes: getDocumentRequestMaxBytes(env),
      invalidBodyMessage: 'Invalid document payload',
    });
    if (bodyError) {
      return bodyError;
    }

    if (!validateIdentifier(documentId) || !validateIdentifier(body.collection)) {
      return jsonResponse({ error: 'Missing or invalid document_id/collection' }, 400);
    }

    const logicalDocumentId = buildLogicalDocumentId(body.collection, documentId);
    const scopedDocumentId = buildScopedDocumentId(auth.claims.sub, logicalDocumentId);

    const current = await db.prepare(`
      SELECT version FROM sdk_documents WHERE document_id = ?
    `).bind(scopedDocumentId).first();

    if (!current) {
      return jsonResponse({ error: 'Document not found' }, 404);
    }

    const newVersion = current.version + 1;
    const now = Date.now();
    const serialized = serializeDocumentPayload(env, body.data, body.vector_clock);
    if (!serialized) {
      return jsonResponse({ error: 'Document payload too large' }, 413);
    }
    const { dataJson, vectorClockJson } = serialized;

    await db.prepare(`
      UPDATE sdk_documents 
      SET data = ?, version = ?, vector_clock = ?, updated_at = ?
      WHERE document_id = ?
    `).bind(dataJson, newVersion, vectorClockJson, now, scopedDocumentId).run();

    if (env.CACHE) {
      const cacheWrite = env.CACHE.put(`doc:${scopedDocumentId}`, dataJson, { expirationTtl: 300 });
      if (executionContext && typeof executionContext.waitUntil === 'function') {
        executionContext.waitUntil(cacheWrite.catch((error) => {
          console.error('SDK Update Document cache write failed:', error);
        }));
      } else {
        await cacheWrite;
      }
    }

    return jsonResponse({
      id: documentId,
      data: body.data,
      version: newVersion,
      updated_at: now
    });

  } catch (error) {
    console.error('SDK Update Document error:', error);
    return jsonResponse({ error: 'Document update failed' }, 500);
  }
}

/**
 * DELETE /api/crdt/:id
 * Soft delete CRDT document
 */
export async function handleSDKDeleteDocument(documentId, request, env, executionContext = null) {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentWriteRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const db = getDatabase(env);
    const url = new URL(request.url);
    const collection = url.searchParams.get('collection');
    if (!validateIdentifier(documentId) || !validateIdentifier(collection)) {
      return jsonResponse({ error: 'Missing or invalid document_id/collection' }, 400);
    }

    const logicalDocumentId = buildLogicalDocumentId(collection, documentId);
    const scopedDocumentId = buildScopedDocumentId(auth.claims.sub, logicalDocumentId);
    const now = Date.now();

    await db.prepare(`
      UPDATE sdk_documents 
      SET deleted = 1, updated_at = ?
      WHERE document_id = ?
    `).bind(now, scopedDocumentId).run();

    if (env.CACHE) {
      const cacheDelete = env.CACHE.delete(`doc:${scopedDocumentId}`);
      if (executionContext && typeof executionContext.waitUntil === 'function') {
        executionContext.waitUntil(cacheDelete.catch((error) => {
          console.error('SDK Delete Document cache delete failed:', error);
        }));
      } else {
        await cacheDelete;
      }
    }

    return new Response(null, { status: 204 });

  } catch (error) {
    console.error('SDK Delete Document error:', error);
    return jsonResponse({ error: 'Document deletion failed' }, 500);
  }
}

/**
 * GET /api/crdt/:collection
 * Query documents by collection
 */
export async function handleSDKQueryDocuments(collection, request, env) {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentReadRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const db = getDatabase(env);
    if (!validateIdentifier(collection)) {
      return jsonResponse({ error: 'Invalid collection' }, 400);
    }

    const scopedCollectionPrefix = buildScopedCollectionPrefix(auth.claims.sub, collection);
    const scopedCollectionPrefixEnd = buildTextPrefixUpperBound(scopedCollectionPrefix);
    const results = await db.prepare(`
      SELECT document_id, data, version, updated_at 
      FROM sdk_documents 
      WHERE document_id >= ? AND document_id < ? AND deleted = 0
      LIMIT 100
    `).bind(scopedCollectionPrefix, scopedCollectionPrefixEnd).all();

    const documents = (results.results || [])
      .map(row => {
        const parsed = parseStoredDocumentId(auth.claims.sub, row.document_id);
        if (!parsed || parsed.collection !== collection) {
          return null;
        }

        return {
          id: parsed.id,
          data: JSON.parse(row.data),
          version: row.version,
          updated_at: row.updated_at
        };
      })
      .filter(document => document !== null);

    return jsonResponse(documents);

  } catch (error) {
    console.error('SDK Query Documents error:', error);
    return jsonResponse({ error: 'Query failed' }, 500);
  }
}

/**
 * GET /api/crdt/user/:userId
 * Bootstrap every cloud document for the authenticated user.
 */
export async function handleSDKGetAllUserData(userId, request, env) {
  try {
    const auth = await authenticateRequest(request, env, { expectedUserId: userId });
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentReadRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const db = getDatabase(env);
    if (!validateIdentifier(userId)) {
      return jsonResponse({ error: 'Invalid user id' }, 400);
    }

    const scopedUserPrefix = buildScopedDocumentId(auth.claims.sub, '');
    const scopedUserPrefixEnd = buildTextPrefixUpperBound(scopedUserPrefix);
    const results = await db.prepare(`
      SELECT document_id, data, version, updated_at
      FROM sdk_documents
      WHERE document_id >= ? AND document_id < ? AND deleted = 0
      ORDER BY updated_at ASC
    `).bind(scopedUserPrefix, scopedUserPrefixEnd).all();

    const documentsByCollection = {};
    for (const row of results.results || []) {
      const parsed = parseStoredDocumentId(auth.claims.sub, row.document_id);
      if (!parsed) {
        continue;
      }

      if (!documentsByCollection[parsed.collection]) {
        documentsByCollection[parsed.collection] = [];
      }

      documentsByCollection[parsed.collection].push({
        id: parsed.id,
        data: JSON.parse(row.data),
        version: row.version,
        updated_at: row.updated_at,
      });
    }

    return jsonResponse(documentsByCollection);
  } catch (error) {
    console.error('SDK bootstrap error:', error);
    return jsonResponse({ error: 'Bootstrap failed' }, 500);
  }
}
