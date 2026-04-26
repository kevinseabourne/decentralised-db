const SESSION_TTL_SECONDS = 60 * 60;
const MIN_SECRET_LENGTH = 32;
const MIN_INTERNAL_TOKEN_LENGTH = 32;
const PRIVATE_CACHE_CONTROL = 'private, no-store';
const MEDIA_FILE_ID_PATTERN = /^\d+_[0-9a-f-]{36}$/i;
const JSON_CONTENT_TYPE_PATTERN = /^\s*application\/(?:[A-Za-z0-9.+-]+\+)?json\b/i;
const MULTIPART_CONTENT_TYPE_PATTERN = /^\s*multipart\/form-data\b/i;
const DEFAULT_SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
};
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
let cachedJwtSecret = null;
let cachedJwtSignKeyPromise = null;
let cachedJwtVerifyKeyPromise = null;

export function jsonResponse(body, status = 200, headers = {}) {
  return Response.json(body, {
    status,
    headers: {
      'Cache-Control': PRIVATE_CACHE_CONTROL,
      ...DEFAULT_SECURITY_HEADERS,
      ...headers,
    },
  });
}

function resolvePositiveInteger(value, fallback) {
  const parsed = Number.parseInt(String(value || ''), 10);
  if (Number.isFinite(parsed) && parsed > 0) {
    return parsed;
  }

  return fallback;
}

function nowMs() {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now();
  }

  return Date.now();
}

function roundDurationMs(durationMs) {
  return Number(durationMs.toFixed(2));
}

async function readRequestBodyBytesWithLimit(request, maxBytes) {
  if (!request.body) {
    return new Uint8Array(0);
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }

    if (!(value instanceof Uint8Array)) {
      continue;
    }

    totalBytes += value.byteLength;
    if (totalBytes > maxBytes) {
      throw new Error('REQUEST_BODY_TOO_LARGE');
    }

    chunks.push(value);
  }

  const buffer = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    buffer.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return buffer;
}

export function getConfiguredMaxBytes(env, envKey, fallback) {
  return resolvePositiveInteger(env?.[envKey], fallback);
}

export function readContentLength(request) {
  const rawLength = request.headers.get('Content-Length');
  if (typeof rawLength !== 'string' || rawLength.trim() === '') {
    return null;
  }

  const parsed = Number.parseInt(rawLength, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

export async function readRequestBodyBytes(request, options = {}) {
  const {
    maxBytes,
    tooLargeMessage = 'Request body too large',
  } = options;

  const limit = resolvePositiveInteger(maxBytes, 16 * 1024);
  const contentLength = readContentLength(request);
  if (contentLength !== null && contentLength > limit) {
    return { response: jsonResponse({ error: tooLargeMessage }, 413) };
  }

  try {
    return { bodyBytes: await readRequestBodyBytesWithLimit(request, limit) };
  } catch (error) {
    if (error instanceof Error && error.message === 'REQUEST_BODY_TOO_LARGE') {
      return { response: jsonResponse({ error: tooLargeMessage }, 413) };
    }

    throw error;
  }
}

export async function readJsonBody(request, options = {}) {
  const {
    maxBytes,
    invalidBodyMessage = 'Invalid JSON body',
    unsupportedContentTypeMessage = 'Content-Type must be application/json',
    tooLargeMessage = 'Request body too large',
  } = options;

  const limit = resolvePositiveInteger(maxBytes, 16 * 1024);
  const contentType = request.headers.get('Content-Type') || '';
  if (!JSON_CONTENT_TYPE_PATTERN.test(contentType)) {
    return { response: jsonResponse({ error: unsupportedContentTypeMessage }, 415) };
  }

  const contentLength = readContentLength(request);
  if (contentLength !== null && contentLength > limit) {
    return { response: jsonResponse({ error: tooLargeMessage }, 413) };
  }

  try {
    const bodyBytes = await readRequestBodyBytesWithLimit(request, limit);
    if (bodyBytes.byteLength === 0) {
      return { body: {} };
    }

    return { body: JSON.parse(textDecoder.decode(bodyBytes)) };
  } catch (error) {
    if (error instanceof Error && error.message === 'REQUEST_BODY_TOO_LARGE') {
      return { response: jsonResponse({ error: tooLargeMessage }, 413) };
    }

    return { response: jsonResponse({ error: invalidBodyMessage }, 400) };
  }
}

export async function readMultipartFormData(request, options = {}) {
  const {
    maxBytes,
    invalidBodyMessage = 'Invalid multipart form data',
    unsupportedContentTypeMessage = 'Content-Type must be multipart/form-data',
    tooLargeMessage = 'Request body too large',
  } = options;

  const contentType = request.headers.get('Content-Type') || '';
  if (!MULTIPART_CONTENT_TYPE_PATTERN.test(contentType)) {
    return { response: jsonResponse({ error: unsupportedContentTypeMessage }, 415) };
  }

  const bodyResult = await readRequestBodyBytes(request, {
    maxBytes,
    tooLargeMessage,
  });
  if ('response' in bodyResult) {
    return bodyResult;
  }

  try {
    const bufferedRequest = new Request(request.url, {
      method: request.method,
      headers: new Headers(request.headers),
      body: bodyResult.bodyBytes,
    });

    return { formData: await bufferedRequest.formData() };
  } catch {
    return { response: jsonResponse({ error: invalidBodyMessage }, 400) };
  }
}

export function applyResponseSecurityHeaders(response, env, requestUrl) {
  Object.entries(DEFAULT_SECURITY_HEADERS).forEach(([key, value]) => {
    if (!response.headers.has(key)) {
      response.headers.set(key, value);
    }
  });

  if (!response.headers.has('Cache-Control')) {
    response.headers.set('Cache-Control', PRIVATE_CACHE_CONTROL);
  }

  if (
    env?.ENVIRONMENT === 'production'
    && requestUrl?.protocol === 'https:'
    && !response.headers.has('Strict-Transport-Security')
  ) {
    response.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  return response;
}

function getJwtSecret(env) {
  const secret = env.JWT_SECRET || env.JWT_SECRET_KEY;
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH) {
    throw new Error('JWT_SECRET must be configured and at least 32 characters long');
  }
  return secret;
}

function readBearerToken(request) {
  const authHeader = request.headers.get('Authorization');
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  return token.length > 0 ? token : null;
}

function readInternalServiceToken(request) {
  const bearerToken = readBearerToken(request);
  if (bearerToken) {
    return bearerToken;
  }

  const internalTokenHeader = request.headers.get('X-Internal-Service-Token');
  if (typeof internalTokenHeader !== 'string') {
    return null;
  }

  const token = internalTokenHeader.trim();
  return token.length > 0 ? token : null;
}

function encodeBase64Url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(input) {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function escapeLikePattern(value) {
  return value.replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_');
}

function readClientAddress(request) {
  const cfConnectingIp = request.headers.get('CF-Connecting-IP') || request.headers.get('cf-connecting-ip');
  if (typeof cfConnectingIp === 'string' && cfConnectingIp.trim() !== '') {
    return cfConnectingIp.trim();
  }

  const forwardedFor = request.headers.get('X-Forwarded-For') || request.headers.get('x-forwarded-for');
  if (typeof forwardedFor === 'string' && forwardedFor.trim() !== '') {
    return forwardedFor.split(',')[0].trim();
  }

  return 'unknown';
}

function normalizeRateLimitKeyPart(value) {
  if (typeof value !== 'string' || value.trim() === '') {
    return 'unknown';
  }

  return encodeBase64Url(textEncoder.encode(value.trim())).slice(0, 160);
}

async function importHmacKey(secret, usages) {
  return crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages,
  );
}

function getCachedHmacKey(secret, usage) {
  if (cachedJwtSecret !== secret) {
    cachedJwtSecret = secret;
    cachedJwtSignKeyPromise = null;
    cachedJwtVerifyKeyPromise = null;
  }

  if (usage === 'sign') {
    if (!cachedJwtSignKeyPromise) {
      cachedJwtSignKeyPromise = importHmacKey(secret, ['sign']);
    }
    return cachedJwtSignKeyPromise;
  }

  if (!cachedJwtVerifyKeyPromise) {
    cachedJwtVerifyKeyPromise = importHmacKey(secret, ['verify']);
  }
  return cachedJwtVerifyKeyPromise;
}

async function sha256Digest(value) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', textEncoder.encode(value)));
}

function timingSafeEqualBytes(left, right) {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.length !== right.length) {
    return false;
  }

  let mismatch = 0;
  for (let index = 0; index < left.length; index += 1) {
    mismatch |= left[index] ^ right[index];
  }

  return mismatch === 0;
}

async function timingSafeEqualSecrets(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') {
    return false;
  }

  const [leftDigest, rightDigest] = await Promise.all([
    sha256Digest(left),
    sha256Digest(right),
  ]);

  return timingSafeEqualBytes(leftDigest, rightDigest);
}

async function signJwt(claims, env) {
  const secret = getJwtSecret(env);
  const header = encodeBase64Url(textEncoder.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const payload = encodeBase64Url(textEncoder.encode(JSON.stringify(claims)));
  const signingInput = `${header}.${payload}`;
  const key = await getCachedHmacKey(secret, 'sign');
  const signature = await crypto.subtle.sign('HMAC', key, textEncoder.encode(signingInput));
  return `${signingInput}.${encodeBase64Url(signature)}`;
}

async function verifyJwt(token, env) {
  const secret = getJwtSecret(env);
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed token');
  }

  const [headerSegment, payloadSegment, signatureSegment] = parts;
  const header = JSON.parse(textDecoder.decode(decodeBase64Url(headerSegment)));
  if (header.alg !== 'HS256' || header.typ !== 'JWT') {
    throw new Error('Unsupported token header');
  }

  const key = await getCachedHmacKey(secret, 'verify');
  const verified = await crypto.subtle.verify(
    'HMAC',
    key,
    decodeBase64Url(signatureSegment),
    textEncoder.encode(`${headerSegment}.${payloadSegment}`),
  );

  if (!verified) {
    throw new Error('Invalid signature');
  }

  const claims = JSON.parse(textDecoder.decode(decodeBase64Url(payloadSegment)));
  const now = Math.floor(Date.now() / 1000);

  if (typeof claims.sub !== 'string' || typeof claims.device_id !== 'string' || typeof claims.session_id !== 'string') {
    throw new Error('Missing claims');
  }
  if (!Number.isInteger(claims.exp) || claims.exp <= now) {
    throw new Error('Expired token');
  }
  if (!Number.isInteger(claims.iat) || claims.iat > now + 60) {
    throw new Error('Invalid issued-at timestamp');
  }

  return claims;
}

export async function issueSession(userId, deviceId, env, ttlSeconds = SESSION_TTL_SECONDS, timings = null) {
  const sessionStartedAt = nowMs();
  const preparedSession = await prepareSession(userId, deviceId, env, ttlSeconds, timings);
  const storeStartedAt = nowMs();
  const storePromise = storeSessionRecord(
    preparedSession.sessionId,
    preparedSession.record,
    preparedSession.ttlSeconds,
    env,
  ).then(() => {
    timings?.recordStage?.('session_store', roundDurationMs(nowMs() - storeStartedAt));
  });

  await Promise.all([
    Promise.resolve(preparedSession.token),
    storePromise,
  ]);
  timings?.recordStage?.('session_issue', roundDurationMs(nowMs() - sessionStartedAt));

  return {
    token: preparedSession.token,
    sessionId: preparedSession.sessionId,
    userId: preparedSession.userId,
  };
}

export async function prepareSession(userId, deviceId, env, ttlSeconds = SESSION_TTL_SECONDS, timings = null) {
  const sessionId = crypto.randomUUID();
  const now = Date.now();
  const expiresAt = now + (ttlSeconds * 1000);
  const claims = {
    sub: userId,
    device_id: deviceId,
    session_id: sessionId,
    exp: Math.floor(now / 1000) + ttlSeconds,
    iat: Math.floor(now / 1000),
  };

  const signStartedAt = nowMs();
  const token = await signJwt(claims, env);
  timings?.recordStage?.('session_sign', roundDurationMs(nowMs() - signStartedAt));

  return {
    token,
    sessionId,
    userId,
    record: {
      userId,
      deviceId,
      createdAt: now,
      expiresAt,
    },
    ttlSeconds,
  };
}

export async function revokeSession(sessionId, env) {
  if (!sessionId) {
    return;
  }

  if (hasD1SessionStore(env)) {
    await (env.DB || env.MASTER_DB).prepare(`
      UPDATE sdk_sessions
      SET revoked_at = ?, revoke_reason = COALESCE(revoke_reason, ?)
      WHERE session_id = ? AND revoked_at IS NULL
    `).bind(Date.now(), 'manual_revoke', sessionId).run();
  }

  if (hasKvSessionStore(env)) {
    await env.SESSIONS.delete(`session:${sessionId}`);
  }
}

export async function authenticateRequest(request, env, options = {}) {
  try {
    const token = readBearerToken(request);
    if (!token) {
      return { response: jsonResponse({ error: 'Unauthorized' }, 401) };
    }

    const claims = await verifyJwt(token, env);
    const session = await loadSessionRecord(claims.session_id, env);
    if (!session) {
      return { response: jsonResponse({ error: 'Session expired' }, 401) };
    }
    if (session.userId !== claims.sub || session.deviceId !== claims.device_id) {
      return { response: jsonResponse({ error: 'Session binding mismatch' }, 401) };
    }

    if (options.expectedUserId && claims.sub !== options.expectedUserId) {
      return { response: jsonResponse({ error: 'Token does not match requested user' }, 403) };
    }

    if (options.expectedDeviceId && claims.device_id !== options.expectedDeviceId) {
      return { response: jsonResponse({ error: 'Token does not match requested device' }, 403) };
    }

    return { claims, session, token };
  } catch (error) {
    if (error instanceof Error && error.message.includes('JWT_SECRET')) {
      console.error('SDK auth misconfiguration:', error.message);
      return { response: jsonResponse({ error: 'Authentication is not configured' }, 500) };
    }

    if (error instanceof Error && error.message.includes('SESSION_STORE')) {
      console.error('SDK session store misconfiguration:', error.message);
      return { response: jsonResponse({ error: 'Authentication is not configured' }, 500) };
    }

    return { response: jsonResponse({ error: 'Invalid token' }, 401) };
  }
}

function hasD1SessionStore(env) {
  const database = env?.DB || env?.MASTER_DB;
  return !!database && typeof database.prepare === 'function';
}

function hasKvSessionStore(env) {
  return !!env?.SESSIONS
    && typeof env.SESSIONS.get === 'function'
    && typeof env.SESSIONS.put === 'function'
    && typeof env.SESSIONS.delete === 'function';
}

async function storeSessionRecord(sessionId, session, ttlSeconds, env) {
  if (hasD1SessionStore(env)) {
    await (env.DB || env.MASTER_DB).prepare(`
      INSERT INTO sdk_sessions (session_id, user_id, device_id, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?)
    `).bind(
      sessionId,
      session.userId,
      session.deviceId,
      session.createdAt,
      session.expiresAt ?? (session.createdAt + (ttlSeconds * 1000)),
    ).run();
    return;
  }

  if (!hasKvSessionStore(env)) {
    throw new Error('SESSION_STORE must be configured');
  }

  await env.SESSIONS.put(
    `session:${sessionId}`,
    JSON.stringify(session),
    { expirationTtl: ttlSeconds },
  );
}

async function loadSessionRecord(sessionId, env) {
  if (hasD1SessionStore(env)) {
    const sessionLookup = await loadSessionRecordFromD1(sessionId, env);
    return sessionLookup.status === 'active' ? sessionLookup.session : null;
  }

  if (!hasKvSessionStore(env)) {
    throw new Error('SESSION_STORE must be configured');
  }

  const rawSession = await env.SESSIONS.get(`session:${sessionId}`);
  if (!rawSession) {
    return null;
  }

  return JSON.parse(rawSession);
}

async function loadSessionRecordFromD1(sessionId, env) {
  const record = await (env.DB || env.MASTER_DB).prepare(`
    SELECT user_id, device_id, created_at, expires_at, revoked_at
    FROM sdk_sessions
    WHERE session_id = ?
    LIMIT 1
  `).bind(sessionId).first();

  if (!record) {
    return { status: 'missing' };
  }

  if (record.revoked_at !== null && Number.isFinite(Number(record.revoked_at))) {
    return { status: 'inactive' };
  }

  const expiresAt = Number(record.expires_at);
  if (Number.isFinite(expiresAt) && expiresAt <= Date.now()) {
    return { status: 'inactive' };
  }

  return {
    status: 'active',
    session: {
      userId: record.user_id,
      deviceId: record.device_id,
      createdAt: Number(record.created_at),
      expiresAt,
    },
  };
}

export async function authenticateInternalServiceRequest(request, env, options = {}) {
  const unavailableMessage = options.unavailableMessage || 'Service is unavailable';
  const configuredToken = env?.INTERNAL_SERVICE_AUTH_TOKEN;
  if (typeof configuredToken !== 'string' || configuredToken.length < MIN_INTERNAL_TOKEN_LENGTH) {
    return { response: jsonResponse({ error: unavailableMessage }, 503) };
  }

  const providedToken = readInternalServiceToken(request);
  if (!providedToken) {
    return { response: jsonResponse({ error: 'Unauthorized' }, 401) };
  }

  if (!await timingSafeEqualSecrets(configuredToken, providedToken)) {
    return { response: jsonResponse({ error: 'Unauthorized' }, 401) };
  }

  return { authorized: true };
}

export function buildRateLimitKey(...parts) {
  return parts.map(part => normalizeRateLimitKeyPart(String(part ?? 'unknown'))).join(':');
}

export function getRateLimitClientId(request) {
  return buildRateLimitKey(readClientAddress(request), request.headers.get('User-Agent') || 'unknown');
}

function shouldRequireRateLimiter(env) {
  const configured = env?.SDK_REQUIRE_RATE_LIMITERS;
  if (typeof configured === 'string' && configured.trim() !== '') {
    return configured.trim().toLowerCase() !== 'false';
  }

  return env?.ENVIRONMENT === 'production';
}

export async function enforceRateLimit(env, bindingName, keyParts, options = {}) {
  const binding = env?.[bindingName];
  if (!binding || typeof binding.limit !== 'function') {
    if (shouldRequireRateLimiter(env)) {
      console.error(`Missing rate limit binding ${bindingName}`);
      return jsonResponse(
        { error: options.unavailableError || 'Rate limit enforcement is unavailable' },
        503,
        { 'Cache-Control': PRIVATE_CACHE_CONTROL },
      );
    }

    return null;
  }

  const key = Array.isArray(keyParts)
    ? buildRateLimitKey(...keyParts)
    : buildRateLimitKey(String(keyParts ?? 'unknown'));

  try {
    const result = await binding.limit({ key });
    if (result && result.success === false) {
      return jsonResponse(
        { error: options.error || 'Too many requests' },
        429,
        { 'Retry-After': String(options.retryAfterSeconds || 60) },
      );
    }
  } catch (error) {
    console.error(`Rate limit binding ${bindingName} failed:`, error);
    return jsonResponse(
      { error: options.unavailableError || 'Rate limit enforcement is unavailable' },
      503,
      { 'Cache-Control': PRIVATE_CACHE_CONTROL },
    );
  }

  return null;
}

function scopedUserPrefix(userId) {
  return `u:${encodeBase64Url(textEncoder.encode(userId))}`;
}

export function buildScopedDocumentId(userId, documentId) {
  return `${scopedUserPrefix(userId)}::${documentId}`;
}

export function buildScopedCollectionPrefix(userId, collection) {
  return `${scopedUserPrefix(userId)}::${collection}:`;
}

export function buildTextPrefixUpperBound(prefix) {
  return `${prefix}\uffff`;
}

export function escapeScopedCollectionPrefix(userId, collection) {
  return escapeLikePattern(buildScopedCollectionPrefix(userId, collection));
}

export function stripScopedDocumentId(userId, scopedDocumentId) {
  const prefix = `${scopedUserPrefix(userId)}::`;
  if (!scopedDocumentId.startsWith(prefix)) {
    return null;
  }

  return scopedDocumentId.slice(prefix.length);
}

export function buildScopedMediaPrefix(userId, fileId) {
  return `media/${scopedUserPrefix(userId)}/${fileId}`;
}

export function buildScopedCacheKey(userId, documentId) {
  return `doc:${scopedUserPrefix(userId)}:${documentId}`;
}

export function sanitizeFileExtension(fileName) {
  const rawExtension = fileName.includes('.') ? fileName.split('.').pop() : '';
  const sanitized = (rawExtension || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  return sanitized.length > 0 ? sanitized.slice(0, 16) : 'bin';
}

export function validateIdentifier(value, maxLength = 256) {
  return typeof value === 'string' && value.length > 0 && value.length <= maxLength && !/[\u0000-\u001f\u007f]/.test(value);
}

export function validateMediaFileId(value) {
  return typeof value === 'string' && MEDIA_FILE_ID_PATTERN.test(value);
}

export function isAllowedMediaType(contentType) {
  if (typeof contentType !== 'string' || contentType.length === 0) {
    return false;
  }

  return (
    contentType.startsWith('image/') ||
    contentType.startsWith('video/') ||
    contentType.startsWith('audio/') ||
    contentType === 'application/pdf' ||
    contentType === 'application/octet-stream' ||
    contentType === 'application/json' ||
    contentType === 'text/plain'
  );
}

export function getMediaStorage(env) {
  return env.MEDIA_STORAGE || env.STORAGE || null;
}

export function getMediaMaxBytes(env) {
  const parsed = Number.parseInt(env.SDK_MEDIA_MAX_BYTES || '', 10);
  if (Number.isFinite(parsed) && parsed > 0) {
    return parsed;
  }

  return 25 * 1024 * 1024;
}
