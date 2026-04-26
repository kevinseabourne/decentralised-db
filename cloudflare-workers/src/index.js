// Main Worker entry point for the launchable SDK API surface.
import { 
  handleSDKAuthChallenge,
  handleSDKRegister, 
  handleSDKVerify, 
  handleSDKCreateDocument,
  handleSDKUpdateDocument,
  handleSDKDeleteDocument,
  handleSDKGetAllUserData,
  handleSDKQueryDocuments 
} from './handlers/sdk.js';
import { handleSDKMediaUpload, handleSDKMediaGet } from './handlers/sdk-media.js';
import { handleSDKAiChatCompletions, handleSDKAiProviders } from './handlers/sdk-ai.js';
import { handleInternalEmailSend } from './handlers/sdk-email.js';
import {
  handleInternalAuthTimings,
  handleInternalAiOpsMetrics,
  handleInternalAiRuntime,
  handleInternalAiTrainingProviderEvidenceIngest,
  handleInternalAiTrainingProviderSource,
  handleInternalAiTrainingProviders,
  handleInternalCanarySlo,
  handleInternalReadyHealth,
  handleInternalVoiceMediaRuntime,
} from './handlers/internal-status.js';
import {
  applyResponseSecurityHeaders,
  authenticateRequest,
  authenticateInternalServiceRequest,
  buildScopedDocumentId,
  enforceRateLimit,
  jsonResponse,
  readJsonBody,
  validateIdentifier,
} from './handlers/sdk-security.js';

const DEFAULT_AI_WORKING_MEMORY_TTL_MS = 6 * 60 * 60 * 1000;
const MIN_AI_WORKING_MEMORY_TTL_MS = 60 * 1000;
const MAX_AI_WORKING_MEMORY_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_AI_WORKING_MEMORY_MESSAGES = 16;
const MAX_AI_WORKING_MEMORY_MESSAGE_CHARS = 8_000;
const MAX_AI_WORKING_MEMORY_BODY_BYTES = (MAX_AI_WORKING_MEMORY_MESSAGES * MAX_AI_WORKING_MEMORY_MESSAGE_CHARS * 4) + (16 * 1024);
const NO_STORE_HEADERS = { 'Cache-Control': 'no-store' };
const realtimeMessageDecoder = new TextDecoder();
const realtimeMessageEncoder = new TextEncoder();
const MAX_REALTIME_MESSAGE_BYTES = 64 * 1024;
const MAX_REALTIME_SUBSCRIPTIONS = 128;
const MAX_REALTIME_TOKEN_LENGTH = 4096;
const DEFAULT_REALTIME_AUTH_TIMEOUT_MS = 10 * 1000;
const MIN_REALTIME_AUTH_TIMEOUT_MS = 1000;
const MAX_REALTIME_AUTH_TIMEOUT_MS = 60 * 1000;
const DEFAULT_MAX_REALTIME_CONNECTIONS = 256;
const MIN_MAX_REALTIME_CONNECTIONS = 1;
const MAX_MAX_REALTIME_CONNECTIONS = 2048;
const REALTIME_ORIGIN_FORBIDDEN_RESPONSE = { error: 'Forbidden origin' };
const REALTIME_QUERY_TOKEN_DISABLED_RESPONSE = { error: 'Query token auth is not supported' };
const REALTIME_PROTOCOL_AUTH_REQUIRES_BASE_PROTOCOL_RESPONSE = { error: 'Realtime protocol auth requires the decentraliseddb.v1 subprotocol' };
const REALTIME_PROTOCOL_AUTH_REQUIRED_RESPONSE = { error: 'Realtime protocol auth is required' };
const REALTIME_CONNECTION_LIMIT_EXCEEDED_RESPONSE = { error: 'Realtime connection limit exceeded' };
const REALTIME_ROOM_RATE_LIMIT_EXCEEDED_RESPONSE = { error: 'Realtime room rate limit exceeded' };
const REALTIME_SUBPROTOCOL = 'decentraliseddb.v1';
const REALTIME_AUTH_PROTOCOL_PREFIX = 'auth.';

function isLoopbackHost(hostname) {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
}

function parseRealtimeSubprotocols(headerValue) {
  if (typeof headerValue !== 'string' || headerValue.trim().length === 0) {
    return [];
  }

  return headerValue
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
}

function extractRealtimeProtocolToken(protocols) {
  for (const protocol of protocols) {
    if (protocol.startsWith(REALTIME_AUTH_PROTOCOL_PREFIX)) {
      return sanitizeRealtimeToken(protocol.slice(REALTIME_AUTH_PROTOCOL_PREFIX.length));
    }
  }

  return '';
}

function selectRealtimeSubprotocol(protocols) {
  return protocols.includes(REALTIME_SUBPROTOCOL) ? REALTIME_SUBPROTOCOL : '';
}

function resolveBoundedPositiveInteger(value, fallback, min, max) {
  const parsed = Number.parseInt(String(value || ''), 10);
  if (!Number.isFinite(parsed) || parsed < min) {
    return fallback;
  }

  return Math.min(parsed, max);
}

function getRealtimeAuthTimeoutMs(env) {
  return resolveBoundedPositiveInteger(
    env?.REALTIME_AUTH_TIMEOUT_MS,
    DEFAULT_REALTIME_AUTH_TIMEOUT_MS,
    MIN_REALTIME_AUTH_TIMEOUT_MS,
    MAX_REALTIME_AUTH_TIMEOUT_MS,
  );
}

function getMaxRealtimeConnections(env) {
  return resolveBoundedPositiveInteger(
    env?.MAX_REALTIME_CONNECTIONS,
    DEFAULT_MAX_REALTIME_CONNECTIONS,
    MIN_MAX_REALTIME_CONNECTIONS,
    MAX_MAX_REALTIME_CONNECTIONS,
  );
}

function requestUsesHttps(request, url) {
  if (url.protocol === 'https:') {
    return true;
  }

  const forwardedProto = request.headers.get('x-forwarded-proto');
  if (!forwardedProto) {
    return false;
  }

  return forwardedProto
    .split(',')
    .map((value) => value.trim().toLowerCase())
    .includes('https');
}

function buildHttpsRedirectResponse(url) {
  const redirectUrl = new URL(url.toString());
  redirectUrl.protocol = 'https:';
  return new Response(null, {
    status: 308,
    headers: {
      Location: redirectUrl.toString(),
      'Cache-Control': 'no-store',
    },
  });
}

export class SyncRoom {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.connections = new Map();
  }

  async fetch(request) {
    if (request.method !== 'GET') {
      return methodNotAllowed(['GET']);
    }

    const upgradeHeader = request.headers.get('Upgrade');
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
      return jsonResponse({ error: 'Expected Upgrade: websocket' }, 426, NO_STORE_HEADERS);
    }

    if (!isWebSocketOriginAllowed(request, this.env)) {
      return jsonResponse(REALTIME_ORIGIN_FORBIDDEN_RESPONSE, 403, NO_STORE_HEADERS);
    }

    const queryToken = sanitizeRealtimeToken(new URL(request.url).searchParams.get('token'));
    const requestedProtocols = parseRealtimeSubprotocols(request.headers.get('Sec-WebSocket-Protocol'));
    const protocolToken = extractRealtimeProtocolToken(requestedProtocols);
    const selectedProtocol = selectRealtimeSubprotocol(requestedProtocols);
    if (queryToken) {
      return jsonResponse(REALTIME_QUERY_TOKEN_DISABLED_RESPONSE, 401, NO_STORE_HEADERS);
    }
    if (protocolToken && !selectedProtocol) {
      return jsonResponse(REALTIME_PROTOCOL_AUTH_REQUIRES_BASE_PROTOCOL_RESPONSE, 400, NO_STORE_HEADERS);
    }
    if (this.connections.size >= getMaxRealtimeConnections(this.env)) {
      return jsonResponse(REALTIME_CONNECTION_LIMIT_EXCEEDED_RESPONSE, 503, NO_STORE_HEADERS);
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    server.accept();
    this.registerSocket(server);
    this.attachSocketHandlers(server);

    const handshakeToken = protocolToken || queryToken;
    if (handshakeToken) {
      await Promise.resolve(this.authenticateSocket(server, handshakeToken)).catch((error) => {
        console.error('Realtime socket authentication failed:', error);
        this.sendSocketMessage(server, { type: 'error', error: 'Internal realtime error' });
        this.closeSocket(server, 1011, 'Internal realtime error');
      });
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: selectedProtocol ? { 'Sec-WebSocket-Protocol': selectedProtocol } : undefined,
    });
  }

  registerSocket(socket) {
    const existingState = this.connections.get(socket);
    if (existingState) {
      return existingState;
    }

    const socketState = {
      authenticated: false,
      authenticating: null,
      userId: null,
      deviceId: null,
      sessionId: null,
      subscriptions: new Set(),
      lastSeenAt: Date.now(),
      authTimeoutId: null,
    };
    this.connections.set(socket, socketState);
    this.armSocketAuthTimeout(socket, socketState);
    return socketState;
  }

  armSocketAuthTimeout(socket, socketState) {
    this.clearSocketAuthTimeout(socketState);
    const timeoutMs = getRealtimeAuthTimeoutMs(this.env);
    socketState.authTimeoutId = setTimeout(() => {
      const latestState = this.connections.get(socket);
      if (!latestState || latestState !== socketState || latestState.authenticated) {
        return;
      }

      this.sendSocketMessage(socket, { type: 'auth-failure', reason: 'authentication timeout' });
      this.closeSocket(socket, 4401, 'Authentication timeout');
    }, timeoutMs);
  }

  clearSocketAuthTimeout(socketState) {
    if (socketState?.authTimeoutId) {
      clearTimeout(socketState.authTimeoutId);
      socketState.authTimeoutId = null;
    }
  }

  attachSocketHandlers(socket) {
    socket.addEventListener('message', (event) => {
      Promise.resolve(this.handleSocketMessage(socket, event.data)).catch((error) => {
        console.error('Realtime socket message handling failed:', error);
        this.sendSocketMessage(socket, { type: 'error', error: 'Internal realtime error' });
        this.closeSocket(socket, 1011, 'Internal realtime error');
      });
    });

    socket.addEventListener('close', () => {
      this.removeSocket(socket);
    });

    socket.addEventListener('error', () => {
      this.removeSocket(socket);
    });
  }

  async authenticateSocket(socket, token) {
    const socketState = this.registerSocket(socket);
    if (socketState.authenticated) {
      this.sendSocketMessage(socket, {
        type: 'auth-success',
        userId: socketState.userId,
        sessionId: socketState.sessionId,
      });
      return true;
    }

    if (socketState.authenticating) {
      return socketState.authenticating;
    }

    socketState.authenticating = this.performSocketAuthentication(socket, socketState, token)
      .finally(() => {
        socketState.authenticating = null;
      });

    return socketState.authenticating;
  }

  async performSocketAuthentication(socket, socketState, token) {
    const sanitizedToken = sanitizeRealtimeToken(token);
    if (!sanitizedToken) {
      this.sendSocketMessage(socket, { type: 'auth-failure', reason: 'invalid token' });
      this.closeSocket(socket, 4401, 'Unauthorized');
      return false;
    }

    const authRequest = new Request('https://realtime.internal/auth', {
      headers: {
        Authorization: `Bearer ${sanitizedToken}`,
      },
    });
    const authResult = await authenticateRequest(authRequest, this.env);
    if ('response' in authResult) {
      this.sendSocketMessage(socket, { type: 'auth-failure', reason: 'invalid token' });
      this.closeSocket(socket, 4401, 'Unauthorized');
      return false;
    }

    socketState.authenticated = true;
    socketState.userId = authResult.claims.sub;
    socketState.deviceId = authResult.claims.device_id;
    socketState.sessionId = authResult.claims.session_id;
    socketState.lastSeenAt = Date.now();
    this.clearSocketAuthTimeout(socketState);
    this.sendSocketMessage(socket, {
      type: 'auth-success',
      userId: socketState.userId,
      sessionId: socketState.sessionId,
    });
    return true;
  }

  async handleSocketMessage(socket, rawData) {
    const socketState = this.registerSocket(socket);
    socketState.lastSeenAt = Date.now();

    const parsedMessage = parseRealtimeMessage(rawData);
    if ('error' in parsedMessage) {
      this.sendSocketMessage(socket, { type: 'error', error: parsedMessage.error });
      if (parsedMessage.close) {
        this.closeSocket(socket, 1009, parsedMessage.error);
      }
      return;
    }

    const message = parsedMessage.message;

    if (message.type === 'pong') {
      return;
    }

    if (message.type === 'heartbeat') {
      this.sendSocketMessage(socket, { type: 'heartbeat', timestamp: Date.now() });
      return;
    }

    if (message.type === 'auth') {
      await this.authenticateSocket(socket, message.token);
      return;
    }

    if (!socketState.authenticated && socketState.authenticating) {
      try {
        await socketState.authenticating;
      } catch {
        return;
      }
    }

    if (!socketState.authenticated) {
      this.sendSocketMessage(socket, { type: 'auth-failure', reason: 'authentication required' });
      this.closeSocket(socket, 4401, 'Unauthorized');
      return;
    }

    if (message.type === 'subscribe') {
      if (!validateRealtimeDocumentId(message.documentId)) {
        this.sendSocketMessage(socket, { type: 'error', error: 'Invalid documentId' });
        return;
      }

      if (!socketState.subscriptions.has(message.documentId) && socketState.subscriptions.size >= MAX_REALTIME_SUBSCRIPTIONS) {
        this.sendSocketMessage(socket, { type: 'error', error: 'Subscription limit exceeded' });
        return;
      }

      socketState.subscriptions.add(message.documentId);
      return;
    }

    if (message.type === 'unsubscribe') {
      if (validateRealtimeDocumentId(message.documentId)) {
        socketState.subscriptions.delete(message.documentId);
      }
      return;
    }

    if (message.type === 'operation' || message.type === 'update') {
      if (!validateRealtimeDocumentId(message.documentId)) {
        this.sendSocketMessage(socket, { type: 'error', error: 'Invalid documentId' });
        return;
      }

      if (!socketState.subscriptions.has(message.documentId)) {
        if (socketState.subscriptions.size >= MAX_REALTIME_SUBSCRIPTIONS) {
          this.sendSocketMessage(socket, { type: 'error', error: 'Subscription limit exceeded' });
          return;
        }
        socketState.subscriptions.add(message.documentId);
      }

      const documentPayload = normalizeRealtimeDocumentPayload(message.data, message.documentId);
      const outbound = {
        type: message.type,
        documentId: message.documentId,
        ...documentPayload,
        timestamp: Number.isFinite(message.timestamp) ? message.timestamp : Date.now(),
        userId: socketState.userId,
        sessionId: socketState.sessionId,
      };
      this.broadcast(socket, socketState.userId, message.documentId, outbound);
      return;
    }

    this.sendSocketMessage(socket, { type: 'error', error: 'Unsupported realtime message type' });
  }

  broadcast(sourceSocket, sourceUserId, documentId, message) {
    const serialized = safeSerializeRealtimeMessage(message);
    if (!serialized) {
      this.sendSocketMessage(sourceSocket, { type: 'error', error: 'Realtime payload could not be serialized' });
      return;
    }

    if (realtimeMessageEncoder.encode(serialized).byteLength > MAX_REALTIME_MESSAGE_BYTES) {
      this.sendSocketMessage(sourceSocket, { type: 'error', error: 'Realtime payload too large' });
      return;
    }

    for (const [socket, socketState] of this.connections.entries()) {
      if (socket === sourceSocket) {
        continue;
      }
      if (
        !socketState.authenticated
        || socketState.userId !== sourceUserId
        || !socketState.subscriptions.has(documentId)
      ) {
        continue;
      }

      try {
        socket.send(serialized);
      } catch {
        this.removeSocket(socket);
      }
    }
  }

  sendSocketMessage(socket, message) {
    const serialized = safeSerializeRealtimeMessage(message);
    if (!serialized) {
      return false;
    }

    try {
      socket.send(serialized);
      return true;
    } catch {
      this.removeSocket(socket);
      return false;
    }
  }

  closeSocket(socket, code, reason) {
    try {
      socket.close(code, reason);
    } catch {
      this.removeSocket(socket);
    }
  }

  removeSocket(socket) {
    const socketState = this.connections.get(socket);
    if (socketState) {
      this.clearSocketAuthTimeout(socketState);
    }
    this.connections.delete(socket);
  }
}

export class AIWorkingMemory {
  constructor(state, env = {}) {
    this.state = state;
    this.env = env;
  }

  async fetch(request) {
    if (!isAIWorkingMemoryEnabled(this.env)) {
      return jsonResponse({ error: 'AI working memory is disabled' }, 503, NO_STORE_HEADERS);
    }

    const auth = await authenticateInternalServiceRequest(request, this.env, {
      unavailableMessage: 'AI working memory is unavailable',
    });
    if ('response' in auth) {
      return auth.response;
    }

    const url = new URL(request.url);
    const conversationId = getConversationId(url.pathname);
    if (!conversationId) {
      return jsonResponse({ error: 'Conversation not found' }, 404);
    }

    if (request.method === 'GET') {
      const stored = await this.state.storage.get(`conversation:${conversationId}`);
      if (isExpiredConversationRecord(stored)) {
        await this.state.storage.delete(`conversation:${conversationId}`);
        await this.reconcileAlarm();
        return jsonResponse({
          conversationId,
          messages: [],
          updatedAt: null,
          expiresAt: null,
        });
      }

      return jsonResponse({
        conversationId,
        messages: sanitizeWorkingMemoryMessages(stored?.messages),
        updatedAt: Number.isFinite(stored?.updatedAt) ? stored.updatedAt : null,
        expiresAt: Number.isFinite(stored?.expiresAt) ? stored.expiresAt : null,
      });
    }

    if (request.method === 'POST') {
      const bodyResult = await readJsonBody(request, {
        maxBytes: MAX_AI_WORKING_MEMORY_BODY_BYTES,
      });
      if ('response' in bodyResult) {
        return bodyResult.response;
      }

      const payload = bodyResult.body ?? {};
      const messages = sanitizeWorkingMemoryMessages(payload?.messages);
      const now = Date.now();
      const ttlMs = resolveWorkingMemoryTtlMs(payload?.ttlMs, this.env);
      const record = {
        conversationId,
        messages,
        updatedAt: now,
        expiresAt: now + ttlMs,
      };
      await this.state.storage.put(`conversation:${conversationId}`, record);
      await this.scheduleAlarm(record.expiresAt);
      return jsonResponse(record);
    }

    if (request.method === 'DELETE') {
      await this.state.storage.delete(`conversation:${conversationId}`);
      await this.reconcileAlarm();
      return jsonResponse({ conversationId, cleared: true });
    }

    return methodNotAllowed(['GET', 'POST', 'DELETE']);
  }

  async alarm() {
    await this.pruneExpiredConversations();
    await this.reconcileAlarm();
  }

  async pruneExpiredConversations() {
    if (typeof this.state.storage.list !== 'function') {
      return;
    }

    const conversations = await this.state.storage.list({ prefix: 'conversation:' });
    for (const [key, record] of conversations) {
      if (!isExpiredConversationRecord(record)) {
        continue;
      }
      await this.state.storage.delete(key);
    }
  }

  async scheduleAlarm(expiresAt) {
    if (
      typeof this.state.storage.setAlarm !== 'function'
      || !Number.isFinite(expiresAt)
    ) {
      return;
    }

    const currentAlarm = typeof this.state.storage.getAlarm === 'function'
      ? await this.state.storage.getAlarm()
      : null;

    if (!currentAlarm || expiresAt < currentAlarm) {
      await this.state.storage.setAlarm(expiresAt);
    }
  }

  async reconcileAlarm() {
    if (
      typeof this.state.storage.list !== 'function'
      || typeof this.state.storage.setAlarm !== 'function'
    ) {
      return;
    }

    const conversations = await this.state.storage.list({ prefix: 'conversation:' });
    let nextExpiry = null;
    for (const [, record] of conversations) {
      if (!record || !Number.isFinite(record.expiresAt) || isExpiredConversationRecord(record)) {
        continue;
      }
      if (!nextExpiry || record.expiresAt < nextExpiry) {
        nextExpiry = record.expiresAt;
      }
    }

    if (nextExpiry) {
      await this.state.storage.setAlarm(nextExpiry);
      return;
    }

    if (typeof this.state.storage.deleteAlarm === 'function') {
      await this.state.storage.deleteAlarm();
    }
  }
}

function buildCorsHeaders(request, env) {
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  };
  const allowlist = typeof env.CORS_ALLOWED_ORIGINS === 'string'
    ? env.CORS_ALLOWED_ORIGINS.split(',').map(origin => origin.trim()).filter(Boolean)
    : [];

  if (allowlist.length === 0) {
    if (env.ENVIRONMENT !== 'production') {
      const origin = request.headers.get('Origin');
      if (origin) {
        try {
          const parsedOrigin = new URL(origin);
          if (isLoopbackHost(parsedOrigin.hostname)) {
            headers['Access-Control-Allow-Origin'] = origin;
            headers.Vary = 'Origin';
          }
        } catch {
          // Ignore malformed origins and fail closed.
        }
      }
    }
    return headers;
  }

  const origin = request.headers.get('Origin');
  if (origin && allowlist.includes(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers.Vary = 'Origin';
  }

  return headers;
}

function isWebSocketOriginAllowed(request, env) {
  const origin = request.headers.get('Origin');
  const allowlist = typeof env?.CORS_ALLOWED_ORIGINS === 'string'
    ? env.CORS_ALLOWED_ORIGINS.split(',').map(value => value.trim()).filter(Boolean)
    : [];

  if (!origin) {
    return env?.ENVIRONMENT !== 'production' && allowlist.length === 0;
  }

  const corsHeaders = buildCorsHeaders(request, env);
  return corsHeaders['Access-Control-Allow-Origin'] === origin;
}

function sanitizeRealtimeToken(token) {
  if (typeof token !== 'string') {
    return '';
  }

  const normalized = token.trim();
  if (
    normalized.length === 0
    || normalized.length > MAX_REALTIME_TOKEN_LENGTH
    || /[\u0000-\u001f\u007f]/.test(normalized)
  ) {
    return '';
  }

  return normalized;
}

function validateRealtimeDocumentId(documentId) {
  return validateIdentifier(documentId, 256);
}

function parseRealtimeMessage(rawData) {
  let rawText = '';

  if (typeof rawData === 'string') {
    rawText = rawData;
  } else if (rawData instanceof ArrayBuffer) {
    rawText = realtimeMessageDecoder.decode(rawData);
  } else if (ArrayBuffer.isView(rawData)) {
    rawText = realtimeMessageDecoder.decode(rawData);
  } else {
    return { error: 'Unsupported realtime message encoding', close: true };
  }

  if (realtimeMessageEncoder.encode(rawText).byteLength > MAX_REALTIME_MESSAGE_BYTES) {
    return { error: 'Realtime message too large', close: true };
  }

  try {
    const message = JSON.parse(rawText);
    if (!message || typeof message !== 'object' || typeof message.type !== 'string') {
      return { error: 'Invalid realtime message', close: false };
    }
    return { message };
  } catch {
    return { error: 'Invalid realtime message', close: false };
  }
}

function safeSerializeRealtimeMessage(message) {
  try {
    return JSON.stringify(message);
  } catch {
    return '';
  }
}

function normalizeRealtimeDocumentPayload(rawData, fallbackDocumentId) {
  const payload = rawData && typeof rawData === 'object' && !Array.isArray(rawData)
    ? rawData
    : { data: rawData };
  const normalized = {
    id: validateIdentifier(payload.id, 256) ? payload.id : fallbackDocumentId,
    data: Object.prototype.hasOwnProperty.call(payload, 'data') ? payload.data : rawData,
  };

  const optionalFields = [
    'collection',
    'vector_clock',
    'vectorClock',
    'updatedAt',
    'updated_at',
    'createdAt',
    'created_at',
    'deleted',
    'encrypted',
  ];

  for (const field of optionalFields) {
    if (Object.prototype.hasOwnProperty.call(payload, field)) {
      normalized[field] = payload[field];
    }
  }

  return normalized;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (!isLoopbackHost(url.hostname) && !requestUsesHttps(request, url)) {
      return applyResponseSecurityHeaders(buildHttpsRedirectResponse(url), env, url);
    }
    
    // CORS headers
    const corsHeaders = buildCorsHeaders(request, env);
    
    // Handle CORS preflight
    if (request.method === 'OPTIONS') {
      const origin = request.headers.get('Origin');
      if (origin && !corsHeaders['Access-Control-Allow-Origin']) {
        const response = new Response(null, {
          status: 403,
          headers: {
            ...corsHeaders,
            'Cache-Control': 'no-store',
          },
        });
        return applyResponseSecurityHeaders(response, env, url);
      }

      const response = new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders,
          'Cache-Control': 'no-store',
        },
      });
      return applyResponseSecurityHeaders(response, env, url);
    }
    
    try {
      let response;
      
      // ===== SDK ROUTES (for npm package users) =====
      if (url.pathname === '/api/auth/challenge' && request.method === 'POST') {
        response = await handleSDKAuthChallenge(request, env, ctx);
      }
      else if (url.pathname === '/api/auth/register' && request.method === 'POST') {
        response = await handleSDKRegister(request, env, ctx);
      }
      else if (url.pathname === '/api/auth/verify' && request.method === 'POST') {
        response = await handleSDKVerify(request, env, ctx);
      }
      else if (url.pathname === '/api/crdt' && request.method === 'POST') {
        response = await handleSDKCreateDocument(request, env, ctx);
      }
      else if (url.pathname.startsWith('/api/crdt/user/') && request.method === 'GET') {
        const userId = decodeURIComponent(url.pathname.split('/')[4] || '');
        response = await handleSDKGetAllUserData(userId, request, env);
      }
      else if (url.pathname.startsWith('/api/crdt/') && request.method === 'PUT') {
        const docId = url.pathname.split('/')[3];
        response = await handleSDKUpdateDocument(docId, request, env, ctx);
      }
      else if (url.pathname.startsWith('/api/crdt/') && request.method === 'DELETE') {
        const docId = url.pathname.split('/')[3];
        response = await handleSDKDeleteDocument(docId, request, env, ctx);
      }
      else if (url.pathname.startsWith('/api/crdt/') && request.method === 'GET') {
        const collection = url.pathname.split('/')[3];
        response = await handleSDKQueryDocuments(collection, request, env);
      }
      
      // SDK Media Upload
      else if (url.pathname === '/api/media/upload' && request.method === 'POST') {
        response = await handleSDKMediaUpload(request, env);
      }
      else if (url.pathname.startsWith('/api/media/') && request.method === 'GET') {
        const fileId = url.pathname.split('/')[3];
        response = await handleSDKMediaGet(fileId, request, env);
      }
      else if ((url.pathname === '/api/ai/chat' || url.pathname === '/api/ai/chat/completions') && request.method === 'POST') {
        response = await handleSDKAiChatCompletions(request, env);
      }
      else if (url.pathname === '/api/ai/providers' && request.method === 'GET') {
        response = await handleSDKAiProviders(request, env);
      }
      
      // Health check
      else if (url.pathname === '/health' || url.pathname === '/api/health') {
        const healthBody = {
          status: 'healthy', 
          timestamp: Date.now(),
        };

        if (env.ENVIRONMENT !== 'production') {
          healthBody.environment = env.ENVIRONMENT;
          healthBody.features = {
            sdkAuth: true,
            sdkCrdt: true,
            sdkMedia: true,
            websocket: Boolean(env.SYNC_ROOM),
          };
        }

        response = jsonResponse(healthBody, 200, NO_STORE_HEADERS);
      }
      else if (url.pathname === '/health/ready') {
        response = await handleInternalReadyHealth(request, env);
      }
      else if (url.pathname === '/internal/canary/slo') {
        response = await handleInternalCanarySlo(request, env);
      }
      else if (url.pathname === '/internal/ai/runtime') {
        response = await handleInternalAiRuntime(request, env);
      }
      else if (url.pathname === '/internal/auth/timings') {
        response = await handleInternalAuthTimings(request, env);
      }
      else if (url.pathname === '/internal/ai/ops/metrics') {
        response = await handleInternalAiOpsMetrics(request, env);
      }
      else if (url.pathname === '/internal/ai/training/providers') {
        response = await handleInternalAiTrainingProviders(request, env);
      }
      else if (url.pathname === '/internal/ai/training/providers/source') {
        response = await handleInternalAiTrainingProviderSource(request, env);
      }
      else if (url.pathname === '/internal/ai/training/providers/evidence') {
        response = await handleInternalAiTrainingProviderEvidenceIngest(request, env);
      }
      else if (url.pathname === '/internal/email/send') {
        response = await handleInternalEmailSend(request, env);
      }
      else if (url.pathname === '/internal/voice-media/runtime') {
        response = await handleInternalVoiceMediaRuntime(request, env);
      }
      
      // WebSocket for real-time sync
      else if (url.pathname === '/ws') {
        if (!isWebSocketOriginAllowed(request, env)) {
          const forbiddenResponse = jsonResponse(REALTIME_ORIGIN_FORBIDDEN_RESPONSE, 403, NO_STORE_HEADERS);
          Object.entries(corsHeaders).forEach(([key, value]) => {
            forbiddenResponse.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(forbiddenResponse, env, url);
        }

        const upgradeHeader = request.headers.get('Upgrade');
        if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
          const upgradeResponse = jsonResponse({ error: 'Expected Upgrade: websocket' }, 426, NO_STORE_HEADERS);
          Object.entries(corsHeaders).forEach(([key, value]) => {
            upgradeResponse.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(upgradeResponse, env, url);
        }

        if (!env.SYNC_ROOM) {
          const disabledResponse = jsonResponse({ error: 'Realtime sync is not configured' }, 501, NO_STORE_HEADERS);
          Object.entries(corsHeaders).forEach(([key, value]) => {
            disabledResponse.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(disabledResponse, env, url);
        }

        const requestedProtocols = parseRealtimeSubprotocols(request.headers.get('Sec-WebSocket-Protocol'));
        const protocolToken = extractRealtimeProtocolToken(requestedProtocols);
        const selectedProtocol = selectRealtimeSubprotocol(requestedProtocols);
        if (!protocolToken) {
          const authRequiredResponse = jsonResponse(REALTIME_PROTOCOL_AUTH_REQUIRED_RESPONSE, 401, NO_STORE_HEADERS);
          Object.entries(corsHeaders).forEach(([key, value]) => {
            authRequiredResponse.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(authRequiredResponse, env, url);
        }
        if (!selectedProtocol) {
          const protocolResponse = jsonResponse(
            REALTIME_PROTOCOL_AUTH_REQUIRES_BASE_PROTOCOL_RESPONSE,
            400,
            NO_STORE_HEADERS,
          );
          Object.entries(corsHeaders).forEach(([key, value]) => {
            protocolResponse.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(protocolResponse, env, url);
        }

        const authRequest = new Request('https://realtime.internal/auth', {
          headers: {
            Authorization: `Bearer ${protocolToken}`,
          },
        });
        const auth = await authenticateRequest(authRequest, env);
        if ('response' in auth) {
          const authResponse = auth.response;
          Object.entries(corsHeaders).forEach(([key, value]) => {
            authResponse.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(authResponse, env, url);
        }

        const documentId = url.searchParams.get('document') || 'default';
        if (!validateRealtimeDocumentId(documentId)) {
          const invalidResponse = jsonResponse({ error: 'Invalid documentId' }, 400, NO_STORE_HEADERS);
          Object.entries(corsHeaders).forEach(([key, value]) => {
            invalidResponse.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(invalidResponse, env, url);
        }

        const realtimeRoomRateLimit = await enforceRateLimit(
          env,
          'SDK_REALTIME_ROOM_RATE_LIMITER',
          ['realtime', 'room', 'user', auth.claims.sub],
          {
            error: REALTIME_ROOM_RATE_LIMIT_EXCEEDED_RESPONSE.error,
          },
        );
        if (realtimeRoomRateLimit) {
          Object.entries(corsHeaders).forEach(([key, value]) => {
            realtimeRoomRateLimit.headers.set(key, value);
          });
          return applyResponseSecurityHeaders(realtimeRoomRateLimit, env, url);
        }

        const roomId = env.SYNC_ROOM.idFromName(buildScopedDocumentId(auth.claims.sub, documentId));
        const room = env.SYNC_ROOM.get(roomId);
        
        const roomResponse = await room.fetch(request);
        if (roomResponse.status === 101) {
          return roomResponse;
        }

        const hardenedRoomResponse = applyResponseSecurityHeaders(roomResponse, env, url);
        Object.entries(corsHeaders).forEach(([key, value]) => {
          hardenedRoomResponse.headers.set(key, value);
        });
        return hardenedRoomResponse;
      }
      
      // 404 for unknown routes
      else {
        response = jsonResponse({
          error: 'Not Found',
          supportedEndpoints: [
            'POST /api/auth/challenge',
            'POST /api/auth/register',
            'POST /api/auth/verify',
            'POST /api/crdt',
            'PUT /api/crdt/:id',
            'DELETE /api/crdt/:id?collection=:collection',
            'GET /api/crdt/:collection',
            'GET /api/crdt/user/:userId',
            'POST /api/media/upload',
            'GET /api/media/:fileId',
            'POST /api/ai/chat',
            'POST /api/ai/chat/completions',
            'GET /api/ai/providers',
            'GET /health',
          ],
        }, 404);
      }
      
      response = applyResponseSecurityHeaders(response, env, url);

      // Add CORS headers to response
      Object.entries(corsHeaders).forEach(([key, value]) => {
        response.headers.set(key, value);
      });
      
      return response;
      
    } catch (error) {
      console.error('Worker error:', error);
      const errorBody = { error: 'Internal server error' };
      if (env.ENVIRONMENT === 'development') {
        errorBody.message = error instanceof Error ? error.message : String(error);
        errorBody.stack = error instanceof Error ? error.stack : undefined;
      }

      const errorResponse = applyResponseSecurityHeaders(
        jsonResponse(errorBody, 500),
        env,
        url,
      );
      
      // Add CORS headers to error response
      Object.entries(corsHeaders).forEach(([key, value]) => {
        errorResponse.headers.set(key, value);
      });
      
      return errorResponse;
    }
  }
};

function getConversationId(pathname) {
  const match = pathname.match(/^\/conversation\/([^/]+)$/);
  if (!match) {
    return '';
  }

  try {
    return decodeURIComponent(match[1]);
  } catch {
    return '';
  }
}

function methodNotAllowed(allowedMethods) {
  return jsonResponse(
    { error: 'Method not allowed' },
    405,
    { Allow: allowedMethods.join(', ') },
  );
}

function isAIWorkingMemoryEnabled(env) {
  return env?.AI_WORKING_MEMORY_ENABLED === 'true';
}

function resolveWorkingMemoryTtlMs(value, env) {
  const envValue = Number(env?.AI_WORKING_MEMORY_TTL_MS);
  const requested = Number(value);
  const candidate = Number.isFinite(requested)
    ? requested
    : Number.isFinite(envValue)
      ? envValue
      : DEFAULT_AI_WORKING_MEMORY_TTL_MS;

  return Math.max(
    MIN_AI_WORKING_MEMORY_TTL_MS,
    Math.min(MAX_AI_WORKING_MEMORY_TTL_MS, candidate),
  );
}

function isExpiredConversationRecord(record) {
  if (!record || !Number.isFinite(record.expiresAt)) {
    return false;
  }

  return record.expiresAt <= Date.now();
}

function sanitizeWorkingMemoryMessages(messages) {
  if (!Array.isArray(messages)) {
    return [];
  }

  return messages
    .map((message) => {
      if (!message || typeof message !== 'object') {
        return null;
      }

      const role = message.role === 'assistant' || message.role === 'system'
        ? message.role
        : 'user';
      const content = typeof message.content === 'string'
        ? message.content.trim().slice(0, MAX_AI_WORKING_MEMORY_MESSAGE_CHARS)
        : '';

      if (!content) {
        return null;
      }

      return {
        messageId: typeof message.messageId === 'string' && message.messageId.trim() !== ''
          ? message.messageId.trim()
          : crypto.randomUUID(),
        role,
        content,
        createdAt: Number.isFinite(message.createdAt) ? message.createdAt : Date.now(),
      };
    })
    .filter(Boolean)
    .slice(-MAX_AI_WORKING_MEMORY_MESSAGES);
}
