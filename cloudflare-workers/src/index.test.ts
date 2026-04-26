import { describe, expect, it, vi } from 'vitest';

import { issueSession } from './handlers/sdk-security.js';
import worker, { SyncRoom } from './index.js';
import * as workerModule from './index.js';

const AIWorkingMemory = (workerModule as unknown as {
  AIWorkingMemory: new (state: unknown, env?: Record<string, unknown>) => { fetch(request: Request): Promise<Response> };
}).AIWorkingMemory;

class FakeServerWebSocket {
  listeners = new Map<string, Array<(event: unknown) => void>>();
  sentMessages: string[] = [];
  closeEvents: Array<{ code?: number; reason?: string }> = [];
  accepted = false;

  accept() {
    this.accepted = true;
  }

  addEventListener(type: string, handler: (event: unknown) => void) {
    const handlers = this.listeners.get(type) || [];
    handlers.push(handler);
    this.listeners.set(type, handlers);
  }

  send(message: string) {
    this.sentMessages.push(message);
  }

  close(code?: number, reason?: string) {
    this.closeEvents.push({ code, reason });
    const handlers = this.listeners.get('close') || [];
    handlers.forEach((handler) => handler({ code, reason }));
  }
}

class FakeKV {
  values = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.values.get(key) ?? null;
  }

  async put(key: string, value: string): Promise<void> {
    this.values.set(key, value);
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

describe('worker CORS policy', () => {
  it('fails closed for production preflight requests when the allowlist is unset', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/api/health', {
        method: 'OPTIONS',
        headers: { Origin: 'https://evil.example' },
      }),
      { ENVIRONMENT: 'production' },
      {},
    );

    expect(response.status).toBe(403);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBeNull();
  });

  it('returns the requesting origin only when it is allowlisted', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/api/health', {
        method: 'OPTIONS',
        headers: { Origin: 'https://smarttrader.io' },
      }),
      {
        ENVIRONMENT: 'production',
        CORS_ALLOWED_ORIGINS: 'https://smarttrader.io,https://whatstheprice.io',
      },
      {},
    );

    expect(response.status).toBe(204);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBe('https://smarttrader.io');
    expect(response.headers.get('Vary')).toBe('Origin');
  });

  it('ignores wildcard allowlists and fails closed for authenticated production APIs', async () => {
    const response = await worker.fetch(
      new Request('https://example.com/api/health', {
        method: 'OPTIONS',
        headers: { Origin: 'https://evil.example' },
      }),
      {
        ENVIRONMENT: 'production',
        CORS_ALLOWED_ORIGINS: '*',
      },
      {},
    );

    expect(response.status).toBe(403);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBeNull();
  });
});

describe('worker websocket policy', () => {
  function createRealtimeWorkerEnv(overrides: Record<string, unknown> = {}) {
    const sessions = new Map();
    return {
      ENVIRONMENT: 'production',
      JWT_SECRET: 'x'.repeat(32),
      CORS_ALLOWED_ORIGINS: 'https://smarttrader.io',
      SDK_REALTIME_ROOM_RATE_LIMITER: {
        limit: async () => ({ success: true }),
      },
      SESSIONS: {
        get: async (key) => sessions.get(key) ?? null,
        put: async (key, value) => {
          sessions.set(key, value);
        },
        delete: async (key) => {
          sessions.delete(key);
        },
      },
      ...overrides,
    };
  }

  it('rejects websocket upgrade requests from non-allowlisted production origins', async () => {
    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/ws', {
        headers: {
          Origin: 'https://evil.example',
          Upgrade: 'websocket',
        },
      }),
      {
        ENVIRONMENT: 'production',
        CORS_ALLOWED_ORIGINS: 'https://smarttrader.io',
      },
      {},
    );

    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: 'Forbidden origin' });
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
  });

  it('rejects production websocket upgrade requests that omit Origin when an allowlist is configured', async () => {
    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/ws', {
        headers: {
          Upgrade: 'websocket',
        },
      }),
      {
        ENVIRONMENT: 'production',
        CORS_ALLOWED_ORIGINS: 'https://smarttrader.io',
      },
      {},
    );

    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: 'Forbidden origin' });
  });

  it('rejects websocket upgrade requests that attempt query-string bearer auth', async () => {
    const room = new SyncRoom({}, {
      CORS_ALLOWED_ORIGINS: 'https://smarttrader.io',
    });
    const response = await room.fetch(
      new Request('https://api.decentralised-db.com/ws?token=legacy-query-token', {
        headers: {
          Origin: 'https://smarttrader.io',
          Upgrade: 'websocket',
        },
      }),
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Query token auth is not supported' });
    expect(response.headers.get('Cache-Control')).toBe('no-store');
  });

  it('rejects protocol auth when the base realtime subprotocol is missing', async () => {
    const env = {
      JWT_SECRET: 'x'.repeat(32),
      CORS_ALLOWED_ORIGINS: 'https://smarttrader.io',
      SESSIONS: new FakeKV(),
    };
    const session = await issueSession('user-1', 'device-1', env);
    const room = new SyncRoom({}, env);

    const response = await room.fetch(
      new Request('https://api.decentralised-db.com/ws', {
        headers: {
          Origin: 'https://smarttrader.io',
          Upgrade: 'websocket',
          'Sec-WebSocket-Protocol': `auth.${session.token}`,
        },
      }),
    );

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({
      error: 'Realtime protocol auth requires the decentraliseddb.v1 subprotocol',
    });
  });

  it('rejects websocket upgrades once the realtime room connection cap is reached', async () => {
    const room = new SyncRoom({}, {
      CORS_ALLOWED_ORIGINS: 'https://smarttrader.io',
      MAX_REALTIME_CONNECTIONS: '1',
    });
    const existingSocket = new FakeServerWebSocket();
    room.registerSocket(existingSocket);

    try {
      const response = await room.fetch(
        new Request('https://api.decentralised-db.com/ws', {
          headers: {
            Origin: 'https://smarttrader.io',
            Upgrade: 'websocket',
          },
        }),
      );

      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: 'Realtime connection limit exceeded' });
      expect(response.headers.get('Cache-Control')).toBe('no-store');
    } finally {
      room.removeSocket(existingSocket);
    }
  });

  it('requires protocol auth before selecting a realtime durable object room', async () => {
    let roomRequested = false;
    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/ws?document=positions', {
        headers: {
          Origin: 'https://smarttrader.io',
          Upgrade: 'websocket',
          'Sec-WebSocket-Protocol': 'decentraliseddb.v1',
        },
      }),
      createRealtimeWorkerEnv({
        SYNC_ROOM: {
          idFromName: () => {
            roomRequested = true;
            return 'ignored';
          },
          get: () => ({
            fetch: async () => new Response(null, { status: 204 }),
          }),
        },
      }),
      {},
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Realtime protocol auth is required' });
    expect(roomRequested).toBe(false);
  });

  it('rate limits realtime room creation before selecting a durable object room', async () => {
    let roomRequested = false;
    const env = createRealtimeWorkerEnv({
      SDK_REALTIME_ROOM_RATE_LIMITER: {
        limit: async () => ({ success: false }),
      },
      SYNC_ROOM: {
        idFromName: () => {
          roomRequested = true;
          return 'ignored';
        },
        get: () => ({
          fetch: async () => new Response(null, { status: 204 }),
        }),
      },
    });
    const session = await issueSession('user-1', 'device-1', env);

    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/ws?document=positions', {
        headers: {
          Origin: 'https://smarttrader.io',
          Upgrade: 'websocket',
          'Sec-WebSocket-Protocol': `decentraliseddb.v1, auth.${session.token}`,
        },
      }),
      env,
      {},
    );

    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({ error: 'Realtime room rate limit exceeded' });
    expect(roomRequested).toBe(false);
  });
});

describe('worker response hardening', () => {
  it('redirects non-loopback HTTP requests to HTTPS', async () => {
    const response = await worker.fetch(
      new Request('http://api.decentralised-db.com/health'),
      { ENVIRONMENT: 'production' },
      {},
    );

    expect(response.status).toBe(308);
    expect(response.headers.get('Location')).toBe('https://api.decentralised-db.com/health');
    expect(response.headers.get('Cache-Control')).toBe('no-store');
  });

  it('redacts production health metadata and ships no-store security headers', async () => {
    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/health'),
      { ENVIRONMENT: 'production' },
      {},
    );

    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(response.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(response.headers.get('X-Frame-Options')).toBe('DENY');
    expect(response.headers.get('Strict-Transport-Security')).toBe('max-age=31536000; includeSubDomains');
    expect(await response.json()).toEqual({
      status: 'healthy',
      timestamp: expect.any(Number),
    });
  });
});

describe('worker AI chat routing', () => {
  function createAuthEnv(overrides: Record<string, unknown> = {}) {
    const sessions = new Map();
    return {
      ENVIRONMENT: 'production',
      JWT_SECRET: 'x'.repeat(32),
      SESSIONS: {
        get: async (key) => sessions.get(key) ?? null,
        put: async (key, value) => {
          sessions.set(key, value);
        },
        delete: async (key) => {
          sessions.delete(key);
        },
      },
      AI_CHAT_PROVIDER: 'deepinfra_qwen',
      AI_CHAT_UPSTREAM_URL: 'https://api.deepinfra.com/v1/openai/chat/completions',
      AI_CHAT_UPSTREAM_MODEL: 'Qwen/Qwen3.5-35B-A3B',
      DEEPINFRA_API_TOKEN: 'deepinfra-token',
      AI_CHAT_SECONDARY_PROVIDER: 'chutes_glm',
      AI_CHAT_SECONDARY_UPSTREAM_URL: 'https://llm.chutes.ai/v1/chat/completions',
      AI_CHAT_SECONDARY_MODEL: 'zai-org/GLM-5.1-TEE',
      CHUTES_API_TOKEN: 'chutes-token',
      AI_CHAT_ALLOW_RAW_EGRESS: 'true',
      SDK_AI_CHAT_RATE_LIMITER: {
        limit: async () => ({ success: true }),
      },
      ...overrides,
    };
  }

  async function issueChatToken(env, userId = 'user-1', deviceId = 'device-1') {
    const session = await issueSession(userId, deviceId, env);
    return session.token;
  }

  it('rejects unauthenticated AI chat requests', async () => {
    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/api/ai/chat', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          messages: [{ role: 'user', content: 'Hello' }],
        }),
      }),
      createAuthEnv(),
      {},
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Unauthorized' });
  });

  it('proxies authenticated chat completions to the primary provider', async () => {
    const env = createAuthEnv();
    const token = await issueChatToken(env);
    const fetchMock = vi.fn(async (input, init) => {
      expect(input).toBe('https://api.deepinfra.com/v1/openai/chat/completions');
      expect(init?.method).toBe('POST');
      expect(init?.headers).toMatchObject({
        Authorization: 'Bearer deepinfra-token',
        'Content-Type': 'application/json',
      });
      expect(JSON.parse(String(init?.body))).toEqual({
        messages: [{ role: 'user', content: 'Hello from primary' }],
        model: 'Qwen/Qwen3.5-35B-A3B',
        user: 'user-1',
        temperature: 0.2,
      });
      return new Response(JSON.stringify({
        id: 'chatcmpl-primary',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Primary reply' },
            finish_reason: 'stop',
          },
        ],
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    });

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Hello from primary' }],
            temperature: 0.2,
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(200);
      expect(response.headers.get('X-AI-Provider')).toBe('deepinfra_qwen');
      expect(response.headers.get('X-AI-Model')).toBe('Qwen/Qwen3.5-35B-A3B');
      expect(response.headers.get('X-AI-Fallback-Used')).toBe('false');
      expect(await response.json()).toEqual({
        id: 'chatcmpl-primary',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Primary reply' },
            finish_reason: 'stop',
          },
        ],
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('fails closed when raw AI chat egress has not been explicitly approved', async () => {
    const env = createAuthEnv({ AI_CHAT_ALLOW_RAW_EGRESS: undefined });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'sensitive patient note' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(403);
      expect(await response.json()).toEqual({
        error: 'Raw AI chat egress is disabled; set AI_CHAT_ALLOW_RAW_EGRESS only after approving external LLM data egress',
      });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects structured chat message payloads unless explicitly allowed', async () => {
    const env = createAuthEnv();
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: [{ type: 'text', text: 'tool payload' }] }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({ error: 'messages must be a non-empty array of valid chat messages' });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('fails closed when AI chat rate limiting is unavailable in production', async () => {
    const env = createAuthEnv({
      SDK_AI_CHAT_RATE_LIMITER: undefined,
    });
    const token = await issueChatToken(env);

    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/api/ai/chat', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          messages: [{ role: 'user', content: 'Hello' }],
        }),
      }),
      env,
      {},
    );

    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: 'Rate limit enforcement is unavailable' });
  });

  it('rejects private AI upstream URLs before attaching provider credentials', async () => {
    const env = createAuthEnv({
      AI_CHAT_UPSTREAM_URL: 'http://169.254.169.254/latest/meta-data',
      AI_CHAT_SECONDARY_UPSTREAM_URL: undefined,
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Do not leak provider credentials' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: 'No AI providers are configured' });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects IPv4-mapped private AI upstream URLs even when allowlisted', async () => {
    const env = createAuthEnv({
      AI_CHAT_UPSTREAM_URL: 'https://[::ffff:127.0.0.1]/v1/chat/completions',
      AI_CHAT_SECONDARY_UPSTREAM_URL: undefined,
      AI_CHAT_ALLOWED_UPSTREAM_HOSTS: '::ffff:7f00:1',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Block IPv4-mapped loopback' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: 'No AI providers are configured' });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('requires AI upstream hosts to be allowlisted', async () => {
    const env = createAuthEnv({
      AI_CHAT_UPSTREAM_URL: 'https://attacker.example/v1/chat/completions',
      AI_CHAT_SECONDARY_UPSTREAM_URL: undefined,
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Block unapproved hosts' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: 'No AI providers are configured' });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('allows explicitly approved custom AI upstream hosts', async () => {
    const env = createAuthEnv({
      AI_CHAT_PROVIDER: 'custom_llm',
      AI_CHAT_UPSTREAM_URL: 'https://provider.example/v1/chat/completions',
      AI_CHAT_UPSTREAM_MODEL: 'custom/model',
      AI_CHAT_SECONDARY_UPSTREAM_URL: undefined,
      AI_CHAT_ALLOWED_UPSTREAM_HOSTS: 'provider.example',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn(async (input) => {
      expect(input).toBe('https://provider.example/v1/chat/completions');
      return new Response(JSON.stringify({
        id: 'chatcmpl-custom',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Custom host allowed' },
            finish_reason: 'stop',
          },
        ],
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    });

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Use custom provider' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(200);
      expect(response.headers.get('X-AI-Provider')).toBe('custom_llm');
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('returns the configured provider catalog for authenticated apps', async () => {
    const env = createAuthEnv({
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
    });
    const token = await issueChatToken(env);

    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/api/ai/providers', {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }),
      env,
      {},
    );

    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('private, no-store');
    expect(await response.json()).toEqual({
      providers: [
        {
          provider: 'deepinfra_qwen',
          model: 'Qwen/Qwen3.5-35B-A3B',
          default: true,
          selectionMode: 'fixed',
          allowedModels: ['Qwen/Qwen3.5-35B-A3B'],
        },
        {
          provider: 'chutes_glm',
          model: 'zai-org/GLM-5.1-TEE',
          default: false,
          selectionMode: 'fixed',
          allowedModels: ['zai-org/GLM-5.1-TEE'],
        },
        {
          provider: 'chutes_kimi',
          model: 'moonshotai/Kimi-K2.6-TEE',
          default: false,
          selectionMode: 'fixed',
          allowedModels: ['moonshotai/Kimi-K2.6-TEE'],
        },
      ],
    });
  });

  it('keeps model override allowlists scoped to each configured lane', async () => {
    const env = createAuthEnv({
      AI_CHAT_ALLOW_MODEL_OVERRIDE: 'true',
      AI_CHAT_PRIMARY_ALLOWED_MODEL_OVERRIDES: 'Qwen/Qwen3.5-70B-A3B',
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
      AI_CHAT_CHUTES_KIMI_ALLOWED_MODEL_OVERRIDES: 'moonshotai/Kimi-K2-Thinking-TEE',
    });
    const token = await issueChatToken(env);

    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/api/ai/providers', {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
        },
      }),
      env,
      {},
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      providers: [
        {
          provider: 'deepinfra_qwen',
          model: 'Qwen/Qwen3.5-35B-A3B',
          default: true,
          selectionMode: 'allowlisted-override',
          allowedModels: ['Qwen/Qwen3.5-35B-A3B', 'Qwen/Qwen3.5-70B-A3B'],
        },
        {
          provider: 'chutes_glm',
          model: 'zai-org/GLM-5.1-TEE',
          default: false,
          selectionMode: 'fixed',
          allowedModels: ['zai-org/GLM-5.1-TEE'],
        },
        {
          provider: 'chutes_kimi',
          model: 'moonshotai/Kimi-K2.6-TEE',
          default: false,
          selectionMode: 'allowlisted-override',
          allowedModels: ['moonshotai/Kimi-K2.6-TEE', 'moonshotai/Kimi-K2-Thinking-TEE'],
        },
      ],
    });
  });

  it('routes explicitly to the configured Chutes GLM lane when requested', async () => {
    const env = createAuthEnv();
    const token = await issueChatToken(env);
    const fetchMock = vi.fn(async (input, init) => {
      expect(input).toBe('https://llm.chutes.ai/v1/chat/completions');
      expect(init?.method).toBe('POST');
      expect(init?.headers).toMatchObject({
        Authorization: 'Bearer chutes-token',
        'Content-Type': 'application/json',
      });
      expect(JSON.parse(String(init?.body))).toEqual({
        messages: [{ role: 'user', content: 'Hello from Chutes GLM' }],
        model: 'zai-org/GLM-5.1-TEE',
        user: 'user-1',
      });
      return new Response(JSON.stringify({
        id: 'chatcmpl-secondary',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Secondary reply' },
            finish_reason: 'stop',
          },
        ],
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    });

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            provider: 'chutes_glm',
            messages: [{ role: 'user', content: 'Hello from Chutes GLM' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(200);
      expect(response.headers.get('X-AI-Provider')).toBe('chutes_glm');
      expect(response.headers.get('X-AI-Model')).toBe('zai-org/GLM-5.1-TEE');
      expect(response.headers.get('X-AI-Fallback-Used')).toBe('false');
      expect(await response.json()).toEqual({
        id: 'chatcmpl-secondary',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Secondary reply' },
            finish_reason: 'stop',
          },
        ],
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('does not fail over to another provider when the default lane is unavailable', async () => {
    const env = createAuthEnv();
    const token = await issueChatToken(env);
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ error: { message: 'primary unavailable' } }), {
        status: 503,
        headers: {
          'Content-Type': 'application/json',
        },
      }),
    );

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Stay on the default lane' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({
        error: 'AI provider request failed',
        attempts: [
          {
            provider: 'deepinfra_qwen',
            model: 'Qwen/Qwen3.5-35B-A3B',
            status: 503,
            error: 'provider_error',
          },
        ],
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(fetchMock.mock.calls[0]?.[0]).toBe('https://api.deepinfra.com/v1/openai/chat/completions');
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('routes explicitly to the opt-in Chutes Kimi lane when configured', async () => {
    const env = createAuthEnv({
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn(async (input, init) => {
      expect(input).toBe('https://llm.chutes.ai/v1/chat/completions');
      expect(init?.method).toBe('POST');
      expect(init?.headers).toMatchObject({
        Authorization: 'Bearer chutes-token',
        'Content-Type': 'application/json',
      });
      expect(JSON.parse(String(init?.body))).toEqual({
        messages: [{ role: 'user', content: 'Route me to Kimi' }],
        model: 'moonshotai/Kimi-K2.6-TEE',
        user: 'user-1',
        reasoning_effort: 'medium',
      });
      return new Response(JSON.stringify({
        id: 'chatcmpl-kimi',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Kimi reply' },
            finish_reason: 'stop',
          },
        ],
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    });

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            provider: 'chutes_kimi',
            messages: [{ role: 'user', content: 'Route me to Kimi' }],
            reasoning_effort: 'medium',
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(200);
      expect(response.headers.get('X-AI-Provider')).toBe('chutes_kimi');
      expect(response.headers.get('X-AI-Model')).toBe('moonshotai/Kimi-K2.6-TEE');
      expect(response.headers.get('X-AI-Fallback-Used')).toBe('false');
      expect(await response.json()).toEqual({
        id: 'chatcmpl-kimi',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Kimi reply' },
            finish_reason: 'stop',
          },
        ],
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('pins the upstream user identifier to the authenticated subject by default', async () => {
    const env = createAuthEnv();
    const token = await issueChatToken(env);
    const fetchMock = vi.fn(async (_input, init) => {
      expect(JSON.parse(String(init?.body))).toEqual({
        messages: [{ role: 'user', content: 'Do not trust the client user field' }],
        model: 'Qwen/Qwen3.5-35B-A3B',
        user: 'user-1',
      });
      return new Response(JSON.stringify({
        id: 'chatcmpl-auth-user',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Authenticated user pinned' },
            finish_reason: 'stop',
          },
        ],
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    });

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            user: 'spoofed-user',
            messages: [{ role: 'user', content: 'Do not trust the client user field' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(200);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects unapproved model overrides for sensitive deployments', async () => {
    const env = createAuthEnv({
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            provider: 'chutes_kimi',
            model: 'moonshotai/Kimi-K2-Thinking-TEE',
            messages: [{ role: 'user', content: 'Use a different model' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        error: 'Requested model is not approved for this deployment',
      });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects global model overrides when multiple lanes are configured', async () => {
    const env = createAuthEnv({
      AI_CHAT_ALLOW_MODEL_OVERRIDE: 'true',
      AI_CHAT_ALLOWED_MODEL_OVERRIDES: 'moonshotai/Kimi-K2-Thinking-TEE',
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            provider: 'chutes_kimi',
            model: 'moonshotai/Kimi-K2-Thinking-TEE',
            messages: [{ role: 'user', content: 'Global overrides should not cross provider lanes' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        error: 'Requested model is not approved for this deployment',
      });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('allows lane-scoped model overrides on the matching provider only', async () => {
    const env = createAuthEnv({
      AI_CHAT_ALLOW_MODEL_OVERRIDE: 'true',
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
      AI_CHAT_CHUTES_KIMI_ALLOWED_MODEL_OVERRIDES: 'moonshotai/Kimi-K2-Thinking-TEE',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn(async (input, init) => {
      expect(input).toBe('https://llm.chutes.ai/v1/chat/completions');
      expect(JSON.parse(String(init?.body))).toEqual({
        messages: [{ role: 'user', content: 'Use the reviewed Kimi thinking lane' }],
        model: 'moonshotai/Kimi-K2-Thinking-TEE',
        user: 'user-1',
      });
      return new Response(JSON.stringify({
        id: 'chatcmpl-kimi-thinking',
        object: 'chat.completion',
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'Thinking reply' },
            finish_reason: 'stop',
          },
        ],
      }), {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
        },
      });
    });

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            provider: 'chutes_kimi',
            model: 'moonshotai/Kimi-K2-Thinking-TEE',
            messages: [{ role: 'user', content: 'Use the reviewed Kimi thinking lane' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(200);
      expect(response.headers.get('X-AI-Provider')).toBe('chutes_kimi');
      expect(response.headers.get('X-AI-Model')).toBe('moonshotai/Kimi-K2-Thinking-TEE');
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects out-of-bounds generation parameters before contacting the provider', async () => {
    const env = createAuthEnv();
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Ask for too many tokens' }],
            max_tokens: 500_000,
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        error: 'max_tokens must be an integer between 1 and 8192',
      });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects malformed reasoning effort values before contacting the provider', async () => {
    const env = createAuthEnv({
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn();

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            provider: 'chutes_kimi',
            messages: [{ role: 'user', content: 'Use unsupported reasoning effort' }],
            reasoning_effort: 'extreme',
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(400);
      expect(await response.json()).toEqual({
        error: 'reasoning_effort must be one of: minimal, low, medium, high',
      });
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects oversized upstream provider responses', async () => {
    const env = createAuthEnv({
      AI_CHAT_RESPONSE_MAX_BYTES: '64',
    });
    const token = await issueChatToken(env);
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          id: 'chatcmpl-large',
          object: 'chat.completion',
          choices: [
            {
              index: 0,
              message: { role: 'assistant', content: 'x'.repeat(512) },
              finish_reason: 'stop',
            },
          ],
        }),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
          },
        },
      ),
    );

    vi.stubGlobal('fetch', fetchMock);
    try {
      const response = await worker.fetch(
        new Request('https://api.decentralised-db.com/api/ai/chat/completions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            messages: [{ role: 'user', content: 'Return an oversized response' }],
          }),
        }),
        env,
        {},
      );

      expect(response.status).toBe(502);
      expect(await response.json()).toEqual({
        error: 'AI provider request failed',
        attempts: [
          {
            provider: 'deepinfra_qwen',
            model: 'Qwen/Qwen3.5-35B-A3B',
            status: 502,
            error: 'provider_response_too_large',
          },
        ],
      });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('worker internal email sending', () => {
  it('requires internal service authentication for email sends', async () => {
    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/email/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          to: 'user@example.com',
          subject: 'Hello',
          text: 'World',
        }),
      }),
      {
        INTERNAL_SERVICE_AUTH_TOKEN: 'x'.repeat(32),
        EMAIL_NOTIFICATIONS_FROM: 'notifications@decentralised-db.com',
        NOTIFICATIONS_EMAIL: {
          send: vi.fn(),
        },
      },
      {},
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Unauthorized' });
  });

  it('sends transactional email through the Cloudflare binding for authenticated internal callers', async () => {
    const send = vi.fn(async () => ({ messageId: 'msg_123' }));

    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/email/send', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${'x'.repeat(32)}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          to: 'user@example.com',
          subject: 'Welcome',
          text: 'Thanks for signing up.',
          html: '<p>Thanks for signing up.</p>',
        }),
      }),
      {
        INTERNAL_SERVICE_AUTH_TOKEN: 'x'.repeat(32),
        EMAIL_NOTIFICATIONS_FROM: 'notifications@decentralised-db.com',
        NOTIFICATIONS_EMAIL: {
          send,
        },
      },
      {},
    );

    expect(response.status).toBe(200);
    expect(send).toHaveBeenCalledWith({
      to: 'user@example.com',
      from: 'notifications@decentralised-db.com',
      subject: 'Welcome',
      text: 'Thanks for signing up.',
      html: '<p>Thanks for signing up.</p>',
    });
    expect(await response.json()).toEqual({
      status: 'queued',
      messageId: 'msg_123',
      to: 'user@example.com',
      subject: 'Welcome',
    });
  });
});

describe('worker internal AI and ops endpoints', () => {
  const internalToken = 'x'.repeat(32);

  function internalAuthHeaders(extraHeaders: Record<string, string> = {}) {
    return {
      Authorization: `Bearer ${internalToken}`,
      ...extraHeaders,
    };
  }

  function buildInternalOpsEnv(overrides: Record<string, unknown> = {}) {
    return {
      ENVIRONMENT: 'production',
      INTERNAL_SERVICE_AUTH_TOKEN: internalToken,
      METADATA: new FakeKV(),
      DB: {},
      SESSIONS: {},
      STORAGE: {},
      SYNC_ROOM: {},
      ...overrides,
    };
  }

  it('rejects unauthenticated internal runtime requests', async () => {
    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/ai/runtime'),
      {
        ENVIRONMENT: 'production',
        INTERNAL_SERVICE_AUTH_TOKEN: internalToken,
      },
      {},
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Unauthorized' });
    expect(response.headers.get('Cache-Control')).toBe('private, no-store');
    expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
  });

  it('serves internal AI runtime evidence and metrics with the expected shape', async () => {
    const env = buildInternalOpsEnv({
      AI_RUNTIME_QUEUE_DEPTH: '7',
      AI_RUNTIME_REPLICA_COUNT: '4',
      AI_RUNTIME_READY_REPLICA_COUNT: '4',
      AI_RUNTIME_CHAT_AVAILABILITY_PERCENT: '99.97',
      AI_RUNTIME_CHAT_FIRST_TOKEN_P95_MS: '1100',
    });

    const runtimeResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/ai/runtime', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(runtimeResponse.status).toBe(200);
    expect(await runtimeResponse.json()).toEqual({
      status: 'pass',
      source: 'http_json',
      provider: 'deepinfra_qwen',
      model: 'Qwen/Qwen3.5-35B-A3B',
      defaultProvider: 'deepinfra_qwen',
      supportedProviders: [
        {
          provider: 'deepinfra_qwen',
          model: 'Qwen/Qwen3.5-35B-A3B',
          default: true,
          selectionMode: 'fixed',
          allowedModels: ['Qwen/Qwen3.5-35B-A3B'],
        },
        {
          provider: 'chutes_glm',
          model: 'zai-org/GLM-5.1-TEE',
          default: false,
          selectionMode: 'fixed',
          allowedModels: ['zai-org/GLM-5.1-TEE'],
        },
      ],
      readiness: 'ready',
      health: {
        status: 'healthy',
      },
      cronConfigured: true,
      autoMaintenanceFlagPresent: true,
      liveConfigured: true,
      localRuntimeEnabled: null,
      warmPoolReady: null,
      replicaCount: 4,
      readyReplicaCount: 4,
      queueDepth: 7,
      promptInjectionResistant: true,
      toolPolicyEnforced: true,
      secretIsolationVerified: true,
      destructiveActionStepUpRequired: true,
      security: {
        promptInjectionResistant: true,
        toolPolicyEnforced: true,
        secretIsolationVerified: true,
        destructiveActionStepUpRequired: true,
      },
      generatedAt: expect.any(Number),
    });

    const metricsResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/ai/ops/metrics?assistantScope=tenant-a&windowMs=60000', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(metricsResponse.status).toBe(200);
    expect(await metricsResponse.json()).toEqual({
      status: 'pass',
      assistantScope: 'tenant-a',
      windowMs: 60000,
      chat_availability_percent: 99.97,
      retrieval_success_percent: 99.92,
      tool_execution_success_percent: 99.91,
      consent_latency_p95_ms: null,
      chat_first_token_p95_ms: 1100,
      local_runtime_success_percent: 99.4,
      generatedAt: expect.any(Number),
    });
  });

  it('reports lane-scoped model override exposure in internal runtime evidence', async () => {
    const env = buildInternalOpsEnv({
      AI_CHAT_ALLOW_MODEL_OVERRIDE: 'true',
      AI_CHAT_PRIMARY_ALLOWED_MODEL_OVERRIDES: 'Qwen/Qwen3.5-70B-A3B',
      AI_CHAT_CHUTES_KIMI_MODEL: 'moonshotai/Kimi-K2.6-TEE',
      AI_CHAT_CHUTES_KIMI_ALLOWED_MODEL_OVERRIDES: 'moonshotai/Kimi-K2-Thinking-TEE',
    });

    const runtimeResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/ai/runtime', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(runtimeResponse.status).toBe(200);
    expect(await runtimeResponse.json()).toEqual(
      expect.objectContaining({
        supportedProviders: [
          {
            provider: 'deepinfra_qwen',
            model: 'Qwen/Qwen3.5-35B-A3B',
            default: true,
            selectionMode: 'allowlisted-override',
            allowedModels: ['Qwen/Qwen3.5-35B-A3B', 'Qwen/Qwen3.5-70B-A3B'],
          },
          {
            provider: 'chutes_glm',
            model: 'zai-org/GLM-5.1-TEE',
            default: false,
            selectionMode: 'fixed',
            allowedModels: ['zai-org/GLM-5.1-TEE'],
          },
          {
            provider: 'chutes_kimi',
            model: 'moonshotai/Kimi-K2.6-TEE',
            default: false,
            selectionMode: 'allowlisted-override',
            allowedModels: ['moonshotai/Kimi-K2.6-TEE', 'moonshotai/Kimi-K2-Thinking-TEE'],
          },
        ],
      }),
    );
  });

  it('serves internal auth timing aggregates for a specific probe run', async () => {
    const env = buildInternalOpsEnv();
    await env.METADATA.put(
      'auth-telemetry:run-42:1713070000000:a',
      JSON.stringify({
        route: 'register',
        runId: 'run-42',
        recordedAt: 1713070000000,
        success: true,
        totalMs: 145.12,
        stages: {
          parse_body: 4.2,
          identity_lookup: 38.5,
          session_issue: 22.3,
        },
      }),
    );
    await env.METADATA.put(
      'auth-telemetry:run-42:1713070000100:b',
      JSON.stringify({
        route: 'register',
        runId: 'run-42',
        recordedAt: 1713070000100,
        success: false,
        totalMs: 188.44,
        stages: {
          parse_body: 5.1,
          identity_lookup: 61.9,
          session_issue: 31.7,
        },
      }),
    );

    const response = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/auth/timings?runId=run-42', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      status: 'ready',
      source: 'metadata_samples',
      run_id: 'run-42',
      sample_count: 2,
      routes: {
        register: {
          sample_count: 2,
          success_count: 1,
          error_count: 1,
          total_ms: {
            samples: 2,
            avg_ms: 166.78,
            max_ms: 188.44,
            p50_ms: 145.12,
            p95_ms: 188.44,
            p99_ms: 188.44,
          },
          stages: {
            parse_body: {
              samples: 2,
              avg_ms: 4.65,
              max_ms: 5.1,
              p50_ms: 4.2,
              p95_ms: 5.1,
              p99_ms: 5.1,
            },
            identity_lookup: {
              samples: 2,
              avg_ms: 50.2,
              max_ms: 61.9,
              p50_ms: 38.5,
              p95_ms: 61.9,
              p99_ms: 61.9,
            },
            session_issue: {
              samples: 2,
              avg_ms: 27,
              max_ms: 31.7,
              p50_ms: 22.3,
              p95_ms: 31.7,
              p99_ms: 31.7,
            },
          },
        },
      },
      generatedAt: expect.any(Number),
    });
  });

  it('persists training provider evidence and serves it back through the internal provider routes', async () => {
    const env = buildInternalOpsEnv();

    const ingestResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/ai/training/providers/evidence', {
        method: 'POST',
        headers: internalAuthHeaders({
          'Content-Type': 'application/json',
        }),
        body: JSON.stringify({
          provider: 'cloud_adapter_runtime',
          revision: 'revision-42',
          status: 'ready',
          source: 'runtime_probe',
          evidence: {
            status: 'ready',
            verification: {
              required: true,
              signatureVerified: true,
              keyConfigured: true,
              keyActive: true,
              issues: [],
            },
          },
          keyGovernance: {
            required: true,
            status: 'clear',
            issues: [],
          },
        }),
      }),
      env,
      {},
    );

    expect(ingestResponse.status).toBe(202);
    expect(await ingestResponse.json()).toEqual({
      status: 'accepted',
      provider: 'cloud_adapter_runtime',
      evidence: {
        source: 'ingest_api',
        revision: 'revision-42',
      },
    });

    const sourceResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/ai/training/providers/source', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(sourceResponse.status).toBe(200);
    expect(await sourceResponse.json()).toEqual({
      provider: 'cloud_adapter_runtime',
      status: 'ready',
      source: 'runtime_probe',
      revision: 'revision-42',
      evidence: {
        status: 'ready',
        verification: {
          required: true,
          signatureVerified: true,
          keyConfigured: true,
          keyActive: true,
          issues: [],
        },
      },
      keyGovernance: {
        required: true,
        status: 'clear',
        issues: [],
      },
      ingestedAt: expect.any(Number),
    });

    const providersResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/ai/training/providers', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(providersResponse.status).toBe(200);
    expect(await providersResponse.json()).toEqual({
      status: 'pass',
      providers: [
        {
          provider: 'cloud_adapter_runtime',
          configured: true,
          rolloutConfigured: true,
          readiness: 'ready',
          lastSyncAt: expect.any(String),
          evidence: {
            status: 'ready',
            source: 'runtime_probe',
            revision: 'revision-42',
            verification: {
              required: true,
              signatureVerified: true,
              keyConfigured: true,
              keyActive: true,
              issues: [],
            },
          },
          keyGovernance: {
            required: true,
            status: 'clear',
            issues: [],
          },
        },
      ],
      generatedAt: expect.any(Number),
    });
  });

  it('serves internal voice, canary, and readiness endpoints', async () => {
    const env = buildInternalOpsEnv({
      CANARY_TRAFFIC_PERCENT: '10',
    });

    const voiceResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/voice-media/runtime', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(voiceResponse.status).toBe(200);
    expect(await voiceResponse.json()).toEqual({
      status: 'pass',
      source: 'http_json',
      readiness: 'ready',
      fullDuplex: true,
      signalingReady: true,
      mediaIngressReady: true,
      mediaEgressReady: true,
      turnReady: true,
      sttReady: true,
      ttsReady: true,
      canaryCallPassed: true,
      jitterP95Ms: 12,
      packetLossPercent: 0.2,
      roundTripLatencyP95Ms: 180,
      speakerVerificationRequired: true,
      replayProtectionEnabled: true,
      security: {
        speakerVerificationRequired: true,
        replayProtectionEnabled: true,
      },
      generatedAt: expect.any(Number),
    });

    const canaryResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/internal/canary/slo', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(canaryResponse.status).toBe(200);
    expect(await canaryResponse.json()).toEqual({
      status: 'pass',
      healthy: true,
      configuredTrafficPercent: 10,
      trafficPercentSource: 'configured_env',
      generatedAt: expect.any(Number),
    });

    const readyResponse = await worker.fetch(
      new Request('https://api.decentralised-db.com/health/ready', {
        headers: internalAuthHeaders(),
      }),
      env,
      {},
    );

    expect(readyResponse.status).toBe(200);
    expect(await readyResponse.json()).toEqual({
      status: 'ready',
      readiness: 'ready',
      timestamp: expect.any(Number),
      services: {
        database: true,
        sessions: true,
        storage: true,
        metadata: true,
        realtime: true,
      },
    });
  });
});

describe('SyncRoom realtime auth and routing', () => {
  function createAuthEnv() {
    const sessions = new Map();
    return {
      JWT_SECRET: 'x'.repeat(32),
      SESSIONS: {
        get: async (key) => sessions.get(key) ?? null,
        put: async (key, value) => {
          sessions.set(key, value);
        },
        delete: async (key) => {
          sessions.delete(key);
        },
      },
    };
  }

  async function issueRealtimeToken(env, userId, deviceId) {
    const session = await issueSession(userId, deviceId, env);
    return session.token;
  }

  it('rejects unauthenticated subscription attempts', async () => {
    const room = new SyncRoom({}, createAuthEnv());
    const socket = new FakeServerWebSocket();
    room.registerSocket(socket);
    room.attachSocketHandlers(socket);

    await room.handleSocketMessage(socket, JSON.stringify({
      type: 'subscribe',
      documentId: 'positions',
    }));

    expect(socket.sentMessages.map((entry) => JSON.parse(entry))).toEqual([
      { type: 'auth-failure', reason: 'authentication required' },
    ]);
    expect(socket.closeEvents).toEqual([
      { code: 4401, reason: 'Unauthorized' },
    ]);
  });

  it('authenticates sockets and broadcasts operations with the authenticated sender identity', async () => {
    const env = createAuthEnv();
    const room = new SyncRoom({}, env);
    const sender = new FakeServerWebSocket();
    const receiver = new FakeServerWebSocket();
    const otherTenant = new FakeServerWebSocket();

    room.registerSocket(sender);
    room.registerSocket(receiver);
    room.registerSocket(otherTenant);
    room.attachSocketHandlers(sender);
    room.attachSocketHandlers(receiver);
    room.attachSocketHandlers(otherTenant);

    const senderToken = await issueRealtimeToken(env, 'user-1', 'device-1');
    const receiverToken = await issueRealtimeToken(env, 'user-1', 'device-2');
    const otherTenantToken = await issueRealtimeToken(env, 'user-2', 'device-3');

    await room.handleSocketMessage(sender, JSON.stringify({ type: 'auth', token: senderToken }));
    await room.handleSocketMessage(receiver, JSON.stringify({ type: 'auth', token: receiverToken }));
    await room.handleSocketMessage(otherTenant, JSON.stringify({ type: 'auth', token: otherTenantToken }));
    await room.handleSocketMessage(sender, JSON.stringify({ type: 'subscribe', documentId: 'positions' }));
    await room.handleSocketMessage(receiver, JSON.stringify({ type: 'subscribe', documentId: 'positions' }));
    await room.handleSocketMessage(otherTenant, JSON.stringify({ type: 'subscribe', documentId: 'positions' }));
    await room.handleSocketMessage(sender, JSON.stringify({
      type: 'operation',
      documentId: 'positions',
      data: { symbol: 'AAPL' },
      timestamp: 123456,
      userId: 'spoofed-user',
    }));

    expect(sender.sentMessages.map((entry) => JSON.parse(entry))).toEqual([
      {
        type: 'auth-success',
        userId: 'user-1',
        sessionId: expect.any(String),
      },
    ]);
    expect(receiver.sentMessages.map((entry) => JSON.parse(entry))).toEqual([
      {
        type: 'auth-success',
        userId: 'user-1',
        sessionId: expect.any(String),
      },
      {
        type: 'operation',
        documentId: 'positions',
        id: 'positions',
        data: { symbol: 'AAPL' },
        timestamp: 123456,
        userId: 'user-1',
        sessionId: expect.any(String),
      },
    ]);
    expect(otherTenant.sentMessages.map((entry) => JSON.parse(entry))).toEqual([
      {
        type: 'auth-success',
        userId: 'user-2',
        sessionId: expect.any(String),
      },
    ]);
  });

  it('waits for in-flight socket authentication before rejecting application messages', async () => {
    const room = new SyncRoom({}, createAuthEnv());
    const socket = new FakeServerWebSocket();
    const socketState = room.registerSocket(socket);
    let resolveAuth;

    socketState.authenticating = new Promise((resolve) => {
      resolveAuth = () => {
        socketState.authenticated = true;
        socketState.userId = 'user-1';
        socketState.sessionId = 'session-1';
        resolve(true);
      };
    });

    const pending = room.handleSocketMessage(socket, JSON.stringify({
      type: 'subscribe',
      documentId: 'positions',
    }));

    await Promise.resolve();
    expect(socket.sentMessages).toEqual([]);
    expect(socket.closeEvents).toEqual([]);

    resolveAuth();
    await pending;

    expect(socket.sentMessages).toEqual([]);
    expect(socket.closeEvents).toEqual([]);
    expect(Array.from(socketState.subscriptions)).toEqual(['positions']);
  });

  it('closes unauthenticated sockets after the realtime auth timeout elapses', async () => {
    vi.useFakeTimers();
    try {
      const room = new SyncRoom({}, {
        ...createAuthEnv(),
        REALTIME_AUTH_TIMEOUT_MS: '1000',
      });
      const socket = new FakeServerWebSocket();
      room.registerSocket(socket);
      room.attachSocketHandlers(socket);

      await vi.advanceTimersByTimeAsync(1000);

      expect(socket.sentMessages.map((entry) => JSON.parse(entry))).toEqual([
        { type: 'auth-failure', reason: 'authentication timeout' },
      ]);
      expect(socket.closeEvents).toEqual([
        { code: 4401, reason: 'Authentication timeout' },
      ]);
      expect(room.connections.size).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('clears the realtime auth timeout after a socket authenticates successfully', async () => {
    vi.useFakeTimers();
    try {
      const env = {
        ...createAuthEnv(),
        REALTIME_AUTH_TIMEOUT_MS: '1000',
      };
      const room = new SyncRoom({}, env);
      const socket = new FakeServerWebSocket();
      room.registerSocket(socket);
      room.attachSocketHandlers(socket);
      const token = await issueRealtimeToken(env, 'user-1', 'device-1');

      await room.handleSocketMessage(socket, JSON.stringify({ type: 'auth', token }));
      await vi.advanceTimersByTimeAsync(1000);

      expect(socket.sentMessages.map((entry) => JSON.parse(entry))).toEqual([
        {
          type: 'auth-success',
          userId: 'user-1',
          sessionId: expect.any(String),
        },
      ]);
      expect(socket.closeEvents).toEqual([]);
      expect(room.connections.size).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('AI working memory durable object', () => {
  it('stays disabled until explicitly enabled in the environment', async () => {
    const durableObject = new AIWorkingMemory({
      storage: {
        get: async () => null,
      },
    }, {});

    const response = await durableObject.fetch(new Request('https://example.com/conversation/test-thread'));
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: 'AI working memory is disabled' });
  });

  it('requires internal service authentication when enabled', async () => {
    const durableObject = new AIWorkingMemory({
      storage: {
        get: async () => null,
      },
    }, {
      AI_WORKING_MEMORY_ENABLED: 'true',
      INTERNAL_SERVICE_AUTH_TOKEN: 'x'.repeat(32),
    });

    const response = await durableObject.fetch(new Request('https://example.com/conversation/test-thread'));
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Unauthorized' });
  });

  it('stores and retrieves conversations only for authenticated internal callers', async () => {
    const records = new Map();
    let alarmAt = null;
    const durableObject = new AIWorkingMemory({
      storage: {
        get: async (key) => records.get(key) ?? null,
        put: async (key, value) => {
          records.set(key, value);
        },
        delete: async (key) => {
          records.delete(key);
        },
        list: async ({ prefix }) => new Map(
          [...records.entries()].filter(([key]) => key.startsWith(prefix)),
        ),
        setAlarm: async (timestamp) => {
          alarmAt = timestamp;
        },
        getAlarm: async () => alarmAt,
        deleteAlarm: async () => {
          alarmAt = null;
        },
      },
    }, {
      AI_WORKING_MEMORY_ENABLED: 'true',
      INTERNAL_SERVICE_AUTH_TOKEN: 'x'.repeat(32),
    });

    const createResponse = await durableObject.fetch(new Request('https://example.com/conversation/test-thread', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${'x'.repeat(32)}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        messages: [{ role: 'assistant', content: 'retained' }],
      }),
    }));

    expect(createResponse.status).toBe(200);
    expect(await createResponse.json()).toEqual({
      conversationId: 'test-thread',
      messages: [
        {
          messageId: expect.any(String),
          role: 'assistant',
          content: 'retained',
          createdAt: expect.any(Number),
        },
      ],
      updatedAt: expect.any(Number),
      expiresAt: expect.any(Number),
    });

    const readResponse = await durableObject.fetch(new Request('https://example.com/conversation/test-thread', {
      headers: {
        Authorization: `Bearer ${'x'.repeat(32)}`,
      },
    }));

    expect(readResponse.status).toBe(200);
    expect(await readResponse.json()).toEqual({
      conversationId: 'test-thread',
      messages: [
        {
          messageId: expect.any(String),
          role: 'assistant',
          content: 'retained',
          createdAt: expect.any(Number),
        },
      ],
      updatedAt: expect.any(Number),
      expiresAt: expect.any(Number),
    });
  });

  it('rejects oversized working-memory payloads', async () => {
    const durableObject = new AIWorkingMemory({
      storage: {
        get: async () => null,
        put: async () => {
          throw new Error('should not store oversized payloads');
        },
      },
    }, {
      AI_WORKING_MEMORY_ENABLED: 'true',
      INTERNAL_SERVICE_AUTH_TOKEN: 'x'.repeat(32),
    });

    const response = await durableObject.fetch(new Request('https://example.com/conversation/test-thread', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${'x'.repeat(32)}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        messages: [
          { role: 'user', content: 'a'.repeat(600_000) },
        ],
      }),
    }));

    expect(response.status).toBe(413);
    expect(await response.json()).toEqual({ error: 'Request body too large' });
  });
});
