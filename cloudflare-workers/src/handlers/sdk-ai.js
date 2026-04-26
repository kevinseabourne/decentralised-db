import {
  authenticateRequest,
  enforceRateLimit,
  getConfiguredMaxBytes,
  jsonResponse,
  readJsonBody,
} from './sdk-security.js';

const DEFAULT_CHAT_BODY_MAX_BYTES = 128 * 1024;
const DEFAULT_CHAT_TIMEOUT_MS = 30_000;
const DEFAULT_CHAT_RESPONSE_MAX_BYTES = 512 * 1024;
const DEFAULT_CHAT_MAX_TOKENS = 8_192;
const DEFAULT_CHAT_MAX_COMPLETION_TOKENS = 8_192;
const DEFAULT_CHAT_MAX_CHOICES = 4;
const DEFAULT_CHAT_MAX_TOP_LOGPROBS = 20;
const MAX_CHAT_SEED = 2_147_483_647;
const MAX_CHAT_MESSAGES = 64;
const MAX_PROVIDER_ID_LENGTH = 64;
const ALLOWED_CHAT_ROLES = new Set(['system', 'user', 'assistant', 'tool']);
const ALLOWED_REASONING_EFFORTS = new Set(['minimal', 'low', 'medium', 'high']);
const OPENAI_CHAT_CONTENT_TYPE = 'application/json';
const PRIVATE_NO_STORE_HEADERS = { 'Cache-Control': 'private, no-store' };
const DEFAULT_CHUTES_KIMI_PROVIDER = 'chutes_kimi';
const DEFAULT_AI_CHAT_RETRY_AFTER_SECONDS = 60;
const DEFAULT_AI_CHAT_ALLOWED_UPSTREAM_HOSTS = ['api.deepinfra.com', 'llm.chutes.ai'];
const UPSTREAM_HOST_ALLOWLIST_ENV_KEYS = ['AI_CHAT_ALLOWED_UPSTREAM_HOSTS', 'AI_ALLOWED_UPSTREAM_HOSTS'];
const SLOT_MODEL_OVERRIDE_ENV_KEYS = {
  primary: ['AI_CHAT_PRIMARY_ALLOWED_MODELS', 'AI_CHAT_PRIMARY_ALLOWED_MODEL_OVERRIDES'],
  secondary: ['AI_CHAT_SECONDARY_ALLOWED_MODELS', 'AI_CHAT_SECONDARY_ALLOWED_MODEL_OVERRIDES'],
  chutes_kimi: ['AI_CHAT_CHUTES_KIMI_ALLOWED_MODELS', 'AI_CHAT_CHUTES_KIMI_ALLOWED_MODEL_OVERRIDES'],
};

function parsePositiveInteger(value, fallback) {
  const parsed = Number.parseInt(String(value || ''), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseTrimmedString(value, maxLength = 512) {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLength) {
    return null;
  }
  return trimmed;
}

function parseBooleanEnv(value, fallback = false) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return fallback;
  }

  const normalized = String(value).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(normalized)) {
    return true;
  }
  if (['0', 'false', 'no', 'off'].includes(normalized)) {
    return false;
  }
  return fallback;
}

function parseCsvEnv(value) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return [];
  }

  return String(value)
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function normalizeHostname(value) {
  const hostname = parseTrimmedString(value, 253);
  if (!hostname) {
    return null;
  }

  const normalized = hostname.toLowerCase().replace(/\.$/, '');
  return normalized.startsWith('[') && normalized.endsWith(']')
    ? normalized.slice(1, -1)
    : normalized;
}

function parseIpv4Address(hostname) {
  const parts = hostname.split('.');
  if (parts.length !== 4) {
    return null;
  }

  const octets = parts.map((part) => {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const value = Number(part);
    return value >= 0 && value <= 255 ? value : null;
  });

  return octets.every((part) => part !== null) ? octets : null;
}

function parseIpv4MappedIpv6Address(hostname) {
  const normalized = hostname.toLowerCase();
  const tail = normalized.startsWith('::ffff:')
    ? normalized.slice('::ffff:'.length)
    : normalized.startsWith('0:0:0:0:0:ffff:')
      ? normalized.slice('0:0:0:0:0:ffff:'.length)
      : null;

  if (!tail) {
    return null;
  }

  const dotted = parseIpv4Address(tail);
  if (dotted) {
    return dotted;
  }

  const hexWords = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (!hexWords) {
    return null;
  }

  const high = Number.parseInt(hexWords[1], 16);
  const low = Number.parseInt(hexWords[2], 16);
  return [high >> 8, high & 255, low >> 8, low & 255];
}

function isPrivateIpv4(octets) {
  const [first, second] = octets;
  return (
    first === 0 ||
    first === 10 ||
    first === 127 ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168)
  );
}

function isBlockedPrivateHostname(hostname) {
  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) {
    return true;
  }

  const ipv4 = parseIpv4Address(hostname);
  if (ipv4) {
    return isPrivateIpv4(ipv4);
  }

  const mappedIpv4 = parseIpv4MappedIpv6Address(hostname);
  if (mappedIpv4) {
    return isPrivateIpv4(mappedIpv4);
  }

  if (hostname === '::1' || hostname.startsWith('fc') || hostname.startsWith('fd') || hostname.startsWith('fe80')) {
    return true;
  }

  return false;
}

function buildAllowedUpstreamHosts(env) {
  const configuredHosts = UPSTREAM_HOST_ALLOWLIST_ENV_KEYS.flatMap((key) => parseCsvEnv(env?.[key]));
  return new Set(
    [...DEFAULT_AI_CHAT_ALLOWED_UPSTREAM_HOSTS, ...configuredHosts]
      .map(normalizeHostname)
      .filter(Boolean),
  );
}

function sanitizeConfiguredUpstreamUrl(value, env) {
  const upstreamUrl = parseTrimmedString(value, 2048);
  if (!upstreamUrl) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(upstreamUrl);
  } catch {
    return null;
  }

  const hostname = normalizeHostname(parsed.hostname);
  if (
    !hostname ||
    parsed.protocol !== 'https:' ||
    parsed.username ||
    parsed.password ||
    isBlockedPrivateHostname(hostname) ||
    !buildAllowedUpstreamHosts(env).has(hostname)
  ) {
    return null;
  }

  return parsed.href;
}

function normalizeProviderId(value) {
  const providerId = parseTrimmedString(value, MAX_PROVIDER_ID_LENGTH);
  return providerId ? providerId.toLowerCase() : null;
}

async function enforceAiChatRateLimit(request, env, userId) {
  void request;
  return enforceRateLimit(
    env,
    'SDK_AI_CHAT_RATE_LIMITER',
    ['ai', 'chat', 'user', userId],
    {
      error: 'AI chat rate limit exceeded',
      retryAfterSeconds: DEFAULT_AI_CHAT_RETRY_AFTER_SECONDS,
    },
  );
}

function isRawAiChatEgressAllowed(env) {
  return parseBooleanEnv(env?.AI_CHAT_ALLOW_RAW_EGRESS, false) === true;
}

function sanitizeMessageContent(content, env) {
  if (typeof content === 'string') {
    const trimmed = content.trim();
    return trimmed ? trimmed : null;
  }

  if (Array.isArray(content) || (content && typeof content === 'object')) {
    return parseBooleanEnv(env?.AI_CHAT_ALLOW_STRUCTURED_CONTENT, false) ? content : null;
  }

  return null;
}

function sanitizeMessages(messages, env) {
  if (!Array.isArray(messages) || messages.length === 0 || messages.length > MAX_CHAT_MESSAGES) {
    return null;
  }

  const sanitized = [];
  for (const message of messages) {
    if (!message || typeof message !== 'object') {
      return null;
    }

    const role = parseTrimmedString(message.role, 32);
    if (!role || !ALLOWED_CHAT_ROLES.has(role)) {
      return null;
    }

    const content = sanitizeMessageContent(message.content, env);
    if (content === null) {
      return null;
    }

    const normalized = { role, content };
    const name = parseTrimmedString(message.name, 128);
    if (name) {
      normalized.name = name;
    }
    const toolCallId = parseTrimmedString(message.tool_call_id, 128);
    if (toolCallId) {
      normalized.tool_call_id = toolCallId;
    }
    sanitized.push(normalized);
  }

  return sanitized;
}

function buildProviderConfig(env, slot) {
  if (slot === 'primary') {
    return {
      slot,
      provider: normalizeProviderId(env?.AI_CHAT_PROVIDER || env?.AI_RUNTIME_PROVIDER) || 'deepinfra_qwen',
      upstreamUrl: sanitizeConfiguredUpstreamUrl(env?.AI_CHAT_UPSTREAM_URL, env),
      model: parseTrimmedString(env?.AI_CHAT_UPSTREAM_MODEL || env?.AI_RUNTIME_MODEL, 256),
      token: parseTrimmedString(env?.DEEPINFRA_API_TOKEN || env?.DEEPINFRA_API_KEY, 4096),
    };
  }

  return {
    slot,
    provider: normalizeProviderId(env?.AI_CHAT_SECONDARY_PROVIDER || env?.AI_RUNTIME_FALLBACK_PROVIDER) || 'chutes_glm',
    upstreamUrl: sanitizeConfiguredUpstreamUrl(env?.AI_CHAT_SECONDARY_UPSTREAM_URL, env),
    model: parseTrimmedString(
      env?.AI_CHAT_SECONDARY_MODEL || env?.AI_RUNTIME_FALLBACK_MODEL || env?.CHUTES_GLM_MODEL,
      256,
    ),
    token: parseTrimmedString(env?.CHUTES_API_TOKEN || env?.CHUTES_API_KEY, 4096),
  };
}

function buildOptionalChutesKimiConfig(env) {
  const model = parseTrimmedString(
    env?.AI_CHAT_CHUTES_KIMI_MODEL || env?.AI_RUNTIME_CHUTES_KIMI_MODEL,
    256,
  );
  if (!model) {
    return null;
  }

  return {
    slot: 'chutes_kimi',
    provider:
      normalizeProviderId(env?.AI_CHAT_CHUTES_KIMI_PROVIDER || env?.AI_RUNTIME_CHUTES_KIMI_PROVIDER) ||
      DEFAULT_CHUTES_KIMI_PROVIDER,
    upstreamUrl:
      sanitizeConfiguredUpstreamUrl(env?.AI_CHAT_CHUTES_KIMI_UPSTREAM_URL, env) ||
      sanitizeConfiguredUpstreamUrl(env?.AI_CHAT_SECONDARY_UPSTREAM_URL, env),
    model,
    token: parseTrimmedString(env?.CHUTES_API_TOKEN || env?.CHUTES_API_KEY, 4096),
  };
}

function isProviderUsable(candidate) {
  return Boolean(candidate?.provider && candidate?.upstreamUrl && candidate?.model && candidate?.token);
}

function buildConfiguredProviders(env) {
  const primary = buildProviderConfig(env, 'primary');
  const secondary = buildProviderConfig(env, 'secondary');
  const kimi = buildOptionalChutesKimiConfig(env);

  return [primary, secondary, kimi].filter(
    (candidate, index, candidates) =>
      isProviderUsable(candidate) &&
      candidates.findIndex((entry) => entry?.provider === candidate.provider) === index,
  );
}

function resolveDefaultProvider(configuredProviders) {
  if (!Array.isArray(configuredProviders) || configuredProviders.length === 0) {
    return null;
  }

  return configuredProviders.find((candidate) => candidate.slot === 'primary') || configuredProviders[0];
}

function buildApprovedModelList(candidate, env, configuredProviderCount = 0) {
  const approvedModels = new Set([candidate.model]);
  const modelOverrideEnabled = parseBooleanEnv(env?.AI_CHAT_ALLOW_MODEL_OVERRIDE, false);
  if (!modelOverrideEnabled) {
    return [...approvedModels];
  }

  const scopedOverrideEnvKeys = SLOT_MODEL_OVERRIDE_ENV_KEYS[candidate?.slot] || [];
  const allowGlobalOverrideList = configuredProviderCount <= 1;
  const overrideModels = [
    ...scopedOverrideEnvKeys.flatMap((key) => parseCsvEnv(env?.[key])),
    ...(allowGlobalOverrideList
      ? [
          ...parseCsvEnv(env?.AI_CHAT_ALLOWED_MODELS),
          ...parseCsvEnv(env?.AI_CHAT_ALLOWED_MODEL_OVERRIDES),
        ]
      : []),
  ];

  for (const model of overrideModels) {
    approvedModels.add(model);
  }

  return [...approvedModels];
}

function describeAiProviderDescriptor(candidate, env, configuredProviderCount) {
  const allowedModels = buildApprovedModelList(candidate, env, configuredProviderCount);
  return {
    provider: candidate.provider,
    model: candidate.model,
    default: candidate.default === true,
    selectionMode: allowedModels.length > 1 ? 'allowlisted-override' : 'fixed',
    allowedModels,
  };
}

export function describeAiProviderDescriptors(descriptors, env) {
  const configuredDescriptors = Array.isArray(descriptors) ? descriptors : [];
  return configuredDescriptors.map((candidate) =>
    describeAiProviderDescriptor(candidate, env, configuredDescriptors.length),
  );
}

export function describeConfiguredAiProviders(env) {
  const configuredProviders = buildConfiguredProviders(env);
  const defaultProvider = resolveDefaultProvider(configuredProviders);
  return describeAiProviderDescriptors(
    configuredProviders.map((candidate) => ({
      ...candidate,
      default: candidate.provider === defaultProvider?.provider,
    })),
    env,
  );
}

function resolveRequestedModel(requestedProvider, requestedModel, candidate, env, configuredProviderCount = 0) {
  if (!requestedModel || requestedModel === candidate.model) {
    return candidate.model;
  }

  if (!requestedProvider) {
    return null;
  }

  const allowedModels = buildApprovedModelList(candidate, env, configuredProviderCount);
  return allowedModels.includes(requestedModel) ? requestedModel : null;
}

function applyOptionalField(target, source, field) {
  if (Object.prototype.hasOwnProperty.call(source, field)) {
    target[field] = source[field];
  }
}

function validateFiniteNumberInRange(value, min, max) {
  return typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max;
}

function validateIntegerInRange(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max;
}

function assignValidatedNumericField(payload, body, field, min, max, integer = false) {
  if (!Object.prototype.hasOwnProperty.call(body, field)) {
    return null;
  }

  const value = body[field];
  const isValid = integer
    ? validateIntegerInRange(value, min, max)
    : validateFiniteNumberInRange(value, min, max);
  if (!isValid) {
    return `${field} must be ${integer ? 'an integer' : 'a number'} between ${min} and ${max}`;
  }

  payload[field] = value;
  return null;
}

function buildUpstreamPayload(body, messages, model, userId, env) {
  const payload = {
    messages,
    model,
  };

  const allowClientUserOverride = parseBooleanEnv(env?.AI_CHAT_ALLOW_CLIENT_USER_OVERRIDE, false);
  const clientSuppliedUser = parseTrimmedString(body.user, 256);
  if (allowClientUserOverride && clientSuppliedUser) {
    payload.user = clientSuppliedUser;
  } else if (userId) {
    payload.user = userId;
  }

  const numericFieldErrors = [
    assignValidatedNumericField(payload, body, 'frequency_penalty', -2, 2),
    assignValidatedNumericField(payload, body, 'presence_penalty', -2, 2),
    assignValidatedNumericField(payload, body, 'temperature', 0, 2),
    assignValidatedNumericField(payload, body, 'top_p', 0, 1),
    assignValidatedNumericField(
      payload,
      body,
      'max_completion_tokens',
      1,
      parsePositiveInteger(env?.AI_CHAT_MAX_COMPLETION_TOKENS, DEFAULT_CHAT_MAX_COMPLETION_TOKENS),
      true,
    ),
    assignValidatedNumericField(
      payload,
      body,
      'max_tokens',
      1,
      parsePositiveInteger(env?.AI_CHAT_MAX_TOKENS, DEFAULT_CHAT_MAX_TOKENS),
      true,
    ),
    assignValidatedNumericField(
      payload,
      body,
      'n',
      1,
      parsePositiveInteger(env?.AI_CHAT_MAX_CHOICES, DEFAULT_CHAT_MAX_CHOICES),
      true,
    ),
    assignValidatedNumericField(
      payload,
      body,
      'top_logprobs',
      0,
      parsePositiveInteger(env?.AI_CHAT_MAX_TOP_LOGPROBS, DEFAULT_CHAT_MAX_TOP_LOGPROBS),
      true,
    ),
    assignValidatedNumericField(payload, body, 'seed', 0, MAX_CHAT_SEED, true),
  ].find(Boolean);
  if (numericFieldErrors) {
    return { error: numericFieldErrors };
  }

  if (Object.prototype.hasOwnProperty.call(body, 'logprobs')) {
    if (typeof body.logprobs !== 'boolean') {
      return { error: 'logprobs must be a boolean' };
    }
    payload.logprobs = body.logprobs;
  }

  if (Object.prototype.hasOwnProperty.call(body, 'reasoning_effort')) {
    const reasoningEffort = parseTrimmedString(body.reasoning_effort, 16);
    if (!reasoningEffort || !ALLOWED_REASONING_EFFORTS.has(reasoningEffort)) {
      return { error: 'reasoning_effort must be one of: minimal, low, medium, high' };
    }
    payload.reasoning_effort = reasoningEffort;
  }

  for (const field of [
    'logit_bias',
    'reasoning',
    'response_format',
    'stop',
    'tool_choice',
    'tools',
  ]) {
    applyOptionalField(payload, body, field);
  }

  return { payload };
}

async function readResponseTextBounded(response, maxBytes) {
  const fallbackRead = async () => {
    const text = await response.text();
    const size = new TextEncoder().encode(text).byteLength;
    if (size > maxBytes) {
      return { tooLarge: true };
    }
    return { text };
  };

  if (!response.body || typeof response.body.getReader !== 'function') {
    return fallbackRead();
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        return { tooLarge: true };
      }

      chunks.push(decoder.decode(value, { stream: true }));
    }

    chunks.push(decoder.decode());
    return { text: chunks.join('') };
  } finally {
    reader.releaseLock?.();
  }
}

async function invokeProvider(candidate, payload, timeoutMs, responseMaxBytes) {
  if (!candidate.upstreamUrl || !candidate.token || !candidate.model) {
    return {
      ok: false,
      status: 503,
      error: 'provider_not_configured',
    };
  }

  let abortId = null;
  let signal;
  if (typeof AbortController === 'function') {
    const controller = new AbortController();
    abortId = setTimeout(() => controller.abort(), timeoutMs);
    signal = controller.signal;
  }

  try {
    const response = await fetch(candidate.upstreamUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${candidate.token}`,
        'Content-Type': OPENAI_CHAT_CONTENT_TYPE,
      },
      body: JSON.stringify(payload),
      signal,
      redirect: 'manual',
    });

    if (response.status >= 300 && response.status < 400) {
      return {
        ok: false,
        status: 502,
        error: 'provider_redirect_blocked',
      };
    }

    const boundedTextResult = await readResponseTextBounded(response, responseMaxBytes);
    if (boundedTextResult.tooLarge) {
      return {
        ok: false,
        status: 502,
        error: 'provider_response_too_large',
      };
    }

    const responseText = boundedTextResult.text || '';
    let responseJson = null;
    if (responseText) {
      try {
        responseJson = JSON.parse(responseText);
      } catch {
        responseJson = null;
      }
    }

    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        error: 'provider_error',
        responseBody: responseJson,
        responseText,
      };
    }

    if (!responseJson || typeof responseJson !== 'object') {
      return {
        ok: false,
        status: 502,
        error: 'provider_invalid_json',
      };
    }

    return {
      ok: true,
      status: response.status,
      responseBody: responseJson,
    };
  } catch (error) {
    const isAbort = error instanceof Error && error.name === 'AbortError';
    return {
      ok: false,
      status: 504,
      error: isAbort ? 'provider_timeout' : 'provider_unreachable',
    };
  } finally {
    if (abortId !== null) {
      clearTimeout(abortId);
    }
  }
}

export async function handleSDKAiChatCompletions(request, env) {
  const authResult = await authenticateRequest(request, env);
  if ('response' in authResult) {
    return authResult.response;
  }

  const rateLimitResponse = await enforceAiChatRateLimit(request, env, authResult.claims.sub);
  if (rateLimitResponse) {
    return rateLimitResponse;
  }

  const bodyResult = await readJsonBody(request, {
    maxBytes: getConfiguredMaxBytes(env, 'AI_CHAT_REQUEST_MAX_BYTES', DEFAULT_CHAT_BODY_MAX_BYTES),
  });
  if ('response' in bodyResult) {
    return bodyResult.response;
  }

  const body = bodyResult.body ?? {};
  if (body.stream === true) {
    return jsonResponse({ error: 'Streaming chat completions are not supported yet' }, 400);
  }

  const messages = sanitizeMessages(body.messages, env);
  if (!messages) {
    return jsonResponse({ error: 'messages must be a non-empty array of valid chat messages' }, 400);
  }

  if (!isRawAiChatEgressAllowed(env)) {
    return jsonResponse(
      { error: 'Raw AI chat egress is disabled; set AI_CHAT_ALLOW_RAW_EGRESS only after approving external LLM data egress' },
      403,
      PRIVATE_NO_STORE_HEADERS,
    );
  }

  const requestedProvider = normalizeProviderId(body.provider);
  const configuredProviders = buildConfiguredProviders(env);

  if (configuredProviders.length === 0) {
    return jsonResponse({ error: 'No AI providers are configured' }, 503);
  }

  const selectedProvider = requestedProvider
    ? configuredProviders.find((candidate) => candidate.provider === requestedProvider)
    : resolveDefaultProvider(configuredProviders);

  if (!selectedProvider) {
    return jsonResponse(
      requestedProvider
        ? {
            error: 'Requested AI provider is not configured',
            supportedProviders: configuredProviders.map((candidate) => candidate.provider),
          }
        : { error: 'No default AI provider is configured' },
      requestedProvider ? 400 : 503,
    );
  }

  const timeoutMs = parsePositiveInteger(env?.AI_CHAT_UPSTREAM_TIMEOUT_MS, DEFAULT_CHAT_TIMEOUT_MS);
  const requestedModel = parseTrimmedString(body.model, 256);
  const model = resolveRequestedModel(
    requestedProvider,
    requestedModel,
    selectedProvider,
    env,
    configuredProviders.length,
  );
  if (!model) {
    return jsonResponse(
      { error: 'Requested model is not approved for this deployment' },
      400,
    );
  }

  const payloadResult = buildUpstreamPayload(body, messages, model, authResult.claims.sub, env);
  if (payloadResult.error) {
    return jsonResponse({ error: payloadResult.error }, 400);
  }

  const responseMaxBytes = parsePositiveInteger(
    env?.AI_CHAT_RESPONSE_MAX_BYTES,
    DEFAULT_CHAT_RESPONSE_MAX_BYTES,
  );
  const result = await invokeProvider(
    { ...selectedProvider, model },
    payloadResult.payload,
    timeoutMs,
    responseMaxBytes,
  );

  if (result.ok) {
    return new Response(JSON.stringify(result.responseBody), {
      status: result.status,
      headers: {
        ...PRIVATE_NO_STORE_HEADERS,
        'Content-Type': OPENAI_CHAT_CONTENT_TYPE,
        'X-AI-Provider': selectedProvider.provider,
        'X-AI-Model': model,
        'X-AI-Fallback-Used': 'false',
      },
    });
  }

  return jsonResponse(
    {
      error: 'AI provider request failed',
      attempts: [
        {
          provider: selectedProvider.provider,
          model,
          status: result.status,
          error: result.error,
        },
      ],
    },
    result.status || 502,
  );
}

export async function handleSDKAiProviders(request, env) {
  const authResult = await authenticateRequest(request, env);
  if ('response' in authResult) {
    return authResult.response;
  }

  return jsonResponse(
    {
      providers: describeConfiguredAiProviders(env),
    },
    200,
    PRIVATE_NO_STORE_HEADERS,
  );
}
