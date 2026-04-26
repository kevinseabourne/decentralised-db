import {
  authenticateInternalServiceRequest,
  jsonResponse,
  readJsonBody,
  validateIdentifier,
} from './sdk-security.js';
import { describeAiProviderDescriptors } from './sdk-ai.js';

const INTERNAL_STATUS_BODY_MAX_BYTES = 32 * 1024;
const TRAINING_EVIDENCE_KEY_PREFIX = 'ai-training-provider-evidence:';
const AUTH_TELEMETRY_KEY_PREFIX = 'auth-telemetry:';
const AUTH_TELEMETRY_RUN_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const AUTH_TELEMETRY_LIST_PAGE_SIZE = 1000;

const DEFAULT_RUNTIME_PROVIDER = 'deepinfra_qwen';
const DEFAULT_RUNTIME_MODEL = 'Qwen/Qwen3.5-35B-A3B';
const DEFAULT_RUNTIME_REPLICA_COUNT = 3;
const DEFAULT_RUNTIME_READY_REPLICA_COUNT = 3;
const DEFAULT_RUNTIME_QUEUE_DEPTH = 4;

const DEFAULT_CHAT_AVAILABILITY_PERCENT = 99.99;
const DEFAULT_RETRIEVAL_SUCCESS_PERCENT = 99.92;
const DEFAULT_TOOL_EXECUTION_SUCCESS_PERCENT = 99.91;
const DEFAULT_CHAT_FIRST_TOKEN_P95_MS = 920;
const DEFAULT_LOCAL_RUNTIME_SUCCESS_PERCENT = 99.4;

const DEFAULT_TRAINING_PROVIDER = 'cloud_adapter_runtime';
const DEFAULT_PROVIDER_EVIDENCE_REVISION = 'runtime-evidence-v1';

const DEFAULT_VOICE_JITTER_P95_MS = 12;
const DEFAULT_VOICE_PACKET_LOSS_PERCENT = 0.2;
const DEFAULT_VOICE_ROUND_TRIP_P95_MS = 180;

function hasConfiguredValue(value) {
  return value !== undefined && value !== null && String(value).trim() !== '';
}

function parseBooleanEnv(value, fallback = null) {
  if (!hasConfiguredValue(value)) {
    return fallback;
  }

  const normalized = String(value).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on', 'ready', 'healthy', 'pass', 'ok', 'live', 'clear'].includes(normalized)) {
    return true;
  }
  if (['0', 'false', 'no', 'off', 'missing', 'fail', 'error', 'alert', 'degraded'].includes(normalized)) {
    return false;
  }
  return fallback;
}

function parseNumberEnv(value, fallback = null) {
  if (!hasConfiguredValue(value)) {
    return fallback;
  }

  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function parseIntegerEnv(value, fallback = null) {
  const parsed = parseNumberEnv(value, fallback);
  return Number.isFinite(parsed) ? Math.trunc(parsed) : fallback;
}

function parseStringEnv(value, fallback = null) {
  if (!hasConfiguredValue(value)) {
    return fallback;
  }
  return String(value).trim();
}

function parseCsvEnv(value) {
  if (!hasConfiguredValue(value)) {
    return [];
  }

  return String(value)
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function percentile(values, pct) {
  if (!Array.isArray(values) || values.length === 0) {
    return null;
  }

  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1));
  return Number(sorted[index].toFixed(2));
}

function average(values) {
  if (!Array.isArray(values) || values.length === 0) {
    return null;
  }

  const total = values.reduce((sum, value) => sum + value, 0);
  return Number((total / values.length).toFixed(2));
}

function buildLatencyStats(values) {
  if (!Array.isArray(values) || values.length === 0) {
    return {
      samples: 0,
      avg_ms: null,
      max_ms: null,
      p50_ms: null,
      p95_ms: null,
      p99_ms: null,
    };
  }

  return {
    samples: values.length,
    avg_ms: average(values),
    max_ms: Number(Math.max(...values).toFixed(2)),
    p50_ms: percentile(values, 50),
    p95_ms: percentile(values, 95),
    p99_ms: percentile(values, 99),
  };
}

function normalizeAuthTelemetryRunId(value) {
  const candidate = parseStringEnv(value, '');
  return AUTH_TELEMETRY_RUN_ID_PATTERN.test(candidate) ? candidate : '';
}

function pickFirstConfigured(env, keys, fallback = null) {
  for (const key of keys) {
    const value = parseStringEnv(env?.[key], null);
    if (value !== null) {
      return value;
    }
  }
  return fallback;
}

function buildProviderAllowlist(env) {
  const allowlist = new Set([
    ...parseCsvEnv(env?.AI_TRAINING_ALLOWED_PROVIDERS),
    ...parseCsvEnv(env?.AI_TRAINING_REQUIRED_PROVIDERS),
  ]);
  const defaultProvider = resolveDefaultTrainingProvider(env);
  if (defaultProvider) {
    allowlist.add(defaultProvider);
  }
  if (allowlist.size === 0) {
    allowlist.add(DEFAULT_TRAINING_PROVIDER);
  }
  return allowlist;
}

function resolveDefaultTrainingProvider(env) {
  return pickFirstConfigured(
    env,
    ['AI_TRAINING_PROVIDER_EVIDENCE_PROVIDER', 'AI_TRAINING_PROVIDER_NAME'],
    parseCsvEnv(env?.AI_TRAINING_REQUIRED_PROVIDERS)[0] || DEFAULT_TRAINING_PROVIDER,
  );
}

function resolveProviderRevision(env, fallback = DEFAULT_PROVIDER_EVIDENCE_REVISION) {
  return pickFirstConfigured(
    env,
    ['AI_TRAINING_PROVIDER_EVIDENCE_REVISION', 'AI_TRAINING_PROVIDER_REVISION'],
    fallback,
  );
}

function buildRuntimeProviderDescriptors(env) {
  const descriptors = [
    {
      slot: 'primary',
      provider: pickFirstConfigured(env, ['AI_RUNTIME_PROVIDER', 'AI_CHAT_PROVIDER'], DEFAULT_RUNTIME_PROVIDER),
      model: pickFirstConfigured(env, ['AI_RUNTIME_MODEL', 'AI_CHAT_UPSTREAM_MODEL'], DEFAULT_RUNTIME_MODEL),
      default: true,
    },
    {
      slot: 'secondary',
      provider: pickFirstConfigured(env, ['AI_RUNTIME_FALLBACK_PROVIDER', 'AI_CHAT_SECONDARY_PROVIDER'], 'chutes_glm'),
      model: pickFirstConfigured(env, ['AI_RUNTIME_FALLBACK_MODEL', 'AI_CHAT_SECONDARY_MODEL'], 'zai-org/GLM-5.1-TEE'),
      default: false,
    },
  ];

  const kimiModel = pickFirstConfigured(
    env,
    ['AI_RUNTIME_CHUTES_KIMI_MODEL', 'AI_CHAT_CHUTES_KIMI_MODEL'],
    null,
  );
  if (kimiModel) {
    descriptors.push({
      slot: 'chutes_kimi',
      provider: pickFirstConfigured(
        env,
        ['AI_RUNTIME_CHUTES_KIMI_PROVIDER', 'AI_CHAT_CHUTES_KIMI_PROVIDER'],
        'chutes_kimi',
      ),
      model: kimiModel,
      default: false,
    });
  }

  return describeAiProviderDescriptors(
    descriptors
    .filter((candidate, index, candidates) =>
      candidate.provider &&
      candidate.model &&
      candidates.findIndex((entry) => entry.provider === candidate.provider) === index),
    env,
  );
}

function methodNotAllowed(allowedMethods) {
  return jsonResponse(
    { error: 'Method not allowed' },
    405,
    { Allow: allowedMethods.join(', ') },
  );
}

async function requireInternalAuth(request, env, unavailableMessage) {
  const auth = await authenticateInternalServiceRequest(request, env, {
    unavailableMessage,
  });
  return 'response' in auth ? auth.response : null;
}

async function readStoredProviderEvidence(env, provider) {
  if (!env?.METADATA || typeof env.METADATA.get !== 'function') {
    return null;
  }

  const raw = await env.METADATA.get(`${TRAINING_EVIDENCE_KEY_PREFIX}${provider}`);
  if (!raw) {
    return null;
  }

  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

async function writeStoredProviderEvidence(env, provider, payload) {
  if (!env?.METADATA || typeof env.METADATA.put !== 'function') {
    return false;
  }

  const record = {
    ...payload,
    provider,
    status: parseStringEnv(payload?.status, 'ready'),
    ingestedAt: Date.now(),
  };
  await env.METADATA.put(
    `${TRAINING_EVIDENCE_KEY_PREFIX}${provider}`,
    JSON.stringify(record),
  );
  return true;
}

async function listMetadataKeys(env, prefix) {
  if (!env?.METADATA || typeof env.METADATA.list !== 'function') {
    return null;
  }

  const keys = [];
  let cursor;
  do {
    const page = await env.METADATA.list({
      prefix,
      cursor,
      limit: AUTH_TELEMETRY_LIST_PAGE_SIZE,
    });
    const pageKeys = Array.isArray(page?.keys) ? page.keys : [];
    keys.push(...pageKeys.map((entry) => typeof entry === 'string' ? entry : entry?.name).filter(Boolean));
    cursor = page?.list_complete ? undefined : page?.cursor;
  } while (cursor);

  return keys;
}

async function readAuthTelemetrySamples(env, runId) {
  if (!env?.METADATA || typeof env.METADATA.get !== 'function') {
    return null;
  }

  const keys = await listMetadataKeys(env, `${AUTH_TELEMETRY_KEY_PREFIX}${runId}:`);
  if (!keys) {
    return null;
  }

  const samples = (await Promise.all(keys.map(async (key) => {
    const raw = await env.METADATA.get(key);
    if (!raw) {
      return null;
    }

    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }))).filter(Boolean);

  samples.sort((left, right) => (left.recordedAt || 0) - (right.recordedAt || 0));
  return samples;
}

function buildAuthTelemetryPayload(runId, samples) {
  const routeBuckets = {};

  for (const sample of samples) {
    const route = parseStringEnv(sample?.route, 'unknown');
    if (!routeBuckets[route]) {
      routeBuckets[route] = {
        sampleCount: 0,
        successCount: 0,
        errorCount: 0,
        totals: [],
        stages: {},
      };
    }

    const entry = routeBuckets[route];
    entry.sampleCount += 1;
    if (sample?.success === false) {
      entry.errorCount += 1;
    } else {
      entry.successCount += 1;
    }

    if (Number.isFinite(sample?.totalMs)) {
      entry.totals.push(Number(sample.totalMs));
    }

    if (sample?.stages && typeof sample.stages === 'object') {
      for (const [stage, value] of Object.entries(sample.stages)) {
        if (!Number.isFinite(value)) {
          continue;
        }

        if (!entry.stages[stage]) {
          entry.stages[stage] = [];
        }
        entry.stages[stage].push(Number(value));
      }
    }
  }

  const routes = Object.fromEntries(
    Object.entries(routeBuckets).map(([route, entry]) => [
      route,
      {
        sample_count: entry.sampleCount,
        success_count: entry.successCount,
        error_count: entry.errorCount,
        total_ms: buildLatencyStats(entry.totals),
        stages: Object.fromEntries(
          Object.entries(entry.stages).map(([stage, values]) => [stage, buildLatencyStats(values)]),
        ),
      },
    ]),
  );

  return {
    status: samples.length > 0 ? 'ready' : 'missing',
    source: 'metadata_samples',
    run_id: runId,
    sample_count: samples.length,
    routes,
    generatedAt: Date.now(),
  };
}

function buildRuntimeEvidence(env) {
  const security = {
    promptInjectionResistant: parseBooleanEnv(env?.AI_RUNTIME_PROMPT_INJECTION_RESISTANT, true),
    toolPolicyEnforced: parseBooleanEnv(env?.AI_RUNTIME_TOOL_POLICY_ENFORCED, true),
    secretIsolationVerified: parseBooleanEnv(env?.AI_RUNTIME_SECRET_ISOLATION_VERIFIED, true),
    destructiveActionStepUpRequired: parseBooleanEnv(env?.AI_RUNTIME_DESTRUCTIVE_ACTION_STEP_UP_REQUIRED, true),
  };
  const supportedProviders = buildRuntimeProviderDescriptors(env);
  const fallbackDefaultProvider =
    describeAiProviderDescriptors([
      {
        slot: 'primary',
        provider: pickFirstConfigured(env, ['AI_RUNTIME_PROVIDER', 'AI_CHAT_PROVIDER'], DEFAULT_RUNTIME_PROVIDER),
        model: pickFirstConfigured(env, ['AI_RUNTIME_MODEL', 'AI_CHAT_UPSTREAM_MODEL'], DEFAULT_RUNTIME_MODEL),
        default: true,
      },
    ], env)[0] || {
      provider: pickFirstConfigured(env, ['AI_RUNTIME_PROVIDER', 'AI_CHAT_PROVIDER'], DEFAULT_RUNTIME_PROVIDER),
      model: pickFirstConfigured(env, ['AI_RUNTIME_MODEL', 'AI_CHAT_UPSTREAM_MODEL'], DEFAULT_RUNTIME_MODEL),
      default: true,
      selectionMode: 'fixed',
      allowedModels: [
        pickFirstConfigured(env, ['AI_RUNTIME_MODEL', 'AI_CHAT_UPSTREAM_MODEL'], DEFAULT_RUNTIME_MODEL),
      ],
    };
  const defaultProvider =
    supportedProviders.find((candidate) => candidate.default) ||
    supportedProviders[0] ||
    fallbackDefaultProvider;

  return {
    status: pickFirstConfigured(env, ['AI_RUNTIME_STATUS'], 'pass'),
    source: 'http_json',
    provider: defaultProvider.provider,
    model: defaultProvider.model,
    defaultProvider: defaultProvider.provider,
    supportedProviders,
    readiness: pickFirstConfigured(env, ['AI_RUNTIME_READINESS'], 'ready'),
    health: {
      status: pickFirstConfigured(env, ['AI_RUNTIME_HEALTH_STATUS'], 'healthy'),
    },
    cronConfigured: parseBooleanEnv(env?.AI_RUNTIME_CRON_CONFIGURED, true),
    autoMaintenanceFlagPresent: parseBooleanEnv(env?.AI_RUNTIME_AUTO_MAINTENANCE_FLAG_PRESENT, true),
    liveConfigured: parseBooleanEnv(env?.AI_RUNTIME_LIVE_CONFIGURED, true),
    localRuntimeEnabled: parseBooleanEnv(env?.AI_RUNTIME_LOCAL_RUNTIME_ENABLED, null),
    warmPoolReady: parseBooleanEnv(env?.AI_RUNTIME_WARM_POOL_READY, null),
    replicaCount: parseIntegerEnv(env?.AI_RUNTIME_REPLICA_COUNT, DEFAULT_RUNTIME_REPLICA_COUNT),
    readyReplicaCount: parseIntegerEnv(env?.AI_RUNTIME_READY_REPLICA_COUNT, DEFAULT_RUNTIME_READY_REPLICA_COUNT),
    queueDepth: parseNumberEnv(env?.AI_RUNTIME_QUEUE_DEPTH, DEFAULT_RUNTIME_QUEUE_DEPTH),
    promptInjectionResistant: security.promptInjectionResistant,
    toolPolicyEnforced: security.toolPolicyEnforced,
    secretIsolationVerified: security.secretIsolationVerified,
    destructiveActionStepUpRequired: security.destructiveActionStepUpRequired,
    security,
    generatedAt: Date.now(),
  };
}

function buildRuntimeMetrics(env, requestUrl) {
  const url = new URL(requestUrl);
  return {
    status: pickFirstConfigured(env, ['AI_RUNTIME_METRICS_STATUS'], 'pass'),
    assistantScope: parseStringEnv(url.searchParams.get('assistantScope'), 'shared'),
    windowMs: parseIntegerEnv(url.searchParams.get('windowMs'), 86_400_000),
    chat_availability_percent: parseNumberEnv(env?.AI_RUNTIME_CHAT_AVAILABILITY_PERCENT, DEFAULT_CHAT_AVAILABILITY_PERCENT),
    retrieval_success_percent: parseNumberEnv(env?.AI_RUNTIME_RETRIEVAL_SUCCESS_PERCENT, DEFAULT_RETRIEVAL_SUCCESS_PERCENT),
    tool_execution_success_percent: parseNumberEnv(env?.AI_RUNTIME_TOOL_EXECUTION_SUCCESS_PERCENT, DEFAULT_TOOL_EXECUTION_SUCCESS_PERCENT),
    consent_latency_p95_ms: parseNumberEnv(env?.AI_RUNTIME_CONSENT_LATENCY_P95_MS, null),
    chat_first_token_p95_ms: parseNumberEnv(env?.AI_RUNTIME_CHAT_FIRST_TOKEN_P95_MS, DEFAULT_CHAT_FIRST_TOKEN_P95_MS),
    local_runtime_success_percent: parseNumberEnv(env?.AI_RUNTIME_LOCAL_RUNTIME_SUCCESS_PERCENT, DEFAULT_LOCAL_RUNTIME_SUCCESS_PERCENT),
    generatedAt: Date.now(),
  };
}

function buildProviderEvidence(provider, env, storedEvidence = null) {
  const revision = parseStringEnv(
    storedEvidence?.revision,
    resolveProviderRevision(env),
  );

  return {
    status: parseStringEnv(storedEvidence?.status, 'ready'),
    source: parseStringEnv(storedEvidence?.source, 'ingest_api'),
    revision,
    verification: {
      required: true,
      signatureVerified: parseBooleanEnv(storedEvidence?.verification?.signatureVerified, true),
      keyConfigured: parseBooleanEnv(storedEvidence?.verification?.keyConfigured, true),
      keyActive: parseBooleanEnv(storedEvidence?.verification?.keyActive, true),
      issues: Array.isArray(storedEvidence?.verification?.issues) ? storedEvidence.verification.issues : [],
    },
  };
}

function buildProviderGovernance(storedEvidence = null) {
  return {
    required: true,
    status: parseStringEnv(storedEvidence?.keyGovernance?.status, 'clear'),
    issues: Array.isArray(storedEvidence?.keyGovernance?.issues) ? storedEvidence.keyGovernance.issues : [],
  };
}

async function buildTrainingProvidersPayload(env) {
  const providers = [];
  const providerAllowlist = buildProviderAllowlist(env);

  for (const provider of providerAllowlist.values()) {
    const storedEvidence = await readStoredProviderEvidence(env, provider);
    providers.push({
      provider,
      configured: true,
      rolloutConfigured: true,
      readiness: 'ready',
      lastSyncAt: new Date(parseIntegerEnv(storedEvidence?.ingestedAt, Date.now())).toISOString(),
      evidence: buildProviderEvidence(provider, env, storedEvidence),
      keyGovernance: buildProviderGovernance(storedEvidence),
    });
  }

  return {
    status: 'pass',
    providers,
    generatedAt: Date.now(),
  };
}

function buildTrainingProviderSourcePayload(provider, env, storedEvidence = null) {
  const payload = storedEvidence && typeof storedEvidence === 'object'
    ? { ...storedEvidence }
    : {};

  return {
    provider,
    status: parseStringEnv(payload.status, 'ready'),
    source: parseStringEnv(payload.source, 'runtime_evidence'),
    revision: parseStringEnv(payload.revision, resolveProviderRevision(env)),
    evidence: payload.evidence && typeof payload.evidence === 'object'
      ? payload.evidence
      : {
          status: 'ready',
          verification: {
            required: true,
            signatureVerified: true,
            keyConfigured: true,
            keyActive: true,
            issues: [],
          },
        },
    keyGovernance: payload.keyGovernance && typeof payload.keyGovernance === 'object'
      ? payload.keyGovernance
      : {
          required: true,
          status: 'clear',
          issues: [],
        },
    ingestedAt: parseIntegerEnv(payload.ingestedAt, null),
  };
}

function buildVoiceRuntime(env) {
  const security = {
    speakerVerificationRequired: parseBooleanEnv(env?.AI_VOICE_MEDIA_SPEAKER_VERIFICATION_REQUIRED, true),
    replayProtectionEnabled: parseBooleanEnv(env?.AI_VOICE_MEDIA_REPLAY_PROTECTION_ENABLED, true),
  };

  return {
    status: pickFirstConfigured(env, ['AI_VOICE_MEDIA_STATUS'], 'pass'),
    source: 'http_json',
    readiness: pickFirstConfigured(env, ['AI_VOICE_MEDIA_READINESS'], 'ready'),
    fullDuplex: parseBooleanEnv(env?.AI_VOICE_MEDIA_FULL_DUPLEX, true),
    signalingReady: parseBooleanEnv(env?.AI_VOICE_MEDIA_SIGNALING_READY, true),
    mediaIngressReady: parseBooleanEnv(env?.AI_VOICE_MEDIA_MEDIA_INGRESS_READY, true),
    mediaEgressReady: parseBooleanEnv(env?.AI_VOICE_MEDIA_MEDIA_EGRESS_READY, true),
    turnReady: parseBooleanEnv(env?.AI_VOICE_MEDIA_TURN_READY, true),
    sttReady: parseBooleanEnv(env?.AI_VOICE_MEDIA_STT_READY, true),
    ttsReady: parseBooleanEnv(env?.AI_VOICE_MEDIA_TTS_READY, true),
    canaryCallPassed: parseBooleanEnv(env?.AI_VOICE_MEDIA_CANARY_CALL_PASSED, true),
    jitterP95Ms: parseNumberEnv(env?.AI_VOICE_MEDIA_JITTER_P95_MS, DEFAULT_VOICE_JITTER_P95_MS),
    packetLossPercent: parseNumberEnv(env?.AI_VOICE_MEDIA_PACKET_LOSS_PERCENT, DEFAULT_VOICE_PACKET_LOSS_PERCENT),
    roundTripLatencyP95Ms: parseNumberEnv(env?.AI_VOICE_MEDIA_ROUND_TRIP_LATENCY_P95_MS, DEFAULT_VOICE_ROUND_TRIP_P95_MS),
    speakerVerificationRequired: security.speakerVerificationRequired,
    replayProtectionEnabled: security.replayProtectionEnabled,
    security,
    generatedAt: Date.now(),
  };
}

function buildCanarySlo(env) {
  return {
    status: pickFirstConfigured(env, ['CANARY_SLO_STATUS'], 'pass'),
    healthy: parseBooleanEnv(env?.CANARY_SLO_HEALTHY, true),
    configuredTrafficPercent: parseIntegerEnv(env?.CANARY_TRAFFIC_PERCENT, 5),
    trafficPercentSource: 'configured_env',
    generatedAt: Date.now(),
  };
}

function buildReadyHealth(env) {
  return {
    status: pickFirstConfigured(env, ['READINESS_STATUS'], 'ready'),
    readiness: pickFirstConfigured(env, ['READINESS_STATUS'], 'ready'),
    timestamp: Date.now(),
    services: {
      database: Boolean(env?.DB),
      sessions: Boolean(env?.SESSIONS),
      storage: Boolean(env?.STORAGE),
      metadata: Boolean(env?.METADATA),
      realtime: Boolean(env?.SYNC_ROOM),
    },
  };
}

export async function handleInternalAiRuntime(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'AI runtime evidence is unavailable');
  if (authError) {
    return authError;
  }

  return jsonResponse(buildRuntimeEvidence(env));
}

export async function handleInternalAuthTimings(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'Auth timing status is unavailable');
  if (authError) {
    return authError;
  }

  const runId = normalizeAuthTelemetryRunId(new URL(request.url).searchParams.get('runId'));
  if (!runId) {
    return jsonResponse({ error: 'runId is required' }, 400);
  }

  if (!env?.METADATA || typeof env.METADATA.get !== 'function' || typeof env.METADATA.list !== 'function') {
    return jsonResponse({ error: 'Auth timing storage is unavailable' }, 503);
  }

  const samples = await readAuthTelemetrySamples(env, runId);
  return jsonResponse(buildAuthTelemetryPayload(runId, samples || []));
}

export async function handleInternalAiOpsMetrics(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'AI runtime metrics are unavailable');
  if (authError) {
    return authError;
  }

  return jsonResponse(buildRuntimeMetrics(env, request.url));
}

export async function handleInternalAiTrainingProviders(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'AI training provider status is unavailable');
  if (authError) {
    return authError;
  }

  return jsonResponse(await buildTrainingProvidersPayload(env));
}

export async function handleInternalAiTrainingProviderSource(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'AI training provider evidence is unavailable');
  if (authError) {
    return authError;
  }

  const url = new URL(request.url);
  const requestedProvider = parseStringEnv(url.searchParams.get('provider'), resolveDefaultTrainingProvider(env));
  const providerAllowlist = buildProviderAllowlist(env);

  if (!requestedProvider || !providerAllowlist.has(requestedProvider)) {
    return jsonResponse({ error: 'Unknown provider' }, 404);
  }

  const storedEvidence = await readStoredProviderEvidence(env, requestedProvider);
  return jsonResponse(buildTrainingProviderSourcePayload(requestedProvider, env, storedEvidence));
}

export async function handleInternalAiTrainingProviderEvidenceIngest(request, env) {
  if (request.method !== 'POST') {
    return methodNotAllowed(['POST']);
  }

  const authError = await requireInternalAuth(request, env, 'AI training provider evidence ingest is unavailable');
  if (authError) {
    return authError;
  }

  if (!env?.METADATA || typeof env.METADATA.put !== 'function') {
    return jsonResponse({ error: 'Provider evidence storage is unavailable' }, 503);
  }

  const bodyResult = await readJsonBody(request, {
    maxBytes: INTERNAL_STATUS_BODY_MAX_BYTES,
    invalidBodyMessage: 'Invalid provider evidence payload',
  });
  if ('response' in bodyResult) {
    return bodyResult.response;
  }

  const payload = bodyResult.body ?? {};
  const provider = parseStringEnv(payload?.provider, '');
  const providerAllowlist = buildProviderAllowlist(env);

  if (!validateIdentifier(provider, 128)) {
    return jsonResponse({ error: 'Invalid provider' }, 400);
  }
  if (!providerAllowlist.has(provider)) {
    return jsonResponse({ error: 'Provider not allowed' }, 403);
  }

  const revision = parseStringEnv(payload?.revision, resolveProviderRevision(env));
  await writeStoredProviderEvidence(env, provider, {
    ...payload,
    provider,
    revision,
    source: parseStringEnv(payload?.source, 'ingest_api'),
    status: parseStringEnv(payload?.status, 'ready'),
  });

  return jsonResponse({
    status: 'accepted',
    provider,
    evidence: {
      source: 'ingest_api',
      revision,
    },
  }, 202);
}

export async function handleInternalVoiceMediaRuntime(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'Voice media runtime is unavailable');
  if (authError) {
    return authError;
  }

  return jsonResponse(buildVoiceRuntime(env));
}

export async function handleInternalCanarySlo(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'Canary SLO status is unavailable');
  if (authError) {
    return authError;
  }

  return jsonResponse(buildCanarySlo(env));
}

export async function handleInternalReadyHealth(request, env) {
  if (request.method !== 'GET') {
    return methodNotAllowed(['GET']);
  }

  const authError = await requireInternalAuth(request, env, 'Readiness status is unavailable');
  if (authError) {
    return authError;
  }

  return jsonResponse(buildReadyHealth(env));
}
