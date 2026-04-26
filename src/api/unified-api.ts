/**
 * Unified API - Handles Cloud, Local, and P2P Database Sync
 * Three distinct paths for different use cases
 */

import { DualWriteService } from '../services/dual-write-service';
import { P2PSyncService } from '../services/p2p-sync-service';
import { authenticateRequest, jsonResponse } from '../../cloudflare-workers/src/handlers/sdk-security';

interface ExecutionContextLike {
  waitUntil?(promise: Promise<unknown>): void;
}

class UnifiedApiValidationError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message);
    this.name = 'UnifiedApiValidationError';
  }
}

const ALLOWED_SYNC_MODES = new Set<APIConfig['mode']>(['cloud', 'local', 'p2p', 'hybrid']);
const FORBIDDEN_PAYLOAD_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const RESERVED_TOP_LEVEL_KEYS = new Set(['ownerUserId', 'timestamp', 'source', 'syncedAt', 'syncSource']);
const MAX_PAYLOAD_DEPTH = 8;
const MAX_PAYLOAD_KEYS = 512;
const MAX_PAYLOAD_ARRAY_LENGTH = 256;
const MAX_PAYLOAD_STRING_LENGTH = 16 * 1024;
export const UNIFIED_API_MAX_BODY_BYTES = 256 * 1024;

function normalizeSyncMode(mode: string | null): APIConfig['mode'] {
  const normalized = (mode ?? 'cloud') as APIConfig['mode'];
  if (!ALLOWED_SYNC_MODES.has(normalized)) {
    throw new UnifiedApiValidationError(400, `Unsupported sync mode: ${mode}`);
  }
  return normalized;
}

function assertValidPayloadValue(
  value: unknown,
  path: string,
  counters: { keys: number },
  depth = 0
): void {
  if (depth > MAX_PAYLOAD_DEPTH) {
    throw new UnifiedApiValidationError(400, `Payload exceeds maximum depth at ${path}`);
  }

  if (
    value === null ||
    typeof value === 'boolean' ||
    (typeof value === 'number' && Number.isFinite(value))
  ) {
    return;
  }

  if (typeof value === 'string') {
    if (value.length > MAX_PAYLOAD_STRING_LENGTH) {
      throw new UnifiedApiValidationError(400, `String field too large at ${path}`);
    }
    return;
  }

  if (Array.isArray(value)) {
    if (value.length > MAX_PAYLOAD_ARRAY_LENGTH) {
      throw new UnifiedApiValidationError(400, `Array field too large at ${path}`);
    }
    for (let index = 0; index < value.length; index += 1) {
      assertValidPayloadValue(value[index], `${path}[${index}]`, counters, depth + 1);
    }
    return;
  }

  if (typeof value !== 'object') {
    throw new UnifiedApiValidationError(400, `Unsupported value type at ${path}`);
  }

  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new UnifiedApiValidationError(400, `Payload must contain plain JSON objects at ${path}`);
  }

  for (const [key, nestedValue] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_PAYLOAD_KEYS.has(key)) {
      throw new UnifiedApiValidationError(400, `Forbidden payload key: ${path}.${key}`);
    }
    counters.keys += 1;
    if (counters.keys > MAX_PAYLOAD_KEYS) {
      throw new UnifiedApiValidationError(400, 'Payload has too many fields');
    }
    assertValidPayloadValue(nestedValue, `${path}.${key}`, counters, depth + 1);
  }
}

async function readValidatedJsonObject(request: Request): Promise<Record<string, unknown>> {
  const declaredLength = request.headers.get('content-length');
  if (declaredLength !== null) {
    const parsedLength = Number.parseInt(declaredLength, 10);
    if (Number.isFinite(parsedLength) && parsedLength > UNIFIED_API_MAX_BODY_BYTES) {
      throw new UnifiedApiValidationError(413, 'Request body too large');
    }
  }

  let rawBody = '';
  const reader = request.body?.getReader();
  if (reader) {
    const decoder = new TextDecoder();
    let totalBytes = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        rawBody += decoder.decode();
        break;
      }
      totalBytes += value.byteLength;
      if (totalBytes > UNIFIED_API_MAX_BODY_BYTES) {
        throw new UnifiedApiValidationError(413, 'Request body too large');
      }
      rawBody += decoder.decode(value, { stream: true });
    }
  } else {
    rawBody = await request.text();
    const bodyBytes = new TextEncoder().encode(rawBody).byteLength;
    if (bodyBytes > UNIFIED_API_MAX_BODY_BYTES) {
      throw new UnifiedApiValidationError(413, 'Request body too large');
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    throw new UnifiedApiValidationError(400, 'Invalid JSON body');
  }

  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
    throw new UnifiedApiValidationError(400, 'Request body must be a JSON object');
  }

  for (const key of Object.keys(parsed as Record<string, unknown>)) {
    if (RESERVED_TOP_LEVEL_KEYS.has(key)) {
      throw new UnifiedApiValidationError(400, `Reserved payload key: ${key}`);
    }
  }

  const counters = { keys: 0 };
  assertValidPayloadValue(parsed, 'payload', counters);
  return parsed as Record<string, unknown>;
}

export interface APIConfig {
  env: any;
  mode: 'cloud' | 'local' | 'p2p' | 'hybrid';
  executionContext?: ExecutionContextLike;
  p2pScope?: string;
}

/**
 * Main API Class - Routes to appropriate database based on context
 */
export class UnifiedAPI {
  private cloudDB: DualWriteService;      // D1 + ScyllaDB (your servers)
  private p2pSync?: P2PSyncService;       // P2P sync between users
  private mode: string;
  private executionContext?: ExecutionContextLike;

  constructor(config: APIConfig) {
    this.mode = config.mode;
    this.executionContext = config.executionContext;

    // Always have cloud connection
    this.cloudDB = new DualWriteService({
      d1: config.env.D1,
      r2: config.env.R2,
      scyllaEnabled: config.env.SCYLLA_ENABLED === 'true',
      scyllaHost: config.env.SCYLLA_HOST,
      scyllaKeyspace: config.env.SCYLLA_KEYSPACE,
      scyllaUsername: config.env.SCYLLA_USERNAME,
      scyllaPassword: config.env.SCYLLA_PASSWORD,
      scyllaCloud: config.env.SCYLLA_CLOUD === 'true'
    });

    // Initialize P2P if in p2p or hybrid mode
    if (config.mode === 'p2p' || config.mode === 'hybrid') {
      const encryptionKey = typeof config.env.P2P_ENCRYPTION_KEY === 'string'
        ? config.env.P2P_ENCRYPTION_KEY
        : '';
      if (encryptionKey.length < 32) {
        throw new UnifiedApiValidationError(503, 'P2P sync requires a configured P2P_ENCRYPTION_KEY');
      }
      if (typeof config.p2pScope !== 'string' || config.p2pScope.trim().length === 0) {
        throw new UnifiedApiValidationError(503, 'P2P sync requires an authenticated scope');
      }
      this.p2pSync = new P2PSyncService({
        peerId: config.env.PEER_ID,
        signalServer: config.env.SIGNAL_SERVER || 'wss://signal.yourdomain.com',
        encryptionKey,
        scope: config.p2pScope,
      });
    }
  }

  /**
   * MAIN WRITE ENDPOINT - Intelligently routes based on context
   */
  async write(data: any, options?: {
    source?: 'api' | 'p2p' | 'local' | 'hybrid';
    syncMode?: 'immediate' | 'eventual' | 'offline';
    userId?: string;
  }): Promise<any> {
    const source = options?.source || 'api';
    const syncMode = options?.syncMode || 'immediate';

    // Determine write strategy based on source
    switch (source) {
      case 'api':
        // Normal API call - write to cloud databases
        return await this.writeToCloud(data, options);
      
      case 'p2p':
        // P2P sync - write locally first, then sync
        return await this.writeP2P(data, options);
      
      case 'local':
        // Local-only write (offline mode)
        return await this.writeLocal(data, options);
      
      default:
        return await this.writeHybrid(data, options);
    }
  }

  /**
   * 1. CLOUD WRITE - Your main API (D1 + ScyllaDB)
   * This is what most users will hit
   */
  private async writeToCloud(data: any, options?: any): Promise<any> {
    console.log('📱 API Write → Cloud (D1 + ScyllaDB)');
    
    // Write to both D1 and ScyllaDB via DualWriteService
    const result = await this.cloudDB.write('data', {
      ...data,
      ownerUserId: options?.userId,
      timestamp: Date.now(),
      source: 'cloud_api'
    });

    // If user has P2P enabled, notify their peers
    if (this.p2pSync && options?.userId) {
      await this.notifyP2PPeers(options.userId, data);
    }

    return {
      success: true,
      location: 'cloud',
      databases: ['D1', 'ScyllaDB'],
      result
    };
  }

  /**
   * 2. P2P WRITE - For local-first/offline apps
   * User's data stays on their device, syncs with their other devices
   */
  private async writeP2P(data: any, options?: any): Promise<any> {
    console.log('💻 P2P Write → Local DB + Peer Sync');
    let backupStatus: 'disabled' | 'scheduled' | 'completed' = 'disabled';
    
    // Write to local database first
    const localResult = await this.writeToLocalDB({
      ...data,
      ownerUserId: options?.userId,
    });
    
    // Sync with user's other devices
    if (this.p2pSync) {
      await this.p2pSync.broadcastToUserDevices({
        type: 'data_update',
        data: {
          ...data,
          ownerUserId: options?.userId,
        },
        timestamp: Date.now(),
        deviceId: this.getDeviceId()
      });
    }

    // Optionally sync to cloud (for backup)
    if (options?.syncMode !== 'offline') {
      backupStatus = await this.syncToCloudEventually(data, options);
    }

    return {
      success: true,
      location: 'p2p',
      localId: localResult.id,
      syncStatus: backupStatus
    };
  }

  /**
   * 3. LOCAL WRITE - Offline-only mode
   * Data never leaves the device
   */
  private async writeLocal(data: any, options?: any): Promise<any> {
    console.log('🔒 Local Write → Device Only (No Sync)');
    
    const result = await this.writeToLocalDB({
      ...data,
      ownerUserId: options?.userId,
    });
    
    return {
      success: true,
      location: 'local_only',
      localId: result.id,
      syncStatus: 'disabled'
    };
  }

  /**
   * 4. HYBRID WRITE - Best of all worlds
   * Writes everywhere for maximum availability
   */
  private async writeHybrid(data: any, options?: any): Promise<any> {
    console.log('🌐 Hybrid Write → Cloud + P2P + Local');
    
    // Parallel writes to all systems
    const [cloudResult, localResult, p2pResult] = await Promise.allSettled([
      this.cloudDB.write('data', { ...data, ownerUserId: options?.userId }),
      this.writeToLocalDB({ ...data, ownerUserId: options?.userId }),
      this.p2pSync?.broadcastToUserDevices({ ...data, ownerUserId: options?.userId })
    ]);

    return {
      success: true,
      location: 'hybrid',
      results: {
        cloud: cloudResult.status,
        local: localResult.status,
        p2p: p2pResult?.status || 'disabled'
      }
    };
  }

  /**
   * Local SQLite/IndexedDB for P2P mode
   */
  private async writeToLocalDB(data: any): Promise<any> {
    // This would use SQLite for mobile or IndexedDB for web
    if (typeof window !== 'undefined') {
      // Browser environment - use IndexedDB
      return await this.writeToIndexedDB(data);
    } else {
      // Node/Mobile environment - use SQLite
      return await this.writeToSQLite(data);
    }
  }

  private async writeToIndexedDB(data: any): Promise<any> {
    // IndexedDB implementation for browser
    const db = await this.openIndexedDB();
    try {
      const tx = db.transaction(['data'], 'readwrite');
      const store = tx.objectStore('data');
      const id = crypto.randomUUID();

      await new Promise<void>((resolve, reject) => {
        const request = store.put({ id, ...data, timestamp: Date.now() });
        request.onerror = () => reject(request.error);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
      });

      return { id, status: 'stored_locally' };
    } finally {
      db.close();
    }
  }

  private async writeToSQLite(data: any): Promise<any> {
    void data;
    throw new Error('Local SQLite persistence is not implemented for this runtime');
  }

  /**
   * Notify P2P peers about updates
   */
  private async notifyP2PPeers(userId: string, data: any): Promise<void> {
    if (!this.p2pSync) return;
    
    // Find user's other devices
    const peers = await this.p2pSync.getUserPeers(userId);
    
    // Send update to each peer
    for (const peer of peers) {
      await this.p2pSync.sendToPeer(peer.id, {
        type: 'data_update',
        data: data,
        timestamp: Date.now()
      });
    }
  }

  /**
   * Eventually sync local changes to cloud
   */
  private async syncToCloudEventually(
    data: any,
    options?: any
  ): Promise<'scheduled' | 'completed'> {
    const writeTask = this.cloudDB.write('data', {
      ...data,
      ownerUserId: options?.userId,
      syncedAt: Date.now(),
      syncSource: 'p2p_eventual'
    }).then(() => {
      console.log('✅ Background sync to cloud completed');
    }).catch((error) => {
      console.error('Background sync failed:', error);
      throw error;
    });

    if (this.executionContext?.waitUntil) {
      this.executionContext.waitUntil(writeTask);
      return 'scheduled';
    }

    await writeTask;
    return 'completed';
  }

  /**
   * Get device identifier
   */
  private getDeviceId(): string {
    const runtime = globalThis as typeof globalThis & { DEVICE_ID?: string };
    runtime.DEVICE_ID ||= crypto.randomUUID();
    return runtime.DEVICE_ID;
  }

  getCloudMetrics() {
    return this.cloudDB.getMetrics();
  }

  getP2PStatus() {
    return this.p2pSync?.getStatus() || 'disabled';
  }

  private async openIndexedDB(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open('DecentralisedDB', 1);
      
      request.onerror = () => reject(request.error);
      request.onsuccess = () => resolve(request.result);
      
      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;
        if (!db.objectStoreNames.contains('data')) {
          db.createObjectStore('data', { keyPath: 'id' });
        }
      };
    });
  }
}

/**
 * API ENDPOINTS - Different routes for different sync modes
 */
export default {
  async fetch(
    request: Request,
    env: APIConfig['env'],
    executionContext?: ExecutionContextLike
  ): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const auth = await authenticateRequest(request, env);
    if ('response' in auth && auth.response) {
      return auth.response;
    }
    
    try {
      // Determine API mode from headers or path
      const apiMode = normalizeSyncMode(request.headers.get('X-Sync-Mode'));
      const api = new UnifiedAPI({
        env,
        mode: apiMode as APIConfig['mode'],
        executionContext,
        p2pScope: auth.claims.sub,
      });

      // ===== CLOUD API ENDPOINTS =====
      if (path === '/api/cloud/write') {
        const data = await readValidatedJsonObject(request);
        const result = await api.write(data, {
          source: 'api',
          syncMode: 'immediate',
          userId: auth.claims.sub,
        });
        return jsonResponse(result);
      }

      // ===== P2P API ENDPOINTS =====
      if (path === '/api/p2p/write') {
        if (typeof window === 'undefined') {
          throw new UnifiedApiValidationError(503, 'P2P writes require a local runtime and are unavailable on the server');
        }
        const data = await readValidatedJsonObject(request);
        const result = await api.write(data, {
          source: 'p2p',
          syncMode: 'eventual',
          userId: auth.claims.sub,
        });
        return jsonResponse(result);
      }

      // ===== LOCAL API ENDPOINTS =====
      if (path === '/api/local/write') {
        if (typeof window === 'undefined') {
          throw new UnifiedApiValidationError(503, 'Local writes are unavailable in the server runtime');
        }
        const data = await readValidatedJsonObject(request);
        const result = await api.write(data, {
          source: 'local',
          syncMode: 'offline',
          userId: auth.claims.sub,
        });
        return jsonResponse(result);
      }

      // ===== HYBRID API ENDPOINTS =====
      if (path === '/api/hybrid/write') {
        if (typeof window === 'undefined') {
          throw new UnifiedApiValidationError(503, 'Hybrid writes require a local runtime and are unavailable on the server');
        }
        const data = await readValidatedJsonObject(request);
        const result = await api.write(data, {
          source: 'hybrid',
          syncMode: 'immediate',
          userId: auth.claims.sub,
        });
        return jsonResponse(result);
      }

      // ===== SYNC STATUS ENDPOINT =====
      if (path === '/api/sync/status') {
        return jsonResponse({
          cloud: api.getCloudMetrics(),
          p2p: api.getP2PStatus(),
          mode: apiMode,
          userId: auth.claims.sub,
        });
      }

      return new Response('Not Found', { status: 404 });
    } catch (error) {
      if (error instanceof UnifiedApiValidationError) {
        return jsonResponse({ error: error.message }, error.status);
      }
      return jsonResponse({ error: 'Internal server error' }, 500);
    }
  }
};
