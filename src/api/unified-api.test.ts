import 'fake-indexeddb/auto';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const cloudWriteMock = vi.fn();
const getCloudMetricsMock = vi.fn(() => ({ writes: 0 }));
const sendToPeerMock = vi.fn();
const broadcastToUserDevicesMock = vi.fn();
const getUserPeersMock = vi.fn(async () => []);
const getP2PStatusMock = vi.fn(() => ({ connectedPeers: 0 }));

vi.mock('../services/dual-write-service', () => ({
  DualWriteService: class MockDualWriteService {
    write = cloudWriteMock;
    getMetrics = getCloudMetricsMock;
  },
}));

vi.mock('../services/p2p-sync-service', () => ({
  P2PSyncService: class MockP2PSyncService {
    broadcastToUserDevices = broadcastToUserDevicesMock;
    getUserPeers = getUserPeersMock;
    sendToPeer = sendToPeerMock;
    getStatus = getP2PStatusMock;
  },
}));

vi.mock('../../cloudflare-workers/src/handlers/sdk-security', () => ({
  authenticateRequest: vi.fn(),
  jsonResponse: (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    }),
}));

import apiHandler, { UNIFIED_API_MAX_BODY_BYTES, UnifiedAPI } from './unified-api';
import { authenticateRequest } from '../../cloudflare-workers/src/handlers/sdk-security';

function buildEnv() {
  return {
    D1: {},
    R2: {},
    SCYLLA_ENABLED: 'false',
  };
}

function deleteDatabase(name: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => resolve();
  });
}

function readIndexedDbRecordCount(): Promise<number> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('DecentralisedDB', 1);
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      const db = request.result;
      const tx = db.transaction(['data'], 'readonly');
      const store = tx.objectStore('data');
      const countRequest = store.count();
      countRequest.onsuccess = () => resolve(countRequest.result);
      countRequest.onerror = () => reject(countRequest.error);
      tx.oncomplete = () => db.close();
      tx.onerror = () => db.close();
    };
  });
}

describe('UnifiedAPI', () => {
  beforeEach(async () => {
    vi.mocked(authenticateRequest).mockResolvedValue({
      claims: { sub: 'user-1' },
    } as Awaited<ReturnType<typeof authenticateRequest>>);
    cloudWriteMock.mockReset();
    cloudWriteMock.mockResolvedValue({ ok: true });
    getCloudMetricsMock.mockClear();
    sendToPeerMock.mockReset();
    broadcastToUserDevicesMock.mockReset();
    getUserPeersMock.mockReset();
    getUserPeersMock.mockResolvedValue([]);
    getP2PStatusMock.mockClear();
    await deleteDatabase('DecentralisedDB');
  });

  afterEach(() => {
    delete (globalThis as typeof globalThis & { window?: unknown }).window;
    delete (globalThis as typeof globalThis & { DEVICE_ID?: string }).DEVICE_ID;
  });

  it('waits for IndexedDB writes to commit before returning local write results', async () => {
    (globalThis as typeof globalThis & { window?: unknown }).window = {};
    const api = new UnifiedAPI({
      env: buildEnv(),
      mode: 'local',
    });

    const result = await api.write(
      { value: 'local-record' },
      { source: 'local', syncMode: 'offline', userId: 'user-1' }
    );

    expect(result).toMatchObject({
      success: true,
      location: 'local_only',
      syncStatus: 'disabled',
    });
    await expect(readIndexedDbRecordCount()).resolves.toBe(1);
  });

  it('uses waitUntil for eventual cloud backup instead of detached timers', async () => {
    (globalThis as typeof globalThis & { window?: unknown }).window = {};
    const waitUntil = vi.fn();
    const api = new UnifiedAPI({
      env: {
        ...buildEnv(),
        PEER_ID: 'peer-1',
        SIGNAL_SERVER: 'wss://signal.example.com',
        P2P_ENCRYPTION_KEY: 'a'.repeat(32),
      },
      mode: 'p2p',
      executionContext: { waitUntil },
      p2pScope: 'user-1',
    });

    const result = await api.write(
      { value: 'p2p-record' },
      { source: 'p2p', syncMode: 'eventual', userId: 'user-1' }
    );

    expect(result).toMatchObject({
      success: true,
      location: 'p2p',
      syncStatus: 'scheduled',
    });
    expect(waitUntil).toHaveBeenCalledTimes(1);

    const scheduledWrite = waitUntil.mock.calls[0]?.[0] as Promise<unknown>;
    await scheduledWrite;

    expect(cloudWriteMock).toHaveBeenCalledWith(
      'data',
      expect.objectContaining({
        ownerUserId: 'user-1',
        syncSource: 'p2p_eventual',
      })
    );
  });

  it('fails closed when local SQLite persistence is unavailable in non-browser runtimes', async () => {
    const api = new UnifiedAPI({
      env: buildEnv(),
      mode: 'local',
    });

    await expect(
      api.write({ value: 'desktop-record' }, { source: 'local', syncMode: 'offline', userId: 'user-1' })
    ).rejects.toThrow('Local SQLite persistence is not implemented for this runtime');
  });

  it('fails closed when P2P mode is missing a secure encryption key', () => {
    expect(
      () =>
        new UnifiedAPI({
          env: {
            ...buildEnv(),
            PEER_ID: 'peer-1',
            SIGNAL_SERVER: 'wss://signal.example.com',
          },
          mode: 'p2p',
          p2pScope: 'user-1',
        })
    ).toThrow('P2P sync requires a configured P2P_ENCRYPTION_KEY');
  });

  it('rejects oversized request bodies before routing them through write paths', async () => {
    const response = await apiHandler.fetch(
      new Request('https://api.decentralised-db.com/api/cloud/write', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(UNIFIED_API_MAX_BODY_BYTES + 1),
        },
        body: JSON.stringify({ value: 'x' }),
      }),
      buildEnv()
    );

    expect(response.status).toBe(413);
    await expect(response.json()).resolves.toMatchObject({
      error: 'Request body too large',
    });
    expect(cloudWriteMock).not.toHaveBeenCalled();
  });

  it('rejects unsupported sync modes instead of silently falling back', async () => {
    const response = await apiHandler.fetch(
      new Request('https://api.decentralised-db.com/api/cloud/write', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Sync-Mode': 'unknown-mode',
        },
        body: JSON.stringify({ value: 'record' }),
      }),
      buildEnv()
    );

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: 'Unsupported sync mode: unknown-mode',
    });
  });

  it('rejects non-object request bodies', async () => {
    const response = await apiHandler.fetch(
      new Request('https://api.decentralised-db.com/api/cloud/write', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(['not-an-object']),
      }),
      buildEnv()
    );

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: 'Request body must be a JSON object',
    });
  });

  it('rejects reserved metadata keys in request bodies', async () => {
    const response = await apiHandler.fetch(
      new Request('https://api.decentralised-db.com/api/cloud/write', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ ownerUserId: 'attacker', value: 'record' }),
      }),
      buildEnv()
    );

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: 'Reserved payload key: ownerUserId',
    });
    expect(cloudWriteMock).not.toHaveBeenCalled();
  });

  it('does not reflect raw backend exception text on unexpected unified API failures', async () => {
    cloudWriteMock.mockRejectedValueOnce(new Error('internal DSN leaked'));

    const response = await apiHandler.fetch(
      new Request('https://api.decentralised-db.com/api/cloud/write', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ value: 'record' }),
      }),
      buildEnv()
    );

    expect(response.status).toBe(500);
    await expect(response.json()).resolves.toEqual({
      error: 'Internal server error',
    });
  });
});
