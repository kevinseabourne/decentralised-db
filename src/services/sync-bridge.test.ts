import { EventEmitter } from 'events';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./dual-write-service', () => ({
  DualWriteService: class MockDualWriteService {},
}));

import { SyncBridge, type LocalSyncStore } from './sync-bridge';

class FakeP2PService extends EventEmitter {
  async getUserPeers(): Promise<Array<{ id: string }>> {
    return [];
  }

  async sendToPeer(): Promise<void> {}

  async broadcastToUserDevices(): Promise<void> {}
}

function createLocalStore(): LocalSyncStore {
  return {
    async save() {},
    async get() {
      return null;
    },
    async delete() {},
    async getChangesSince() {
      return [];
    },
  };
}

describe('SyncBridge', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(JSON.stringify({ success: true, changes: [], timestamp: Date.now() }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      )
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
  });

  it('fails closed without a real local sync adapter', () => {
    expect(
      () =>
        new SyncBridge({
          cloudAPI: 'https://cloud.example.com',
          localDB: {} as LocalSyncStore,
          p2pService: new FakeP2PService() as any,
          cloudService: {} as any,
          userId: 'user-1',
        })
    ).toThrow('SyncBridge requires a localDB adapter with save/get/delete/getChangesSince methods');
  });

  it('deduplicates scheduled retries after sync failures', async () => {
    const bridge = new SyncBridge({
      cloudAPI: 'https://cloud.example.com',
      localDB: createLocalStore(),
      p2pService: new FakeP2PService() as any,
      cloudService: {} as any,
      userId: 'user-1',
      syncInterval: 60000,
    });

    await vi.runAllTicks();

    const bridgeInternal = bridge as unknown as {
      retryTimer?: NodeJS.Timeout;
      handleSyncError(error: unknown): void;
    };
    const timeoutSpy = vi.spyOn(globalThis, 'setTimeout');

    bridgeInternal.handleSyncError(new Error('first failure'));
    bridgeInternal.handleSyncError(new Error('second failure'));

    expect(timeoutSpy).toHaveBeenCalledTimes(1);
    expect(bridgeInternal.retryTimer).toBeDefined();

    bridge.stop();
    timeoutSpy.mockRestore();
  });

  it('bounds the queued cloud-sync backlog and keeps the newest entries', async () => {
    const bridge = new SyncBridge({
      cloudAPI: 'https://cloud.example.com',
      localDB: createLocalStore(),
      p2pService: new FakeP2PService() as any,
      cloudService: {} as any,
      userId: 'user-1',
      syncInterval: 60000,
      maxQueuedChanges: 2,
    });

    await vi.runAllTicks();

    const bridgeInternal = bridge as unknown as {
      changeQueue: Map<string, { id: string }>;
      queueForCloudSync(change: { id: string }): void;
    };

    bridgeInternal.queueForCloudSync({ id: 'change-1' });
    bridgeInternal.queueForCloudSync({ id: 'change-2' });
    bridgeInternal.queueForCloudSync({ id: 'change-3' });

    expect(Array.from(bridgeInternal.changeQueue.keys())).toEqual(['change-2', 'change-3']);

    bridge.stop();
  });

  it('keeps only failed queued cloud changes after a partial push failure', async () => {
    const bridge = new SyncBridge({
      cloudAPI: 'https://cloud.example.com',
      localDB: createLocalStore(),
      p2pService: new FakeP2PService() as any,
      cloudService: {} as any,
      userId: 'user-1',
      syncInterval: 60000,
    });

    await vi.runAllTicks();
    vi.mocked(fetch).mockImplementation(async (url: string | URL | Request) => {
      if (String(url).endsWith('/api/sync/push')) {
        return new Response(JSON.stringify({ success: false, failures: ['change-2'], timestamp: 2000 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response(JSON.stringify({ success: true, changes: [], timestamp: 1000 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const bridgeInternal = bridge as unknown as {
      changeQueue: Map<string, { id: string; retryCount?: number }>;
      syncState: { pendingCloudChanges: Array<{ id: string }> };
      queueForCloudSync(change: { id: string }): void;
      pushToCloud(): Promise<void>;
    };

    bridgeInternal.queueForCloudSync({ id: 'change-1' });
    bridgeInternal.queueForCloudSync({ id: 'change-2' });

    await bridgeInternal.pushToCloud();

    expect(Array.from(bridgeInternal.changeQueue.keys())).toEqual(['change-2']);
    expect(bridgeInternal.changeQueue.get('change-2')?.retryCount).toBe(1);
    expect(bridgeInternal.syncState.pendingCloudChanges.map(change => change.id)).toEqual(['change-2']);

    bridge.stop();
  });

  it('ignores stale cloud pull responses instead of moving lastCloudSync backward', async () => {
    const save = vi.fn(async () => undefined);
    vi.mocked(fetch).mockImplementationOnce(() => new Promise<Response>(() => {}));
    const bridge = new SyncBridge({
      cloudAPI: 'https://cloud.example.com',
      localDB: {
        ...createLocalStore(),
        save,
      },
      p2pService: new FakeP2PService() as any,
      cloudService: {} as any,
      userId: 'user-1',
      syncInterval: 60000,
    });

    save.mockClear();
    vi.mocked(fetch).mockResolvedValue(new Response(JSON.stringify({
      success: true,
      changes: [{ id: 'stale-doc', operation: 'insert', version: 1, data: { title: 'old' } }],
      timestamp: 1000,
    }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    }));

    const bridgeInternal = bridge as unknown as {
      syncState: { lastCloudSync: number };
      pullFromCloud(): Promise<void>;
    };
    bridgeInternal.syncState.lastCloudSync = 2000;

    await bridgeInternal.pullFromCloud();

    expect(save).not.toHaveBeenCalled();
    expect(bridgeInternal.syncState.lastCloudSync).toBe(2000);

    bridge.stop();
  });

  it('removes P2P listeners and pending retry work on stop', async () => {
    const p2p = new FakeP2PService();
    const bridge = new SyncBridge({
      cloudAPI: 'https://cloud.example.com',
      localDB: createLocalStore(),
      p2pService: p2p as any,
      cloudService: {} as any,
      userId: 'user-1',
      syncInterval: 60000,
    });

    await vi.runAllTicks();

    const bridgeInternal = bridge as unknown as {
      retryTimer?: NodeJS.Timeout;
      handleSyncError(error: unknown): void;
    };
    bridgeInternal.handleSyncError(new Error('retry me'));
    expect(p2p.listenerCount('data_update')).toBe(1);
    expect(p2p.listenerCount('sync_request')).toBe(1);
    expect(bridgeInternal.retryTimer).toBeDefined();

    bridge.stop();

    expect(p2p.listenerCount('data_update')).toBe(0);
    expect(p2p.listenerCount('sync_request')).toBe(0);
    expect(bridgeInternal.retryTimer).toBeUndefined();
  });
});
