import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { CloudAuthClient, MigrationPhase, TwoFactorMethod } from './cloud-auth';

describe('CloudAuthClient migration subscription', () => {
  const originalFetch = globalThis.fetch;
  const mutableGlobal = globalThis as {
    fetch?: typeof fetch;
  };

  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    if (originalFetch) {
      mutableGlobal.fetch = originalFetch;
    } else {
      delete mutableGlobal.fetch;
    }

    vi.restoreAllMocks();
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
  });

  it('polls authenticated migration progress without putting bearer tokens in the URL', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({
          phase: MigrationPhase.Migrating,
          currentDocument: 1,
          totalDocuments: 4,
          percentComplete: 25,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({
          phase: MigrationPhase.Completed,
          currentDocument: 4,
          totalDocuments: 4,
          percentComplete: 100,
        }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    mutableGlobal.fetch = fetchMock as unknown as typeof fetch;

    const client = new CloudAuthClient('https://api.decentralised-db.com', 'session-token');
    const progressEvents: Array<{ phase: MigrationPhase; percentComplete: number }> = [];

    client.subscribeToMigration('migration-123', (progress) => {
      progressEvents.push({
        phase: progress.phase,
        percentComplete: progress.percentComplete,
      });
    });

    await Promise.resolve();
    await Promise.resolve();

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      'https://api.decentralised-db.com/migration/migration-123/progress',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer session-token',
        }),
      }),
    );

    await vi.advanceTimersByTimeAsync(2_000);

    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      'https://api.decentralised-db.com/migration/migration-123/progress',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer session-token',
        }),
      }),
    );
    expect(progressEvents).toEqual([
      { phase: MigrationPhase.Migrating, percentComplete: 25 },
      { phase: MigrationPhase.Completed, percentComplete: 100 },
    ]);

    await vi.advanceTimersByTimeAsync(4_000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('stops polling after unsubscribe is called', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({
        phase: MigrationPhase.Migrating,
        currentDocument: 1,
        totalDocuments: 10,
        percentComplete: 10,
      }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    mutableGlobal.fetch = fetchMock as unknown as typeof fetch;

    const client = new CloudAuthClient('https://api.decentralised-db.com', 'session-token');
    const unsubscribe = client.subscribeToMigration('migration-456', () => {});

    await Promise.resolve();
    await Promise.resolve();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    unsubscribe();
    await vi.advanceTimersByTimeAsync(5_000);

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('rejects insecure non-loopback transport endpoints', () => {
    expect(() => new CloudAuthClient('http://api.decentralised-db.com')).toThrow(
      'CloudAuthClient requires an https:// endpoint or an http:// loopback endpoint',
    );
  });

  it('sends bearer auth headers for MFA and device-management requests', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValue(new Response(JSON.stringify({ enabled: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ enabled: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
      .mockResolvedValueOnce(new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
      .mockResolvedValueOnce(new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ removed: 1 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }));
    mutableGlobal.fetch = fetchMock as unknown as typeof fetch;

    const client = new CloudAuthClient('https://api.decentralised-db.com', 'session-token');

    await client.enableMFA(TwoFactorMethod.TOTP);
    await client.listDevices();
    await client.listRevokedDevices();
    await client.cleanupRevokedDevices('fresh passphrase');

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      'https://api.decentralised-db.com/auth/mfa/enable',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer session-token',
        }),
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      'https://api.decentralised-db.com/auth/devices',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer session-token',
        }),
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      3,
      'https://api.decentralised-db.com/auth/devices/revoked',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer session-token',
        }),
      }),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      4,
      'https://api.decentralised-db.com/auth/devices/cleanup',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer session-token',
        }),
      }),
    );
  });
});
