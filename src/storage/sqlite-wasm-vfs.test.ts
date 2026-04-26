import 'fake-indexeddb/auto';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@sqlite.org/sqlite-wasm', () => ({
  default: vi.fn(),
}));

import { SQLiteWASMStorage } from './sqlite-wasm-vfs';

describe('SQLiteWASMStorage', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('re-queues failed cloud page batches instead of dropping them', async () => {
    const storage = new SQLiteWASMStorage();
    const storageInternal = storage as unknown as {
      cloudClient: { batchWritePages(writes: Array<[string, Uint8Array]>): Promise<void> };
      queueCloudWrite(filename: string, pageNumber: number, data: Uint8Array): void;
      flushCloudWrites(): Promise<void>;
      writeQueue: Map<string, Uint8Array>;
    };

    storageInternal.cloudClient = {
      batchWritePages: vi
        .fn()
        .mockRejectedValueOnce(new Error('network down'))
        .mockResolvedValueOnce(undefined),
    };

    storageInternal.queueCloudWrite('db.sqlite', 1, new Uint8Array([1, 2, 3]));

    await expect(storageInternal.flushCloudWrites()).rejects.toThrow('network down');
    expect(Array.from(storageInternal.writeQueue.keys())).toEqual(['db.sqlite_1']);

    await storageInternal.flushCloudWrites();
    expect(storageInternal.writeQueue.size).toBe(0);
  });

  it('fails closed when the pending cloud write queue is already saturated', () => {
    const storage = new SQLiteWASMStorage({ maxPendingCloudWrites: 1 });
    const storageInternal = storage as unknown as {
      flushInFlight: boolean;
      writeQueue: Map<string, Uint8Array>;
      queueCloudWrite(filename: string, pageNumber: number, data: Uint8Array): void;
    };

    storageInternal.flushInFlight = true;
    storageInternal.writeQueue.set('db.sqlite_1', new Uint8Array([1]));

    expect(() => {
      storageInternal.queueCloudWrite('db.sqlite', 2, new Uint8Array([2]));
    }).toThrow('Pending cloud write queue capacity exhausted');
  });
});
