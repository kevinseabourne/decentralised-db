import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { RealtimeSync } from './realtime';

class FakeWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static instances: FakeWebSocket[] = [];

  onopen?: (event: unknown) => void | Promise<void>;
  onmessage?: (event: { data: string }) => void | Promise<void>;
  onerror?: (event: unknown) => void;
  onclose?: (event: unknown) => void;
  readyState = FakeWebSocket.CONNECTING;
  readonly sentMessages: string[] = [];
  readonly protocols?: string | string[];

  constructor(public readonly url: string, protocols?: string | string[]) {
    this.protocols = protocols;
    FakeWebSocket.instances.push(this);
  }

  send(message: string): void {
    if (this.readyState !== FakeWebSocket.OPEN) {
      throw new Error('WebSocket is not open');
    }

    this.sentMessages.push(message);
  }

  async emitOpen(): Promise<void> {
    this.readyState = FakeWebSocket.OPEN;
    await this.onopen?.({ type: 'open' });
  }

  async emitMessage(message: unknown): Promise<void> {
    await this.onmessage?.({ data: JSON.stringify(message) });
  }

  close(): void {
    if (this.readyState === FakeWebSocket.CLOSED || this.readyState === FakeWebSocket.CLOSING) {
      return;
    }

    this.readyState = FakeWebSocket.CLOSING;
    queueMicrotask(() => {
      this.readyState = FakeWebSocket.CLOSED;
      this.onclose?.({ type: 'close' });
    });
  }
}

describe('RealtimeSync auth flow', () => {
  const originalWebSocket = globalThis.WebSocket;
  const mutableGlobal = globalThis as unknown as { WebSocket?: typeof WebSocket };

  beforeEach(() => {
    FakeWebSocket.instances = [];
    vi.useFakeTimers();
    mutableGlobal.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
  });

  afterEach(() => {
    if (originalWebSocket) {
      mutableGlobal.WebSocket = originalWebSocket;
    } else {
      delete mutableGlobal.WebSocket;
    }

    vi.restoreAllMocks();
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
  });

  it('sends bearer tokens in the websocket subprotocol instead of the websocket URL by default', async () => {
    const sync = new RealtimeSync('wss://sync.example.com');
    const connectPromise = sync.connect('session-token');

    const socket = FakeWebSocket.instances[0];
    if (!socket) {
      throw new Error('Expected connect() to create a websocket');
    }

    expect(socket.url).toBe('wss://sync.example.com/ws');
    expect(socket.protocols).toEqual([
      'decentraliseddb.v1',
      'auth.session-token',
    ]);

    sync.subscribe('documents', vi.fn());

    await socket.emitOpen();
    await connectPromise;

    expect(socket.sentMessages).toEqual([
      JSON.stringify({ type: 'subscribe', documentId: 'documents' }),
    ]);
  });

  it('rejects legacy query auth and requires message auth', async () => {
    const sync = new RealtimeSync('wss://sync.example.com');
    await expect(sync.connect({ token: 'legacy-token', mode: 'query' })).rejects.toThrow(
      'Realtime query-token auth is no longer supported; use message auth instead',
    );
    expect(FakeWebSocket.instances).toHaveLength(0);
  });

  it('treats auth-failure as terminal and does not reconnect automatically', async () => {
    const sync = new RealtimeSync('wss://sync.example.com');
    const connectPromise = sync.connect('bad-token');

    const socket = FakeWebSocket.instances[0];
    if (!socket) {
      throw new Error('Expected connect() to create a websocket');
    }

    await socket.emitOpen();
    await connectPromise;
    await socket.emitMessage({ type: 'auth-failure', reason: 'invalid token' });
    await Promise.resolve();
    await vi.advanceTimersByTimeAsync(6000);

    expect(FakeWebSocket.instances).toHaveLength(1);
  });

  it('replaces the previous socket cleanly and preserves the realtime operation envelope', async () => {
    const sync = new RealtimeSync('wss://sync.example.com');
    const firstConnect = sync.connect('first-token');

    const firstSocket = FakeWebSocket.instances[0];
    if (!firstSocket) {
      throw new Error('Expected first connect() to create a websocket');
    }

    await firstSocket.emitOpen();
    await firstConnect;

    const secondConnect = sync.connect('second-token');
    expect(firstSocket.readyState).toBe(FakeWebSocket.CLOSING);

    const secondSocket = FakeWebSocket.instances[1];
    if (!secondSocket) {
      throw new Error('Expected second connect() to replace the websocket');
    }

    expect(secondSocket.sentMessages).toEqual([]);

    sync.sendOperation({
      type: 'update',
      documentId: 'positions',
      data: { symbol: 'AAPL' },
      timestamp: 123456,
      userId: 'user-1',
    });

    expect(secondSocket.sentMessages).toEqual([]);

    await secondSocket.emitOpen();
    await secondConnect;

    expect(secondSocket.sentMessages).toEqual([
      JSON.stringify({
        type: 'operation',
        operationType: 'update',
        documentId: 'positions',
        data: { symbol: 'AAPL' },
        timestamp: 123456,
        userId: 'user-1',
      }),
    ]);
  });

  it('drops queued messages from the previous auth context before reconnecting with a new token', async () => {
    const sync = new RealtimeSync('wss://sync.example.com');
    const firstConnect = sync.connect('first-token');

    const firstSocket = FakeWebSocket.instances[0];
    if (!firstSocket) {
      throw new Error('Expected first connect() to create a websocket');
    }

    sync.subscribe('documents', vi.fn());
    sync.sendOperation({
      type: 'update',
      documentId: 'documents',
      data: { stale: true },
      timestamp: 1,
      userId: 'user-a',
    });

    const secondConnect = sync.connect('second-token');
    const secondSocket = FakeWebSocket.instances[1];
    if (!secondSocket) {
      throw new Error('Expected second connect() to replace the websocket');
    }

    await secondSocket.emitOpen();
    await secondConnect;

    expect(secondSocket.sentMessages).toEqual([
      JSON.stringify({ type: 'subscribe', documentId: 'documents' }),
    ]);
  });

  it('caps the offline realtime queue to avoid unbounded memory growth', async () => {
    const sync = new RealtimeSync('wss://sync.example.com', {
      maxQueuedMessages: 2,
    });
    const connectPromise = sync.connect('session-token');

    const socket = FakeWebSocket.instances[0];
    if (!socket) {
      throw new Error('Expected connect() to create a websocket');
    }

    sync.sendOperation({
      type: 'update',
      documentId: 'doc-1',
      data: { value: 1 },
      timestamp: 1,
      userId: 'user-1',
    });
    sync.sendOperation({
      type: 'update',
      documentId: 'doc-2',
      data: { value: 2 },
      timestamp: 2,
      userId: 'user-1',
    });
    sync.sendOperation({
      type: 'update',
      documentId: 'doc-3',
      data: { value: 3 },
      timestamp: 3,
      userId: 'user-1',
    });

    await socket.emitOpen();
    await connectPromise;

    expect(socket.sentMessages).toEqual([
      JSON.stringify({
        type: 'operation',
        operationType: 'update',
        documentId: 'doc-2',
        data: { value: 2 },
        timestamp: 2,
        userId: 'user-1',
      }),
      JSON.stringify({
        type: 'operation',
        operationType: 'update',
        documentId: 'doc-3',
        data: { value: 3 },
        timestamp: 3,
        userId: 'user-1',
      }),
    ]);
  });

  it('uses bounded exponential backoff for reconnect attempts', async () => {
    const sync = new RealtimeSync('wss://sync.example.com', {
      reconnectInterval: 1000,
      maxReconnectInterval: 4000,
    });
    const firstConnect = sync.connect('session-token');

    const firstSocket = FakeWebSocket.instances[0];
    if (!firstSocket) {
      throw new Error('Expected connect() to create a websocket');
    }

    await firstSocket.emitOpen();
    await firstConnect;

    firstSocket.close();
    await Promise.resolve();

    await vi.advanceTimersByTimeAsync(999);
    expect(FakeWebSocket.instances).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeWebSocket.instances).toHaveLength(2);

    const secondSocket = FakeWebSocket.instances[1];
    if (!secondSocket) {
      throw new Error('Expected reconnect() to create a second websocket');
    }

    secondSocket.close();
    await Promise.resolve();

    await vi.advanceTimersByTimeAsync(1999);
    expect(FakeWebSocket.instances).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(FakeWebSocket.instances).toHaveLength(3);
  });

  it('cancels a scheduled reconnect during disconnect so stale auth cannot revive the socket', async () => {
    const sync = new RealtimeSync('wss://sync.example.com', {
      reconnectInterval: 1000,
    });
    const firstConnect = sync.connect('session-token');

    const firstSocket = FakeWebSocket.instances[0];
    if (!firstSocket) {
      throw new Error('Expected connect() to create a websocket');
    }

    await firstSocket.emitOpen();
    await firstConnect;

    firstSocket.close();
    await Promise.resolve();

    await sync.disconnect();
    await vi.advanceTimersByTimeAsync(5_000);

    expect(FakeWebSocket.instances).toHaveLength(1);
  });
});
