import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { P2PSyncService } from './p2p-sync-service';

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

  constructor(public readonly url: string) {
    FakeWebSocket.instances.push(this);
  }

  send(message: string): void {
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
    if (this.readyState === FakeWebSocket.CLOSED) {
      return;
    }

    this.readyState = FakeWebSocket.CLOSED;
    this.onclose?.({ type: 'close' });
  }
}

class FakeRTCDataChannel {
  readyState = 'connecting';
  onopen?: () => void;
  onmessage?: (event: { data: string }) => void | Promise<void>;
  send = vi.fn();
  close = vi.fn(() => {
    this.readyState = 'closed';
  });

  constructor(public readonly label = 'sync') {}

  emitOpen(): void {
    this.readyState = 'open';
    this.onopen?.();
  }
}

class FakeRTCPeerConnection {
  static instances: FakeRTCPeerConnection[] = [];

  onicecandidate?: (event: { candidate: unknown }) => void;
  ondatachannel?: (event: { channel: RTCDataChannel }) => void;
  createDataChannel = vi.fn((label: string) => new FakeRTCDataChannel(label) as unknown as RTCDataChannel);
  createOffer = vi.fn(async () => ({ type: 'offer', sdp: 'fake-offer' }));
  createAnswer = vi.fn(async () => ({ type: 'answer', sdp: 'fake-answer' }));
  setLocalDescription = vi.fn(async () => undefined);
  setRemoteDescription = vi.fn(async () => undefined);
  addIceCandidate = vi.fn(async () => undefined);
  close = vi.fn();

  constructor(public readonly configuration: unknown) {
    FakeRTCPeerConnection.instances.push(this);
  }

  emitDataChannel(channel: RTCDataChannel): void {
    this.ondatachannel?.({ channel });
  }
}

describe('P2PSyncService secure signaling registration', () => {
  const originalWebSocket = globalThis.WebSocket;
  const originalRTCPeerConnection = globalThis.RTCPeerConnection;
  const mutableGlobal = globalThis as unknown as {
    WebSocket?: typeof WebSocket;
    RTCPeerConnection?: typeof RTCPeerConnection;
  };

  beforeEach(() => {
    FakeWebSocket.instances = [];
    FakeRTCPeerConnection.instances = [];
    vi.useFakeTimers();
    mutableGlobal.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
    mutableGlobal.RTCPeerConnection = FakeRTCPeerConnection as unknown as typeof RTCPeerConnection;
  });

  afterEach(async () => {
    if (originalWebSocket) {
      mutableGlobal.WebSocket = originalWebSocket;
    } else {
      delete mutableGlobal.WebSocket;
    }
    if (originalRTCPeerConnection) {
      mutableGlobal.RTCPeerConnection = originalRTCPeerConnection;
    } else {
      delete mutableGlobal.RTCPeerConnection;
    }

    vi.runOnlyPendingTimers();
    vi.useRealTimers();
  });

  it('closes and retries after a malformed registration challenge', async () => {
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const serviceInternal = service as unknown as {
      peerId: string;
      signalingIdentity: { nodeId: string; publicKey: string; privateKey: string };
      connectToSignalServer(serverUrl: string): Promise<void>;
    };
    serviceInternal.peerId = 'node_expected';
    serviceInternal.signalingIdentity = {
      nodeId: 'node_expected',
      publicKey: 'public-key',
      privateKey: 'private-key',
    };

    const connectionAttempt = serviceInternal.connectToSignalServer('wss://signal.test');
    await Promise.resolve();

    const firstSocket = FakeWebSocket.instances[0];
    if (!firstSocket) {
      throw new Error('Expected the initial signaling connection to create a socket');
    }

    await firstSocket.emitOpen();
    expect(JSON.parse(firstSocket.sentMessages[0])).toMatchObject({
      type: 'register-init',
      nodeId: 'node_expected',
      publicKey: 'public-key',
    });

    await firstSocket.emitMessage({
      type: 'register-challenge',
      nodeId: 'wrong-node',
      challenge: 'challenge',
      challengeIssuedAt: 1,
      challengeExpiresAt: 2,
      timestamp: Date.now(),
    });

    await expect(connectionAttempt).rejects.toThrow('Signaling challenge payload is invalid or mismatched');
    expect(firstSocket.readyState).toBe(FakeWebSocket.CLOSED);

    await vi.advanceTimersByTimeAsync(5000);
    expect(FakeWebSocket.instances).toHaveLength(2);

    await service.close();
  });

  it('rejects insecure remote ws:// signaling endpoints', async () => {
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const serviceInternal = service as unknown as {
      connectToSignalServer(serverUrl: string): Promise<void>;
    };

    await expect(serviceInternal.connectToSignalServer('ws://signal.test')).rejects.toThrow(
      'P2P signaling requires a wss:// endpoint or a ws:// loopback endpoint'
    );
    expect(FakeWebSocket.instances).toHaveLength(0);

    await service.close();
  });

  it('binds the answerer to the remote data channel created by the offerer', async () => {
    const service = new P2PSyncService({});
    const serviceInternal = service as unknown as {
      peers: Map<string, { dataChannel?: RTCDataChannel }>;
      handleOffer(message: { from: string; offer: RTCSessionDescriptionInit; publicKey: string }): Promise<void>;
    };

    await serviceInternal.handleOffer({
      from: 'peer-a',
      offer: { type: 'offer', sdp: 'fake-offer' },
      publicKey: 'peer-a-public-key',
    });

    const connection = FakeRTCPeerConnection.instances[0];
    if (!connection) {
      throw new Error('Expected handleOffer to create a peer connection');
    }
    expect(connection.createDataChannel).not.toHaveBeenCalled();

    const remoteChannel = new FakeRTCDataChannel() as unknown as RTCDataChannel;
    connection.emitDataChannel(remoteChannel);
    (remoteChannel as unknown as FakeRTCDataChannel).emitOpen();

    expect(serviceInternal.peers.get('peer-a')?.dataChannel).toBe(remoteChannel);

    await service.close();
  });

  it('encrypts payloads and preserves encrypted gossip envelopes', async () => {
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const serviceInternal = service as unknown as {
      peers: Map<string, unknown>;
      encrypt(data: unknown): Promise<string>;
      decrypt(payload: string): Promise<unknown>;
      handleP2PMessage(
        peerId: string,
        message: { type: 'data_update'; data: string; timestamp: number; deviceId: string; publicKey: string; signature: string }
      ): Promise<void>;
      prepareOutgoingMessage(message: { type: 'data_update'; data: unknown; timestamp: number; deviceId: string }): Promise<{
        type: 'data_update';
        data: string;
        timestamp: number;
        deviceId: string;
        publicKey: string;
        signature: string;
      }>;
    };
    const emitSpy = vi.fn();
    service.on('data_update', emitSpy);

    const payload = { secret: 'top-secret', counter: 7 };
    const signedMessage = await serviceInternal.prepareOutgoingMessage({
      type: 'data_update',
      data: payload,
      timestamp: Date.now(),
      deviceId: 'source-peer',
    });
    const encrypted = signedMessage.data;
    const sourcePeerId = signedMessage.deviceId;

    const targetPeer = {
      id: 'target-peer',
      lastSeen: Date.now(),
      dataChannel: {
        readyState: 'open',
        close: vi.fn(),
        send: vi.fn(),
      },
    };

    serviceInternal.peers = new Map<string, unknown>([
      [sourcePeerId, { id: sourcePeerId, lastSeen: Date.now() }],
      ['target-peer', targetPeer],
    ]);

    expect(encrypted).not.toContain('top-secret');

    await serviceInternal.handleP2PMessage(sourcePeerId, signedMessage);

    expect(emitSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        peerId: sourcePeerId,
        data: payload,
      })
    );

    expect(targetPeer.dataChannel.send).toHaveBeenCalledTimes(1);
    const forwarded = JSON.parse(targetPeer.dataChannel.send.mock.calls[0][0]) as { data: string };
    expect(forwarded.data).toBe(encrypted);
    await expect(serviceInternal.decrypt(forwarded.data)).resolves.toEqual(payload);

    const tampered = `${encrypted.slice(0, -1)}${encrypted.endsWith('A') ? 'B' : 'A'}`;
    await expect(serviceInternal.decrypt(tampered)).rejects.toThrow('Failed to decrypt P2P sync payload');

    await service.close();
  });

  it('rejects replayed and stale signed peer updates', async () => {
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const serviceInternal = service as unknown as {
      peers: Map<string, unknown>;
      handleP2PMessage(peerId: string, message: { type: 'data_update'; data: string; timestamp: number; deviceId: string; nonce?: string; publicKey: string; signature: string }): Promise<void>;
      prepareOutgoingMessage(message: { type: 'data_update'; data: unknown; timestamp: number; deviceId: string }): Promise<{
        type: 'data_update';
        data: string;
        timestamp: number;
        deviceId: string;
        nonce: string;
        publicKey: string;
        signature: string;
      }>;
    };

    const signedMessage = await serviceInternal.prepareOutgoingMessage({
      type: 'data_update',
      data: { value: 'fresh' },
      timestamp: Date.now(),
      deviceId: 'caller-controlled-id',
    });
    serviceInternal.peers = new Map<string, unknown>([[signedMessage.deviceId, { id: signedMessage.deviceId, lastSeen: Date.now() }]]);

    await serviceInternal.handleP2PMessage(signedMessage.deviceId, signedMessage);
    await expect(serviceInternal.handleP2PMessage(signedMessage.deviceId, signedMessage)).rejects.toThrow(
      'P2P message replay detected'
    );

    const staleMessage = await serviceInternal.prepareOutgoingMessage({
      type: 'data_update',
      data: { value: 'stale' },
      timestamp: Date.now() - (11 * 60 * 1000),
      deviceId: signedMessage.deviceId,
    });
    serviceInternal.peers.set(staleMessage.deviceId, { id: staleMessage.deviceId, lastSeen: Date.now() });

    await expect(serviceInternal.handleP2PMessage(staleMessage.deviceId, staleMessage)).rejects.toThrow(
      'P2P message timestamp is too old'
    );

    const futureMessage = await serviceInternal.prepareOutgoingMessage({
      type: 'data_update',
      data: { value: 'future' },
      timestamp: Date.now() + (2 * 60 * 1000),
      deviceId: signedMessage.deviceId,
    });
    serviceInternal.peers.set(futureMessage.deviceId, { id: futureMessage.deviceId, lastSeen: Date.now() });

    await expect(serviceInternal.handleP2PMessage(futureMessage.deviceId, futureMessage)).rejects.toThrow(
      'P2P message timestamp is too far in the future'
    );

    await service.close();
  });

  it('rejects direct data updates signed by a different known peer than the transport sender', async () => {
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const serviceInternal = service as unknown as {
      peers: Map<string, unknown>;
      handleP2PMessage(peerId: string, message: { type: 'data_update'; data: string; timestamp: number; deviceId: string; nonce: string; publicKey: string; signature: string }): Promise<void>;
      prepareOutgoingMessage(message: { type: 'data_update'; data: unknown; timestamp: number; deviceId: string }): Promise<{
        type: 'data_update';
        data: string;
        timestamp: number;
        deviceId: string;
        nonce: string;
        publicKey: string;
        signature: string;
      }>;
    };

    const signedByPeerA = await serviceInternal.prepareOutgoingMessage({
      type: 'data_update',
      data: { value: 'spoofed-direct-update' },
      timestamp: Date.now(),
      deviceId: 'peer-a',
    });
    serviceInternal.peers = new Map<string, unknown>([
      [signedByPeerA.deviceId, { id: signedByPeerA.deviceId, lastSeen: Date.now() }],
      ['peer-b', { id: 'peer-b', lastSeen: Date.now() }],
    ]);

    await expect(serviceInternal.handleP2PMessage('peer-b', signedByPeerA)).rejects.toThrow(
      'P2P data update signer does not match the transport peer'
    );

    await service.close();
  });

  it('requires signed peer updates to carry a nonce inside the signature envelope', async () => {
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const serviceInternal = service as unknown as {
      peers: Map<string, unknown>;
      handleP2PMessage(peerId: string, message: { type: 'data_update'; data: string; timestamp: number; deviceId: string; publicKey: string; signature: string }): Promise<void>;
      prepareOutgoingMessage(message: { type: 'data_update'; data: unknown; timestamp: number; deviceId: string }): Promise<{
        type: 'data_update';
        data: string;
        timestamp: number;
        deviceId: string;
        nonce: string;
        publicKey: string;
        signature: string;
      }>;
    };

    const signedMessage = await serviceInternal.prepareOutgoingMessage({
      type: 'data_update',
      data: { value: 'missing-nonce' },
      timestamp: Date.now(),
      deviceId: 'caller-controlled-id',
    });
    serviceInternal.peers = new Map<string, unknown>([[signedMessage.deviceId, { id: signedMessage.deviceId, lastSeen: Date.now() }]]);
    const { nonce: _nonce, ...missingNonceMessage } = signedMessage;

    await expect(serviceInternal.handleP2PMessage(signedMessage.deviceId, missingNonceMessage)).rejects.toThrow(
      'Missing P2P message nonce'
    );

    await service.close();
  });

  it('bounds queued sync messages per peer to avoid unbounded memory growth', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const service = new P2PSyncService({});
    const serviceInternal = service as unknown as {
      pendingSyncs: Map<string, Array<{ type: string; timestamp: number }>>;
      queueSync(
        peerId: string,
        message: { type: 'data_update' | 'sync_request'; timestamp: number; data?: unknown }
      ): void;
    };

    for (let index = 0; index < 300; index += 1) {
      serviceInternal.queueSync('peer-1', {
        type: 'data_update',
        timestamp: index,
        data: { index },
      });
    }

    const queuedMessages = serviceInternal.pendingSyncs.get('peer-1');
    expect(queuedMessages).toBeDefined();
    expect(queuedMessages).toHaveLength(256);
    expect(queuedMessages?.[0]?.timestamp).toBe(44);
    expect(queuedMessages?.at(-1)?.timestamp).toBe(299);
    expect(warnSpy).toHaveBeenCalled();

    warnSpy.mockRestore();
    await service.close();
  });

  it('drops non-data updates before data updates when pending peer queues overflow', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const service = new P2PSyncService({});
    const serviceInternal = service as unknown as {
      pendingSyncs: Map<string, Array<{ type: string; timestamp: number }>>;
      queueSync(
        peerId: string,
        message: { type: 'data_update' | 'sync_request'; timestamp: number; data?: unknown }
      ): void;
    };

    serviceInternal.queueSync('peer-1', { type: 'sync_request', timestamp: -1 });
    for (let index = 0; index < 255; index += 1) {
      serviceInternal.queueSync('peer-1', {
        type: 'data_update',
        timestamp: index,
        data: { index },
      });
    }
    serviceInternal.queueSync('peer-1', {
      type: 'data_update',
      timestamp: 255,
      data: { index: 255 },
    });

    const queuedMessages = serviceInternal.pendingSyncs.get('peer-1');
    expect(queuedMessages).toHaveLength(256);
    expect(queuedMessages?.some(message => message.type !== 'data_update')).toBe(false);
    expect(queuedMessages?.[0]?.timestamp).toBe(0);
    expect(queuedMessages?.at(-1)?.timestamp).toBe(255);
    expect(warnSpy).toHaveBeenCalled();

    warnSpy.mockRestore();
    await service.close();
  });

  it('drops peers and queued syncs after oversized data-channel frames', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const closeChannel = vi.fn();
    const closeConnection = vi.fn();
    const serviceInternal = service as unknown as {
      peers: Map<string, { id: string; dataChannel: { close: () => void }; connection: { close: () => void } }>;
      pendingSyncs: Map<string, Array<{ type: string; timestamp: number }>>;
      bindPeerDataChannel(peerId: string, dataChannel: FakeRTCDataChannel): void;
    };
    const dataChannel = new FakeRTCDataChannel('sync');
    dataChannel.close = closeChannel;
    serviceInternal.peers.set('peer-1', {
      id: 'peer-1',
      dataChannel: { close: closeChannel },
      connection: { close: closeConnection },
    });
    serviceInternal.pendingSyncs.set('peer-1', [{ type: 'data_update', timestamp: Date.now() }]);
    serviceInternal.bindPeerDataChannel('peer-1', dataChannel);

    await dataChannel.onmessage?.({ data: 'x'.repeat((256 * 1024) + 1) });

    expect(serviceInternal.peers.has('peer-1')).toBe(false);
    expect(serviceInternal.pendingSyncs.has('peer-1')).toBe(false);
    expect(closeChannel).toHaveBeenCalled();
    expect(closeConnection).toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalled();

    warnSpy.mockRestore();
    await service.close();
  });

  it('refuses unsigned data updates from connected peers', async () => {
    const service = new P2PSyncService({ encryptionKey: 'a'.repeat(32) });
    const serviceInternal = service as unknown as {
      handleP2PMessage(
        peerId: string,
        message: { type: 'data_update'; data: unknown; timestamp: number; deviceId: string }
      ): Promise<void>;
    };

    await expect(
      serviceInternal.handleP2PMessage('source-peer', {
        type: 'data_update',
        data: { compromised: true },
        timestamp: Date.now(),
        deviceId: 'source-peer',
      })
    ).rejects.toThrow('Missing P2P message public key');

    await service.close();
  });
});
