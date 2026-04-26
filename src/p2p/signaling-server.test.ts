import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WebSocket, type RawData } from 'ws';

import {
  type RegistrationProofPayload,
  generateNodeIdentity,
  signRegistrationProof,
} from './signaling-auth';
import { SignalingServer } from './signaling-server';
import { P2PSyncManager } from './webrtc-sync';

interface RegisterChallengeMessage {
  type: 'register-challenge';
  challenge: string;
  challengeIssuedAt: number;
  challengeExpiresAt: number;
}

interface RegisterAckMessage {
  type: 'register-ack';
}

async function waitForSocketOpen(socket: WebSocket): Promise<void> {
  if (socket.readyState === WebSocket.OPEN) {
    return;
  }

  await new Promise<void>((resolve, reject) => {
    socket.once('open', () => resolve());
    socket.once('close', (code: number, reason: Buffer) => {
      reject(new Error(`Socket closed before open: ${code} ${reason.toString()}`));
    });
    socket.once('error', reject);
  });
}

async function waitForJsonMessage<T>(socket: WebSocket): Promise<T> {
  return new Promise((resolve, reject) => {
    socket.once('message', (data: RawData) => {
      try {
        resolve(JSON.parse(data.toString()) as T);
      } catch (error) {
        reject(error);
      }
    });
    socket.once('error', reject);
  });
}

async function waitForSocketClose(
  socket: WebSocket,
  timeoutMs: number = 1000
): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      reject(new Error('Timed out waiting for socket close'));
    }, timeoutMs);

    socket.once('close', (code: number, reason: Buffer) => {
      clearTimeout(timeout);
      resolve({
        code,
        reason: reason.toString(),
      });
    });
    socket.once('error', (error: Error) => {
      clearTimeout(timeout);
      reject(error);
    });
  });
}

async function closeSocket(socket: WebSocket): Promise<void> {
  if (socket.readyState === WebSocket.CLOSED) {
    return;
  }

  const closed = waitForSocketClose(socket);
  socket.close();
  await closed;
}

async function waitForBoundPort(server: SignalingServer): Promise<number> {
  await server.waitUntilReady();

  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      const port = server.getPort();
      await new Promise(resolve => setTimeout(resolve, 10));
      return port;
    } catch {
      await new Promise(resolve => setTimeout(resolve, 10));
    }
  }

  throw new Error('Timed out waiting for signaling server to bind');
}

async function openSocket(url: string): Promise<WebSocket> {
  let lastError: unknown;

  for (let attempt = 0; attempt < 6; attempt += 1) {
    const socket = new WebSocket(url);

    try {
      await waitForSocketOpen(socket);
      return socket;
    } catch (error) {
      lastError = error;
      socket.removeAllListeners();
      socket.close();
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  }

  throw lastError instanceof Error ? lastError : new Error('Failed to open test socket');
}

async function registerSocketWithScope(port: number, scope: string, serverAuthToken?: string): Promise<{ socket: WebSocket; identity: Awaited<ReturnType<typeof generateNodeIdentity>> }> {
  const identity = await generateNodeIdentity();
  const socket = await openSocket(`ws://127.0.0.1:${port}`);

  socket.send(
    JSON.stringify({
      type: 'register-init',
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      scope,
      serverAuthToken,
      timestamp: Date.now(),
    })
  );

  const challenge = await waitForJsonMessage<RegisterChallengeMessage>(socket);
  const payload: RegistrationProofPayload = {
    nodeId: identity.nodeId,
    publicKey: identity.publicKey,
    challenge: challenge.challenge,
    challengeIssuedAt: challenge.challengeIssuedAt,
    challengeExpiresAt: challenge.challengeExpiresAt,
  };

  socket.send(
    JSON.stringify({
      type: 'register-proof',
      ...payload,
      scope,
      serverAuthToken,
      signature: await signRegistrationProof(identity.privateKey, payload),
      timestamp: Date.now(),
    })
  );

  const ack = await waitForJsonMessage<RegisterAckMessage>(socket);
  expect(ack.type).toBe('register-ack');
  return { socket, identity };
}

describe('SignalingServer registration', () => {
  let server: SignalingServer;
  let port: number;

  beforeAll(async () => {
    server = new SignalingServer(0, {
      resolveAuthTokenFromEnv: false,
    });
    port = await waitForBoundPort(server);
  });

  afterAll(async () => {
    await server.shutdown();
  });

  it('registers a peer only after a valid proof-of-possession round trip', async () => {
    const identity = await generateNodeIdentity();
    const socket = await openSocket(`ws://127.0.0.1:${port}`);

    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        timestamp: Date.now(),
      })
    );

    const challenge = await waitForJsonMessage<RegisterChallengeMessage>(socket);
    expect(challenge.type).toBe('register-challenge');

    const payload: RegistrationProofPayload = {
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.challengeIssuedAt,
      challengeExpiresAt: challenge.challengeExpiresAt,
    };

    socket.send(
      JSON.stringify({
        type: 'register-proof',
        ...payload,
        signature: await signRegistrationProof(identity.privateKey, payload),
        timestamp: Date.now(),
      })
    );

    const ack = await waitForJsonMessage<RegisterAckMessage>(socket);
    expect(ack.type).toBe('register-ack');
    expect(server.getStats().connectedPeers).toBe(1);

    await closeSocket(socket);
  });

  it('rejects a registration proof that changes the claimed node id', async () => {
    const identity = await generateNodeIdentity();
    const socket = await openSocket(`ws://127.0.0.1:${port}`);

    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        timestamp: Date.now(),
      })
    );

    const challenge = await waitForJsonMessage<RegisterChallengeMessage>(socket);
    const payload: RegistrationProofPayload = {
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.challengeIssuedAt,
      challengeExpiresAt: challenge.challengeExpiresAt,
    };

    socket.send(
      JSON.stringify({
        type: 'register-proof',
        ...payload,
        nodeId: `${identity.nodeId}_tampered`,
        signature: await signRegistrationProof(identity.privateKey, payload),
        timestamp: Date.now(),
      })
    );

    await new Promise(resolve => setTimeout(resolve, 100));
    expect(server.getStats().connectedPeers).toBe(0);

    await closeSocket(socket);
  });

  it('closes unauthenticated sockets that try to relay peer traffic', async () => {
    const socket = await openSocket(`ws://127.0.0.1:${port}`);

    socket.send(
      JSON.stringify({
        type: 'offer',
        from: 'node_forged',
        to: 'node_target',
        offer: { type: 'offer', sdp: 'forged' },
        timestamp: Date.now(),
      })
    );

    await expect(waitForSocketClose(socket)).resolves.toMatchObject({
      code: 1008,
      reason: 'offer from unregistered or mismatched peer',
    });
    expect(server.getStats().connectedPeers).toBe(0);
  });

  it('does not broadcast peer-left across isolated scopes', async () => {
    const scopeAFirst = await registerSocketWithScope(port, 'tenant-a');
    const scopeASecond = await registerSocketWithScope(port, 'tenant-a');
    const scopeBOnly = await registerSocketWithScope(port, 'tenant-b');

    const scopeAEvents: Array<Record<string, unknown>> = [];
    const scopeBEvents: Array<Record<string, unknown>> = [];
    scopeASecond.socket.on('message', (data: RawData) => {
      scopeAEvents.push(JSON.parse(data.toString()) as Record<string, unknown>);
    });
    scopeBOnly.socket.on('message', (data: RawData) => {
      scopeBEvents.push(JSON.parse(data.toString()) as Record<string, unknown>);
    });

    await new Promise((resolve) => setTimeout(resolve, 50));
    scopeAEvents.length = 0;
    scopeBEvents.length = 0;

    await closeSocket(scopeAFirst.socket);
    await new Promise((resolve) => setTimeout(resolve, 100));

    expect(scopeAEvents).toContainEqual(
      expect.objectContaining({
        type: 'peer-left',
        peerId: scopeAFirst.identity.nodeId,
      }),
    );
    expect(scopeBEvents).not.toContainEqual(
      expect.objectContaining({
        type: 'peer-left',
        peerId: scopeAFirst.identity.nodeId,
      }),
    );

    await closeSocket(scopeASecond.socket);
    await closeSocket(scopeBOnly.socket);
  });
});

describe('SignalingServer authenticated registration', () => {
  let server: SignalingServer;
  let port: number;

  beforeAll(async () => {
    server = new SignalingServer(0, {
      authToken: 'integration-signal-secret',
    });
    port = await waitForBoundPort(server);
  });

  afterAll(async () => {
    await server.shutdown();
  });

  it('rejects registration init without the configured signaling auth token', async () => {
    const identity = await generateNodeIdentity();
    const socket = await openSocket(`ws://127.0.0.1:${port}`);

    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        timestamp: Date.now(),
      })
    );

    await expect(waitForSocketClose(socket)).resolves.toMatchObject({
      code: 1008,
      reason: 'Missing or invalid signaling auth token',
    });
  });

  it('accepts authenticated registration init when the signaling auth token matches', async () => {
    const identity = await generateNodeIdentity();
    const socket = await openSocket(`ws://127.0.0.1:${port}`);

    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        serverAuthToken: 'integration-signal-secret',
        timestamp: Date.now(),
      })
    );

    const challenge = await waitForJsonMessage<RegisterChallengeMessage>(socket);
    const payload: RegistrationProofPayload = {
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.challengeIssuedAt,
      challengeExpiresAt: challenge.challengeExpiresAt,
    };

    socket.send(
      JSON.stringify({
        type: 'register-proof',
        ...payload,
        serverAuthToken: 'integration-signal-secret',
        signature: await signRegistrationProof(identity.privateKey, payload),
        timestamp: Date.now(),
      })
    );

    const ack = await waitForJsonMessage<RegisterAckMessage>(socket);
    expect(ack.type).toBe('register-ack');

    await closeSocket(socket);
  });

  it('does not retain signaling auth tokens or proof material in diagnostic message logs', async () => {
    const identity = await generateNodeIdentity();
    const socket = await openSocket(`ws://127.0.0.1:${port}`);

    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        serverAuthToken: 'integration-signal-secret',
        timestamp: Date.now(),
      })
    );

    const challenge = await waitForJsonMessage<RegisterChallengeMessage>(socket);
    const payload: RegistrationProofPayload = {
      nodeId: identity.nodeId,
      publicKey: identity.publicKey,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.challengeIssuedAt,
      challengeExpiresAt: challenge.challengeExpiresAt,
    };

    socket.send(
      JSON.stringify({
        type: 'register-proof',
        ...payload,
        serverAuthToken: 'integration-signal-secret',
        signature: await signRegistrationProof(identity.privateKey, payload),
        timestamp: Date.now(),
      })
    );

    const ack = await waitForJsonMessage<RegisterAckMessage>(socket);
    expect(ack.type).toBe('register-ack');

    const diagnosticLog = JSON.stringify(Array.from((server as unknown as {
      messageLog: Map<string, unknown[]>;
    }).messageLog.entries()));
    expect(diagnosticLog).not.toContain('integration-signal-secret');
    expect(diagnosticLog).not.toContain(challenge.challenge);
    expect(diagnosticLog).not.toContain(payload.challengeExpiresAt.toString());

    await closeSocket(socket);
  });

  it('rejects client-selected shared scopes when only the global auth token is supplied', async () => {
    const identity = await generateNodeIdentity();
    const socket = await openSocket(`ws://127.0.0.1:${port}`);

    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        scope: 'tenant-a',
        serverAuthToken: 'integration-signal-secret',
        timestamp: Date.now(),
      })
    );

    await expect(waitForSocketClose(socket)).resolves.toMatchObject({
      code: 1008,
      reason: 'Client-supplied peer scope requires a scope auth token',
    });
  });

  it('accepts a shared scope only when the supplied token is authorized for that scope', async () => {
    const scopedServer = new SignalingServer(0, {
      authToken: 'global-signal-secret',
      scopeAuthTokens: {
        'tenant-a': 'tenant-a-signal-secret',
      },
    });
    const scopedPort = await waitForBoundPort(scopedServer);

    try {
      const { socket } = await registerSocketWithScope(scopedPort, 'tenant-a', 'tenant-a-signal-secret');
      await closeSocket(socket);
    } finally {
      await scopedServer.shutdown();
    }
  });
});

describe('SignalingServer auth token env aliases', () => {
  const envName = 'SIGNAL_SERVER_AUTH_TOKEN';
  let originalValue: string | undefined;

  beforeAll(() => {
    originalValue = process.env[envName];
    process.env[envName] = 'alias-signal-secret';
  });

  afterAll(() => {
    if (typeof originalValue === 'undefined') {
      delete process.env[envName];
    } else {
      process.env[envName] = originalValue;
    }
  });

  it('accepts the legacy-compatible alias without an explicit constructor token', async () => {
    const server = new SignalingServer(0);
    const port = await waitForBoundPort(server);

    try {
      const identity = await generateNodeIdentity();
      const socket = await openSocket(`ws://127.0.0.1:${port}`);

      socket.send(
        JSON.stringify({
          type: 'register-init',
          nodeId: identity.nodeId,
          publicKey: identity.publicKey,
          serverAuthToken: 'alias-signal-secret',
          timestamp: Date.now(),
        })
      );

      const challenge = await waitForJsonMessage<RegisterChallengeMessage>(socket);
      const payload: RegistrationProofPayload = {
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        challenge: challenge.challenge,
        challengeIssuedAt: challenge.challengeIssuedAt,
        challengeExpiresAt: challenge.challengeExpiresAt,
      };

      socket.send(
        JSON.stringify({
          type: 'register-proof',
          ...payload,
          serverAuthToken: 'alias-signal-secret',
          signature: await signRegistrationProof(identity.privateKey, payload),
          timestamp: Date.now(),
        })
      );

      const ack = await waitForJsonMessage<RegisterAckMessage>(socket);
      expect(ack.type).toBe('register-ack');

      await closeSocket(socket);
    } finally {
      await server.shutdown();
    }
  });
});

describe('SignalingServer per-IP pending registration caps', () => {
  let server: SignalingServer;
  let port: number;

  beforeAll(async () => {
    server = new SignalingServer(0, {
      resolveAuthTokenFromEnv: false,
      maxPendingRegistrationsPerIp: 1,
      maxPendingRegistrationsGlobal: 10,
      registrationTtlMs: 75,
    });
    port = await waitForBoundPort(server);
  });

  afterAll(async () => {
    await server.shutdown();
  });

  it('rejects a second pending registration from the same IP', async () => {
    const firstIdentity = await generateNodeIdentity();
    const firstSocket = await openSocket(`ws://127.0.0.1:${port}`);
    firstSocket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: firstIdentity.nodeId,
        publicKey: firstIdentity.publicKey,
        timestamp: Date.now(),
      })
    );
    await expect(waitForJsonMessage<RegisterChallengeMessage>(firstSocket)).resolves.toMatchObject({
      type: 'register-challenge',
    });

    const secondIdentity = await generateNodeIdentity();
    const secondSocket = await openSocket(`ws://127.0.0.1:${port}`);
    const secondClose = waitForSocketClose(secondSocket, 1000);
    secondSocket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: secondIdentity.nodeId,
        publicKey: secondIdentity.publicKey,
        timestamp: Date.now(),
      })
    );

    await expect(secondClose).resolves.toMatchObject({
      code: 1013,
      reason: 'Too many pending registrations',
    });

    await closeSocket(firstSocket);
  });

  it('expires a pending registration socket without waiting for the heartbeat loop', async () => {
    const identity = await generateNodeIdentity();
    const socket = await openSocket(`ws://127.0.0.1:${port}`);
    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: identity.nodeId,
        publicKey: identity.publicKey,
        timestamp: Date.now(),
      })
    );

    await expect(waitForJsonMessage<RegisterChallengeMessage>(socket)).resolves.toMatchObject({
      type: 'register-challenge',
    });
    await expect(waitForSocketClose(socket, 1000)).resolves.toMatchObject({
      code: 1008,
      reason: 'Registration challenge expired',
    });
  });
});

describe('SignalingServer global pending registration cap', () => {
  let server: SignalingServer;
  let port: number;

  beforeAll(async () => {
    server = new SignalingServer(0, {
      resolveAuthTokenFromEnv: false,
      maxPendingRegistrationsPerIp: 10,
      maxPendingRegistrationsGlobal: 1,
      registrationTtlMs: 75,
    });
    port = await waitForBoundPort(server);
  });

  afterAll(async () => {
    await server.shutdown();
  });

  it('rejects pending registrations once the global cap is reached', async () => {
    const firstIdentity = await generateNodeIdentity();
    const firstSocket = await openSocket(`ws://127.0.0.1:${port}`);
    firstSocket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: firstIdentity.nodeId,
        publicKey: firstIdentity.publicKey,
        timestamp: Date.now(),
      })
    );
    await expect(waitForJsonMessage<RegisterChallengeMessage>(firstSocket)).resolves.toMatchObject({
      type: 'register-challenge',
    });

    const secondIdentity = await generateNodeIdentity();
    const secondSocket = await openSocket(`ws://127.0.0.1:${port}`);
    const secondClose = waitForSocketClose(secondSocket, 1000);
    secondSocket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: secondIdentity.nodeId,
        publicKey: secondIdentity.publicKey,
        timestamp: Date.now(),
      })
    );

    await expect(secondClose).resolves.toMatchObject({
      code: 1013,
      reason: 'Too many pending registrations',
    });

    await closeSocket(firstSocket);
  });
});

describe('SignalingServer message size limits', () => {
  let server: SignalingServer;
  let port: number;

  beforeAll(async () => {
    server = new SignalingServer(0, {
      resolveAuthTokenFromEnv: false,
      maxMessageBytes: 256,
    });
    port = await waitForBoundPort(server);
  });

  afterAll(async () => {
    await server.shutdown();
  });

  it('closes sockets that send oversized signaling frames before parsing JSON', async () => {
    const socket = await openSocket(`ws://127.0.0.1:${port}`);
    const oversizedPublicKey = 'x'.repeat(512);

    socket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: 'node_oversized',
        publicKey: oversizedPublicKey,
        timestamp: Date.now(),
      })
    );

    await expect(waitForSocketClose(socket)).resolves.toMatchObject({
      code: 1009,
    });
  });
});

describe('P2PSyncManager shutdown', () => {
  it('clears reconnect and sync timers and suppresses reconnect scheduling after shutdown', async () => {
    const manager = new P2PSyncManager('node_test');
    const reconnectSpy = vi.spyOn(manager as any, 'connectToSignalingServer').mockResolvedValue(undefined);

    vi.useFakeTimers();

    try {
      (manager as any).syncTimer = setInterval(() => {
        void 0;
      }, 1000);

      (manager as any).scheduleSignalingReconnect('ws://127.0.0.1:65535');
      expect(vi.getTimerCount()).toBeGreaterThan(0);

      await manager.shutdown();
      expect(vi.getTimerCount()).toBe(0);

      (manager as any).scheduleSignalingReconnect('ws://127.0.0.1:65535');
      expect(vi.getTimerCount()).toBe(0);

      await vi.advanceTimersByTimeAsync(6000);
      expect(reconnectSpy).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
      reconnectSpy.mockRestore();
    }
  });
});
