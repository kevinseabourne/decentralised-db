/**
 * WebSocket Signaling Server for P2P Coordination
 *
 * Features:
 * - Key-bound peer registration
 * - WebRTC offer/answer relay
 * - ICE candidate exchange
 * - Health monitoring
 * - Byzantine fault detection
 * - Data integrity verification
 */

import { createServer, type IncomingMessage } from 'http';
import { WebSocketServer, WebSocket, type RawData } from 'ws';

import {
  type RegistrationProofPayload,
  createRegistrationChallenge,
  deriveNodeId,
  verifyRegistrationProof,
} from './signaling-auth';

interface PeerConnection {
  id: string;
  ws: WebSocket;
  publicKey: string;
  scope: string;
  lastSeen: number;
  reputation: number;
  messageCount: number;
  invalidMessageCount: number;
  ipAddress: string;
}

interface SignalingMessage {
  type:
    | 'register'
    | 'register-init'
    | 'register-proof'
    | 'register-challenge'
    | 'register-rejected'
    | 'register-ack'
    | 'offer'
    | 'answer'
    | 'ice-candidate'
    | 'ice_candidate'
    | 'peer-list'
    | 'peer-joined'
    | 'peer-left'
    | 'heartbeat'
    | 'heartbeat-ack';
  from?: string;
  to?: string;
  nodeId?: string;
  peerId?: string;
  sourcePeer?: string;
  targetPeer?: string;
  publicKey?: string;
  challenge?: string;
  challengeIssuedAt?: number;
  challengeExpiresAt?: number;
  offer?: unknown;
  answer?: unknown;
  candidate?: unknown;
  data?: unknown;
  timestamp: number;
  signature?: string;
  serverAuthToken?: string;
  scope?: string;
}

interface SignalingMessageLogEntry {
  type: SignalingMessage['type'];
  timestamp: number;
  from?: string;
  to?: string;
  nodeId?: string;
  peerId?: string;
  sourcePeer?: string;
  targetPeer?: string;
}

interface PendingRegistration {
  nodeId: string;
  publicKey: string;
  scope: string;
  challenge: string;
  challengeIssuedAt: number;
  challengeExpiresAt: number;
  ipAddress: string;
  expiryTimer?: NodeJS.Timeout;
}

type RelayPayloadKey = 'offer' | 'answer' | 'candidate';

function normalizePeerScope(scope: string | undefined, fallback: string): string {
  const normalized = typeof scope === 'string' ? scope.trim() : '';
  return normalized.length > 0 ? normalized : fallback;
}

interface SignalingServerOptions {
  authToken?: string;
  resolveAuthTokenFromEnv?: boolean;
  scopeAuthTokens?: Record<string, string>;
  resolveScopeAuthTokensFromEnv?: boolean;
  allowClientSuppliedScopesWithGlobalToken?: boolean;
  maxPendingRegistrationsPerIp?: number;
  maxPendingRegistrationsGlobal?: number;
  maxConnectedPeersPerIp?: number;
  maxConnectedPeersGlobal?: number;
  registrationTtlMs?: number;
  maxMessageBytes?: number;
  rateLimitWindowMs?: number;
  maxMessagesPerRateLimitWindow?: number;
}

// Accept the current env name plus legacy aliases so production rollouts can
// standardize gradually without reintroducing unauthenticated access.
const SIGNALING_AUTH_TOKEN_ENV_NAMES = [
  'SIGNALING_AUTH_TOKEN',
  'SIGNAL_SERVER_AUTH_TOKEN',
  'SIGNAL_AUTH_TOKEN',
] as const;
const SIGNALING_SCOPE_AUTH_TOKENS_ENV_NAMES = [
  'SIGNALING_SCOPE_AUTH_TOKENS',
  'SIGNAL_SCOPE_AUTH_TOKENS',
] as const;
const DEFAULT_MAX_SIGNALING_MESSAGE_BYTES = 64 * 1024;
const DEFAULT_SIGNALING_RATE_LIMIT_WINDOW_MS = 10_000;
const DEFAULT_MAX_SIGNALING_MESSAGES_PER_WINDOW = 120;

function measureRawDataBytes(data: RawData): number {
  if (typeof data === 'string') {
    return Buffer.byteLength(data);
  }

  if (Buffer.isBuffer(data)) {
    return data.byteLength;
  }

  if (Array.isArray(data)) {
    return data.reduce((total, chunk) => total + chunk.byteLength, 0);
  }

  if (data instanceof ArrayBuffer) {
    return data.byteLength;
  }

  return 0;
}

function resolveSignalAuthToken(authToken: string | undefined, resolveFromEnv: boolean): string | undefined {
  if (authToken !== undefined) {
    const directToken = authToken.trim();
    return directToken.length > 0 ? directToken : undefined;
  }

  if (!resolveFromEnv) {
    return undefined;
  }

  for (const envName of SIGNALING_AUTH_TOKEN_ENV_NAMES) {
    const value = process.env[envName]?.trim();
    if (value) {
      return value;
    }
  }

  return undefined;
}

function normalizeScopeAuthTokens(tokens: Record<string, string> | undefined): Map<string, string> {
  const normalized = new Map<string, string>();

  for (const [scope, token] of Object.entries(tokens ?? {})) {
    const normalizedScope = scope.trim();
    const normalizedToken = token.trim();
    if (normalizedScope && normalizedToken) {
      normalized.set(normalizedScope, normalizedToken);
    }
  }

  return normalized;
}

function parseScopeAuthTokens(raw: string): Record<string, string> {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {};
  }

  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    return Object.fromEntries(
      Object.entries(parsed).filter((entry): entry is [string, string] => typeof entry[1] === 'string')
    );
  }

  return Object.fromEntries(
    trimmed
      .split(',')
      .map(entry => entry.trim())
      .filter(Boolean)
      .map(entry => {
        const separator = entry.includes('=') ? '=' : ':';
        const [scope, ...tokenParts] = entry.split(separator);
        return [scope.trim(), tokenParts.join(separator).trim()] as const;
      })
      .filter(([scope, token]) => scope.length > 0 && token.length > 0)
  );
}

function resolveSignalScopeAuthTokens(
  scopeAuthTokens: Record<string, string> | undefined,
  resolveFromEnv: boolean
): Map<string, string> {
  const directTokens = normalizeScopeAuthTokens(scopeAuthTokens);
  if (directTokens.size > 0 || !resolveFromEnv) {
    return directTokens;
  }

  for (const envName of SIGNALING_SCOPE_AUTH_TOKENS_ENV_NAMES) {
    const value = process.env[envName]?.trim();
    if (value) {
      return normalizeScopeAuthTokens(parseScopeAuthTokens(value));
    }
  }

  return directTokens;
}

export class SignalingServer {
  private server: ReturnType<typeof createServer>;
  private wss: WebSocketServer;
  private readyPromise: Promise<void>;
  private resolveReady?: () => void;
  private peers = new Map<string, PeerConnection>();
  private pendingRegistrations = new Map<WebSocket, PendingRegistration>();
  private pendingRegistrationsByIp = new Map<string, number>();
  private messageRateCounters = new WeakMap<WebSocket, { windowStart: number; count: number }>();
  private messageLog = new Map<string, SignalingMessageLogEntry[]>();
  private bannedIPs = new Set<string>();
  private readonly maxInvalidMessages = 10;
  private readonly heartbeatInterval = 30_000;
  private readonly registrationTtlMs: number;
  private readonly authToken?: string;
  private readonly scopeAuthTokens: Map<string, string>;
  private readonly allowClientSuppliedScopesWithGlobalToken: boolean;
  private readonly maxPendingRegistrationsPerIp: number;
  private readonly maxPendingRegistrationsGlobal: number;
  private readonly maxConnectedPeersPerIp: number;
  private readonly maxConnectedPeersGlobal: number;
  private readonly maxMessageBytes: number;
  private readonly rateLimitWindowMs: number;
  private readonly maxMessagesPerRateLimitWindow: number;
  private heartbeatTimer?: NodeJS.Timeout;

  constructor(port: number = 8080, options: SignalingServerOptions = {}) {
    this.server = createServer();
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_SIGNALING_MESSAGE_BYTES;
    this.wss = new WebSocketServer({
      server: this.server,
      maxPayload: this.maxMessageBytes,
    });
    this.readyPromise = new Promise(resolve => {
      this.resolveReady = resolve;
    });
    this.authToken = resolveSignalAuthToken(options.authToken, options.resolveAuthTokenFromEnv !== false);
    this.scopeAuthTokens = resolveSignalScopeAuthTokens(
      options.scopeAuthTokens,
      options.resolveScopeAuthTokensFromEnv !== false
    );
    this.allowClientSuppliedScopesWithGlobalToken = options.allowClientSuppliedScopesWithGlobalToken === true;
    this.registrationTtlMs = options.registrationTtlMs ?? 30_000;
    this.maxPendingRegistrationsPerIp = options.maxPendingRegistrationsPerIp ?? 8;
    this.maxPendingRegistrationsGlobal = options.maxPendingRegistrationsGlobal ?? 128;
    this.maxConnectedPeersPerIp = options.maxConnectedPeersPerIp ?? 8;
    this.maxConnectedPeersGlobal = options.maxConnectedPeersGlobal ?? 128;
    this.rateLimitWindowMs = options.rateLimitWindowMs ?? DEFAULT_SIGNALING_RATE_LIMIT_WINDOW_MS;
    this.maxMessagesPerRateLimitWindow = options.maxMessagesPerRateLimitWindow ?? DEFAULT_MAX_SIGNALING_MESSAGES_PER_WINDOW;
    
    this.setupWebSocketServer();
    
    this.server.listen(port, () => {
      console.log(`🚀 Signaling server running on port ${port}`);
      this.resolveReady?.();
      this.resolveReady = undefined;
    });

    this.startHeartbeatCheck();
  }

  private setupWebSocketServer(): void {
    this.wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
      const ipAddress = req.socket.remoteAddress || 'unknown';

      if (this.bannedIPs.has(ipAddress)) {
        console.log(`❌ Rejected connection from banned IP: ${ipAddress}`);
        ws.close(1008, 'Banned');
        return;
      }

      if (!this.authToken && !this.isLoopbackIp(ipAddress)) {
        console.log(`❌ Rejected non-loopback signaling connection without configured auth token: ${ipAddress}`);
        ws.close(1008, 'Signaling auth token required for non-loopback connections');
        return;
      }

      console.log(`New connection from ${ipAddress}`);

      ws.on('message', async (data: RawData) => {
        if (measureRawDataBytes(data) > this.maxMessageBytes) {
          console.warn(`Rejected oversized signaling frame from ${ipAddress}`);
          ws.close(1009, 'Message too large');
          return;
        }

        if (!this.consumeMessageBudget(ws)) {
          console.warn(`Rate-limited signaling peer from ${ipAddress}`);
          ws.close(1008, 'Rate limit exceeded');
          return;
        }

        try {
          const message = JSON.parse(data.toString()) as SignalingMessage;
          await this.handleMessage(ws, message, ipAddress);
        } catch (error) {
          console.error('Invalid message received:', error);
          this.handleInvalidMessage(ws, ipAddress, 'Malformed JSON payload');
        }
      });

      ws.on('close', () => {
        this.handleDisconnection(ws);
      });

      ws.on('error', (error: Error) => {
        console.error('WebSocket error:', error);
      });
    });
  }

  private consumeMessageBudget(ws: WebSocket): boolean {
    const now = Date.now();
    const current = this.messageRateCounters.get(ws);
    if (!current || now - current.windowStart >= this.rateLimitWindowMs) {
      this.messageRateCounters.set(ws, { windowStart: now, count: 1 });
      return true;
    }

    current.count += 1;
    return current.count <= this.maxMessagesPerRateLimitWindow;
  }

  private async handleMessage(ws: WebSocket, message: SignalingMessage, ipAddress: string): Promise<void> {
    if (!message.timestamp) {
      message.timestamp = Date.now();
    }

    const timeDiff = Math.abs(Date.now() - message.timestamp);
    if (timeDiff > 5 * 60 * 1000) {
      console.warn(`Message timestamp too old or in future: ${timeDiff}ms`);
      this.handleInvalidMessage(ws, ipAddress, 'Message timestamp outside acceptable skew');
      return;
    }

    this.logMessage(message);

    switch (message.type) {
      case 'register-init':
        await this.handleRegisterInit(ws, message, ipAddress);
        break;
      case 'register-proof':
        await this.handleRegisterProof(ws, message, ipAddress);
        break;
      case 'register':
        console.warn('Rejected legacy register message without proof-of-possession');
        this.handleInvalidMessage(ws, ipAddress, 'Legacy register message rejected');
        break;
      case 'offer':
        await this.handleRelayMessage(ws, message, ipAddress, 'offer');
        break;
      case 'answer':
        await this.handleRelayMessage(ws, message, ipAddress, 'answer');
        break;
      case 'ice-candidate':
      case 'ice_candidate':
        await this.handleRelayMessage(ws, message, ipAddress, 'candidate');
        break;
      case 'heartbeat':
        await this.handleHeartbeat(ws, message, ipAddress);
        break;
      default:
        console.warn(`Unknown message type: ${message.type}`);
        this.handleInvalidMessage(ws, ipAddress, `Unknown message type ${message.type}`);
    }
  }

  private async handleRegisterInit(
    ws: WebSocket,
    message: SignalingMessage,
    ipAddress: string
  ): Promise<void> {
    const nodeId = this.getPeerId(message);
    const publicKey = message.publicKey;

    if (!nodeId || !publicKey) {
      console.error('Registration init missing nodeId or publicKey');
      this.handleInvalidMessage(ws, ipAddress, 'Registration init missing nodeId or publicKey');
      return;
    }

    this.cleanupPendingRegistration(ws);

    if (!this.canAcceptPendingRegistration(ipAddress)) {
      console.warn(`Registration init rejected for ${ipAddress} because pending registration caps were reached`);
      this.rejectPendingRegistration(ws, 'Too many pending registrations', 1013);
      return;
    }

    const derivedNodeId = await this.verifyNodeIdBinding(nodeId, publicKey);
    if (!derivedNodeId) {
      console.warn(`Registration init rejected for mismatched node identity: ${nodeId}`);
      this.handleInvalidMessage(ws, ipAddress, 'nodeId does not match supplied public key');
      return;
    }

    const scope = normalizePeerScope(message.scope, derivedNodeId);
    if (!this.authorizeRegistrationScope(ws, message, scope, derivedNodeId, ipAddress)) {
      return;
    }
    const challenge = createRegistrationChallenge(Date.now(), this.registrationTtlMs);
    this.pendingRegistrations.set(ws, {
      nodeId: derivedNodeId,
      publicKey,
      scope,
      challenge: challenge.challenge,
      challengeIssuedAt: challenge.issuedAt,
      challengeExpiresAt: challenge.expiresAt,
      ipAddress,
      expiryTimer: setTimeout(() => {
        this.expirePendingRegistration(ws);
      }, this.registrationTtlMs),
    });
    this.incrementPendingRegistrationCount(ipAddress);

    ws.send(
      JSON.stringify({
        type: 'register-challenge',
        nodeId: derivedNodeId,
        scope,
        challenge: challenge.challenge,
        challengeIssuedAt: challenge.issuedAt,
        challengeExpiresAt: challenge.expiresAt,
        timestamp: Date.now(),
      })
    );
  }

  private async handleRegisterProof(
    ws: WebSocket,
    message: SignalingMessage,
    ipAddress: string
  ): Promise<void> {
    const pending = this.pendingRegistrations.get(ws);
    const nodeId = this.getPeerId(message);
    const publicKey = message.publicKey;

    if (!pending || !nodeId || !publicKey || !message.signature) {
      console.error('Registration proof missing required fields or challenge state');
      this.handleInvalidMessage(ws, ipAddress, 'Registration proof missing required fields');
      return;
    }

    if (
      pending.ipAddress !== ipAddress ||
      pending.nodeId !== nodeId ||
      pending.publicKey !== publicKey ||
      pending.scope !== normalizePeerScope(message.scope, nodeId) ||
      pending.challenge !== message.challenge ||
      pending.challengeIssuedAt !== message.challengeIssuedAt ||
      pending.challengeExpiresAt !== message.challengeExpiresAt
    ) {
      console.warn(`Registration proof rejected due to mismatched challenge state: ${nodeId}`);
      this.cleanupPendingRegistration(ws);
      this.handleInvalidMessage(ws, ipAddress, 'Registration proof did not match issued challenge');
      return;
    }

    if (pending.challengeExpiresAt < Date.now()) {
      console.warn(`Registration proof expired for node: ${nodeId}`);
      this.cleanupPendingRegistration(ws);
      this.handleInvalidMessage(ws, ipAddress, 'Registration proof challenge expired');
      return;
    }

    const proofPayload: RegistrationProofPayload = {
      nodeId,
      publicKey,
      challenge: pending.challenge,
      challengeIssuedAt: pending.challengeIssuedAt,
      challengeExpiresAt: pending.challengeExpiresAt,
    };

    const proofValid = await verifyRegistrationProof(message.signature, proofPayload).catch(() => false);
    if (!proofValid) {
      console.warn(`Registration proof signature invalid for node: ${nodeId}`);
      this.cleanupPendingRegistration(ws);
      this.handleInvalidMessage(ws, ipAddress, 'Registration proof signature invalid');
      return;
    }

    const existing = this.peers.get(nodeId);
    if (existing && existing.ws !== ws) {
      const existingScope = existing.scope;
      existing.ws.close(4001, 'Replaced by a newer authenticated session');
      this.peers.delete(nodeId);
      this.broadcastPeerDisconnection(nodeId, existingScope);
    }

    if (!this.canAcceptConnectedPeer(ipAddress, nodeId)) {
      console.warn(`Registration proof rejected for ${ipAddress} because connected peer caps were reached`);
      this.rejectPendingRegistration(ws, 'Too many connected peers', 1013);
      return;
    }

    this.cleanupPendingRegistration(ws);
    this.peers.set(nodeId, {
      id: nodeId,
      ws,
      publicKey,
      scope: pending.scope,
      lastSeen: Date.now(),
      reputation: 50,
      messageCount: 0,
      invalidMessageCount: 0,
      ipAddress,
    });

    console.log(`✅ Registered peer with key-bound identity: ${nodeId}`);

    ws.send(
      JSON.stringify({
        type: 'register-ack',
        nodeId,
        timestamp: Date.now(),
      })
    );

    this.sendPeerList(nodeId);
    this.broadcastNewPeer(nodeId);
  }

  private async handleRelayMessage(
    ws: WebSocket,
    message: SignalingMessage,
    ipAddress: string,
    payloadKey: RelayPayloadKey
  ): Promise<void> {
    const fromPeerId = this.getSourcePeer(message);
    const toPeerId = this.getTargetPeer(message);
    const payload = this.getRelayPayload(message, payloadKey);

    if (!fromPeerId || !toPeerId || payload === undefined) {
      console.error(`Invalid ${payloadKey} message`);
      this.handleInvalidMessage(ws, ipAddress, `Invalid ${payloadKey} message`);
      return;
    }

    const fromPeer = this.peers.get(fromPeerId);
    const toPeer = this.peers.get(toPeerId);

    if (!fromPeer || fromPeer.ws !== ws) {
      console.error(`${payloadKey} from unregistered or mismatched peer`);
      this.handleInvalidMessage(ws, ipAddress, `${payloadKey} from unregistered or mismatched peer`);
      return;
    }

    if (!toPeer) {
      console.error(`Target peer not found: ${toPeerId}`);
      return;
    }
    if (fromPeer.scope !== toPeer.scope) {
      console.error(`${payloadKey} attempted across isolated peer scopes`);
      this.handleInvalidMessage(ws, ipAddress, `${payloadKey} attempted across isolated peer scopes`);
      return;
    }

    fromPeer.messageCount += 1;
    fromPeer.lastSeen = Date.now();

    const type = payloadKey === 'candidate' ? 'ice-candidate' : payloadKey;
    const relayField = payloadKey === 'candidate' ? 'candidate' : payloadKey;

    toPeer.ws.send(
      JSON.stringify({
        type,
        from: fromPeerId,
        sourcePeer: fromPeerId,
        [relayField]: payload,
        data: payload,
        timestamp: Date.now(),
      })
    );
  }

  private async handleHeartbeat(ws: WebSocket, message: SignalingMessage, ipAddress: string): Promise<void> {
    const peerId = this.getPeerId(message);

    if (!peerId) {
      console.error('Heartbeat without peer ID');
      this.handleInvalidMessage(ws, ipAddress, 'Heartbeat without peer ID');
      return;
    }

    const peer = this.peers.get(peerId);
    if (!peer || peer.ws !== ws) {
      console.error('Heartbeat from unregistered or mismatched peer');
      this.handleInvalidMessage(ws, ipAddress, 'Heartbeat from unregistered or mismatched peer');
      return;
    }

    peer.lastSeen = Date.now();

    ws.send(
      JSON.stringify({
        type: 'heartbeat-ack',
        timestamp: Date.now(),
      })
    );
  }

  private async verifyNodeIdBinding(nodeId: string, publicKey: string): Promise<string | null> {
    try {
      const derivedNodeId = await deriveNodeId(publicKey);
      return derivedNodeId === nodeId ? derivedNodeId : null;
    } catch (error) {
      console.error('Failed to derive node identity from public key:', error);
      return null;
    }
  }

  private authorizeRegistrationScope(
    ws: WebSocket,
    message: SignalingMessage,
    scope: string,
    nodeId: string,
    ipAddress: string
  ): boolean {
    const suppliedToken = typeof message.serverAuthToken === 'string' ? message.serverAuthToken : undefined;
    const scopeToken = this.scopeAuthTokens.get(scope);
    const usesPrivateScope = scope === nodeId;

    if (scopeToken) {
      if (suppliedToken === scopeToken) {
        return true;
      }

      console.warn(`Registration init rejected for ${ipAddress} due to missing or invalid scope token for ${scope}`);
      this.handleInvalidMessage(ws, ipAddress, 'Missing or invalid signaling scope token');
      return false;
    }

    if (this.scopeAuthTokens.size > 0 && !usesPrivateScope) {
      console.warn(`Registration init rejected for ${ipAddress} because scope ${scope} is not server-authorized`);
      this.handleInvalidMessage(ws, ipAddress, 'Unknown signaling peer scope');
      return false;
    }

    if (this.authToken) {
      if (suppliedToken !== this.authToken) {
        console.warn(`Registration init rejected for ${ipAddress} due to missing or invalid signaling auth token`);
        this.handleInvalidMessage(ws, ipAddress, 'Missing or invalid signaling auth token');
        return false;
      }

      if (!usesPrivateScope && !this.allowClientSuppliedScopesWithGlobalToken) {
        console.warn(`Registration init rejected for ${ipAddress} because shared scope ${scope} lacks a scope token`);
        this.handleInvalidMessage(ws, ipAddress, 'Client-supplied peer scope requires a scope auth token');
        return false;
      }
    }

    return true;
  }

  private getPeerId(message: SignalingMessage): string | undefined {
    return message.nodeId || message.peerId || message.from || message.sourcePeer;
  }

  private getSourcePeer(message: SignalingMessage): string | undefined {
    return message.from || message.sourcePeer || message.nodeId || message.peerId;
  }

  private getTargetPeer(message: SignalingMessage): string | undefined {
    return message.to || message.targetPeer;
  }

  private getRelayPayload(message: SignalingMessage, preferredKey: RelayPayloadKey): unknown {
    if (message.data !== undefined) {
      return message.data;
    }

    return message[preferredKey];
  }

  private handleInvalidMessage(ws: WebSocket, ipAddress: string, reason?: string): void {
    let peer: PeerConnection | undefined;
    for (const candidate of this.peers.values()) {
      if (candidate.ws === ws) {
        peer = candidate;
        break;
      }
    }

    if (peer) {
      peer.invalidMessageCount += 1;
      peer.reputation = Math.max(0, peer.reputation - 5);

      if (peer.invalidMessageCount >= this.maxInvalidMessages) {
        console.log(`⛔ Banning peer ${peer.id} for too many invalid messages`);
        this.banPeer(peer.id);
      }
      return;
    }

    this.cleanupPendingRegistration(ws);

    if (reason) {
      console.warn(`Closing unregistered connection from ${ipAddress}: ${reason}`);
    }
    ws.close(1008, reason || 'Invalid signaling message');
  }

  private handleDisconnection(ws: WebSocket): void {
    this.cleanupPendingRegistration(ws);

    for (const [id, peer] of this.peers) {
      if (peer.ws === ws) {
        console.log(`Peer disconnected: ${id}`);
        const scope = peer.scope;
        this.peers.delete(id);
        this.broadcastPeerDisconnection(id, scope);
        break;
      }
    }
  }

  private sendPeerList(peerId: string): void {
    const peer = this.peers.get(peerId);
    if (!peer) {
      return;
    }

    const peerList = Array.from(this.peers.values())
      .filter(candidate => candidate.id !== peerId && candidate.scope === peer.scope)
      .map(candidate => ({
        peerId: candidate.id,
        publicKey: candidate.publicKey,
      }));
    peer.ws.send(
      JSON.stringify({
        type: 'peer-list',
        peers: peerList,
        timestamp: Date.now(),
      })
    );
  }

  private broadcastNewPeer(newPeerId: string): void {
    const newPeer = this.peers.get(newPeerId);
    if (!newPeer) {
      return;
    }
    const message = JSON.stringify({
      type: 'peer-joined',
      peerId: newPeerId,
      publicKey: newPeer.publicKey,
      timestamp: Date.now(),
    });

    for (const [id, peer] of this.peers) {
      if (id !== newPeerId && peer.scope === newPeer.scope) {
        peer.ws.send(message);
      }
    }
  }

  private broadcastPeerDisconnection(disconnectedPeerId: string, disconnectedPeerScope?: string): void {
    const disconnectedPeer = this.peers.get(disconnectedPeerId);
    const scope = disconnectedPeerScope ?? disconnectedPeer?.scope;
    const message = JSON.stringify({
      type: 'peer-left',
      peerId: disconnectedPeerId,
      timestamp: Date.now(),
    });

    for (const peer of this.peers.values()) {
      if (!scope || peer.scope === scope) {
        peer.ws.send(message);
      }
    }
  }

  private banPeer(peerId: string): void {
    const peer = this.peers.get(peerId);
    if (!peer) {
      return;
    }

    this.bannedIPs.add(peer.ipAddress);
    const scope = peer.scope;
    peer.ws.close(1008, 'Banned for invalid behavior');
    this.peers.delete(peerId);
    this.broadcastPeerDisconnection(peerId, scope);
    console.log(`Banned peer ${peerId} from IP ${peer.ipAddress}`);
  }

  private startHeartbeatCheck(): void {
    this.heartbeatTimer = setInterval(() => {
      const now = Date.now();
      const timeout = this.heartbeatInterval * 2;

      for (const ws of Array.from(this.pendingRegistrations.keys())) {
        const pending = this.pendingRegistrations.get(ws);
        if (pending && pending.challengeExpiresAt < now) {
          this.expirePendingRegistration(ws);
        }
      }

      for (const [id, peer] of this.peers) {
        if (now - peer.lastSeen > timeout) {
          console.log(`Removing inactive peer: ${id}`);
          peer.ws.close(1000, 'Timeout');
          this.peers.delete(id);
        }
      }
    }, this.heartbeatInterval);
  }

  private logMessage(message: SignalingMessage): void {
    const key = `${message.type}_${Date.now()}`;
    const logEntry: SignalingMessageLogEntry = {
      type: message.type,
      timestamp: message.timestamp,
      from: message.from,
      to: message.to,
      nodeId: message.nodeId,
      peerId: message.peerId,
      sourcePeer: message.sourcePeer,
      targetPeer: message.targetPeer,
    };

    if (!this.messageLog.has(key)) {
      this.messageLog.set(key, []);
    }

    this.messageLog.get(key)?.push(logEntry);

    if (this.messageLog.size > 1000) {
      const oldestKey = this.messageLog.keys().next().value;
      if (oldestKey) {
        this.messageLog.delete(oldestKey);
      }
    }
  }

  getStats(): {
    connectedPeers: number;
    bannedIPs: number;
    totalMessages: number;
    averageReputation: number;
  } {
    let totalMessages = 0;
    let totalReputation = 0;

    for (const peer of this.peers.values()) {
      totalMessages += peer.messageCount;
      totalReputation += peer.reputation;
    }

    return {
      connectedPeers: this.peers.size,
      bannedIPs: this.bannedIPs.size,
      totalMessages,
      averageReputation: this.peers.size > 0 ? totalReputation / this.peers.size : 0,
    };
  }

  getPort(): number {
    const address = this.server.address();
    if (!address || typeof address === 'string') {
      throw new Error('Signaling server is not bound to a TCP port');
    }

    return address.port;
  }

  async waitUntilReady(): Promise<void> {
    await this.readyPromise;
  }

  async shutdown(): Promise<void> {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = undefined;
    }

    for (const ws of Array.from(this.pendingRegistrations.keys())) {
      this.cleanupPendingRegistration(ws);
      ws.close(1000, 'Server shutdown');
    }

    for (const peer of this.peers.values()) {
      peer.ws.close(1000, 'Server shutdown');
    }

    this.pendingRegistrations.clear();
    this.pendingRegistrationsByIp.clear();

    await Promise.all([
      new Promise<void>((resolve) => {
        this.wss.close(() => resolve());
      }),
      new Promise<void>((resolve) => {
        this.server.close(() => resolve());
      }),
    ]);
    console.log('Signaling server shutdown complete');
  }

  private canAcceptPendingRegistration(ipAddress: string): boolean {
    const pendingForIp = this.pendingRegistrationsByIp.get(ipAddress) ?? 0;

    return this.pendingRegistrations.size < this.maxPendingRegistrationsGlobal && pendingForIp < this.maxPendingRegistrationsPerIp;
  }

  private canAcceptConnectedPeer(ipAddress: string, nodeId: string): boolean {
    let peersForIp = 0;
    for (const peer of this.peers.values()) {
      if (peer.id === nodeId) {
        continue;
      }
      if (peer.ipAddress === ipAddress) {
        peersForIp += 1;
      }
    }

    return this.peers.size < this.maxConnectedPeersGlobal && peersForIp < this.maxConnectedPeersPerIp;
  }

  private isLoopbackIp(ipAddress: string): boolean {
    return (
      ipAddress === '127.0.0.1' ||
      ipAddress === '::1' ||
      ipAddress === '::ffff:127.0.0.1'
    );
  }

  private incrementPendingRegistrationCount(ipAddress: string): void {
    const current = this.pendingRegistrationsByIp.get(ipAddress) ?? 0;
    this.pendingRegistrationsByIp.set(ipAddress, current + 1);
  }

  private decrementPendingRegistrationCount(ipAddress: string): void {
    const current = this.pendingRegistrationsByIp.get(ipAddress);
    if (current === undefined) {
      return;
    }

    if (current <= 1) {
      this.pendingRegistrationsByIp.delete(ipAddress);
      return;
    }

    this.pendingRegistrationsByIp.set(ipAddress, current - 1);
  }

  private cleanupPendingRegistration(ws: WebSocket): PendingRegistration | undefined {
    const pending = this.pendingRegistrations.get(ws);
    if (!pending) {
      return undefined;
    }

    this.pendingRegistrations.delete(ws);
    this.decrementPendingRegistrationCount(pending.ipAddress);

    if (pending.expiryTimer) {
      clearTimeout(pending.expiryTimer);
    }

    return pending;
  }

  private expirePendingRegistration(ws: WebSocket): void {
    const pending = this.cleanupPendingRegistration(ws);
    if (!pending) {
      return;
    }

    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      ws.close(1008, 'Registration challenge expired');
    }
  }

  private rejectPendingRegistration(ws: WebSocket, reason: string, code: number): void {
    this.cleanupPendingRegistration(ws);

    if (ws.readyState === WebSocket.CLOSED) {
      return;
    }

    if (ws.readyState === WebSocket.OPEN) {
      ws.send(
        JSON.stringify({
          type: 'register-rejected',
          reason,
          timestamp: Date.now(),
        })
      );
    }

    ws.close(code, reason);
  }
}

export const createSignalingServer = (port?: number, options?: SignalingServerOptions) => new SignalingServer(port, options);
