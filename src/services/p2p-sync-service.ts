/**
 * P2P Sync Service - Manages peer-to-peer database synchronization
 * Supports WebRTC, libp2p, and custom protocols
 */

import { EventEmitter } from 'events';
import {
  type NodeIdentity,
  type RegistrationProofPayload,
  deriveNodeId,
  createNodeIdentityStorageKey,
  getOrCreateNodeIdentity,
  signDetachedPayload,
  signRegistrationProof,
  verifyDetachedPayload,
} from '../p2p/signaling-auth';

const P2P_SYNC_ENVELOPE_VERSION = 'p2p-sync-v1';
const MAX_PENDING_SYNCS_PER_PEER = 256;
const MAX_SIGNAL_MESSAGE_BYTES = 64 * 1024;
const MAX_P2P_MESSAGE_BYTES = 256 * 1024;
const MAX_P2P_MESSAGE_AGE_MS = 10 * 60 * 1000;
const MAX_P2P_CLOCK_SKEW_MS = 60 * 1000;
const MAX_SEEN_P2P_NONCES = 4096;

export interface P2PConfig {
  peerId?: string;
  signalServer?: string;
  signalServerToken?: string;
  scope?: string;
  protocol?: 'webrtc' | 'libp2p' | 'gun';
  encryptionKey?: string;
}

export interface Peer {
  id: string;
  userId?: string;
  deviceName?: string;
  publicKey?: string;
  lastSeen: number;
  connection?: RTCPeerConnection;
  dataChannel?: RTCDataChannel;
}

export interface SyncMessage {
  type: 'data_update' | 'sync_request' | 'sync_response' | 'heartbeat';
  data?: any;
  timestamp: number;
  deviceId?: string;
  nonce?: string;
  signature?: string;
  publicKey?: string;
}

interface PeerListEntry {
  peerId: string;
  publicKey?: string;
}

function isLoopbackSignalingHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
}

function validateSignalingServerUrl(serverUrl: string): string {
  const parsed = new URL(serverUrl);
  const isSecure = parsed.protocol === 'wss:' || (parsed.protocol === 'ws:' && isLoopbackSignalingHost(parsed.hostname));
  if (!isSecure) {
    throw new Error('P2P signaling requires a wss:// endpoint or a ws:// loopback endpoint');
  }

  return parsed.toString();
}

/**
 * P2P Sync Service - Handles device-to-device synchronization
 */
export class P2PSyncService extends EventEmitter {
  private peerId: string;
  private preferredPeerId?: string;
  private readonly peerScope: string;
  private signalingIdentity?: NodeIdentity;
  private signalServerToken?: string;
  private peers: Map<string, Peer> = new Map();
  private signalServer?: WebSocket;
  private signalServerUrl?: string;
  private pendingSyncs: Map<string, SyncMessage[]> = new Map();
  private syncHistory: SyncMessage[] = [];
  private encryptionKey?: string;
  private encryptionCryptoKey?: Promise<CryptoKey>;
  private seenP2PNonces: Map<string, number> = new Map();
  private heartbeatTimer?: ReturnType<typeof setInterval>;
  private reconnectTimer?: ReturnType<typeof setTimeout>;
  private closed = false;

  constructor(config: P2PConfig) {
    super();
    this.peerId = config.peerId || this.generatePeerId();
    this.preferredPeerId = config.peerId;
    this.peerScope = config.scope?.trim() || this.peerId;
    this.encryptionKey = config.encryptionKey;
    this.signalServerUrl = config.signalServer;
    this.signalServerToken = config.signalServerToken;

    if (config.signalServer) {
      void this.connectToSignalServer(config.signalServer).catch(error => {
        console.error('❌ Initial secure signaling connection failed:', error);
      });
    }

    // Start heartbeat to maintain connections
    this.startHeartbeat();
  }

  /**
   * Connect to WebSocket signaling server for peer discovery
   */
  private async connectToSignalServer(serverUrl: string): Promise<void> {
    if (this.closed) {
      return;
    }

    if (!this.signalingIdentity) {
      await this.ensureSignalingIdentity();
    }
    if (!this.encryptionKey) {
      throw new Error('P2P signaling requires an encryptionKey');
    }
    const validatedServerUrl = validateSignalingServerUrl(serverUrl);
    console.log('🔌 Connecting to signal server:', serverUrl);

    return new Promise((resolve, reject) => {
      let registered = false;
      let settled = false;
      const registrationTimeout = setTimeout(() => {
        if (settled) {
          return;
        }

        settled = true;
        this.signalServer?.close();
        reject(new Error('Timed out waiting for signaling registration to complete'));
      }, 10000);

      const settleReject = (error: unknown): void => {
        if (settled) {
          return;
        }

        settled = true;
        clearTimeout(registrationTimeout);
        reject(error instanceof Error ? error : new Error(String(error)));
      };

      const settleResolve = (): void => {
        if (settled) {
          return;
        }

        settled = true;
        clearTimeout(registrationTimeout);
        resolve();
      };

      this.signalServer = new WebSocket(validatedServerUrl);

      this.signalServer.onopen = async () => {
        console.log('✅ Connected to signal server');
        try {
          await this.registerPeer();
        } catch (error) {
          console.error('❌ Failed to register secure peer identity:', error);
          settleReject(error);
          this.signalServer?.close();
        }
      };

      this.signalServer.onmessage = async (event) => {
        try {
          const message = this.parseJsonMessage(event.data, MAX_SIGNAL_MESSAGE_BYTES, 'signaling message');

          if (await this.handleRegistrationMessage(message)) {
            if (message.type === 'register-ack') {
              registered = true;
              settleResolve();
            }
            return;
          }

          await this.handleSignalMessage(message);
        } catch (error) {
          if (!registered) {
            console.error('❌ Failed to complete secure signaling registration:', error);
            settleReject(error);
            this.signalServer?.close();
            return;
          }

          console.error('❌ Failed to process signal server message:', error);
        }
      };

      this.signalServer.onerror = (error) => {
        console.error('❌ Signal server error:', error);
        if (!registered) {
          settleReject(error);
          this.signalServer?.close();
        }
      };

      this.signalServer.onclose = () => {
        clearTimeout(registrationTimeout);

        if (this.closed) {
          settleResolve();
          return;
        }

        if (!registered && !settled) {
          settleReject(new Error('Signal server connection closed before registration completed'));
        }

        this.reconnectSignalServer(validatedServerUrl);
      };
    });
  }

  /**
   * Register this peer with the signaling server
   */
  private async registerPeer(): Promise<void> {
    if (!this.signalServer || !this.signalingIdentity) return;

    this.signalServer.send(JSON.stringify({
      type: 'register-init',
      nodeId: this.peerId,
      publicKey: this.signalingIdentity.publicKey,
      scope: this.peerScope,
      serverAuthToken: this.signalServerToken,
      timestamp: Date.now()
    }));
  }

  private async ensureSignalingIdentity(): Promise<void> {
    if (this.signalingIdentity) {
      return;
    }

    const identity = await getOrCreateNodeIdentity(
      createNodeIdentityStorageKey(this.preferredPeerId || this.peerId)
    );
    if (this.preferredPeerId && this.preferredPeerId !== identity.nodeId) {
      console.warn(
        `Configured peerId ${this.preferredPeerId} is not key-bound; using derived signaling peerId ${identity.nodeId}`
      );
    }

    this.signalingIdentity = identity;
    this.peerId = identity.nodeId;
  }

  private async handleRegistrationMessage(message: any): Promise<boolean> {
    if (message.type === 'register-challenge') {
      await this.respondToRegistrationChallenge(message);
      return true;
    }

    if (message.type === 'register-rejected') {
      throw new Error(message.reason || 'Signaling registration was rejected');
    }

    return message.type === 'register-ack';
  }

  private async respondToRegistrationChallenge(message: any): Promise<void> {
    if (!this.signalServer || !this.signalingIdentity) {
      throw new Error('Cannot answer signaling challenge without a node identity');
    }

    if (
      message.nodeId !== this.peerId ||
      typeof message.challenge !== 'string' ||
      typeof message.challengeIssuedAt !== 'number' ||
      typeof message.challengeExpiresAt !== 'number'
    ) {
      throw new Error('Signaling challenge payload is invalid or mismatched');
    }

    const payload: RegistrationProofPayload = {
      nodeId: this.peerId,
      publicKey: this.signalingIdentity.publicKey,
      challenge: message.challenge,
      challengeIssuedAt: message.challengeIssuedAt,
      challengeExpiresAt: message.challengeExpiresAt,
    };

    const signature = await signRegistrationProof(this.signalingIdentity.privateKey, payload);
    this.signalServer.send(JSON.stringify({
      type: 'register-proof',
      ...payload,
      scope: this.peerScope,
      serverAuthToken: this.signalServerToken,
      signature,
      timestamp: Date.now()
    }));
  }

  /**
   * Handle messages from signaling server
   */
  private async handleSignalMessage(message: any): Promise<void> {
    switch (message.type) {
      case 'peer-list':
      case 'peer_list':
        await this.connectToPeers(message.peers);
        break;

      case 'peer-joined':
        if (message.peerId && message.peerId !== this.peerId && !this.peers.has(message.peerId)) {
          await this.connectToPeer(message.peerId, message.publicKey);
        }
        break;

      case 'peer-left':
        if (message.peerId) {
          this.peers.delete(message.peerId);
        }
        break;
      
      case 'offer':
        await this.handleOffer(message);
        break;
      
      case 'answer':
        await this.handleAnswer(message);
        break;
      
      case 'ice-candidate':
      case 'ice_candidate':
        await this.handleIceCandidate(message);
        break;

      case 'heartbeat-ack':
        break;
    }
  }

  /**
   * Create WebRTC connection to a peer
   */
  private async createPeerConnection(peerId: string, createOutboundChannel = true): Promise<RTCPeerConnection> {
    const configuration = {
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun1.l.google.com:19302' }
      ]
    };

    const connection = new RTCPeerConnection(configuration);

    connection.ondatachannel = (event) => {
      this.bindPeerDataChannel(peerId, event.channel);
    };

    if (createOutboundChannel) {
      this.bindPeerDataChannel(peerId, connection.createDataChannel('sync', { ordered: true }));
    }

    // Handle ICE candidates
    connection.onicecandidate = (event) => {
      if (event.candidate) {
        this.sendToSignalServer({
          type: 'ice_candidate',
          targetPeer: peerId,
          candidate: event.candidate
        });
      }
    };

    return connection;
  }

  private bindPeerDataChannel(peerId: string, dataChannel: RTCDataChannel): void {
    dataChannel.onopen = () => {
      console.log(`📡 Data channel open with peer ${peerId}`);
      this.updatePeer(peerId, { dataChannel });
      void this.processPendingSyncs();
    };

    dataChannel.onmessage = async (event) => {
      try {
        const message = this.parseJsonMessage(event.data, MAX_P2P_MESSAGE_BYTES, 'peer sync message');
        await this.handleP2PMessage(peerId, message);
      } catch (error) {
        console.warn(`Dropping peer ${peerId} after invalid P2P frame`, error);
        this.dropPeerConnection(peerId, 'invalid P2P frame');
      }
    };
  }

  private dropPeerConnection(peerId: string, reason: string): void {
    const peer = this.peers.get(peerId);
    if (!peer) {
      return;
    }

    console.warn(`Closing P2P peer ${peerId}: ${reason}`);
    try {
      peer.dataChannel?.close?.();
    } catch {
      // Best-effort cleanup.
    }
    try {
      peer.connection?.close?.();
    } catch {
      // Best-effort cleanup.
    }
    this.pendingSyncs.delete(peerId);
    this.peers.delete(peerId);
  }

  /**
   * Connect to multiple peers
   */
  private async connectToPeers(peers: Array<string | PeerListEntry>): Promise<void> {
    for (const peerDescriptor of peers) {
      const peerId = typeof peerDescriptor === 'string' ? peerDescriptor : peerDescriptor.peerId;
      const publicKey = typeof peerDescriptor === 'string' ? undefined : peerDescriptor.publicKey;
      if (peerId === this.peerId || this.peers.has(peerId)) continue;
      
      await this.connectToPeer(peerId, publicKey);
    }
  }

  /**
   * Connect to a single peer
   */
  private async connectToPeer(peerId: string, publicKey?: string): Promise<void> {
    console.log(`🤝 Connecting to peer: ${peerId}`);
    
    const connection = await this.createPeerConnection(peerId);
    
    // Create offer
    const offer = await connection.createOffer();
    await connection.setLocalDescription(offer);

    // Send offer through signal server
    this.sendToSignalServer({
      type: 'offer',
      targetPeer: peerId,
      offer: offer
    });

    // Store peer info
    this.peers.set(peerId, {
      id: peerId,
      userId: this.peerScope,
      publicKey,
      lastSeen: Date.now(),
      connection: connection
    });
  }

  /**
   * Handle WebRTC offer from another peer
   */
  private async handleOffer(message: any): Promise<void> {
    const peerId = message.from || message.sourcePeer;
    if (!peerId) {
      return;
    }
    const connection = await this.createPeerConnection(peerId, false);

    await connection.setRemoteDescription(message.offer || message.data);
    const answer = await connection.createAnswer();
    await connection.setLocalDescription(answer);

    // Send answer back
    this.sendToSignalServer({
      type: 'answer',
      targetPeer: peerId,
      answer: answer
    });

    this.peers.set(peerId, {
      id: peerId,
      userId: this.peerScope,
      publicKey: typeof message.publicKey === 'string' ? message.publicKey : undefined,
      lastSeen: Date.now(),
      connection: connection
    });
  }

  /**
   * Handle WebRTC answer from another peer
   */
  private async handleAnswer(message: any): Promise<void> {
    const peer = this.peers.get(message.from || message.sourcePeer);
    if (peer?.connection) {
      await peer.connection.setRemoteDescription(message.answer || message.data);
    }
  }

  /**
   * Handle ICE candidate from another peer
   */
  private async handleIceCandidate(message: any): Promise<void> {
    const peer = this.peers.get(message.from || message.sourcePeer);
    if (peer?.connection) {
      await peer.connection.addIceCandidate(message.candidate || message.data);
    }
  }

  /**
   * Handle P2P messages from peers
   */
  private async handleP2PMessage(peerId: string, message: SyncMessage): Promise<void> {
    console.log(`📨 P2P message from ${peerId}:`, message.type);

    const relayMessage = message.data !== undefined ? { ...message } : { ...message };
    const expectedSignerId = relayMessage.type === 'data_update' ? undefined : peerId;
    await this.verifySyncMessage(relayMessage, expectedSignerId);
    if (relayMessage.type === 'data_update') {
      this.assertKnownP2PUpdateSigner(relayMessage, peerId);
    }
    const normalizedMessage = await this.normalizeIncomingMessage(relayMessage);

    switch (normalizedMessage.type) {
      case 'data_update':
        await this.handleDataUpdate(peerId, normalizedMessage, relayMessage);
        break;
      
      case 'sync_request':
        await this.handleSyncRequest(peerId, normalizedMessage);
        break;
      
      case 'sync_response':
        await this.handleSyncResponse(peerId, normalizedMessage);
        break;
      
      case 'heartbeat':
        this.updatePeer(peerId, { lastSeen: Date.now() });
        break;
    }

    // Add to sync history
    this.syncHistory.push(relayMessage);
    if (this.syncHistory.length > 1000) {
      this.syncHistory = this.syncHistory.slice(-500);
    }
  }

  /**
   * Handle data update from peer
   */
  private async handleDataUpdate(peerId: string, message: SyncMessage, relayMessage?: SyncMessage): Promise<void> {
    // Emit event for the application to handle
    this.emit('data_update', {
      peerId,
      data: message.data,
      timestamp: message.timestamp
    });

    // Forward to other peers (gossip protocol) without downgrading encrypted payloads.
    this.broadcastToOtherPeers(peerId, relayMessage || message);
  }

  /**
   * Handle sync request from peer
   */
  private async handleSyncRequest(peerId: string, message: SyncMessage): Promise<void> {
    const since = message.data?.since || 0;
    
    // Get updates since requested timestamp
    const updates = this.syncHistory.filter(m => 
      m.timestamp > since && m.type === 'data_update'
    );

    // Send sync response
    this.sendToPeer(peerId, {
      type: 'sync_response',
      data: { updates },
      timestamp: Date.now()
    });
  }

  /**
   * Handle sync response from peer
   */
  private async handleSyncResponse(peerId: string, message: SyncMessage): Promise<void> {
    const updates = message.data?.updates || [];
    
    for (const update of updates) {
      // Apply updates that we don't have
      if (!this.syncHistory.find(m => 
        m.timestamp === update.timestamp && 
        m.deviceId === update.deviceId
      )) {
        await this.verifySyncMessage(update, undefined, { allowHistorical: true });
        this.assertKnownP2PUpdateSigner(update, peerId, { allowKnownPeerRelay: true });
        const normalizedUpdate = await this.normalizeIncomingMessage(update);
        this.emit('data_update', {
          peerId,
          data: normalizedUpdate.data,
          timestamp: normalizedUpdate.timestamp
        });
        this.syncHistory.push({ ...update });
      }
    }
  }

  /**
   * Broadcast message to all user's devices
   */
  async broadcastToUserDevices(data: any): Promise<void> {
    const message = await this.prepareOutgoingMessage({
      type: 'data_update',
      data,
      timestamp: Date.now(),
      deviceId: this.peerId
    });

    // Send to all connected peers
    for (const [peerId, peer] of this.peers) {
      if (peer.dataChannel?.readyState === 'open') {
        peer.dataChannel.send(JSON.stringify(message));
      } else {
        // Queue for later
        this.queueSync(peerId, message);
      }
    }

    // Add to our own history
    this.syncHistory.push(message);
  }

  /**
   * Send message to specific peer
   */
  async sendToPeer(peerId: string, message: SyncMessage): Promise<void> {
    const peer = this.peers.get(peerId);
    const preparedMessage = await this.prepareOutgoingMessage(message);
    
    if (peer?.dataChannel?.readyState === 'open') {
      peer.dataChannel.send(JSON.stringify(preparedMessage));
    } else {
      this.queueSync(peerId, preparedMessage);
    }
  }

  /**
   * Get peers belonging to a specific user
   */
  async getUserPeers(userId: string): Promise<Peer[]> {
    return Array.from(this.peers.values()).filter(peer => 
      peer.userId === userId
    );
  }

  /**
   * Broadcast to all peers except the source
   */
  private broadcastToOtherPeers(sourcePeerId: string, message: SyncMessage): void {
    for (const [peerId, peer] of this.peers) {
      if (peerId !== sourcePeerId && peer.dataChannel?.readyState === 'open') {
        peer.dataChannel.send(JSON.stringify(message));
      }
    }
  }

  /**
   * Queue sync for later delivery
   */
  private queueSync(peerId: string, message: SyncMessage): void {
    if (message.type === 'heartbeat') {
      return;
    }

    const queue = this.pendingSyncs.get(peerId) || [];
    if (queue.length >= MAX_PENDING_SYNCS_PER_PEER) {
      const droppableIndex = queue.findIndex(queued => queued.type !== 'data_update');
      if (droppableIndex >= 0) {
        queue.splice(droppableIndex, 1);
      } else {
        queue.shift();
      }
      console.warn(`Pending sync queue for peer ${peerId} reached capacity; dropping the oldest queued message`);
    }

    queue.push(message);
    this.pendingSyncs.set(peerId, queue);
  }

  /**
   * Process pending syncs
   */
  private async processPendingSyncs(): Promise<void> {
    for (const [peerId, messages] of Array.from(this.pendingSyncs.entries())) {
      const peer = this.peers.get(peerId);
      
      if (peer?.dataChannel?.readyState === 'open') {
        for (const message of [...messages]) {
          peer.dataChannel.send(JSON.stringify(message));
        }
        this.pendingSyncs.delete(peerId);
      }
    }
  }

  private countPendingSyncMessages(): number {
    let count = 0;
    for (const queue of this.pendingSyncs.values()) {
      count += queue.length;
    }
    return count;
  }

  /**
   * Send message to signal server
   */
  private sendToSignalServer(message: any): void {
    if (this.signalServer?.readyState === WebSocket.OPEN) {
      this.signalServer.send(JSON.stringify({
        ...message,
        from: this.peerId,
        nodeId: this.peerId,
        sourcePeer: this.peerId,
        data: message.data ?? message.offer ?? message.answer ?? message.candidate,
      }));
    }
  }

  /**
   * Update peer information
   */
  private updatePeer(peerId: string, updates: Partial<Peer>): void {
    const peer = this.peers.get(peerId);
    if (peer) {
      this.peers.set(peerId, { ...peer, ...updates });
    }
  }

  /**
   * Start heartbeat to maintain connections
   */
  private startHeartbeat(): void {
    this.heartbeatTimer = setInterval(() => {
      void this.broadcastHeartbeat();

      // Clean up stale peers
      const now = Date.now();
      for (const [peerId, peer] of this.peers) {
        if (now - peer.lastSeen > 60000) { // 1 minute timeout
          console.log(`🗑️ Removing stale peer: ${peerId}`);
          peer.connection?.close();
          this.peers.delete(peerId);
        }
      }

      // Process any pending syncs
      this.processPendingSyncs();
    }, 10000); // Every 10 seconds
  }

  private async broadcastHeartbeat(): Promise<void> {
    const heartbeat = await this.prepareOutgoingMessage({
      type: 'heartbeat',
      timestamp: Date.now(),
      deviceId: this.peerId,
    });

    for (const peer of this.peers.values()) {
      if (peer.dataChannel?.readyState === 'open') {
        peer.dataChannel.send(JSON.stringify(heartbeat));
      }
    }
  }

  /**
   * Reconnect to signal server
   */
  private reconnectSignalServer(serverUrl: string = this.signalServerUrl || ''): void {
    if (this.closed || this.reconnectTimer || !serverUrl) {
      return;
    }

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined;
      void this.connectToSignalServer(serverUrl).catch(error => {
        console.error('❌ Secure signaling reconnect failed:', error);
      });
    }, 5000);
  }

  /**
   * Generate unique peer ID
   */
  private generatePeerId(): string {
    return `peer_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  }

  private parseJsonMessage(data: unknown, maxBytes: number, label: string): any {
    if (typeof data !== 'string') {
      throw new Error(`Expected ${label} to be a JSON string`);
    }

    const payloadBytes = new TextEncoder().encode(data).byteLength;
    if (payloadBytes > maxBytes) {
      throw new Error(`${label} exceeds ${maxBytes} bytes`);
    }

    return JSON.parse(data);
  }

  private buildSignedPayload(message: SyncMessage): string {
    return JSON.stringify({
      version: P2P_SYNC_ENVELOPE_VERSION,
      type: message.type,
      data: message.data ?? null,
      timestamp: message.timestamp,
      deviceId: message.deviceId ?? null,
      nonce: message.nonce ?? null,
    });
  }

  private async prepareOutgoingMessage(message: SyncMessage): Promise<SyncMessage> {
    await this.ensureSignalingIdentity();
    if (!this.signalingIdentity) {
      throw new Error('Missing signaling identity for signed P2P sync message');
    }

    const prepared: SyncMessage = {
      ...message,
      timestamp: Number.isFinite(message.timestamp) ? message.timestamp : Date.now(),
      nonce: message.nonce || this.generateMessageNonce(),
      // Always bind outbound messages to the authenticated signaling identity
      // instead of trusting a caller-provided deviceId.
      deviceId: this.signalingIdentity.nodeId,
    };

    if (prepared.data !== undefined) {
      if (this.encryptionKey) {
        const isEncryptedEnvelope =
          typeof prepared.data === 'string'
          && prepared.data.startsWith(`${P2P_SYNC_ENVELOPE_VERSION}.`);
        if (!isEncryptedEnvelope) {
          prepared.data = await this.encrypt(prepared.data);
        }
      }
    }

    prepared.publicKey = this.signalingIdentity.publicKey;
    prepared.signature = await signDetachedPayload(
      this.signalingIdentity.privateKey,
      this.buildSignedPayload(prepared),
    );
    return prepared;
  }

  private async verifySyncMessage(
    message: SyncMessage,
    expectedPeerId?: string,
    options: { allowHistorical?: boolean; trackReplay?: boolean } = {},
  ): Promise<void> {
    if (typeof message.publicKey !== 'string' || !message.publicKey) {
      throw new Error('Missing P2P message public key');
    }
    if (typeof message.signature !== 'string' || !message.signature) {
      throw new Error('Missing P2P message signature');
    }
    if (typeof message.deviceId !== 'string' || !message.deviceId) {
      throw new Error('Missing P2P message deviceId');
    }
    if (typeof message.nonce !== 'string' || !message.nonce) {
      throw new Error('Missing P2P message nonce');
    }
    if (!Number.isFinite(message.timestamp)) {
      throw new Error('Invalid P2P message timestamp');
    }

    if (!options.allowHistorical) {
      this.assertFreshP2PMessageTimestamp(message.timestamp);
    }

    const derivedPeerId = await deriveNodeId(message.publicKey);
    if (message.deviceId !== derivedPeerId) {
      throw new Error('P2P message deviceId does not match the signing key');
    }
    if (expectedPeerId && derivedPeerId !== expectedPeerId) {
      throw new Error('P2P message signer does not match the connected peer');
    }

    const valid = await verifyDetachedPayload(
      message.publicKey,
      this.buildSignedPayload(message),
      message.signature,
    );
    if (!valid) {
      throw new Error('P2P message signature invalid');
    }

    if (options.trackReplay !== false) {
      this.rememberP2PNonce(derivedPeerId, message.nonce);
    }
  }

  private assertKnownP2PUpdateSigner(
    message: SyncMessage,
    connectedPeerId: string,
    options: { allowKnownPeerRelay?: boolean } = {},
  ): void {
    if (!message.deviceId) {
      throw new Error('Missing P2P message deviceId');
    }
    if (message.deviceId === connectedPeerId) {
      return;
    }
    if (options.allowKnownPeerRelay && this.peers.has(message.deviceId)) {
      return;
    }

    throw new Error('P2P data update signer does not match the transport peer');
  }

  private assertFreshP2PMessageTimestamp(timestamp: number): void {
    const now = Date.now();
    if (timestamp > now + MAX_P2P_CLOCK_SKEW_MS) {
      throw new Error('P2P message timestamp is too far in the future');
    }
    if (now - timestamp > MAX_P2P_MESSAGE_AGE_MS) {
      throw new Error('P2P message timestamp is too old');
    }
  }

  private rememberP2PNonce(peerId: string, nonce: string): void {
    const nonceKey = `${peerId}:${nonce}`;
    if (this.seenP2PNonces.has(nonceKey)) {
      throw new Error('P2P message replay detected');
    }

    const now = Date.now();
    this.seenP2PNonces.set(nonceKey, now);
    const cutoff = now - MAX_P2P_MESSAGE_AGE_MS;
    for (const [key, seenAt] of this.seenP2PNonces) {
      if (seenAt < cutoff) {
        this.seenP2PNonces.delete(key);
      }
    }

    while (this.seenP2PNonces.size > MAX_SEEN_P2P_NONCES) {
      const oldestKey = this.seenP2PNonces.keys().next().value;
      if (!oldestKey) {
        break;
      }
      this.seenP2PNonces.delete(oldestKey);
    }
  }

  private generateMessageNonce(): string {
    return this.encodeBase64Url(this.getCrypto().getRandomValues(new Uint8Array(16)));
  }

  private async normalizeIncomingMessage(message: SyncMessage): Promise<SyncMessage> {
    const normalized = { ...message };
    if (this.encryptionKey && typeof normalized.data === 'string') {
      normalized.data = await this.decrypt(normalized.data);
    }
    return normalized;
  }

  /**
   * Encrypt sync payloads with AES-GCM.
   */
  private async encrypt(data: any): Promise<string> {
    const cryptoKey = await this.getEncryptionCryptoKey();
    const iv = this.getCrypto().getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(JSON.stringify(data));
    const encrypted = await this.getCrypto().subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
      },
      cryptoKey,
      plaintext
    );

    return [
      P2P_SYNC_ENVELOPE_VERSION,
      this.encodeBase64Url(iv),
      this.encodeBase64Url(new Uint8Array(encrypted)),
    ].join('.');
  }

  /**
   * Decrypt sync payloads and fail closed on tamper or format errors.
   */
  private async decrypt(encrypted: string): Promise<any> {
    const [version, ivEncoded, ciphertextEncoded] = encrypted.split('.');
    if (version !== P2P_SYNC_ENVELOPE_VERSION || !ivEncoded || !ciphertextEncoded) {
      throw new Error('Invalid encrypted P2P sync payload format');
    }

    try {
      const cryptoKey = await this.getEncryptionCryptoKey();
      const decrypted = await this.getCrypto().subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: this.decodeBase64Url(ivEncoded),
        },
        cryptoKey,
        this.decodeBase64Url(ciphertextEncoded)
      );
      return JSON.parse(new TextDecoder().decode(decrypted));
    } catch (error) {
      throw new Error(`Failed to decrypt P2P sync payload: ${String(error)}`);
    }
  }

  private getCrypto(): Crypto {
    if (!globalThis.crypto?.subtle) {
      throw new Error('Web Crypto API is unavailable for encrypted P2P sync');
    }

    return globalThis.crypto;
  }

  private async getEncryptionCryptoKey(): Promise<CryptoKey> {
    if (!this.encryptionKey) {
      throw new Error('No P2P encryption key configured');
    }

    this.encryptionCryptoKey ??= (async () => {
      const rawKey = new TextEncoder().encode(this.encryptionKey);
      const digest = await this.getCrypto().subtle.digest('SHA-256', rawKey);
      return this.getCrypto().subtle.importKey('raw', digest, 'AES-GCM', false, ['encrypt', 'decrypt']);
    })();

    return this.encryptionCryptoKey;
  }

  private encodeBase64Url(data: Uint8Array): string {
    const buffer = this.getBuffer();
    if (buffer) {
      return buffer.from(data).toString('base64url');
    }

    let binary = '';
    for (const byte of data) {
      binary += String.fromCharCode(byte);
    }

    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/u, '');
  }

  private decodeBase64Url(value: string): Uint8Array {
    const buffer = this.getBuffer();
    if (buffer) {
      return new Uint8Array(buffer.from(value, 'base64url'));
    }

    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const padding = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const binary = atob(`${normalized}${padding}`);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  }

  private getBuffer():
    | {
        from(data: Uint8Array): { toString(encoding: 'base64url'): string };
        from(data: string, encoding: 'base64url'): Uint8Array;
      }
    | undefined {
    return (globalThis as typeof globalThis & {
      Buffer?: {
        from(data: Uint8Array): { toString(encoding: 'base64url'): string };
        from(data: string, encoding: 'base64url'): Uint8Array;
      };
    }).Buffer;
  }

  /**
   * Get sync status
   */
  getStatus(): any {
    return {
      peerId: this.peerId,
      connectedPeers: this.peers.size,
      peers: Array.from(this.peers.values()).map(p => ({
        id: p.id,
        lastSeen: p.lastSeen,
        connected: p.dataChannel?.readyState === 'open'
      })),
      pendingSyncs: this.countPendingSyncMessages(),
      pendingSyncPeers: this.pendingSyncs.size,
      syncHistorySize: this.syncHistory.length
    };
  }

  /**
   * Cleanup and close all connections
   */
  async close(): Promise<void> {
    this.closed = true;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
    }
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = undefined;
    }

    for (const peer of this.peers.values()) {
      if (typeof peer.dataChannel?.close === 'function') {
        peer.dataChannel.close();
      }
      if (typeof peer.connection?.close === 'function') {
        peer.connection.close();
      }
    }
    this.peers.clear();
    this.signalServer?.close();
    this.removeAllListeners();
  }
}
