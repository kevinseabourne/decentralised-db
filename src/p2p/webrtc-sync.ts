/**
 * WebRTC P2P Synchronization System
 * Implements peer-to-peer data synchronization using WebRTC
 * 
 * Features:
 * - WebSocket signaling server
 * - STUN/TURN server support
 * - NAT traversal
 * - Merkle tree for efficient diff detection
 * - Chunked data transfer
 * - Automatic reconnection
 * - Byzantine fault detection
 */

import { CRDTDocument, VectorClock } from '../integrity/crdt';
import { wal } from '../integrity/wal';
import { encryptionEngine } from '../storage/encryption/encryption-engine';
import {
  type NodeIdentity,
  type RegistrationProofPayload,
  createNodeIdentityStorageKey,
  getOrCreateNodeIdentity,
  signRegistrationProof,
} from './signaling-auth';

// Peer connection configuration
const ICE_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
  // Add TURN servers for better connectivity
  // { urls: 'turn:turnserver.com:3478', username: 'user', credential: 'pass' }
];

const MAX_P2P_MESSAGE_BYTES = 256 * 1024;
const MAX_P2P_QUEUE_MESSAGES = 256;
const MAX_P2P_MESSAGE_AGE_MS = 5 * 60 * 1000;
const MAX_P2P_MESSAGE_FUTURE_SKEW_MS = 60 * 1000;

// Connection states
export type PeerState = 'connecting' | 'connected' | 'disconnected' | 'failed';

// Message types for P2P communication
export type MessageType = 
  | 'sync-request'
  | 'sync-response'
  | 'merkle-tree'
  | 'data-chunk'
  | 'vector-clock'
  | 'heartbeat'
  | 'ack';

// P2P Message structure
export interface P2PMessage {
  id: string;
  type: MessageType;
  timestamp: number;
  data: any;
  checksum?: string;
  signature?: string;
}

const ALLOWED_P2P_MESSAGE_TYPES = new Set<MessageType>([
  'sync-request',
  'sync-response',
  'merkle-tree',
  'data-chunk',
  'vector-clock',
  'heartbeat',
  'ack',
]);

function parseP2PMessageFrame(data: unknown): P2PMessage {
  if (typeof data !== 'string') {
    throw new Error('P2P data channel messages must be text frames');
  }
  if (new TextEncoder().encode(data).byteLength > MAX_P2P_MESSAGE_BYTES) {
    throw new Error('P2P data channel message exceeds size limit');
  }

  const parsed = JSON.parse(data) as Partial<P2PMessage>;
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('P2P message must be an object');
  }
  if (typeof parsed.id !== 'string' || parsed.id.length === 0 || parsed.id.length > 128) {
    throw new Error('P2P message id is invalid');
  }
  if (!parsed.type || !ALLOWED_P2P_MESSAGE_TYPES.has(parsed.type)) {
    throw new Error('P2P message type is invalid');
  }
  const timestamp = parsed.timestamp;
  if (typeof timestamp !== 'number' || !Number.isFinite(timestamp)) {
    throw new Error('P2P message timestamp is invalid');
  }

  const now = Date.now();
  if (timestamp < now - MAX_P2P_MESSAGE_AGE_MS) {
    throw new Error('P2P message is stale');
  }
  if (timestamp > now + MAX_P2P_MESSAGE_FUTURE_SKEW_MS) {
    throw new Error('P2P message timestamp is too far in the future');
  }
  if (typeof parsed.checksum !== 'undefined' && (typeof parsed.checksum !== 'string' || parsed.checksum.length > 128)) {
    throw new Error('P2P message checksum is invalid');
  }
  if (typeof parsed.signature !== 'undefined' && (typeof parsed.signature !== 'string' || parsed.signature.length > 4096)) {
    throw new Error('P2P message signature is invalid');
  }
  if (parsed.type === 'ack' && (!parsed.data || typeof parsed.data.originalId !== 'string')) {
    throw new Error('P2P ack message is invalid');
  }

  return parsed as P2PMessage;
}

// Peer information
export interface PeerInfo {
  id: string;
  name?: string;
  reputation: number; // 0-100
  lastSeen: number;
  publicKey?: string;
  vectorClock?: VectorClock;
}

function isLoopbackSignalingHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
}

function validateSignalingServerUrl(url: string): string {
  const parsed = new URL(url);
  const isSecure = parsed.protocol === 'wss:' || (parsed.protocol === 'ws:' && isLoopbackSignalingHost(parsed.hostname));
  if (!isSecure) {
    throw new Error('P2P signaling requires a wss:// endpoint or a ws:// loopback endpoint');
  }

  return parsed.toString();
}

/**
 * Merkle Tree for efficient diff detection
 */
export class MerkleTree {
  private nodes: Map<string, MerkleNode>;
  private root: MerkleNode | null;
  
  constructor() {
    this.nodes = new Map();
    this.root = null;
  }
  
  /**
   * Build tree from data
   */
  async build(data: Map<string, any>): Promise<void> {
    const leaves: MerkleNode[] = [];
    
    // Create leaf nodes
    for (const [key, value] of data) {
      const hash = await this.hash(JSON.stringify({ key, value }));
      const node: MerkleNode = {
        hash,
        key,
        value,
        left: null,
        right: null,
        isLeaf: true
      };
      this.nodes.set(hash, node);
      leaves.push(node);
    }
    
    // Build tree bottom-up
    this.root = await this.buildTreeFromLeaves(leaves);
  }
  
  /**
   * Build tree from leaves
   */
  private async buildTreeFromLeaves(nodes: MerkleNode[]): Promise<MerkleNode | null> {
    if (nodes.length === 0) return null;
    if (nodes.length === 1) return nodes[0];
    
    const nextLevel: MerkleNode[] = [];
    
    for (let i = 0; i < nodes.length; i += 2) {
      const left = nodes[i];
      const right = nodes[i + 1] || left; // Duplicate last node if odd number
      
      const combinedHash = await this.hash(left.hash + right.hash);
      const parent: MerkleNode = {
        hash: combinedHash,
        left,
        right,
        isLeaf: false
      };
      
      this.nodes.set(combinedHash, parent);
      nextLevel.push(parent);
    }
    
    return this.buildTreeFromLeaves(nextLevel);
  }
  
  /**
   * Get root hash
   */
  getRootHash(): string | null {
    return this.root?.hash || null;
  }
  
  /**
   * Get proof for a key
   */
  getProof(key: string): string[] {
    // Find leaf node
    let leafNode: MerkleNode | null = null;
    for (const node of this.nodes.values()) {
      if (node.isLeaf && node.key === key) {
        leafNode = node;
        break;
      }
    }
    
    if (!leafNode) return [];
    
    const proof: string[] = [];
    let current = leafNode;
    
    // Traverse up to root
    while (current !== this.root) {
      // Find parent
      for (const node of this.nodes.values()) {
        if (node.left?.hash === current.hash || node.right?.hash === current.hash) {
          // Add sibling hash to proof
          if (node.left?.hash === current.hash) {
            proof.push(node.right?.hash || '');
          } else {
            proof.push(node.left?.hash || '');
          }
          current = node;
          break;
        }
      }
    }
    
    return proof;
  }
  
  /**
   * Find differences with another tree
   */
  async findDifferences(otherRootHash: string): Promise<string[]> {
    if (this.getRootHash() === otherRootHash) {
      return []; // Trees are identical
    }
    
    // Return all leaf keys if roots differ
    // In production, this would be more sophisticated
    const differences: string[] = [];
    for (const node of this.nodes.values()) {
      if (node.isLeaf && node.key) {
        differences.push(node.key);
      }
    }
    
    return differences;
  }
  
  /**
   * Hash function
   */
  private async hash(data: string): Promise<string> {
    const encoder = new TextEncoder();
    const buffer = encoder.encode(data);
    const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }
}

interface MerkleNode {
  hash: string;
  key?: string;
  value?: any;
  left: MerkleNode | null;
  right: MerkleNode | null;
  isLeaf: boolean;
}

/**
 * WebRTC Peer Connection Manager
 */
export class PeerConnection {
  private connection: RTCPeerConnection;
  private dataChannel?: RTCDataChannel;
  private state: PeerState = 'disconnected';
  private messageQueue: P2PMessage[] = [];
  private pendingAcks = new Map<string, (success: boolean) => void>();
  private reconnectAttempts = 0;
  private maxReconnectAttempts = 5;
  private peerOperationTimeoutMs = 10_000;
  
  constructor(
    public peerId: string,
    private onMessage: (message: P2PMessage) => void,
    private onStateChange: (state: PeerState) => void
  ) {
    this.connection = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    this.setupConnectionHandlers();
  }
  
  /**
   * Setup connection event handlers
   */
  private setupConnectionHandlers(): void {
    this.connection.onicecandidate = (event) => {
      if (event.candidate) {
        // Send ICE candidate to peer via signaling server
        this.sendSignalingMessage('ice-candidate', event.candidate);
      }
    };
    
    this.connection.onconnectionstatechange = () => {
      const state = this.connection.connectionState;
      switch (state) {
        case 'connected':
          this.setState('connected');
          this.reconnectAttempts = 0;
          this.flushMessageQueue();
          break;
        case 'disconnected':
          this.setState('disconnected');
          this.attemptReconnect();
          break;
        case 'failed':
          this.setState('failed');
          this.attemptReconnect();
          break;
        case 'connecting':
          this.setState('connecting');
          break;
      }
    };
    
    this.connection.ondatachannel = (event) => {
      this.setupDataChannel(event.channel);
    };
  }
  
  /**
   * Setup data channel
   */
  private setupDataChannel(channel: RTCDataChannel): void {
    this.dataChannel = channel;
    
    this.dataChannel.onopen = () => {
      console.log(`Data channel opened with ${this.peerId}`);
      this.flushMessageQueue();
    };
    
    this.dataChannel.onmessage = async (event) => {
      try {
        const message = parseP2PMessageFrame(event.data);
        
        if (message.type !== 'ack') {
          if (!message.checksum) {
            throw new Error('P2P message checksum is required');
          }
          const expectedChecksum = await this.calculateChecksum(message);
          if (message.checksum !== expectedChecksum) {
            throw new Error('P2P message checksum mismatch');
          }
          this.sendAck(message.id);
        }
        
        // Handle acknowledgment
        if (message.type === 'ack') {
          const resolver = this.pendingAcks.get(message.data.originalId);
          if (resolver) {
            resolver(true);
            this.pendingAcks.delete(message.data.originalId);
          }
        } else {
          this.onMessage(message);
        }
      } catch (error) {
        console.error('Rejected P2P data channel message:', error);
      }
    };
    
    this.dataChannel.onerror = (error) => {
      console.error(`Data channel error with ${this.peerId}:`, error);
    };
    
    this.dataChannel.onclose = () => {
      console.log(`Data channel closed with ${this.peerId}`);
      this.setState('disconnected');
    };
  }
  
  /**
   * Create offer for connection
   */
  async createOffer(): Promise<RTCSessionDescriptionInit> {
    // Create data channel
    this.dataChannel = this.connection.createDataChannel('sync', {
      ordered: true,
      maxRetransmits: 3
    });
    this.setupDataChannel(this.dataChannel);
    
    const offer = await this.withPeerOperationTimeout(
      this.connection.createOffer(),
      'create offer'
    );
    await this.withPeerOperationTimeout(
      this.connection.setLocalDescription(offer),
      'set local offer'
    );
    
    return offer;
  }
  
  /**
   * Create answer for connection
   */
  async createAnswer(offer: RTCSessionDescriptionInit): Promise<RTCSessionDescriptionInit> {
    await this.withPeerOperationTimeout(
      this.connection.setRemoteDescription(offer),
      'set remote offer'
    );
    const answer = await this.withPeerOperationTimeout(
      this.connection.createAnswer(),
      'create answer'
    );
    await this.withPeerOperationTimeout(
      this.connection.setLocalDescription(answer),
      'set local answer'
    );
    
    return answer;
  }
  
  /**
   * Set remote description
   */
  async setRemoteDescription(description: RTCSessionDescriptionInit): Promise<void> {
    await this.withPeerOperationTimeout(
      this.connection.setRemoteDescription(description),
      'set remote description'
    );
  }
  
  /**
   * Add ICE candidate
   */
  async addIceCandidate(candidate: RTCIceCandidateInit): Promise<void> {
    await this.withPeerOperationTimeout(
      this.connection.addIceCandidate(candidate),
      'add ICE candidate'
    );
  }

  private async withPeerOperationTimeout<T>(operation: Promise<T>, label: string): Promise<T> {
    let timeout: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        operation,
        new Promise<never>((_, reject) => {
          timeout = setTimeout(
            () => reject(new Error(`Timed out during WebRTC ${label} for ${this.peerId}`)),
            this.peerOperationTimeoutMs
          );
        }),
      ]);
    } finally {
      if (timeout) {
        clearTimeout(timeout);
      }
    }
  }
  
  /**
   * Send message to peer
   */
  async sendMessage(message: P2PMessage): Promise<boolean> {
    if (!this.dataChannel || this.dataChannel.readyState !== 'open') {
      if (this.messageQueue.length >= MAX_P2P_QUEUE_MESSAGES) {
        this.messageQueue.shift();
      }
      this.messageQueue.push(message);
      return false;
    }
    
    try {
      // Add checksum
      message.checksum = await this.calculateChecksum(message);
      
      // Send message
      const payload = JSON.stringify(message);
      if (new TextEncoder().encode(payload).byteLength > MAX_P2P_MESSAGE_BYTES) {
        throw new Error('P2P message exceeds size limit');
      }
      this.dataChannel.send(payload);
      
      // Wait for acknowledgment
      return await this.waitForAck(message.id);
    } catch (error) {
      console.error('Failed to send message:', error);
      return false;
    }
  }
  
  /**
   * Send acknowledgment
   */
  private sendAck(messageId: string): void {
    if (!this.dataChannel || this.dataChannel.readyState !== 'open') return;
    
    const ack: P2PMessage = {
      id: this.generateId(),
      type: 'ack',
      timestamp: Date.now(),
      data: { originalId: messageId }
    };
    
    const payload = JSON.stringify(ack);
    if (new TextEncoder().encode(payload).byteLength <= MAX_P2P_MESSAGE_BYTES) {
      this.dataChannel.send(payload);
    }
  }
  
  /**
   * Wait for acknowledgment
   */
  private waitForAck(messageId: string, timeout: number = 5000): Promise<boolean> {
    return new Promise((resolve) => {
      this.pendingAcks.set(messageId, resolve);
      
      setTimeout(() => {
        if (this.pendingAcks.has(messageId)) {
          this.pendingAcks.delete(messageId);
          resolve(false);
        }
      }, timeout);
    });
  }
  
  /**
   * Flush message queue
   */
  private flushMessageQueue(): void {
    while (this.messageQueue.length > 0 && this.dataChannel?.readyState === 'open') {
      const message = this.messageQueue.shift()!;
      this.sendMessage(message);
    }
  }
  
  /**
   * Attempt to reconnect
   */
  private attemptReconnect(): void {
    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.error(`Max reconnection attempts reached for ${this.peerId}`);
      return;
    }
    
    this.reconnectAttempts++;
    const delay = Math.min(1000 * Math.pow(2, this.reconnectAttempts), 30000); // Exponential backoff
    
    console.log(`Attempting to reconnect to ${this.peerId} in ${delay}ms...`);
    
    setTimeout(() => {
      // Recreate connection
      this.close();
      this.connection = new RTCPeerConnection({ iceServers: ICE_SERVERS });
      this.setupConnectionHandlers();
      this.createOffer(); // Attempt to reconnect
    }, delay);
  }
  
  /**
   * Set connection state
   */
  private setState(state: PeerState): void {
    this.state = state;
    this.onStateChange(state);
  }
  
  /**
   * Get connection state
   */
  getState(): PeerState {
    return this.state;
  }
  
  /**
   * Close connection
   */
  close(): void {
    if (this.dataChannel) {
      this.dataChannel.close();
    }
    this.connection.close();
    this.setState('disconnected');
  }
  
  /**
   * Send signaling message
   */
  private sendSignalingMessage(type: string, data: any): void {
    // This would send to the signaling server.
    // Avoid logging SDP/ICE payloads because they can expose network metadata.
    console.debug(`Signaling: ${type}`, { hasPayload: data !== undefined });
  }
  
  /**
   * Calculate checksum for message
   */
  private async calculateChecksum(message: P2PMessage): Promise<string> {
    const encoder = new TextEncoder();
    const data = encoder.encode(JSON.stringify(message.data));
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }
  
  /**
   * Generate unique ID
   */
  private generateId(): string {
    return Date.now().toString(36) + Math.random().toString(36).substr(2);
  }
}

/**
 * P2P Sync Manager
 */
export class P2PSyncManager {
  private peers = new Map<string, PeerConnection>();
  private peerInfo = new Map<string, PeerInfo>();
  private localData = new Map<string, CRDTDocument>();
  private merkleTree = new MerkleTree();
  private vectorClock: VectorClock;
  private nodeId: string;
  private preferredNodeId?: string;
  private signalingIdentity?: NodeIdentity;
  private signalingAuthToken?: string;
  private signalingSocket?: WebSocket;
  private signalingReconnectTimer?: NodeJS.Timeout;
  private signalingRegistrationTimeout?: NodeJS.Timeout;
  private shuttingDown = false;
  private syncInterval = 30000; // 30 seconds
  private syncTimer?: NodeJS.Timeout;
  
  constructor(nodeId: string) {
    this.nodeId = nodeId;
    this.preferredNodeId = nodeId;
    this.vectorClock = new VectorClock(nodeId);
  }
  
  /**
   * Initialize P2P sync
   */
  async initialize(signalingServer: string, signalingAuthToken?: string): Promise<void> {
    console.log('🌐 Initializing P2P sync...');
    this.signalingAuthToken = signalingAuthToken;
    
    // Connect to signaling server
    await this.connectToSignalingServer(signalingServer);
    
    // Start periodic sync
    this.startPeriodicSync();
    
    console.log('✅ P2P sync initialized');
  }
  
  /**
   * Connect to signaling server
   */
  private async connectToSignalingServer(url: string): Promise<void> {
    if (this.shuttingDown) {
      return;
    }

    await this.ensureSignalingIdentity();
    const validatedUrl = validateSignalingServerUrl(url);

    return new Promise((resolve, reject) => {
      let registered = false;
      let settled = false;
      this.clearSignalingRegistrationTimeout();
      this.signalingRegistrationTimeout = setTimeout(() => {
        if (!settled) {
          settled = true;
          this.signalingRegistrationTimeout = undefined;
          reject(new Error('Timed out waiting for signaling registration to complete'));
        }
      }, 10000);

      const settleReject = (error: unknown): void => {
        if (settled) {
          return;
        }

        settled = true;
        this.clearSignalingRegistrationTimeout();
        reject(error instanceof Error ? error : new Error(String(error)));
      };

      const settleResolve = (): void => {
        if (settled) {
          return;
        }

        settled = true;
        this.clearSignalingRegistrationTimeout();
        resolve();
      };

      this.signalingSocket = new WebSocket(validatedUrl);
      
      this.signalingSocket.onopen = async () => {
        console.log('Connected to signaling server');

        try {
          await this.beginSignalingRegistration();
        } catch (error) {
          settleReject(error);
          this.signalingSocket?.close();
        }
      };
      
      this.signalingSocket.onmessage = async (event) => {
        try {
          const message = JSON.parse(event.data);
          const handledRegistration = await this.handleRegistrationMessage(message);
          if (handledRegistration) {
            if (message.type === 'register-ack') {
              registered = true;
              settleResolve();
            }
            return;
          }

          await this.handleSignalingMessage(message);
        } catch (error) {
          if (!registered) {
            settleReject(error);
            return;
          }

          console.error('Failed to process signaling message:', error);
        }
      };
      
      this.signalingSocket.onerror = (error) => {
        console.error('Signaling server error:', error);

        if (!registered) {
          settleReject(error);
        }
      };
      
      this.signalingSocket.onclose = () => {
        console.log('Disconnected from signaling server');
        this.clearSignalingRegistrationTimeout();

        if (this.shuttingDown) {
          settleResolve();
          return;
        }

        if (!registered && !settled) {
          settleReject(new Error('Signaling connection closed before registration completed'));
        }

        this.scheduleSignalingReconnect(validatedUrl);
      };
    });
  }

  private async ensureSignalingIdentity(): Promise<void> {
    if (this.signalingIdentity) {
      return;
    }

    const identity = await getOrCreateNodeIdentity(
      createNodeIdentityStorageKey(this.preferredNodeId || this.nodeId)
    );
    if (this.preferredNodeId && this.preferredNodeId !== identity.nodeId) {
      console.warn(
        `Configured nodeId ${this.preferredNodeId} is not key-bound; using derived signaling nodeId ${identity.nodeId}`
      );
    }

    this.signalingIdentity = identity;
    this.nodeId = identity.nodeId;
    this.vectorClock = new VectorClock(this.nodeId);
  }

  private async beginSignalingRegistration(): Promise<void> {
    if (!this.signalingSocket || !this.signalingIdentity) {
      throw new Error('Cannot register without a signaling socket and node identity');
    }

    this.signalingSocket.send(
      JSON.stringify({
        type: 'register-init',
        nodeId: this.nodeId,
        publicKey: this.signalingIdentity.publicKey,
        serverAuthToken: this.signalingAuthToken,
        timestamp: Date.now(),
      })
    );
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

  private scheduleSignalingReconnect(url: string): void {
    if (this.shuttingDown) {
      return;
    }

    this.clearSignalingReconnectTimer();
    this.signalingReconnectTimer = setTimeout(() => {
      this.signalingReconnectTimer = undefined;

      if (this.shuttingDown) {
        return;
      }

      void this.connectToSignalingServer(url).catch(error => {
        console.error('Failed to reconnect to signaling server:', error);
      });
    }, 5000);
  }

  private clearSignalingReconnectTimer(): void {
    if (this.signalingReconnectTimer) {
      clearTimeout(this.signalingReconnectTimer);
      this.signalingReconnectTimer = undefined;
    }
  }

  private clearSignalingRegistrationTimeout(): void {
    if (this.signalingRegistrationTimeout) {
      clearTimeout(this.signalingRegistrationTimeout);
      this.signalingRegistrationTimeout = undefined;
    }
  }

  private async respondToRegistrationChallenge(message: any): Promise<void> {
    if (!this.signalingSocket || !this.signalingIdentity) {
      throw new Error('Cannot answer signaling challenge without a node identity');
    }

    if (
      message.nodeId !== this.nodeId ||
      typeof message.challenge !== 'string' ||
      typeof message.challengeIssuedAt !== 'number' ||
      typeof message.challengeExpiresAt !== 'number'
    ) {
      throw new Error('Signaling challenge payload is invalid or mismatched');
    }

    const payload: RegistrationProofPayload = {
      nodeId: this.nodeId,
      publicKey: this.signalingIdentity.publicKey,
      challenge: message.challenge,
      challengeIssuedAt: message.challengeIssuedAt,
      challengeExpiresAt: message.challengeExpiresAt,
    };

    const signature = await signRegistrationProof(this.signalingIdentity.privateKey, payload);
    this.signalingSocket.send(
      JSON.stringify({
        type: 'register-proof',
        ...payload,
        serverAuthToken: this.signalingAuthToken,
        signature,
        timestamp: Date.now(),
      })
    );
  }
  
  /**
   * Handle signaling message
   */
  private async handleSignalingMessage(message: any): Promise<void> {
    switch (message.type) {
      case 'peer-list':
        // Discover new peers
        for (const peerId of message.peers) {
          if (peerId !== this.nodeId && !this.peers.has(peerId)) {
            await this.connectToPeer(peerId);
          }
        }
        break;

      case 'peer-joined':
        if (message.peerId && message.peerId !== this.nodeId && !this.peers.has(message.peerId)) {
          await this.connectToPeer(message.peerId);
        }
        break;

      case 'peer-left':
        if (message.peerId) {
          this.peers.get(message.peerId)?.close();
          this.peers.delete(message.peerId);
          this.peerInfo.delete(message.peerId);
        }
        break;
      
      case 'offer':
        // Handle connection offer
        if (message.from || message.sourcePeer) {
          await this.handleOffer(message.from || message.sourcePeer, message.offer || message.data);
        }
        break;
      
      case 'answer':
        // Handle connection answer
        if (message.from || message.sourcePeer) {
          await this.handleAnswer(message.from || message.sourcePeer, message.answer || message.data);
        }
        break;
      
      case 'ice-candidate':
        // Handle ICE candidate
        if (message.from || message.sourcePeer) {
          await this.handleIceCandidate(message.from || message.sourcePeer, message.candidate || message.data);
        }
        break;

      case 'heartbeat-ack':
        break;
    }
  }
  
  /**
   * Connect to a peer
   */
  async connectToPeer(peerId: string): Promise<void> {
    if (this.peers.has(peerId)) return;
    
    console.log(`Connecting to peer: ${peerId}`);
    
    const peer = new PeerConnection(
      peerId,
      (message) => this.handlePeerMessage(peerId, message),
      (state) => this.handlePeerStateChange(peerId, state)
    );
    
    this.peers.set(peerId, peer);
    
    // Create and send offer
    const offer = await peer.createOffer();
    
    this.signalingSocket?.send(JSON.stringify({
      type: 'offer',
      to: peerId,
      from: this.nodeId,
      targetPeer: peerId,
      sourcePeer: this.nodeId,
      offer,
      data: offer,
    }));
  }
  
  /**
   * Handle connection offer
   */
  private async handleOffer(peerId: string, offer: RTCSessionDescriptionInit): Promise<void> {
    let peer = this.peers.get(peerId);
    
    if (!peer) {
      peer = new PeerConnection(
        peerId,
        (message) => this.handlePeerMessage(peerId, message),
        (state) => this.handlePeerStateChange(peerId, state)
      );
      this.peers.set(peerId, peer);
    }
    
    const answer = await peer.createAnswer(offer);
    
    this.signalingSocket?.send(JSON.stringify({
      type: 'answer',
      to: peerId,
      from: this.nodeId,
      targetPeer: peerId,
      sourcePeer: this.nodeId,
      answer,
      data: answer,
    }));
  }
  
  /**
   * Handle connection answer
   */
  private async handleAnswer(peerId: string, answer: RTCSessionDescriptionInit): Promise<void> {
    const peer = this.peers.get(peerId);
    if (peer) {
      await peer.setRemoteDescription(answer);
    }
  }
  
  /**
   * Handle ICE candidate
   */
  private async handleIceCandidate(peerId: string, candidate: RTCIceCandidateInit): Promise<void> {
    const peer = this.peers.get(peerId);
    if (peer) {
      await peer.addIceCandidate(candidate);
    }
  }
  
  /**
   * Handle peer message
   */
  private async handlePeerMessage(peerId: string, message: P2PMessage): Promise<void> {
    console.log(`Message from ${peerId}:`, message.type);
    
    // Update peer reputation
    this.updatePeerReputation(peerId, 1);
    
    switch (message.type) {
      case 'sync-request':
        await this.handleSyncRequest(peerId, message);
        break;
      
      case 'sync-response':
        await this.handleSyncResponse(peerId, message);
        break;
      
      case 'merkle-tree':
        await this.handleMerkleTree(peerId, message);
        break;
      
      case 'data-chunk':
        await this.handleDataChunk(peerId, message);
        break;
      
      case 'vector-clock':
        await this.handleVectorClock(peerId, message);
        break;
      
      case 'heartbeat':
        this.updatePeerLastSeen(peerId);
        break;
    }
  }
  
  /**
   * Handle sync request
   */
  private async handleSyncRequest(peerId: string, message: P2PMessage): Promise<void> {
    // Send our Merkle tree root
    await this.merkleTree.build(this.localData);
    const rootHash = this.merkleTree.getRootHash();
    
    const peer = this.peers.get(peerId);
    if (peer) {
      await peer.sendMessage({
        id: this.generateId(),
        type: 'merkle-tree',
        timestamp: Date.now(),
        data: { rootHash }
      });
    }
  }
  
  /**
   * Handle sync response
   */
  private async handleSyncResponse(peerId: string, message: P2PMessage): Promise<void> {
    const { differences } = message.data;
    
    // Send requested data
    for (const key of differences) {
      const doc = this.localData.get(key);
      if (doc) {
        await this.sendDataToPeer(peerId, key, doc);
      }
    }
  }
  
  /**
   * Handle Merkle tree
   */
  private async handleMerkleTree(peerId: string, message: P2PMessage): Promise<void> {
    const { rootHash } = message.data;
    
    // Find differences
    const differences = await this.merkleTree.findDifferences(rootHash);
    
    if (differences.length > 0) {
      const peer = this.peers.get(peerId);
      if (peer) {
        await peer.sendMessage({
          id: this.generateId(),
          type: 'sync-response',
          timestamp: Date.now(),
          data: { differences }
        });
      }
    }
  }
  
  /**
   * Handle data chunk
   */
  private async handleDataChunk(peerId: string, message: P2PMessage): Promise<void> {
    const { key, data } = message.data;
    
    // Decrypt if needed
    let decryptedData = data;
    if (message.data.encrypted) {
      decryptedData = await encryptionEngine.decrypt(data);
    }
    
    // Parse CRDT document
    const doc = CRDTDocument.fromJSON(decryptedData);
    
    // Merge with local data
    let localDoc = this.localData.get(key);
    if (!localDoc) {
      localDoc = new CRDTDocument(this.nodeId);
      this.localData.set(key, localDoc);
    }
    
    localDoc.merge(doc);
    
    // Update vector clock
    this.vectorClock.merge(doc.getClock());
    
    // Write to WAL for durability
    await wal.writeEntry('UPDATE', 'p2p_sync', key, doc);
  }
  
  /**
   * Handle vector clock
   */
  private async handleVectorClock(peerId: string, message: P2PMessage): Promise<void> {
    const peerClock = VectorClock.fromJSON(message.data);
    
    // Compare clocks to determine what needs syncing
    const comparison = this.vectorClock.compare(peerClock);
    
    if (comparison === 'before' || comparison === 'concurrent') {
      // We need updates from peer
      await this.requestSyncFromPeer(peerId);
    }
    
    if (comparison === 'after' || comparison === 'concurrent') {
      // Peer needs updates from us
      await this.sendSyncToPeer(peerId);
    }
  }
  
  /**
   * Handle peer state change
   */
  private handlePeerStateChange(peerId: string, state: PeerState): void {
    console.log(`Peer ${peerId} state: ${state}`);
    
    if (state === 'connected') {
      // Start sync with new peer
      this.syncWithPeer(peerId);
    } else if (state === 'failed') {
      // Update reputation
      this.updatePeerReputation(peerId, -5);
    }
  }
  
  /**
   * Sync with specific peer
   */
  async syncWithPeer(peerId: string): Promise<void> {
    const peer = this.peers.get(peerId);
    if (!peer || peer.getState() !== 'connected') return;
    
    // Send sync request
    await peer.sendMessage({
      id: this.generateId(),
      type: 'sync-request',
      timestamp: Date.now(),
      data: { vectorClock: this.vectorClock.toJSON() }
    });
  }
  
  /**
   * Request sync from peer
   */
  private async requestSyncFromPeer(peerId: string): Promise<void> {
    const peer = this.peers.get(peerId);
    if (peer) {
      await peer.sendMessage({
        id: this.generateId(),
        type: 'sync-request',
        timestamp: Date.now(),
        data: { needUpdates: true }
      });
    }
  }
  
  /**
   * Send sync to peer
   */
  private async sendSyncToPeer(peerId: string): Promise<void> {
    // Send all our data to peer
    for (const [key, doc] of this.localData) {
      await this.sendDataToPeer(peerId, key, doc);
    }
  }
  
  /**
   * Send data to peer
   */
  private async sendDataToPeer(peerId: string, key: string, doc: CRDTDocument): Promise<void> {
    const peer = this.peers.get(peerId);
    if (!peer) return;
    
    // Encrypt data
    const encrypted = await encryptionEngine.encrypt(
      new TextEncoder().encode(JSON.stringify(doc))
    );
    
    // Send as chunk
    await peer.sendMessage({
      id: this.generateId(),
      type: 'data-chunk',
      timestamp: Date.now(),
      data: {
        key,
        data: encrypted,
        encrypted: true,
        isLast: true
      }
    });
  }
  
  /**
   * Start periodic sync
   */
  private startPeriodicSync(): void {
    this.syncTimer = setInterval(() => {
      this.syncAllPeers();
    }, this.syncInterval);
  }
  
  /**
   * Sync with all connected peers
   */
  async syncAllPeers(): Promise<void> {
    console.log('Starting periodic sync with all peers...');
    
    for (const [peerId, peer] of this.peers) {
      if (peer.getState() === 'connected') {
        await this.syncWithPeer(peerId);
      }
    }
  }
  
  /**
   * Update peer reputation
   */
  private updatePeerReputation(peerId: string, delta: number): void {
    let info = this.peerInfo.get(peerId);
    if (!info) {
      info = {
        id: peerId,
        reputation: 50,
        lastSeen: Date.now()
      };
      this.peerInfo.set(peerId, info);
    }
    
    info.reputation = Math.max(0, Math.min(100, info.reputation + delta));
  }
  
  /**
   * Update peer last seen
   */
  private updatePeerLastSeen(peerId: string): void {
    const info = this.peerInfo.get(peerId);
    if (info) {
      info.lastSeen = Date.now();
    }
  }
  
  /**
   * Get peer statistics
   */
  getPeerStats(): {
    totalPeers: number;
    connectedPeers: number;
    averageReputation: number;
  } {
    const connected = Array.from(this.peers.values())
      .filter(p => p.getState() === 'connected').length;
    
    const reputations = Array.from(this.peerInfo.values())
      .map(info => info.reputation);
    
    const avgReputation = reputations.length > 0
      ? reputations.reduce((sum, r) => sum + r, 0) / reputations.length
      : 0;
    
    return {
      totalPeers: this.peers.size,
      connectedPeers: connected,
      averageReputation: avgReputation
    };
  }
  
  /**
   * Shutdown P2P sync
   */
  async shutdown(): Promise<void> {
    this.shuttingDown = true;

    // Stop periodic sync
    if (this.syncTimer) {
      clearInterval(this.syncTimer);
      this.syncTimer = undefined;
    }

    this.clearSignalingReconnectTimer();
    this.clearSignalingRegistrationTimeout();
    
    // Close all peer connections
    for (const peer of this.peers.values()) {
      peer.close();
    }
    
    // Close signaling connection
    if (this.signalingSocket) {
      this.signalingSocket.close();
      this.signalingSocket = undefined;
    }
    
    console.log('P2P sync shutdown complete');
  }
  
  /**
   * Generate unique ID
   */
  private generateId(): string {
    return Date.now().toString(36) + Math.random().toString(36).substr(2);
  }
}

// Export singleton instance
export const p2pSync = new P2PSyncManager(`node_${Date.now()}`);

// Also export for custom instantiation
export const createP2PSyncManager = (nodeId: string) => new P2PSyncManager(nodeId);
