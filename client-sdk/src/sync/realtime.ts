/**
 * Real-Time Synchronization via WebSocket
 * Handles live updates and collaborative editing
 */

export interface RealtimeSyncConfig {
  endpoint: string;
  reconnectInterval?: number;
  maxReconnectAttempts?: number;
  maxReconnectInterval?: number;
  maxQueuedMessages?: number;
}

export type RealtimeAuthMode = 'message' | 'query';

export interface RealtimeAuthConfig {
  token?: string;
  mode?: RealtimeAuthMode;
}

export interface SyncOperation {
  type: 'insert' | 'update' | 'delete';
  documentId: string;
  data: any;
  timestamp: number;
  userId: string;
}

const DEFAULT_MAX_QUEUED_MESSAGES = 256;
const DEFAULT_MAX_RECONNECT_INTERVAL = 30_000;
const REALTIME_SUBPROTOCOL = 'decentraliseddb.v1';
const REALTIME_AUTH_PROTOCOL_PREFIX = 'auth.';

function isLoopbackWebSocketHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
}

function normalizeAuthConfig(auth?: string | RealtimeAuthConfig): RealtimeAuthConfig {
  if (typeof auth === 'string') {
    return { token: auth, mode: 'message' };
  }

  if (auth?.mode === 'query') {
    throw new Error('Realtime query-token auth is no longer supported; use message auth instead');
  }

  return {
    token: auth?.token,
    mode: auth?.mode ?? 'message',
  };
}

function buildRealtimePath(pathname: string): string {
  if (pathname.endsWith('/ws')) {
    return pathname;
  }

  const normalizedPath = pathname === '/' ? '' : pathname.replace(/\/$/, '');
  return `${normalizedPath}/ws` || '/ws';
}

function getAuthFingerprint(authConfig: RealtimeAuthConfig | null): string {
  if (!authConfig?.token) {
    return 'anonymous';
  }

  return `${authConfig.mode ?? 'message'}:${authConfig.token}`;
}

export class RealtimeSync {
  private endpoint: string;
  private ws: WebSocket | null = null;
  private authConfig: RealtimeAuthConfig | null = null;
  private reconnectInterval: number;
  private maxReconnectInterval: number;
  private maxReconnectAttempts: number;
  private maxQueuedMessages: number;
  private reconnectAttempts = 0;
  private isConnected = false;
  private shouldReconnect = true;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private messageQueue: any[] = [];
  private listeners: Map<string, Set<(data: any) => void>> = new Map();

  constructor(endpoint: string, config?: Partial<RealtimeSyncConfig>) {
    this.endpoint = endpoint;
    this.reconnectInterval = config?.reconnectInterval || 5000;
    this.maxReconnectInterval = Math.max(config?.maxReconnectInterval || DEFAULT_MAX_RECONNECT_INTERVAL, this.reconnectInterval);
    this.maxReconnectAttempts = config?.maxReconnectAttempts || 10;
    this.maxQueuedMessages = Math.max(config?.maxQueuedMessages || DEFAULT_MAX_QUEUED_MESSAGES, 1);
  }

  /**
   * Connect to WebSocket server
   */
  async connect(auth?: string | RealtimeAuthConfig): Promise<void> {
    const nextAuthConfig = normalizeAuthConfig(auth);
    const authFingerprintChanged = getAuthFingerprint(this.authConfig) !== getAuthFingerprint(nextAuthConfig);
    this.authConfig = nextAuthConfig;
    if (authFingerprintChanged) {
      this.messageQueue = [];
    }
    this.shouldReconnect = true;
    this.isConnected = false;
    this.clearReconnectTimer();

    return new Promise((resolve, reject) => {
      try {
        const previousSocket = this.ws;
        if (previousSocket && previousSocket.readyState !== WebSocket.CLOSED) {
          previousSocket.close();
        }

        // Convert HTTP(S) URL to WS(S)
        const wsUrl = this.endpoint
          .replace('https://', 'wss://')
          .replace('http://', 'ws://');
        const parsed = new URL(wsUrl);
        const isSecure = parsed.protocol === 'wss:' || (parsed.protocol === 'ws:' && isLoopbackWebSocketHost(parsed.hostname));
        if (!isSecure) {
          throw new Error('RealtimeSync requires a wss:// endpoint or a ws:// loopback endpoint');
        }

        parsed.pathname = buildRealtimePath(parsed.pathname);
        const protocolAuthToken = this.authConfig?.token && this.authConfig.mode === 'message'
          ? `${REALTIME_AUTH_PROTOCOL_PREFIX}${this.authConfig.token}`
          : null;
        const protocols = protocolAuthToken
          ? [REALTIME_SUBPROTOCOL, protocolAuthToken]
          : [REALTIME_SUBPROTOCOL];
        const socket = new WebSocket(parsed.toString(), protocols);
        this.ws = socket;

        socket.onopen = () => {
          if (this.ws !== socket) {
            return;
          }

          this.isConnected = true;
          this.reconnectAttempts = 0;
          this.clearReconnectTimer();

          if (this.authConfig?.token && this.authConfig.mode === 'message' && !protocolAuthToken) {
            socket.send(JSON.stringify({
              type: 'auth',
              token: this.authConfig.token,
            }));
          }

          const queuedSubscriptions = new Set<string>();
          while (this.messageQueue.length > 0) {
            const message = this.messageQueue.shift();
            if (message?.type === 'subscribe' && typeof message.documentId === 'string') {
              queuedSubscriptions.add(message.documentId);
            }
            socket.send(JSON.stringify(message));
          }

          this.replaySubscriptions(socket, queuedSubscriptions);
          
          resolve();
        };

        socket.onmessage = (event) => {
          if (this.ws !== socket) {
            return;
          }

          try {
            const message = JSON.parse(event.data);
            this.handleMessage(message);
          } catch (error) {
            console.error('Failed to parse WebSocket message:', error);
          }
        };

        socket.onerror = (error) => {
          if (this.ws !== socket) {
            return;
          }

          console.error('WebSocket error:', error);
          reject(error);
        };

        socket.onclose = () => {
          if (this.ws !== socket) {
            return;
          }

          this.isConnected = false;
          this.ws = null;

          if (this.shouldReconnect) {
            this.attemptReconnect();
          }
        };

      } catch (error) {
        reject(error);
      }
    });
  }

  /**
   * Subscribe to document changes
   */
  subscribe(documentId: string, callback: (data: any) => void): () => void {
    if (!this.listeners.has(documentId)) {
      this.listeners.set(documentId, new Set());
    }
    
    this.listeners.get(documentId)!.add(callback);
    
    // Send subscription message to server
    this.send({
      type: 'subscribe',
      documentId
    });
    
    // Return unsubscribe function
    return () => {
      this.listeners.get(documentId)?.delete(callback);
      
      if (this.listeners.get(documentId)?.size === 0) {
        this.listeners.delete(documentId);
        
        // Send unsubscribe message
        this.send({
          type: 'unsubscribe',
          documentId
        });
      }
    };
  }

  /**
   * Send operation to peers
   */
  sendOperation(operation: SyncOperation): void {
    const { type, ...payload } = operation;
    this.send({
      type: 'operation',
      operationType: type,
      ...payload
    });
  }

  /**
   * Send message (queue if not connected)
   */
  private send(message: any): void {
    if (this.isConnected && this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(message));
    } else {
      if (this.messageQueue.length >= this.maxQueuedMessages) {
        this.messageQueue.shift();
      }
      this.messageQueue.push(message);
    }
  }

  /**
   * Handle incoming WebSocket message
   */
  private handleMessage(message: any): void {
    const { type, documentId } = message;
    
    switch (type) {
      case 'auth-success':
        break;

      case 'auth-failure':
        console.error('Realtime auth failed:', message.error || message.reason || 'authentication rejected');
        this.shouldReconnect = false;
        this.clearReconnectTimer();
        this.ws?.close();
        break;

      case 'operation':
      case 'update':
        // Notify subscribers
        const listeners = this.listeners.get(documentId);
        if (listeners) {
          listeners.forEach(callback => callback(message));
        }
        break;
        
      case 'heartbeat':
        // Respond to keep connection alive
        this.send({ type: 'pong' });
        break;
        
      case 'error':
        console.error('Server error:', message.error);
        break;
        
      default:
        console.warn('Unknown message type:', type);
    }
  }

  /**
   * Attempt to reconnect after disconnection
   */
  private attemptReconnect(): void {
    if (!this.shouldReconnect) {
      return;
    }

    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.error('Max reconnect attempts reached');
      return;
    }
    
    this.reconnectAttempts++;
    const delay = Math.min(
      this.reconnectInterval * (2 ** Math.max(this.reconnectAttempts - 1, 0)),
      this.maxReconnectInterval,
    );

    this.clearReconnectTimer();
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.shouldReconnect) {
        return;
      }

      this.connect(this.authConfig ?? undefined).catch(error => {
        console.error('Reconnect failed:', error);
      });
    }, delay);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private replaySubscriptions(socket: WebSocket, queuedSubscriptions: Set<string>): void {
    for (const documentId of this.listeners.keys()) {
      if (queuedSubscriptions.has(documentId)) {
        continue;
      }

      socket.send(JSON.stringify({
        type: 'subscribe',
        documentId,
      }));
    }
  }

  /**
   * Disconnect and cleanup
   */
  async disconnect(): Promise<void> {
    this.shouldReconnect = false;
    this.clearReconnectTimer();

    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
    
    this.isConnected = false;
    this.authConfig = null;
    this.listeners.clear();
    this.messageQueue = [];
  }

  /**
   * Check connection status
   */
  get connected(): boolean {
    return this.isConnected;
  }
}
