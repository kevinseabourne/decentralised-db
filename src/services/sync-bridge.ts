/**
 * Sync Bridge - Connects P2P local database with Cloud databases
 * Manages bi-directional sync and conflict resolution
 */

import { P2PSyncService } from './p2p-sync-service';
import { DualWriteService } from './dual-write-service';

export interface LocalSyncStore {
  save(id: string, data: any): Promise<void>;
  get(id: string): Promise<any>;
  delete(id: string): Promise<void>;
  getChangesSince(since: number): Promise<any[]>;
}

export interface SyncBridgeConfig {
  cloudAPI: string;
  localDB: LocalSyncStore;
  p2pService: P2PSyncService;
  cloudService: DualWriteService;
  syncInterval?: number;
  conflictResolution?: 'cloud-wins' | 'local-wins' | 'newest-wins' | 'custom';
  userId: string;
  apiKey?: string;
  requestTimeoutMs?: number;
  maxQueuedChanges?: number;
}

export interface SyncState {
  lastCloudSync: number;
  lastLocalSync: number;
  pendingCloudChanges: any[];
  pendingLocalChanges: any[];
  conflicts: any[];
  syncInProgress: boolean;
}

/**
 * Sync Bridge - The glue between local P2P and cloud databases
 */
export class SyncBridge {
  private config: SyncBridgeConfig;
  private syncState: SyncState;
  private syncTimer?: NodeJS.Timeout;
  private retryTimer?: NodeJS.Timeout;
  private retryAttempts = 0;
  private stopped = false;
  private changeQueue: Map<string, any> = new Map();
  private readonly maxQueuedChanges: number;
  private readonly onDataUpdate = async (event: any) => {
    console.log('📥 P2P Update received:', event);

    this.queueForCloudSync({
      ...event.data,
      source: 'p2p',
      peerId: event.peerId,
      receivedAt: Date.now()
    });
  };
  private readonly onSyncRequest = async (event: any) => {
    await this.handleSyncRequest(event);
  };
  
  constructor(config: SyncBridgeConfig) {
    this.assertLocalDB(config.localDB);
    this.config = config;
    this.maxQueuedChanges = Math.max(1, config.maxQueuedChanges ?? 1000);
    
    this.syncState = {
      lastCloudSync: 0,
      lastLocalSync: 0,
      pendingCloudChanges: [],
      pendingLocalChanges: [],
      conflicts: [],
      syncInProgress: false
    };

    // Listen to P2P updates
    this.setupP2PListeners();
    
    // Start periodic sync
    this.startPeriodicSync();
  }

  /**
   * Setup listeners for P2P updates
   */
  private setupP2PListeners(): void {
    this.config.p2pService.on('data_update', this.onDataUpdate);
    this.config.p2pService.on('sync_request', this.onSyncRequest);
  }

  /**
   * Start periodic sync between local and cloud
   */
  private startPeriodicSync(): void {
    const interval = this.config.syncInterval || 30000; // 30 seconds default
    
    this.syncTimer = setInterval(async () => {
      if (!this.stopped && !this.syncState.syncInProgress) {
        await this.performSync();
      }
    }, interval);

    // Perform initial sync
    void this.performSync();
  }

  /**
   * Main sync orchestration
   */
  async performSync(): Promise<void> {
    if (this.stopped || this.syncState.syncInProgress) {
      console.log('⏳ Sync already in progress, skipping...');
      return;
    }

    this.syncState.syncInProgress = true;
    console.log('🔄 Starting sync cycle...');

    try {
      // 1. Pull changes from cloud
      await this.pullFromCloud();
      
      // 2. Push local changes to cloud
      await this.pushToCloud();
      
      // 3. Sync with P2P peers
      await this.syncWithPeers();
      
      // 4. Resolve any conflicts
      await this.resolveConflicts();
      
      console.log('✅ Sync cycle completed');
      this.retryAttempts = 0;
      if (this.retryTimer) {
        clearTimeout(this.retryTimer);
        this.retryTimer = undefined;
      }
    } catch (error) {
      console.error('❌ Sync error:', error);
      this.handleSyncError(error);
    } finally {
      this.syncState.syncInProgress = false;
    }
  }

  /**
   * Pull changes from cloud database
   */
  private async pullFromCloud(): Promise<void> {
    console.log('☁️ Pulling from cloud...');
    
    try {
      const requestedSince = this.syncState.lastCloudSync;
      const data = await this.postCloudJson('/api/sync/pull', {
        since: requestedSince,
        limit: 100
      });
      const responseTimestamp = this.resolveCloudTimestamp(data.timestamp);
      if (responseTimestamp < requestedSince) {
        console.warn(`Ignoring stale cloud sync response ${responseTimestamp} older than ${requestedSince}`);
        return;
      }

      const changes = Array.isArray(data.changes) ? data.changes : [];

      console.log(`📥 Pulled ${changes.length} changes from cloud`);

      // Apply changes to local database
      for (const change of changes) {
        await this.applyToLocalDB(change);
      }

      // Update sync timestamp
      this.syncState.lastCloudSync = responseTimestamp;
      
      // Notify P2P peers about cloud updates
      if (changes.length > 0) {
        await this.broadcastToP2PPeers(changes);
      }
    } catch (error) {
      console.error('Failed to pull from cloud:', error);
      throw error;
    }
  }

  /**
   * Push local changes to cloud
   */
  private async pushToCloud(): Promise<void> {
    console.log('☁️ Pushing to cloud...');

    const localChanges = await this.getLocalChangesSince(this.syncState.lastCloudSync);
    const changesById = new Map<string, any>();

    for (const change of localChanges) {
      const id = change.id || crypto.randomUUID();
      changesById.set(id, {
        ...change,
        id,
      });
    }

    for (const [id, change] of this.changeQueue.entries()) {
      changesById.set(id, change);
    }

    const changes = Array.from(changesById.values());
    this.syncState.pendingLocalChanges = localChanges;
    this.syncState.pendingCloudChanges = Array.from(this.changeQueue.values());

    if (changes.length === 0) {
      console.log('No changes to push');
      return;
    }

    try {
      const result = await this.postCloudJson('/api/sync/push', {
        changes,
        deviceId: this.getDeviceId()
      });
      console.log(`📤 Pushed ${changes.length} changes to cloud`);

      // Clear successfully synced changes
      if (result.success) {
        this.changeQueue.clear();
        this.syncState.pendingCloudChanges = [];
        this.syncState.lastCloudSync = this.resolveCloudTimestamp(result.timestamp);
      } else if (Array.isArray(result.failures)) {
        // Keep only failed queued changes for retry.
        const failedIds = new Set(result.failures.map(String));
        for (const queuedId of Array.from(this.changeQueue.keys())) {
          if (!failedIds.has(queuedId)) {
            this.changeQueue.delete(queuedId);
          }
        }
        for (const failedId of failedIds) {
          this.handleFailedSync(String(failedId));
        }
        this.syncState.pendingCloudChanges = Array.from(this.changeQueue.values());
      }
    } catch (error) {
      console.error('Failed to push to cloud:', error);
      // Keep changes in queue for retry
      throw error;
    }
  }

  /**
   * Sync with P2P peers
   */
  private async syncWithPeers(): Promise<void> {
    console.log('👥 Syncing with P2P peers...');
    
    const peers = await this.config.p2pService.getUserPeers(this.config.userId);
    
    if (peers.length === 0) {
      console.log('No peers to sync with');
      return;
    }

    // Request sync from each peer
    for (const peer of peers) {
      await this.config.p2pService.sendToPeer(peer.id, {
        type: 'sync_request',
        data: {
          since: this.syncState.lastLocalSync,
          deviceId: this.getDeviceId()
        },
        timestamp: Date.now()
      });
    }

    this.syncState.lastLocalSync = Date.now();
  }

  /**
   * Apply changes to local database
   */
  private async applyToLocalDB(change: any): Promise<void> {
    // Check for conflicts
    const existing = await this.getFromLocalDB(change.id);
    
    if (existing && existing.version >= change.version) {
      // Conflict detected
      this.syncState.conflicts.push({
        id: change.id,
        local: existing,
        remote: change,
        timestamp: Date.now()
      });
      return;
    }

    // Apply change based on operation type
    switch (change.operation) {
      case 'insert':
      case 'update':
        await this.saveToLocalDB(change.id, change.data);
        break;
      
      case 'delete':
        await this.deleteFromLocalDB(change.id);
        break;
    }
  }

  /**
   * Broadcast changes to P2P peers
   */
  private async broadcastToP2PPeers(changes: any[]): Promise<void> {
    for (const change of changes) {
      await this.config.p2pService.broadcastToUserDevices({
        ...change,
        syncedFromCloud: true,
        timestamp: Date.now()
      });
    }
  }

  /**
   * Resolve conflicts between local and remote changes
   */
  private async resolveConflicts(): Promise<void> {
    if (this.syncState.conflicts.length === 0) return;
    
    console.log(`⚠️ Resolving ${this.syncState.conflicts.length} conflicts...`);
    
    for (const conflict of this.syncState.conflicts) {
      const resolved = await this.resolveConflict(conflict);
      
      if (resolved) {
        // Apply resolved version
        await this.saveToLocalDB(conflict.id, resolved);
        
        // Sync resolved version to cloud
        this.queueForCloudSync(resolved);
      }
    }

    this.syncState.conflicts = [];
  }

  /**
   * Resolve a single conflict
   */
  private async resolveConflict(conflict: any): Promise<any> {
    const strategy = this.config.conflictResolution || 'newest-wins';
    
    switch (strategy) {
      case 'cloud-wins':
        return conflict.remote;
      
      case 'local-wins':
        return conflict.local;
      
      case 'newest-wins':
        return conflict.local.timestamp > conflict.remote.timestamp 
          ? conflict.local 
          : conflict.remote;
      
      case 'custom':
        // Call custom resolution function if provided
        return await this.customConflictResolution(conflict);
      
      default:
        return conflict.remote;
    }
  }

  /**
   * Custom conflict resolution (can be overridden)
   */
  protected async customConflictResolution(conflict: any): Promise<any> {
    // Default: merge both versions
    return {
      ...conflict.remote,
      ...conflict.local,
      merged: true,
      conflictResolved: Date.now()
    };
  }

  /**
   * Queue changes for cloud sync
   */
  private queueForCloudSync(change: any): void {
    const id = change.id || crypto.randomUUID();
    if (!this.changeQueue.has(id) && this.changeQueue.size >= this.maxQueuedChanges) {
      const oldestQueuedId = this.changeQueue.keys().next().value;
      if (oldestQueuedId) {
        console.warn(`Sync queue reached capacity; dropping oldest queued item ${oldestQueuedId}`);
        this.changeQueue.delete(oldestQueuedId);
      }
    }

    this.changeQueue.set(id, {
      ...change,
      id,
      queuedAt: Date.now()
    });
    this.syncState.pendingCloudChanges = Array.from(this.changeQueue.values());

    // Trigger immediate sync if queue is getting large
    if (this.changeQueue.size > 50 && !this.syncState.syncInProgress) {
      void this.performSync();
    }
  }

  /**
   * Handle sync request from peer
   */
  private async handleSyncRequest(event: any): Promise<void> {
    console.log('📨 Handling sync request from peer:', event.peerId);
    
    // Get local changes since requested timestamp
    const changes = await this.getLocalChangesSince(event.data.since);
    
    // Send changes back to peer
    await this.config.p2pService.sendToPeer(event.peerId, {
      type: 'sync_response',
      data: { changes },
      timestamp: Date.now()
    });
  }

  /**
   * Get local changes since timestamp
   */
  private async getLocalChangesSince(since: number): Promise<any[]> {
    return this.config.localDB.getChangesSince(since);
  }

  /**
   * Local database operations (implement based on your DB choice)
   */
  private async saveToLocalDB(id: string, data: any): Promise<void> {
    await this.config.localDB.save(id, data);
  }

  private async getFromLocalDB(id: string): Promise<any> {
    return this.config.localDB.get(id);
  }

  private async deleteFromLocalDB(id: string): Promise<void> {
    await this.config.localDB.delete(id);
  }

  /**
   * Handle sync errors
   */
  private handleSyncError(error: any): void {
    console.error('Sync error:', error);

    if (this.stopped || this.retryTimer) {
      return;
    }

    this.retryAttempts += 1;
    const retryDelay = Math.min(60000, 1000 * 2 ** Math.min(this.retryAttempts - 1, 6));

    this.retryTimer = setTimeout(() => {
      this.retryTimer = undefined;
      void this.performSync();
    }, retryDelay);
  }

  /**
   * Handle failed sync for specific item
   */
  private handleFailedSync(itemId: string): void {
    const item = this.changeQueue.get(itemId);
    if (item) {
      item.retryCount = (item.retryCount || 0) + 1;
      
      if (item.retryCount > 3) {
        // Move to dead letter queue
        console.error(`Failed to sync item ${itemId} after 3 retries`);
        this.changeQueue.delete(itemId);
      }
    }
  }

  /**
   * Get device identifier
   */
  private getDeviceId(): string {
    return (globalThis as typeof globalThis & { DEVICE_ID?: string }).DEVICE_ID || 'unknown_device';
  }

  /**
   * Get sync metrics
   */
  getMetrics(): any {
    return {
      lastCloudSync: this.syncState.lastCloudSync,
      lastLocalSync: this.syncState.lastLocalSync,
      pendingChanges: this.changeQueue.size,
      conflicts: this.syncState.conflicts.length,
      syncInProgress: this.syncState.syncInProgress
    };
  }

  /**
   * Force immediate sync
   */
  async forceSync(): Promise<void> {
    console.log('🔄 Forcing immediate sync...');
    await this.performSync();
  }

  /**
   * Stop sync bridge
   */
  stop(): void {
    this.stopped = true;
    if (this.syncTimer) {
      clearInterval(this.syncTimer);
    }
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = undefined;
    }
    if (typeof this.config.p2pService.off === 'function') {
      this.config.p2pService.off('data_update', this.onDataUpdate);
      this.config.p2pService.off('sync_request', this.onSyncRequest);
    } else if (typeof this.config.p2pService.removeListener === 'function') {
      this.config.p2pService.removeListener('data_update', this.onDataUpdate);
      this.config.p2pService.removeListener('sync_request', this.onSyncRequest);
    }
    console.log('🛑 Sync bridge stopped');
  }

  private assertLocalDB(localDB: LocalSyncStore): void {
    if (
      !localDB ||
      typeof localDB.save !== 'function' ||
      typeof localDB.get !== 'function' ||
      typeof localDB.delete !== 'function' ||
      typeof localDB.getChangesSince !== 'function'
    ) {
      throw new Error(
        'SyncBridge requires a localDB adapter with save/get/delete/getChangesSince methods'
      );
    }
  }

  private resolveCloudTimestamp(timestamp: unknown): number {
    return typeof timestamp === 'number' && Number.isFinite(timestamp) ? timestamp : Date.now();
  }

  private async postCloudJson(path: string, body: unknown): Promise<any> {
    const timeoutMs = this.config.requestTimeoutMs ?? 10000;
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
    const timeout = controller
      ? setTimeout(() => controller.abort(), timeoutMs)
      : undefined;

    try {
      const response = await fetch(`${this.config.cloudAPI}${path}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': this.config.apiKey ? `Bearer ${this.config.apiKey}` : '',
          'X-User-ID': this.config.userId
        },
        body: JSON.stringify(body),
        signal: controller?.signal
      });

      if (!response.ok) {
        throw new Error(`${path} failed: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        throw new Error(`${path} timed out after ${timeoutMs}ms`);
      }

      throw error;
    } finally {
      if (timeout) {
        clearTimeout(timeout);
      }
    }
  }
}
