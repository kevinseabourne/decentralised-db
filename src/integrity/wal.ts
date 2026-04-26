/**
 * Write-Ahead Logging (WAL) Implementation
 * Ensures data integrity and crash recovery capability
 * 
 * Features:
 * - Transaction journaling
 * - Crash recovery
 * - Checkpoint mechanism
 * - Atomic operations
 * - Durability guarantees
 */

// WAL Operation Types
export type WALOperationType = 'INSERT' | 'UPDATE' | 'DELETE' | 'BEGIN' | 'COMMIT' | 'ROLLBACK' | 'CHECKPOINT';

// WAL Entry Structure
export interface WALEntry {
  id: string;
  timestamp: number;
  transactionId?: string;
  operation: WALOperationType;
  collection: string;
  key?: string;
  data?: any;
  oldData?: any; // For rollback
  checksum: string;
  sequence: number; // Global sequence number
}

// Transaction State
export interface Transaction {
  id: string;
  startTime: number;
  operations: WALEntry[];
  state: 'ACTIVE' | 'COMMITTED' | 'ABORTED';
  isolationLevel: 'READ_UNCOMMITTED' | 'READ_COMMITTED' | 'REPEATABLE_READ' | 'SERIALIZABLE';
}

// Checkpoint Information
export interface Checkpoint {
  id: string;
  timestamp: number;
  lastSequence: number;
  transactionIds: string[];
  dataSnapshot: Map<string, any>;
}

/**
 * Write-Ahead Log Manager
 */
export class WriteAheadLog {
  private entries: WALEntry[] = [];
  private transactions = new Map<string, Transaction>();
  private currentSequence = 0;
  private checkpoints: Checkpoint[] = [];
  private durableStorage?: IDBDatabase;
  private flushInterval: number = 100; // ms
  private readonly recoveryBatchSize = 256;
  private flushTimer?: NodeJS.Timeout;
  private pendingWrites: WALEntry[] = [];
  
  constructor(private dbName: string = 'wal_store') {}
  
  /**
   * Initialize WAL with durable storage
   */
  async initialize(): Promise<void> {
    console.log('🔄 Initializing Write-Ahead Log...');
    
    // Open IndexedDB for durable storage
    await this.openDurableStorage();
    
    // Recover from previous crash if needed
    await this.recover();
    
    // Start flush timer
    this.startFlushTimer();
    
    console.log('✅ WAL initialized successfully');
  }
  
  /**
   * Open durable storage (IndexedDB)
   */
  private async openDurableStorage(): Promise<void> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(this.dbName, 1);
      
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        this.durableStorage = request.result;
        resolve();
      };
      
      request.onupgradeneeded = (event) => {
        const db = (event.target as IDBOpenDBRequest).result;
        
        // Create WAL entries store
        if (!db.objectStoreNames.contains('wal_entries')) {
          const store = db.createObjectStore('wal_entries', { 
            keyPath: 'sequence',
            autoIncrement: false 
          });
          store.createIndex('timestamp', 'timestamp', { unique: false });
          store.createIndex('transactionId', 'transactionId', { unique: false });
        }
        
        // Create checkpoints store
        if (!db.objectStoreNames.contains('checkpoints')) {
          const store = db.createObjectStore('checkpoints', { 
            keyPath: 'id' 
          });
          store.createIndex('timestamp', 'timestamp', { unique: false });
        }
        
        // Create metadata store
        if (!db.objectStoreNames.contains('metadata')) {
          db.createObjectStore('metadata', { keyPath: 'key' });
        }
      };
    });
  }
  
  /**
   * Write operation to WAL
   */
  async writeEntry(
    operation: WALOperationType,
    collection: string,
    key?: string,
    data?: any,
    transactionId?: string
  ): Promise<WALEntry> {
    const entry: WALEntry = {
      id: this.generateId(),
      timestamp: Date.now(),
      transactionId,
      operation,
      collection,
      key,
      data,
      sequence: ++this.currentSequence,
      checksum: await this.calculateChecksum({ operation, collection, key, data })
    };
    
    // Add to pending writes
    this.pendingWrites.push(entry);
    
    // Add to in-memory log
    this.entries.push(entry);
    
    // Update transaction if exists
    if (transactionId) {
      const transaction = this.transactions.get(transactionId);
      if (transaction) {
        transaction.operations.push(entry);
      }
    }
    
    // Force flush for critical operations
    if (operation === 'COMMIT' || operation === 'CHECKPOINT') {
      await this.flush();
    }
    
    return entry;
  }
  
  /**
   * Begin a new transaction
   */
  async beginTransaction(
    isolationLevel: Transaction['isolationLevel'] = 'READ_COMMITTED'
  ): Promise<string> {
    const transactionId = this.generateId();
    
    const transaction: Transaction = {
      id: transactionId,
      startTime: Date.now(),
      operations: [],
      state: 'ACTIVE',
      isolationLevel
    };
    
    this.transactions.set(transactionId, transaction);
    
    await this.writeEntry('BEGIN', 'transaction', transactionId, null, transactionId);
    
    return transactionId;
  }
  
  /**
   * Commit a transaction
   */
  async commitTransaction(transactionId: string): Promise<void> {
    const transaction = this.transactions.get(transactionId);
    if (!transaction) {
      throw new Error(`Transaction ${transactionId} not found`);
    }
    
    if (transaction.state !== 'ACTIVE') {
      throw new Error(`Transaction ${transactionId} is not active`);
    }
    
    // Validate all operations
    for (const op of transaction.operations) {
      const isValid = await this.validateChecksum(op);
      if (!isValid) {
        throw new Error(`Checksum validation failed for operation ${op.id}`);
      }
    }
    
    // Mark as committed
    transaction.state = 'COMMITTED';
    
    // Write commit entry
    await this.writeEntry('COMMIT', 'transaction', transactionId, null, transactionId);
    
    // Force flush to ensure durability
    await this.flush();
  }
  
  /**
   * Rollback a transaction
   */
  async rollbackTransaction(transactionId: string): Promise<void> {
    const transaction = this.transactions.get(transactionId);
    if (!transaction) {
      throw new Error(`Transaction ${transactionId} not found`);
    }
    
    // Mark as aborted
    transaction.state = 'ABORTED';
    
    // Reverse operations
    const reversedOps = [...transaction.operations].reverse();
    
    for (const op of reversedOps) {
      if (op.operation === 'INSERT') {
        // Delete the inserted record
        await this.writeEntry('DELETE', op.collection, op.key, null, transactionId);
      } else if (op.operation === 'UPDATE' && op.oldData) {
        // Restore old data
        await this.writeEntry('UPDATE', op.collection, op.key, op.oldData, transactionId);
      } else if (op.operation === 'DELETE' && op.oldData) {
        // Re-insert deleted data
        await this.writeEntry('INSERT', op.collection, op.key, op.oldData, transactionId);
      }
    }
    
    // Write rollback entry
    await this.writeEntry('ROLLBACK', 'transaction', transactionId, null, transactionId);
    
    // Force flush
    await this.flush();
  }
  
  /**
   * Create a checkpoint
   */
  async checkpoint(): Promise<void> {
    console.log('📍 Creating checkpoint...');
    
    const checkpointId = this.generateId();
    
    // Get active transactions
    const activeTransactions = Array.from(this.transactions.entries())
      .filter(([_, tx]) => tx.state === 'ACTIVE')
      .map(([id, _]) => id);
    
    // Create data snapshot (simplified - in production, this would be more sophisticated)
    const dataSnapshot = new Map<string, any>();
    
    // Apply all committed operations up to current sequence
    for (const entry of this.entries) {
      if (entry.operation === 'INSERT' || entry.operation === 'UPDATE') {
        dataSnapshot.set(`${entry.collection}:${entry.key}`, entry.data);
      } else if (entry.operation === 'DELETE') {
        dataSnapshot.delete(`${entry.collection}:${entry.key}`);
      }
    }
    
    const checkpoint: Checkpoint = {
      id: checkpointId,
      timestamp: Date.now(),
      lastSequence: this.currentSequence,
      transactionIds: activeTransactions,
      dataSnapshot
    };
    
    // Store checkpoint
    this.checkpoints.push(checkpoint);
    
    // Write to durable storage
    if (this.durableStorage) {
      const tx = this.durableStorage.transaction(['checkpoints'], 'readwrite');
      await this.promisifyRequest(tx.objectStore('checkpoints').add(checkpoint));
    }
    
    // Write checkpoint entry
    await this.writeEntry('CHECKPOINT', 'system', checkpointId);
    
    // Clean up old entries before checkpoint
    this.cleanupOldEntries(checkpoint.lastSequence);
    
    console.log(`✅ Checkpoint ${checkpointId} created`);
  }
  
  /**
   * Recover from crash
   */
  async recover(): Promise<void> {
    if (!this.durableStorage) return;
    
    console.log('🔧 Starting crash recovery...');

    try {
      // Load metadata
      const metadataTx = this.durableStorage.transaction(['metadata'], 'readonly');
      const metadataStore = metadataTx.objectStore('metadata');
      const sequenceResult = await this.promisifyRequest(metadataStore.get('lastSequence'));
      
      if (sequenceResult) {
        this.currentSequence = sequenceResult.value;
      }
      
      // Load last checkpoint
      const checkpointTx = this.durableStorage.transaction(['checkpoints'], 'readonly');
      const checkpointStore = checkpointTx.objectStore('checkpoints');
      const checkpointIndex = checkpointStore.index('timestamp');
      const checkpointCursor = await this.promisifyRequest(
        checkpointIndex.openCursor(null, 'prev')
      );
      
      let lastCheckpoint: Checkpoint | null = null;
      if (checkpointCursor) {
        lastCheckpoint = checkpointCursor.value;
        console.log(`  Found checkpoint: ${checkpointCursor.value.id}`);
      }
      
      const startSequence = lastCheckpoint ? lastCheckpoint.lastSequence + 1 : 0;
      const replayedEntries = await this.replayEntriesInBatches(startSequence);
      console.log(`  Replaying ${replayedEntries} entries...`);
      
      // Handle incomplete transactions
      const incompleteTransactions = Array.from(this.transactions.entries())
        .filter(([_, tx]) => tx.state === 'ACTIVE');
      
      for (const [id, _] of incompleteTransactions) {
        console.log(`  Rolling back incomplete transaction: ${id}`);
        await this.rollbackTransaction(id);
      }
      
      console.log('✅ Recovery completed successfully');
    } catch (error) {
      console.error('❌ Recovery failed:', error);
      throw error;
    } finally {
      // Recovery lifecycle is synchronous to this method.
    }
  }
  
  /**
   * Replay a single operation during recovery
   */
  private async replayOperation(entry: WALEntry): Promise<void> {
    // This would apply the operation to the actual database
    // For now, just add to in-memory log
    this.entries.push(entry);
    
    if (entry.transactionId) {
      let transaction = this.transactions.get(entry.transactionId);
      if (!transaction) {
        transaction = {
          id: entry.transactionId,
          startTime: entry.timestamp,
          operations: [],
          state: 'ACTIVE',
          isolationLevel: 'READ_COMMITTED'
        };
        this.transactions.set(entry.transactionId, transaction);
      }
      transaction.operations.push(entry);
      
      if (entry.operation === 'COMMIT') {
        transaction.state = 'COMMITTED';
      } else if (entry.operation === 'ROLLBACK') {
        transaction.state = 'ABORTED';
      }
    }
  }
  
  /**
   * Flush pending writes to durable storage
   */
  async flush(): Promise<void> {
    if (!this.durableStorage || this.pendingWrites.length === 0) return;
    
    const toFlush = [...this.pendingWrites];
    this.pendingWrites = [];
    
    try {
      const tx = this.durableStorage.transaction(['wal_entries', 'metadata'], 'readwrite');
      const walStore = tx.objectStore('wal_entries');
      const metadataStore = tx.objectStore('metadata');
      
      // Write entries
      for (const entry of toFlush) {
        await this.promisifyRequest(walStore.add(entry));
      }
      
      // Update last sequence
      await this.promisifyRequest(
        metadataStore.put({ key: 'lastSequence', value: this.currentSequence })
      );
      
      await this.promisifyTransaction(tx);
    } catch (error) {
      // Re-add to pending on failure
      this.pendingWrites.unshift(...toFlush);
      throw error;
    }
  }
  
  /**
   * Start automatic flush timer
   */
  private startFlushTimer(): void {
    this.flushTimer = setInterval(() => {
      this.flush().catch(console.error);
    }, this.flushInterval);
  }
  
  /**
   * Clean up old entries
   */
  private async cleanupOldEntries(beforeSequence: number): Promise<void> {
    if (!this.durableStorage) return;
    
    // Remove from memory
    this.entries = this.entries.filter(e => e.sequence > beforeSequence);
    
    // Remove from durable storage
    const tx = this.durableStorage.transaction(['wal_entries'], 'readwrite');
    const store = tx.objectStore('wal_entries');
    const range = IDBKeyRange.upperBound(beforeSequence, false);
    
    await this.promisifyRequest(store.delete(range));
  }
  
  /**
   * Calculate checksum for data integrity
   */
  private async calculateChecksum(data: any): Promise<string> {
    const encoder = new TextEncoder();
    const dataString = JSON.stringify(data);
    const buffer = encoder.encode(dataString);
    const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }
  
  /**
   * Validate checksum
   */
  private async validateChecksum(entry: WALEntry): Promise<boolean> {
    const calculated = await this.calculateChecksum({
      operation: entry.operation,
      collection: entry.collection,
      key: entry.key,
      data: entry.data
    });
    return calculated === entry.checksum;
  }
  
  /**
   * Generate unique ID
   */
  private generateId(): string {
    return Date.now().toString(36) + Math.random().toString(36).substr(2);
  }
  
  /**
   * Helper to promisify IndexedDB requests
   */
  private promisifyRequest<T>(request: IDBRequest<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  private promisifyTransaction(transaction: IDBTransaction): Promise<void> {
    return new Promise((resolve, reject) => {
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error);
    });
  }

  private async replayEntriesInBatches(startSequence: number): Promise<number> {
    let replayed = 0;
    let nextSequence = startSequence;

    while (true) {
      const entries = await this.loadRecoveryBatch(nextSequence, this.recoveryBatchSize);
      if (entries.length === 0) {
        return replayed;
      }

      for (const entry of entries) {
        const isValid = await this.validateChecksum(entry);
        if (!isValid) {
          console.warn(`  ⚠️ Skipping corrupted entry ${entry.id}`);
        } else {
          await this.replayOperation(entry);
        }

        replayed += 1;
      }

      if (entries.length < this.recoveryBatchSize) {
        return replayed;
      }

      nextSequence = entries[entries.length - 1].sequence + 1;
    }
  }

  private async loadRecoveryBatch(startSequence: number, limit: number): Promise<WALEntry[]> {
    if (!this.durableStorage) {
      return [];
    }

    const tx = this.durableStorage.transaction(['wal_entries'], 'readonly');
    const store = tx.objectStore('wal_entries');
    const range = IDBKeyRange.lowerBound(startSequence);
    const entries = await this.promisifyRequest(store.getAll(range, limit));
    await this.promisifyTransaction(tx);
    return entries;
  }
  
  /**
   * Get statistics
   */
  getStatistics(): {
    totalEntries: number;
    activeTransactions: number;
    committedTransactions: number;
    checkpoints: number;
    pendingWrites: number;
  } {
    const activeTransactions = Array.from(this.transactions.values())
      .filter(tx => tx.state === 'ACTIVE').length;
    const committedTransactions = Array.from(this.transactions.values())
      .filter(tx => tx.state === 'COMMITTED').length;
    
    return {
      totalEntries: this.entries.length,
      activeTransactions,
      committedTransactions,
      checkpoints: this.checkpoints.length,
      pendingWrites: this.pendingWrites.length
    };
  }
  
  /**
   * Shutdown WAL
   */
  async shutdown(): Promise<void> {
    // Stop flush timer
    if (this.flushTimer) {
      clearInterval(this.flushTimer);
    }
    
    // Final flush
    await this.flush();
    
    // Close database
    if (this.durableStorage) {
      this.durableStorage.close();
    }
    
    console.log('WAL shutdown complete');
  }
}

// Export singleton instance
export const wal = new WriteAheadLog();
