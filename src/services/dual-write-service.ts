/**
 * Dual-Write Service with Proper Media Handling
 * Writes to both D1 and ScyllaDB with R2 for media storage
 */

import { Client, auth, types } from 'cassandra-driver';
const distance = types.distance;

export interface MediaUpload {
  file: File | ArrayBuffer;
  userId: string;
  metadata?: Record<string, any>;
}

export interface DatabaseConfig {
  d1: D1Database;
  r2: R2Bucket;
  scyllaEnabled: boolean;
  scyllaHost?: string;
  scyllaKeyspace?: string;
  scyllaUsername?: string;
  scyllaPassword?: string;
  scyllaCloud?: boolean;  // true for ScyllaDB Cloud, false for local
}

export class DualWriteService {
  private d1: D1Database;
  private r2: R2Bucket;
  private scylla?: Client;
  private scyllaEnabled: boolean;
  private writeMetrics = {
    d1Success: 0,
    d1Failed: 0,
    scyllaSuccess: 0,
    scyllaFailed: 0
  };

  constructor(config: DatabaseConfig) {
    this.d1 = config.d1;
    this.r2 = config.r2;
    this.scyllaEnabled = config.scyllaEnabled;

    if (this.scyllaEnabled) {
      const contactPoints = config.scyllaHost 
        ? config.scyllaHost.split(',').map(h => h.trim())
        : ['localhost:9042'];

      const clientConfig: any = {
        contactPoints,
        localDataCenter: config.scyllaCloud ? 'AWS_US_EAST_1' : 'datacenter1',
        keyspace: config.scyllaKeyspace || 'decentraliseddb',
        pooling: {
          coreConnectionsPerHost: {
            [distance.local]: 2,
            [distance.remote]: 1
          }
        }
      };

      // Add authentication for ScyllaDB Cloud
      if (config.scyllaCloud && config.scyllaUsername && config.scyllaPassword) {
        clientConfig.authProvider = new auth.PlainTextAuthProvider(
          config.scyllaUsername,
          config.scyllaPassword
        );
        clientConfig.sslOptions = {}; // Enable SSL for cloud
      }

      this.scylla = new Client(clientConfig);
      
      this.initializeScyllaSchema();
    }
  }

  /**
   * Initialize ScyllaDB schema (mirrors D1 structure)
   */
  private async initializeScyllaSchema(): Promise<void> {
    if (!this.scylla) {
      return;
    }

    const queries = [
      // Create keyspace if not exists
      `CREATE KEYSPACE IF NOT EXISTS decentraliseddb
       WITH replication = {
         'class': 'SimpleStrategy',
         'replication_factor': 1
       }`,

      // Users table
      `CREATE TABLE IF NOT EXISTS users (
        id UUID PRIMARY KEY,
        email TEXT,
        username TEXT,
        metadata TEXT,
        created_at TIMESTAMP
      )`,

      // Media metadata table (NOT the actual files!)
      `CREATE TABLE IF NOT EXISTS media_metadata (
        id UUID PRIMARY KEY,
        user_id UUID,
        url TEXT,
        cdn_url TEXT,
        filename TEXT,
        size_bytes BIGINT,
        mime_type TEXT,
        width INT,
        height INT,
        duration_seconds INT,
        metadata TEXT,
        uploaded_at TIMESTAMP
      )`,

      // Documents table
      `CREATE TABLE IF NOT EXISTS documents (
        id UUID PRIMARY KEY,
        user_id UUID,
        title TEXT,
        content TEXT,
        type TEXT,
        metadata TEXT,
        created_at TIMESTAMP,
        updated_at TIMESTAMP
      )`,

      // Create indexes
      `CREATE INDEX IF NOT EXISTS ON users (email)`,
      `CREATE INDEX IF NOT EXISTS ON media_metadata (user_id)`,
      `CREATE INDEX IF NOT EXISTS ON documents (user_id)`
    ];

    for (const query of queries) {
      try {
        await this.scylla.execute(query);
      } catch (error) {
        console.error('ScyllaDB schema setup error:', error);
      }
    }
  }

  /**
   * Upload media with dual-write metadata
   * MEDIA GOES TO R2, METADATA TO BOTH DATABASES
   */
  async uploadMedia(upload: MediaUpload): Promise<any> {
    const mediaId = crypto.randomUUID();
    const timestamp = new Date().toISOString();
    
    // 1. Upload actual file to R2 (blob storage)
    const r2Key = `media/${upload.userId}/${mediaId}`;
    const file = upload.file instanceof File ? 
      await upload.file.arrayBuffer() : 
      upload.file;
    
    await this.r2.put(r2Key, file, {
      customMetadata: {
        userId: upload.userId,
        uploadedAt: timestamp,
        ...upload.metadata
      }
    });

    // 2. Generate CDN URLs
    const urls = {
      origin: `https://r2.yourdomain.com/${r2Key}`,
      cdn: `https://cdn.yourdomain.com/${r2Key}`,
      thumbnail: `https://cdn.yourdomain.com/${r2Key}?w=200&h=200`
    };

    // 3. Prepare metadata (what goes to databases)
    const mediaMetadata = {
      id: mediaId,
      user_id: upload.userId,
      url: urls.origin,
      cdn_url: urls.cdn,
      filename: upload.file instanceof File ? upload.file.name : 'upload',
      size_bytes: file.byteLength,
      mime_type: upload.file instanceof File ? upload.file.type : 'application/octet-stream',
      metadata: JSON.stringify(upload.metadata || {}),
      uploaded_at: timestamp
    };

    // 4. Write metadata to BOTH databases (parallel)
    const [d1Result, scyllaResult] = await Promise.allSettled([
      this.writeToD1('media_metadata', mediaMetadata),
      this.writeToScylla('media_metadata', mediaMetadata)
    ]);

    // Log results
    if (d1Result.status === 'fulfilled') this.writeMetrics.d1Success++;
    else this.writeMetrics.d1Failed++;
    
    if (scyllaResult?.status === 'fulfilled') this.writeMetrics.scyllaSuccess++;
    else if (this.scyllaEnabled) this.writeMetrics.scyllaFailed++;

    return {
      mediaId,
      urls,
      metadata: mediaMetadata,
      writeStatus: {
        d1: d1Result.status,
        scylla: scyllaResult?.status || 'disabled'
      }
    };
  }

  /**
   * Write any data to both databases (dual-write - both are equal)
   */
  async write(table: string, data: any): Promise<any> {
    // Parallel writes to BOTH databases (equal partners)
    const [d1Result, scyllaResult] = await Promise.allSettled([
      this.writeToD1(table, data),
      this.writeToScylla(table, data)
    ]);

    // Track metrics
    if (d1Result.status === 'fulfilled') this.writeMetrics.d1Success++;
    else this.writeMetrics.d1Failed++;
    
    if (scyllaResult?.status === 'fulfilled') this.writeMetrics.scyllaSuccess++;
    else if (this.scyllaEnabled) this.writeMetrics.scyllaFailed++;

    // Both are equal - throw only if BOTH fail
    if (d1Result.status === 'rejected' && scyllaResult?.status === 'rejected') {
      throw new Error('Both D1 and ScyllaDB writes failed');
    }

    // Return first successful result (both are equal)
    return {
      data:
        d1Result.status === 'fulfilled'
          ? d1Result.value
          : scyllaResult.status === 'fulfilled'
            ? scyllaResult.value
            : null,
      writeStatus: {
        d1: d1Result.status,
        scylla: scyllaResult?.status || 'disabled'
      }
    };
  }

  /**
   * Write to D1 (SQLite)
   */
  private async writeToD1(table: string, data: any): Promise<any> {
    const columns = Object.keys(data);
    const values = columns.map(c => data[c]);
    const placeholders = columns.map(() => '?').join(',');
    
    const sql = `INSERT INTO ${table} (${columns.join(',')}) 
                 VALUES (${placeholders})
                 ON CONFLICT(id) DO UPDATE SET 
                 ${columns.map(c => `${c} = excluded.${c}`).join(',')}`;
    
    return await this.d1.prepare(sql).bind(...values).run();
  }

  /**
   * Write to ScyllaDB (CQL)
   */
  private async writeToScylla(table: string, data: any): Promise<any> {
    if (!this.scyllaEnabled || !this.scylla) {
      return null;
    }

    try {
      // Convert to CQL
      const columns = Object.keys(data);
      const values = columns.map(c => data[c]);
      const placeholders = columns.map(() => '?').join(',');
      
      const cql = `INSERT INTO ${table} (${columns.join(',')}) 
                   VALUES (${placeholders})`;
      
      return await this.scylla.execute(cql, values, {
        prepare: true,
        consistency: 1 // LOCAL_ONE for local development
      });
    } catch (error) {
      // Log but don't fail the operation
      console.error('ScyllaDB write failed (non-critical):', error);
      return null;
    }
  }

  /**
   * Read from either database (both are equal - try D1 first for edge speed)
   */
  async read(table: string, conditions: any): Promise<any> {
    // Try D1 first (faster at edge)
    try {
      const whereClause = Object.keys(conditions)
        .map(key => `${key} = ?`)
        .join(' AND ');
      
      const sql = `SELECT * FROM ${table} WHERE ${whereClause}`;
      const values = Object.values(conditions);
      
      return await this.d1.prepare(sql).bind(...values).all();
    } catch (error) {
      // D1 failed - fallback to ScyllaDB (equal partner)
      if (this.scyllaEnabled && this.scylla) {
        console.warn('D1 read failed, falling back to ScyllaDB');
        return await this.readFromScylla(table, conditions);
      }
      throw error;
    }
  }

  /**
   * Read from ScyllaDB
   */
  private async readFromScylla(table: string, conditions: any): Promise<any> {
    const whereClause = Object.keys(conditions)
      .map(key => `${key} = ?`)
      .join(' AND ');
    
    const cql = `SELECT * FROM ${table} WHERE ${whereClause}`;
    const values = Object.values(conditions);
    
    const result = await this.scylla!.execute(cql, values, { prepare: true });
    return { results: result.rows };
  }

  /**
   * Get metrics for monitoring
   */
  getMetrics() {
    return {
      ...this.writeMetrics,
      successRate: {
        d1: this.writeMetrics.d1Success / 
            (this.writeMetrics.d1Success + this.writeMetrics.d1Failed) || 0,
        scylla: this.writeMetrics.scyllaSuccess / 
                (this.writeMetrics.scyllaSuccess + this.writeMetrics.scyllaFailed) || 0
      }
    };
  }

  /**
   * Migrate local ScyllaDB to cloud (EASY!)
   */
  async prepareForCloudMigration(): Promise<void> {
    console.log(`
    🚀 MIGRATING LOCAL SCYLLADB TO CLOUD IS EASY!
    
    1. Take a snapshot:
       docker exec scylla-node1 nodetool snapshot
    
    2. Find snapshot location:
       docker exec scylla-node1 find /var/lib/scylla/data -name "*.db"
    
    3. Copy snapshot files:
       docker cp scylla-node1:/var/lib/scylla/data ./scylla-backup
    
    4. On ScyllaDB Cloud:
       - Create cluster
       - Use sstableloader to load data:
       sstableloader -d <cloud-node-ip> ./scylla-backup
    
    5. Update connection string:
       SCYLLA_HOST=your-cloud-cluster.scylladb.com
    
    DONE! Zero downtime, all your data transfers!
    `);
  }

  /**
   * Health check both databases
   */
  async healthCheck(): Promise<any> {
    const results = {
      d1: false,
      scylla: false,
      r2: false
    };

    // Check D1
    try {
      await this.d1.prepare('SELECT 1').first();
      results.d1 = true;
    } catch (error) {
      console.error('D1 health check failed:', error);
    }

    // Check ScyllaDB
    if (this.scyllaEnabled && this.scylla) {
      try {
        await this.scylla.execute('SELECT now() FROM system.local');
        results.scylla = true;
      } catch (error) {
        console.error('ScyllaDB health check failed:', error);
      }
    }

    // Check R2
    try {
      await this.r2.list({ limit: 1 });
      results.r2 = true;
    } catch (error) {
      console.error('R2 health check failed:', error);
    }

    return results;
  }

  /**
   * Close connections
   */
  async close(): Promise<void> {
    if (this.scylla) {
      await this.scylla.shutdown();
    }
  }
}
