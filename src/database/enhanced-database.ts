/**
 * Enhanced Database with Optional Vector Search
 * Extends the base database functionality with vector search capabilities
 */

import { VectorizeService } from '../services/vectorize-service';
import { 
  VectorizeConfig, 
  VectorizableDocument,
  VectorSearchOptions,
  HybridSearchOptions,
  HybridSearchResult,
  VectorSearchResult
} from '../types/vectorize.types';

const vectorMetadataSchemaByD1 = new WeakMap<object, Promise<void>>();
const documentOwnershipSchemaByD1 = new WeakMap<object, Promise<void>>();

const ENCRYPTED_VALUE_PREFIX = 'ddbenc:v1:';
const DOCUMENT_ENCRYPTION_KEY_ID = 'document-at-rest:v1';

type DocumentField = 'title' | 'content' | 'metadata' | 'file';

interface EncryptedValueEnvelope {
  v: 1;
  alg: 'AES-GCM';
  kid: string;
  iv: string;
  ct: string;
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }

  let binary = '';
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.slice(index, index + 0x8000));
  }
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(value, 'base64'));
  }

  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function encodeEnvelope(envelope: EncryptedValueEnvelope): string {
  return `${ENCRYPTED_VALUE_PREFIX}${bytesToBase64(new TextEncoder().encode(JSON.stringify(envelope)))}`;
}

function decodeEnvelope(value: string): EncryptedValueEnvelope | null {
  if (!value.startsWith(ENCRYPTED_VALUE_PREFIX)) {
    return null;
  }

  try {
    const decoded = new TextDecoder().decode(base64ToBytes(value.slice(ENCRYPTED_VALUE_PREFIX.length)));
    const parsed = JSON.parse(decoded) as Partial<EncryptedValueEnvelope>;
    if (parsed.v !== 1 || parsed.alg !== 'AES-GCM' || typeof parsed.kid !== 'string' || typeof parsed.iv !== 'string' || typeof parsed.ct !== 'string') {
      throw new Error('Invalid encrypted document envelope');
    }
    return parsed as EncryptedValueEnvelope;
  } catch {
    throw new Error('Invalid encrypted document envelope');
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Document encryption requires Web Crypto AES-GCM support');
  }
  return subtle;
}

function getRandomValues(bytes: Uint8Array): Uint8Array {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error('Document encryption requires cryptographically secure random values');
  }
  return globalThis.crypto.getRandomValues(bytes);
}

function getSchemaInitPromise(
  cache: WeakMap<object, Promise<void>>,
  key: unknown,
  initializer: () => Promise<void>,
): Promise<void> {
  if ((typeof key !== 'object' && typeof key !== 'function') || key === null) {
    return initializer();
  }

  const cached = cache.get(key);
  if (cached) {
    return cached;
  }

  const initialized = initializer().catch(error => {
    cache.delete(key);
    throw error;
  });
  cache.set(key, initialized);
  return initialized;
}

export interface DatabaseConfig {
  d1: any; // D1 binding
  r2: any; // R2 binding
  vectorize?: VectorizeConfig; // Optional vector config
  env?: any; // Cloudflare environment
}

export class EnhancedDatabase {
  private d1: any;
  private r2: any;
  private env?: any;
  private vectorService?: VectorizeService;
  private vectorMetadataSchema?: Promise<void>;
  private documentOwnershipSchema?: Promise<void>;
  private documentEncryptionKey?: Promise<CryptoKey>;

  constructor(config: DatabaseConfig) {
    this.d1 = config.d1;
    this.r2 = config.r2;
    this.env = config.env;

    // Initialize vector service if config provided
    if (config.vectorize) {
      this.vectorService = new VectorizeService(config.vectorize, config.env);
      
      // Initialize vector metadata table if needed
      if (config.vectorize.enabled) {
        this.vectorMetadataSchema = getSchemaInitPromise(
          vectorMetadataSchemaByD1,
          this.d1,
          () => this.initializeVectorTables(),
        );
      }
    }
  }

  /**
   * Initialize vector metadata tables in D1
   */
  private async initializeVectorTables(): Promise<void> {
    await this.d1.prepare(`
      CREATE TABLE IF NOT EXISTS vector_metadata (
        doc_id TEXT PRIMARY KEY,
        title TEXT,
        content_preview TEXT,
        type TEXT DEFAULT 'text',
        user_id TEXT,
        category TEXT,
        tags TEXT DEFAULT '[]',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `).run();
    await this.d1.prepare('CREATE INDEX IF NOT EXISTS idx_vector_metadata_user_id ON vector_metadata(user_id)').run();
    await this.d1.prepare('CREATE INDEX IF NOT EXISTS idx_vector_metadata_category ON vector_metadata(category)').run();
    await this.d1.prepare('CREATE INDEX IF NOT EXISTS idx_vector_metadata_created_at ON vector_metadata(created_at)').run();
  }

  private async ensureVectorTables(): Promise<void> {
    if (!this.vectorService?.isEnabled()) {
      return;
    }

    this.vectorMetadataSchema ??= getSchemaInitPromise(
      vectorMetadataSchemaByD1,
      this.d1,
      () => this.initializeVectorTables(),
    );
    await this.vectorMetadataSchema;
  }

  /**
   * Check if vector search is enabled
   */
  hasVectorSearch(): boolean {
    return this.vectorService?.isEnabled() || false;
  }

  private getDocumentEncryptionSecret(): string {
    const secret = this.env?.SDK_DOCUMENT_ENCRYPTION_KEY
      || this.env?.DOCUMENT_ENCRYPTION_KEY
      || this.env?.DDB_DOCUMENT_ENCRYPTION_KEY;
    if (typeof secret !== 'string' || secret.trim().length < 32) {
      throw new Error('EnhancedDatabase requires SDK_DOCUMENT_ENCRYPTION_KEY or DOCUMENT_ENCRYPTION_KEY with at least 32 characters before storing document data');
    }
    return secret.trim();
  }

  private getDocumentEncryptionKeyId(): string {
    const keyId = this.env?.SDK_DOCUMENT_ENCRYPTION_KEY_ID || this.env?.DOCUMENT_ENCRYPTION_KEY_ID;
    return typeof keyId === 'string' && keyId.trim() !== '' ? keyId.trim() : DOCUMENT_ENCRYPTION_KEY_ID;
  }

  private getDocumentEncryptionKey(): Promise<CryptoKey> {
    this.documentEncryptionKey ??= (async () => {
      const keyMaterial = new TextEncoder().encode(this.getDocumentEncryptionSecret());
      const keyBytes = await getSubtleCrypto().digest('SHA-256', keyMaterial);
      return getSubtleCrypto().importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
    })();
    return this.documentEncryptionKey;
  }

  private getAdditionalData(docId: string, field: DocumentField, kid: string): Uint8Array {
    return new TextEncoder().encode(`decentralised-db:${kid}:${docId}:${field}`);
  }

  private async encryptString(value: string, docId: string, field: DocumentField): Promise<string> {
    const kid = this.getDocumentEncryptionKeyId();
    const iv = getRandomValues(new Uint8Array(12));
    const ciphertext = await getSubtleCrypto().encrypt(
      { name: 'AES-GCM', iv, additionalData: this.getAdditionalData(docId, field, kid) },
      await this.getDocumentEncryptionKey(),
      new TextEncoder().encode(value),
    );

    return encodeEnvelope({
      v: 1,
      alg: 'AES-GCM',
      kid,
      iv: bytesToBase64(iv),
      ct: bytesToBase64(new Uint8Array(ciphertext)),
    });
  }

  private shouldAllowLegacyPlaintextDocumentReads(): boolean {
    return this.env?.SDK_DOCUMENT_ALLOW_LEGACY_PLAINTEXT_READS === 'true'
      || this.env?.DOCUMENT_ALLOW_LEGACY_PLAINTEXT_READS === 'true';
  }

  private async decryptString(value: string | null | undefined, docId: string, field: DocumentField): Promise<string> {
    if (typeof value !== 'string' || value.length === 0) {
      return '';
    }

    const envelope = decodeEnvelope(value);
    if (!envelope) {
      if (this.shouldAllowLegacyPlaintextDocumentReads()) {
        return value;
      }
      throw new Error('Legacy plaintext document reads are disabled');
    }

    try {
      const plaintext = await getSubtleCrypto().decrypt(
        {
          name: 'AES-GCM',
          iv: base64ToBytes(envelope.iv),
          additionalData: this.getAdditionalData(docId, field, envelope.kid),
        },
        await this.getDocumentEncryptionKey(),
        base64ToBytes(envelope.ct),
      );
      return new TextDecoder().decode(plaintext);
    } catch {
      throw new Error('Document decryption failed - wrong key or corrupted data');
    }
  }

  private async encryptBinary(value: ArrayBuffer, docId: string): Promise<{ body: ArrayBuffer; metadata: Record<string, string> }> {
    const kid = this.getDocumentEncryptionKeyId();
    const iv = getRandomValues(new Uint8Array(12));
    const ciphertext = await getSubtleCrypto().encrypt(
      { name: 'AES-GCM', iv, additionalData: this.getAdditionalData(docId, 'file', kid) },
      await this.getDocumentEncryptionKey(),
      value,
    );

    return {
      body: toArrayBuffer(new Uint8Array(ciphertext)),
      metadata: {
        encrypted: 'true',
        algorithm: 'AES-GCM',
        keyId: kid,
        iv: bytesToBase64(iv),
      },
    };
  }

  private async materializeDocumentRow(row: any): Promise<VectorizableDocument> {
    const metadataText = await this.decryptString(row.metadata, row.id, 'metadata');
    let metadata: Record<string, any> = {};
    try {
      metadata = JSON.parse(metadataText || '{}');
    } catch {
      metadata = {};
    }

    const ownerUserId = typeof row.owner_user_id === 'string' && row.owner_user_id.trim() !== ''
      ? row.owner_user_id
      : this.getDocumentOwnerId(metadata);

    return {
      id: row.id,
      title: await this.decryptString(row.title, row.id, 'title'),
      content: await this.decryptString(row.content, row.id, 'content'),
      type: row.type,
      metadata: { ...metadata, ...(ownerUserId ? { userId: ownerUserId } : {}) },
    };
  }

  private async encryptDocumentPayload(doc: {
    id: string;
    title?: string;
    content: string;
    metadata?: Record<string, any>;
  }, ownerUserId: string | null): Promise<{ title: string; content: string; metadataJson: string }> {
    const metadata = { ...(doc.metadata || {}), ...(ownerUserId ? { userId: ownerUserId } : {}) };
    return {
      title: await this.encryptString(doc.title || '', doc.id, 'title'),
      content: await this.encryptString(doc.content, doc.id, 'content'),
      metadataJson: await this.encryptString(JSON.stringify(metadata), doc.id, 'metadata'),
    };
  }

  private async ensureDocumentOwnershipSchema(): Promise<void> {
    this.documentOwnershipSchema ??= getSchemaInitPromise(
      documentOwnershipSchemaByD1,
      this.d1,
      async () => {
        await this.d1.prepare(`
          CREATE TABLE IF NOT EXISTS documents (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT,
            title TEXT DEFAULT '',
            content TEXT DEFAULT '',
            type TEXT DEFAULT 'text',
            metadata TEXT DEFAULT '{}',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
          )
        `).run();

        for (const column of [
          'owner_user_id TEXT',
          "title TEXT DEFAULT ''",
          "content TEXT DEFAULT ''",
          "type TEXT DEFAULT 'text'",
          "metadata TEXT DEFAULT '{}'",
          'updated_at TEXT DEFAULT CURRENT_TIMESTAMP',
        ]) {
          try {
            await this.d1.prepare(`ALTER TABLE documents ADD COLUMN ${column}`).run();
          } catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            if (!/duplicate column|already exists/i.test(message)) {
              throw error;
            }
          }
        }

        await this.d1.prepare('CREATE INDEX IF NOT EXISTS idx_documents_owner_user_id ON documents(owner_user_id)').run();
      },
    );

    return this.documentOwnershipSchema;
  }

  private getDocumentOwnerId(metadata?: Record<string, any>): string | null {
    return typeof metadata?.userId === 'string' && metadata.userId.trim() !== ''
      ? metadata.userId
      : null;
  }

  private buildOwnerScopedWhereClause(): string {
    return `(owner_user_id = ? OR (owner_user_id IS NULL AND json_extract(metadata, '$.userId') = ?))`;
  }

  private async insertDocumentRow(doc: {
    id: string;
    ownerUserId: string | null;
    title: string;
    content: string;
    type: string;
    metadataJson: string;
    now: string;
  }): Promise<void> {
    try {
      await this.d1.prepare(`
        INSERT INTO documents (id, owner_user_id, title, content, type, metadata, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        doc.id,
        doc.ownerUserId,
        doc.title,
        doc.content,
        doc.type,
        doc.metadataJson,
        doc.now,
        doc.now
      ).run();
      return;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!/NOT NULL constraint failed: documents\.(workspace_id|doc_id|encrypted_data|encryption_key_id|updated_at)/i.test(message)) {
        throw error;
      }
    }

    await this.d1.prepare(`
      INSERT INTO documents (
        id, workspace_id, doc_id, encrypted_data, encryption_key_id, version,
        owner_user_id, title, content, type, metadata, created_at, updated_at, created_by
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      doc.id,
      doc.ownerUserId || 'default',
      doc.id,
      doc.content,
      this.getDocumentEncryptionKeyId(),
      1,
      doc.ownerUserId,
      doc.title,
      doc.content,
      doc.type,
      doc.metadataJson,
      doc.now,
      doc.now,
      doc.ownerUserId
    ).run();
  }

  /**
   * Save a document with optional vector indexing
   */
  async saveDocument(doc: {
    id: string;
    title?: string;
    content: string;
    type?: 'text' | 'pdf' | 'markdown' | 'html';
    file?: ArrayBuffer;
    metadata?: Record<string, any>;
  }): Promise<{ id: string; vectorized: boolean }> {
    await this.ensureDocumentOwnershipSchema();
    const ownerUserId = this.getDocumentOwnerId(doc.metadata);

    const encrypted = await this.encryptDocumentPayload(doc, ownerUserId);
    const now = new Date().toISOString();

    // Save encrypted payloads to D1
    await this.insertDocumentRow({
      id: doc.id,
      ownerUserId,
      title: encrypted.title,
      content: encrypted.content,
      type: doc.type || 'text',
      metadataJson: encrypted.metadataJson,
      now,
    });

    // Save encrypted file bytes to R2 if provided
    if (doc.file) {
      const encryptedFile = await this.encryptBinary(doc.file, doc.id);
      await this.r2.put(`documents/${doc.id}`, encryptedFile.body, {
        metadata: {
          ...encryptedFile.metadata,
          type: doc.type || 'text',
        },
      });
    }

    // Optionally vectorize
    let vectorized = false;
    if (this.vectorService?.isEnabled()) {
      await this.ensureVectorTables();

      try {
        await this.vectorService.addDocument({
          id: doc.id,
          title: doc.title,
          content: doc.content,
          type: doc.type,
          metadata: { ...(doc.metadata || {}), ...(ownerUserId ? { userId: ownerUserId } : {}) },
        });
        vectorized = true;
      } catch (error) {
        console.error('Vector indexing failed:', error);
        // Continue without vectors - graceful degradation
      }
    }

    return { id: doc.id, vectorized };
  }

  /**
   * Batch save documents with optional vector indexing
   */
  async saveDocuments(docs: Array<{
    id: string;
    title?: string;
    content: string;
    type?: 'text' | 'pdf' | 'markdown' | 'html';
    metadata?: Record<string, any>;
  }>): Promise<{ saved: number; vectorized: number }> {
    await this.ensureDocumentOwnershipSchema();

    // Insert encrypted payloads into D1. Keep this path compatible with both
    // canonical document tables and legacy encrypted-document migrations with NOT NULL columns.
    await Promise.all(docs.map(async doc => {
      const ownerUserId = this.getDocumentOwnerId(doc.metadata);
      const encrypted = await this.encryptDocumentPayload(doc, ownerUserId);
      return this.insertDocumentRow({
        id: doc.id,
        ownerUserId,
        title: encrypted.title,
        content: encrypted.content,
        type: doc.type || 'text',
        metadataJson: encrypted.metadataJson,
        now: new Date().toISOString(),
      });
    }));

    // Optionally vectorize in batch
    let vectorized = 0;
    if (this.vectorService?.isEnabled()) {
      await this.ensureVectorTables();

      try {
        await this.vectorService.addDocuments(
          docs.map(doc => {
            const ownerUserId = this.getDocumentOwnerId(doc.metadata);
            return {
              id: doc.id,
              title: doc.title,
              content: doc.content,
              type: doc.type,
              metadata: { ...(doc.metadata || {}), ...(ownerUserId ? { userId: ownerUserId } : {}) },
            };
          })
        );
        vectorized = docs.length;
      } catch (error) {
        console.error('Batch vector indexing failed:', error);
      }
    }

    return { saved: docs.length, vectorized };
  }

  /**
   * Search documents using vector search (if enabled)
   */
  async searchDocuments(
    query: string,
    options?: VectorSearchOptions & { fallbackToSQL?: boolean }
  ): Promise<any[]> {
    await this.ensureDocumentOwnershipSchema();

    // Try vector search first if enabled
    if (this.vectorService?.isEnabled()) {
      await this.ensureVectorTables();

      try {
        const ownerUserId = options?.filter?.userId;
        const results = await this.vectorService.search(query, {
          ...options,
          namespace: options?.namespace ?? ownerUserId,
        });
        return this.enrichVectorResults(results, ownerUserId);
      } catch (error) {
        console.error('Vector search failed:', error);
        if (!options?.fallbackToSQL) {
          throw error;
        }
      }
    }

    // Fallback to SQL search
    return this.sqlTextSearch(query, options);
  }

  /**
   * Hybrid search combining vector and SQL
   */
  async hybridSearch(options: HybridSearchOptions): Promise<HybridSearchResult[]> {
    await this.ensureDocumentOwnershipSchema();

    if (!this.vectorService?.isEnabled()) {
      // Fall back to SQL-only search
      const sqlResults = await this.sqlTextSearch(options.query, {
        limit: options.limit,
        filter: options.sqlFilters,
      });
      
      return sqlResults.map(r => ({
        id: r.id,
        score: 1,
        sqlScore: 1,
        vectorScore: 0,
        document: r,
      }));
    }

    await this.ensureVectorTables();
    const results = await this.vectorService.hybridSearch(options);
    return this.enrichHybridResultsFromCanonicalDocuments(results, options.sqlFilters?.userId);
  }

  private async enrichHybridResultsFromCanonicalDocuments(
    results: HybridSearchResult[],
    ownerUserId?: string,
  ): Promise<HybridSearchResult[]> {
    if (!this.d1 || results.length === 0) {
      return [];
    }

    const ids = results.map(r => r.id);
    const placeholders = ids.map(() => '?').join(',');
    const ownerFilter = ownerUserId ? ` AND ${this.buildOwnerScopedWhereClause()}` : '';
    const ownerParams = ownerUserId ? [ownerUserId, ownerUserId] : [];

    const docs = await this.d1.prepare(`
      SELECT id, owner_user_id, title, content, type, metadata
      FROM documents
      WHERE id IN (${placeholders})${ownerFilter}
    `).bind(...ids, ...ownerParams).all();

    const materializedDocs = await Promise.all(docs.results.map((d: any) => this.materializeDocumentRow(d)));
    const docMap = new Map<string, VectorizableDocument>(
      materializedDocs.map((document) => [document.id, document])
    );

    return results.flatMap(result => {
      const document = docMap.get(result.id);
      if (!document) {
        return [];
      }

      return [{
        ...result,
        document,
      }];
    });
  }

  /**
   * SQL text search fallback
   */
  private async sqlTextSearch(
    query: string,
    options?: any
  ): Promise<any[]> {
    const requestedLimit = Number(options?.limit ?? options?.topK ?? 10);
    const limit = Number.isFinite(requestedLimit) && requestedLimit > 0 ? Math.trunc(requestedLimit) : 10;
    const params: any[] = [];
    let sql = `
      SELECT id, owner_user_id, title, content, type, metadata
      FROM documents
      WHERE 1 = 1
    `;

    if (options?.filter?.userId) {
      sql += ` AND ${this.buildOwnerScopedWhereClause()}`;
      params.push(options.filter.userId, options.filter.userId);
    }

    sql += ' LIMIT ?';
    params.push(Math.max(limit * 4, limit));

    const results = await this.d1.prepare(sql).bind(...params).all();
    const materialized = await Promise.all(results.results.map((r: any) => this.materializeDocumentRow(r)));
    const normalizedQuery = query.trim().toLowerCase();

    return materialized
      .filter((document) => {
        if (options?.filter?.category && document.metadata?.category !== options.filter.category) {
          return false;
        }
        if (normalizedQuery === '') {
          return true;
        }
        return `${document.title} ${document.content}`.toLowerCase().includes(normalizedQuery);
      })
      .slice(0, limit);
  }

  /**
   * Enrich vector search results with full document data
   */
  private async enrichVectorResults(
    results: VectorSearchResult[],
    ownerUserId?: string,
  ): Promise<any[]> {
    if (results.length === 0) return [];

    const ids = results.map(r => r.id);
    const placeholders = ids.map(() => '?').join(',');
    const ownerFilter = ownerUserId ? ` AND ${this.buildOwnerScopedWhereClause()}` : '';
    const ownerParams = ownerUserId ? [ownerUserId, ownerUserId] : [];
    
    const docs = await this.d1.prepare(`
      SELECT id, owner_user_id, title, content, type, metadata
      FROM documents
      WHERE id IN (${placeholders})${ownerFilter}
    `).bind(...ids, ...ownerParams).all();

    const materializedDocs = await Promise.all(docs.results.map((d: any) => this.materializeDocumentRow(d)));
    const docMap = new Map<string, VectorizableDocument>(
      materializedDocs.map((document) => [document.id, document])
    );

    return results.flatMap(r => {
      const document = docMap.get(r.id);
      if (!document) {
        return [];
      }

      return [{
        ...document,
        score: r.score,
      }];
    });
  }

  /**
   * Update a document and its vector
   */
  async updateDocument(
    id: string,
    updates: {
      title?: string;
      content?: string;
      metadata?: Record<string, any>;
    },
    ownerUserId?: string,
  ): Promise<{ updated: boolean; vectorized: boolean }> {
    await this.ensureDocumentOwnershipSchema();

    // Get existing document, owner-scoped when the caller identity is known.
    const existing = ownerUserId
      ? await this.d1.prepare(
        `SELECT * FROM documents WHERE id = ? AND ${this.buildOwnerScopedWhereClause()}`
      ).bind(id, ownerUserId, ownerUserId).first()
      : await this.d1.prepare(
        'SELECT * FROM documents WHERE id = ?'
      ).bind(id).first();

    if (!existing) {
      throw new Error('Document not found');
    }

    const materializedExisting = await this.materializeDocumentRow(existing);
    const existingMetadata = materializedExisting.metadata || {};
    const existingOwnerUserId = typeof existing.owner_user_id === 'string' && existing.owner_user_id
      ? existing.owner_user_id
      : this.getDocumentOwnerId(existingMetadata);
    const mergedMetadata = {
      ...existingMetadata,
      ...updates.metadata,
      ...(existingOwnerUserId ? { userId: existingOwnerUserId } : {}),
    };
    const nextTitle = updates.title ?? materializedExisting.title;
    const nextContent = updates.content ?? materializedExisting.content;
    const encryptedUpdate = await this.encryptDocumentPayload(
      { id, title: nextTitle, content: nextContent, metadata: mergedMetadata },
      existingOwnerUserId,
    );

    // Update D1
    const updateSql = ownerUserId
      ? `
      UPDATE documents
      SET title = ?, content = ?, metadata = ?, owner_user_id = ?, updated_at = ?
      WHERE id = ? AND ${this.buildOwnerScopedWhereClause()}
    `
      : `
      UPDATE documents
      SET title = ?, content = ?, metadata = ?, owner_user_id = ?, updated_at = ?
      WHERE id = ?
    `;
    const updateParams = ownerUserId
      ? [encryptedUpdate.title, encryptedUpdate.content, encryptedUpdate.metadataJson, existingOwnerUserId, new Date().toISOString(), id, ownerUserId, ownerUserId]
      : [encryptedUpdate.title, encryptedUpdate.content, encryptedUpdate.metadataJson, existingOwnerUserId, new Date().toISOString(), id];
    await this.d1.prepare(updateSql).bind(...updateParams).run();

    // Update vector if enabled
    let vectorized = false;
    if (this.vectorService?.isEnabled()) {
      await this.ensureVectorTables();

      try {
        await this.vectorService.updateDocument({
          id,
          title: nextTitle,
          content: nextContent,
          metadata: mergedMetadata,
        });
        vectorized = true;
      } catch (error) {
        console.error('Vector update failed:', error);
      }
    }

    return { updated: true, vectorized };
  }

  /**
   * Delete a document and its vector
   */
  async deleteDocument(id: string, ownerUserId: string): Promise<boolean> {
    await this.ensureDocumentOwnershipSchema();

    const existing = await this.d1.prepare(
      `SELECT id FROM documents WHERE id = ? AND ${this.buildOwnerScopedWhereClause()}`
    ).bind(id, ownerUserId, ownerUserId).first();

    if (!existing) {
      return false;
    }

    // Delete from D1
    await this.d1.prepare(
      `DELETE FROM documents WHERE id = ? AND ${this.buildOwnerScopedWhereClause()}`
    ).bind(id, ownerUserId, ownerUserId).run();

    // Delete from R2
    await this.r2.delete(`documents/${id}`);

    // Delete vector if enabled
    if (this.vectorService?.isEnabled()) {
      await this.ensureVectorTables();

      try {
        await this.vectorService.deleteDocument(id);
      } catch (error) {
        console.error('Vector deletion failed:', error);
      }
    }

    return true;
  }

  /**
   * Get vector service statistics
   */
  async getVectorStats(userId?: string): Promise<any> {
    if (!this.vectorService?.isEnabled()) {
      return { enabled: false };
    }

    await this.ensureVectorTables();
    const stats = await this.vectorService.getStats(userId);
    return {
      enabled: true,
      ...stats,
    };
  }

  /**
   * Direct access to vector service for advanced operations
   */
  getVectorService(): VectorizeService | undefined {
    return this.vectorService;
  }
}
