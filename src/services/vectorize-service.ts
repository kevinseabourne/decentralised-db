/**
 * Vectorize Service
 * Core service for managing vector search operations with Cloudflare Vectorize
 */

import {
  VectorizeConfig,
  VectorDocument,
  VectorSearchResult,
  VectorSearchOptions,
  VectorizableDocument,
  HybridSearchOptions,
  HybridSearchResult,
  EmbeddingProvider,
  VectorizeStats,
  VectorQueryResponse,
} from '../types/vectorize.types';
import { EmbeddingProviderFactory } from './embedding-provider';

interface VectorMetadataRow {
  doc_id: string;
  title?: string;
  content_preview?: string;
  type?: string;
  user_id?: string;
  category?: string;
  tags?: string;
}

export class VectorizeService {
  private config: VectorizeConfig;
  private vectorizeIndex?: any; // Cloudflare Vectorize binding
  private embeddingProvider?: EmbeddingProvider;
  private d1?: any; // D1 database binding
  private enabled: boolean;
  private contentEmbeddingAllowed: boolean;

  constructor(config: VectorizeConfig, env?: any) {
    this.config = config;
    this.enabled = config.enabled;
    this.contentEmbeddingAllowed = config.allowContentEmbedding === true;

    if (this.enabled) {
      // Initialize Vectorize index if enabled
      this.vectorizeIndex = env?.VECTORIZE;
      this.d1 = env?.D1;

      // Initialize embedding provider
      if (config.provider && config.provider !== 'custom') {
        this.embeddingProvider = EmbeddingProviderFactory.create(
          config.provider,
          {
            apiKey: config.apiKey,
            ai: env?.AI, // For Cloudflare AI
          }
        );
      }
    }
  }

  /**
   * Check if vectorize is enabled
   */
  isEnabled(): boolean {
    return this.enabled && (this.config.provider === 'custom' || this.config.provider === 'mock' || this.contentEmbeddingAllowed);
  }

  private normalizeCreatedAt(value: unknown): string | undefined {
    return value instanceof Date ? value.toISOString() : undefined;
  }

  private buildVectorDocument(doc: VectorizableDocument, values: number[]): VectorDocument {
    return {
      id: doc.id,
      values,
      metadata: {
        userId: doc.metadata?.userId,
        createdAt: this.normalizeCreatedAt(doc.metadata?.createdAt),
      },
      namespace: doc.metadata?.userId || 'default',
    };
  }

  private normalizeQueryResults(results: VectorSearchResult[] | VectorQueryResponse): VectorSearchResult[] {
    return Array.isArray(results) ? results : results.matches ?? [];
  }

  private normalizeLimit(value: unknown, fallback: number): number {
    const parsed = Number(value);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      return fallback;
    }

    return Math.trunc(parsed);
  }

  private assertContentEmbeddingAllowed(): void {
    if (this.config.provider === 'custom' || this.config.provider === 'mock' || this.contentEmbeddingAllowed) {
      return;
    }

    throw new Error('Vector content embedding is disabled; set allowContentEmbedding only after approving raw text egress to the embedding provider');
  }

  /**
   * Generate embedding for text
   */
  async generateEmbedding(text: string): Promise<number[]> {
    if (!this.enabled) {
      throw new Error('Vectorize is not enabled');
    }

    if (!this.embeddingProvider) {
      throw new Error('No embedding provider configured');
    }

    this.assertContentEmbeddingAllowed();
    return await this.embeddingProvider.generateEmbedding(text);
  }

  /**
   * Generate embeddings for multiple texts
   */
  async generateEmbeddings(texts: string[]): Promise<number[][]> {
    if (!this.enabled) {
      throw new Error('Vectorize is not enabled');
    }

    if (!this.embeddingProvider) {
      throw new Error('No embedding provider configured');
    }

    this.assertContentEmbeddingAllowed();
    return await this.embeddingProvider.generateEmbeddings(texts);
  }

  /**
   * Add a document to the vector index
   */
  async addDocument(doc: VectorizableDocument): Promise<void> {
    if (!this.isEnabled() || !this.vectorizeIndex) {
      return; // Silently skip if not enabled
    }

    // Generate embedding for document content
    const embedding = await this.generateEmbedding(
      `${doc.title || ''} ${doc.content}`.trim()
    );

    // Insert into Vectorize
    await this.vectorizeIndex.insert([this.buildVectorDocument(doc, embedding)]);

    // Optionally store metadata in D1 for hybrid search
    if (this.d1) {
      await this.storeVectorMetadata(doc);
    }
  }

  /**
   * Add multiple documents to the vector index
   */
  async addDocuments(docs: VectorizableDocument[]): Promise<void> {
    if (!this.isEnabled() || !this.vectorizeIndex) {
      return;
    }

    // Generate embeddings in batch
    const texts = docs.map(doc => 
      `${doc.title || ''} ${doc.content}`.trim()
    );
    const embeddings = await this.generateEmbeddings(texts);

    // Create vector documents
    const vectorDocs: VectorDocument[] = docs.map((doc, i) => this.buildVectorDocument(doc, embeddings[i]));

    // Batch insert into Vectorize
    await this.vectorizeIndex.insert(vectorDocs);

    // Store metadata in D1
    if (this.d1) {
      await Promise.all(docs.map(doc => this.storeVectorMetadata(doc)));
    }
  }

  /**
   * Search for similar documents
   */
  async search(
    query: string,
    options?: VectorSearchOptions
  ): Promise<VectorSearchResult[]> {
    if (!this.isEnabled() || !this.vectorizeIndex) {
      throw new Error('Vectorize is not enabled');
    }

    // Generate query embedding
    const queryEmbedding = await this.generateEmbedding(query);

    // Search in Vectorize
    const rawResults = await this.vectorizeIndex.query(queryEmbedding, {
      topK: this.normalizeLimit(options?.topK, 10),
      filter: options?.filter,
      namespace: options?.namespace,
      returnMetadata: options?.includeMetadata === false ? 'none' : 'all',
    });
    const results = this.normalizeQueryResults(rawResults);

    // Filter by minimum score if specified
    if (Number.isFinite(options?.minScore)) {
      return results.filter((r: VectorSearchResult) => r.score >= options!.minScore!);
    }

    return results;
  }

  /**
   * Hybrid search combining vector and SQL
   */
  async hybridSearch(options: HybridSearchOptions): Promise<HybridSearchResult[]> {
    if (!this.isEnabled()) {
      throw new Error('Vectorize is not enabled');
    }

    const vectorWeight = typeof options.vectorWeight === 'number' && Number.isFinite(options.vectorWeight)
      ? Math.min(Math.max(options.vectorWeight, 0), 1)
      : 0.5;
    const sqlWeight = 1 - vectorWeight;
    const limit = this.normalizeLimit(options.limit, 20);

    // Parallel execution of vector and SQL searches
    const [vectorResults, sqlResults] = await Promise.all([
      // Vector search
      this.search(options.query, {
        topK: limit,
        namespace: options.sqlFilters?.userId,
        filter: this.buildVectorFilter(options.sqlFilters),
      }),
      // SQL search (if D1 is available)
      this.d1 ? this.sqlSearch(options) : Promise.resolve([]),
    ]);

    // Combine and score results
    const combinedResults = new Map<string, HybridSearchResult>();

    // Add vector results
    for (const vResult of vectorResults) {
      combinedResults.set(vResult.id, {
        id: vResult.id,
        score: vResult.score * vectorWeight,
        vectorScore: vResult.score,
        sqlScore: 0,
      });
    }

    // Merge SQL results
    for (const sqlResult of sqlResults) {
      const existing = combinedResults.get(sqlResult.id);
      if (existing) {
        existing.sqlScore = sqlResult.score;
        existing.score += sqlResult.score * sqlWeight;
      } else {
        combinedResults.set(sqlResult.id, {
          id: sqlResult.id,
          score: sqlResult.score * sqlWeight,
          vectorScore: 0,
          sqlScore: sqlResult.score,
        });
      }
    }

    // Sort by combined score and limit
    const results = Array.from(combinedResults.values())
      .sort((a, b) => b.score - a.score)
      .slice(0, limit);

    // Fetch full documents if needed
    if (this.d1) {
      await this.enrichResults(results);
    }

    return results;
  }

  /**
   * Update a document in the vector index
   */
  async updateDocument(doc: VectorizableDocument): Promise<void> {
    if (!this.isEnabled() || !this.vectorizeIndex) {
      return;
    }

    const embedding = await this.generateEmbedding(
      `${doc.title || ''} ${doc.content}`.trim()
    );
    const vectorDoc = this.buildVectorDocument(doc, embedding);

    if (typeof this.vectorizeIndex.upsert === 'function') {
      await this.vectorizeIndex.upsert([vectorDoc]);
    } else {
      await this.deleteDocument(doc.id);
      await this.vectorizeIndex.insert([vectorDoc]);
    }

    if (this.d1) {
      await this.storeVectorMetadata(doc);
    }
  }

  /**
   * Delete a document from the vector index
   */
  async deleteDocument(docId: string): Promise<void> {
    if (!this.isEnabled() || !this.vectorizeIndex) {
      return;
    }

    if (typeof this.vectorizeIndex.deleteByIds === 'function') {
      await this.vectorizeIndex.deleteByIds([docId]);
    } else if (typeof this.vectorizeIndex.delete === 'function') {
      await this.vectorizeIndex.delete([docId]);
    }

    // Also delete from D1 metadata
    if (this.d1) {
      await this.d1.prepare(
        'DELETE FROM vector_metadata WHERE doc_id = ?'
      ).bind(docId).run();
    }
  }

  /**
   * Get statistics about the vector index
   */
  async getStats(userId?: string): Promise<VectorizeStats | null> {
    if (!this.enabled || !this.d1) {
      return null;
    }

    const statsQuery = `
      SELECT 
        COUNT(*) as total_vectors,
        MAX(created_at) as last_updated
      FROM vector_metadata
      ${userId ? 'WHERE user_id = ?' : ''}
    `;
    const prepared = this.d1.prepare(statsQuery);
    const stats = userId ? await prepared.bind(userId).first() : await prepared.first();

    return {
      totalVectors: Number(stats?.total_vectors || 0),
      indexSize: Number(stats?.total_vectors || 0) * 4 * (this.config.dimensions || 1536), // Approximate bytes
      namespaces: [],
      lastUpdated: new Date(stats?.last_updated || Date.now()),
    };
  }

  /**
   * Store vector metadata in D1 for hybrid search
   */
  private async storeVectorMetadata(doc: VectorizableDocument): Promise<void> {
    if (!this.d1) return;

    await this.d1.prepare(`
      INSERT OR REPLACE INTO vector_metadata (
        doc_id, title, content_preview, type, 
        user_id, category, tags, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      doc.id,
      '',
      '',
      doc.type || 'text',
      doc.metadata?.userId || null,
      null,
      '[]',
      this.normalizeCreatedAt(doc.metadata?.createdAt) || new Date().toISOString()
    ).run();
  }

  /**
   * SQL-based text search
   */
  private async sqlSearch(options: HybridSearchOptions): Promise<any[]> {
    if (!this.d1) return [];

    let query = `
      SELECT 
        doc_id as id,
        title,
        content_preview,
        LENGTH(content_preview) - LENGTH(REPLACE(LOWER(content_preview), LOWER(?), '')) as match_count
      FROM vector_metadata
      WHERE 1=1
    `;

    const params: any[] = [options.query];

    // Add filters
    if (options.sqlFilters?.userId) {
      query += ' AND user_id = ?';
      params.push(options.sqlFilters.userId);
    }

    if (options.sqlFilters?.category) {
      query += ' AND category = ?';
      params.push(options.sqlFilters.category);
    }

    if (options.sqlFilters?.dateRange) {
      query += ' AND created_at BETWEEN ? AND ?';
      params.push(
        options.sqlFilters.dateRange.start.toISOString(),
        options.sqlFilters.dateRange.end.toISOString()
      );
    }

    // Add text search
    query += ` AND (
      LOWER(title) LIKE LOWER(?) OR 
      LOWER(content_preview) LIKE LOWER(?)
    )`;
    params.push(`%${options.query}%`, `%${options.query}%`);

    query += ' ORDER BY match_count DESC LIMIT ?';
    params.push(this.normalizeLimit(options.limit, 20));

    const results = await this.d1.prepare(query).bind(...params).all();

    // Calculate normalized scores
    const maxCount = Math.max(...results.results.map((r: any) => r.match_count || 0), 1);
    
    return results.results.map((r: any) => ({
      id: r.id,
      score: (r.match_count || 0) / maxCount,
      title: r.title,
      preview: r.content_preview,
    }));
  }

  /**
   * Build vector filter from SQL filters
   */
  private buildVectorFilter(sqlFilters?: any): Record<string, any> | undefined {
    if (!sqlFilters) return undefined;

    const filter: Record<string, any> = {};

    if (sqlFilters.userId) {
      filter.userId = sqlFilters.userId;
    }

    if (sqlFilters.dateRange?.start && sqlFilters.dateRange?.end) {
      filter.createdAt = {
        $gte: sqlFilters.dateRange.start.toISOString(),
        $lte: sqlFilters.dateRange.end.toISOString(),
      };
    }

    return Object.keys(filter).length > 0 ? filter : undefined;
  }

  /**
   * Enrich results with full document data
   */
  private async enrichResults(results: HybridSearchResult[]): Promise<void> {
    if (!this.d1 || results.length === 0) return;

    const ids = results.map(r => r.id);
    const placeholders = ids.map(() => '?').join(',');
    
    const docs = await this.d1.prepare(`
      SELECT doc_id, title, content_preview, type, user_id, category, tags
      FROM vector_metadata
      WHERE doc_id IN (${placeholders})
    `).bind(...ids).all() as { results: VectorMetadataRow[] };

    const docMap = new Map<string, VectorMetadataRow>(docs.results.map(d => [d.doc_id, d]));

    for (const result of results) {
      const doc = docMap.get(result.id);
      if (doc) {
        result.document = {
          id: result.id,
          content: doc.content_preview || '',
          title: doc.title,
          type: doc.type as VectorizableDocument['type'] | undefined,
          metadata: {
            userId: doc.user_id,
            category: doc.category,
            tags: JSON.parse(doc.tags || '[]'),
          },
        };
      }
    }
  }
}
