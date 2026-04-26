/**
 * Vectorize Types and Interfaces
 * Optional vector search capabilities for the database
 */

export interface VectorizeConfig {
  enabled: boolean;
  indexName?: string;
  dimensions?: number; // Default: 1536 for OpenAI, 1024 for Cohere
  metric?: 'euclidean' | 'cosine' | 'dot-product';
  provider?: 'openai' | 'cloudflare' | 'cohere' | 'mock' | 'custom';
  apiKey?: string; // For embedding generation
  allowContentEmbedding?: boolean; // Explicit opt-in to send raw text to embedding providers
}

export interface VectorDocument {
  id: string;
  values: number[];
  metadata?: Record<string, any>;
  namespace?: string;
}

export interface VectorSearchResult {
  id: string;
  score: number;
  metadata?: Record<string, any>;
  namespace?: string;
}

export interface VectorQueryResponse {
  count?: number;
  matches?: VectorSearchResult[];
}

export interface EmbeddingOptions {
  model?: string; // e.g., 'text-embedding-ada-002'
  dimensions?: number;
  truncate?: boolean;
}

export interface VectorSearchOptions {
  topK?: number;
  filter?: Record<string, any>;
  namespace?: string;
  includeMetadata?: boolean;
  minScore?: number;
}

export interface VectorizeIndex {
  insert(vectors: VectorDocument[]): Promise<void>;
  upsert?(vectors: VectorDocument[]): Promise<void>;
  query(vector: number[], options?: VectorSearchOptions & { returnMetadata?: 'none' | 'indexed' | 'all' }): Promise<VectorSearchResult[] | VectorQueryResponse>;
  get(ids: string[]): Promise<VectorDocument[]>;
  delete?(ids: string[]): Promise<void>;
  deleteByIds?(ids: string[]): Promise<void>;
}

export interface EmbeddingProvider {
  generateEmbedding(text: string, options?: EmbeddingOptions): Promise<number[]>;
  generateEmbeddings(texts: string[], options?: EmbeddingOptions): Promise<number[][]>;
}

export interface VectorizeStats {
  totalVectors: number;
  indexSize: number;
  namespaces: string[];
  lastUpdated: Date;
}

// Document types that can be vectorized
export interface VectorizableDocument {
  id: string;
  content: string;
  title?: string;
  type?: 'text' | 'pdf' | 'markdown' | 'html';
  metadata?: {
    userId?: string;
    category?: string;
    tags?: string[];
    createdAt?: Date;
    [key: string]: any;
  };
}

// Hybrid search combining vector and SQL
export interface HybridSearchOptions {
  query: string;
  vectorWeight?: number; // 0-1, how much to weight vector results
  sqlFilters?: {
    userId?: string;
    category?: string;
    dateRange?: { start: Date; end: Date };
    [key: string]: any;
  };
  limit?: number;
}

export interface HybridSearchResult {
  id: string;
  score: number; // Combined score
  vectorScore?: number;
  sqlScore?: number;
  document?: VectorizableDocument;
  highlights?: string[];
}