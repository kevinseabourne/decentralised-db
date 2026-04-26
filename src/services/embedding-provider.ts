/**
 * Embedding Provider Service
 * Handles vector embedding generation from text using various providers
 */

import { EmbeddingProvider, EmbeddingOptions } from '../types/vectorize.types';

const DEFAULT_EMBEDDING_TIMEOUT_MS = 30_000;
const MAX_EMBEDDING_RESPONSE_BYTES = 5 * 1024 * 1024;

async function fetchJsonWithLimits(url: string, init: RequestInit, providerName: string): Promise<any> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), DEFAULT_EMBEDDING_TIMEOUT_MS);

  try {
    const response = await fetch(url, {
      ...init,
      signal: controller.signal,
    });

    if (!response.ok) {
      throw new Error(`${providerName} API error: ${response.status}`);
    }

    const contentLength = response.headers.get('content-length');
    if (contentLength) {
      const parsedLength = Number(contentLength);
      if (!Number.isFinite(parsedLength) || parsedLength > MAX_EMBEDDING_RESPONSE_BYTES) {
        throw new Error(`${providerName} API response exceeds maximum size`);
      }
    }

    if (!response.body) {
      throw new Error(`${providerName} API response body is unavailable`);
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > MAX_EMBEDDING_RESPONSE_BYTES) {
        throw new Error(`${providerName} API response exceeds maximum size`);
      }
      chunks.push(value);
    }

    const bodyBytes = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      bodyBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }

    return JSON.parse(new TextDecoder().decode(bodyBytes));
  } catch (error: any) {
    if (error?.name === 'AbortError') {
      throw new Error(`${providerName} API request timed out`);
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * OpenAI Embedding Provider
 */
export class OpenAIEmbeddingProvider implements EmbeddingProvider {
  private apiKey: string;
  private model: string;
  private baseUrl: string;

  constructor(apiKey: string, model = 'text-embedding-3-small') {
    this.apiKey = apiKey;
    this.model = model;
    this.baseUrl = 'https://api.openai.com/v1';
  }

  async generateEmbedding(text: string, options?: EmbeddingOptions): Promise<number[]> {
    const embeddings = await this.generateEmbeddings([text], options);
    return embeddings[0];
  }

  async generateEmbeddings(texts: string[], options?: EmbeddingOptions): Promise<number[][]> {
    const data = await fetchJsonWithLimits(`${this.baseUrl}/embeddings`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        input: texts,
        model: options?.model || this.model,
        dimensions: options?.dimensions, // Optional for text-embedding-3-*
      }),
    }, 'OpenAI');

    return data.data.map((item: any) => item.embedding);
  }
}

/**
 * Cloudflare AI Embedding Provider (using Workers AI)
 */
export class CloudflareAIEmbeddingProvider implements EmbeddingProvider {
  private ai: any; // Cloudflare AI binding

  constructor(ai: any) {
    this.ai = ai;
  }

  async generateEmbedding(text: string, options?: EmbeddingOptions): Promise<number[]> {
    // Using Cloudflare's built-in embedding model
    const response = await this.ai.run('@cf/baai/bge-base-en-v1.5', {
      text: [text],
    });

    if (!response.data || !response.data[0]) {
      throw new Error('Failed to generate embedding with Cloudflare AI');
    }

    return response.data[0];
  }

  async generateEmbeddings(texts: string[], options?: EmbeddingOptions): Promise<number[][]> {
    // Cloudflare AI can handle batch embeddings
    const response = await this.ai.run('@cf/baai/bge-base-en-v1.5', {
      text: texts,
    });

    if (!response.data) {
      throw new Error('Failed to generate embeddings with Cloudflare AI');
    }

    return response.data;
  }
}

/**
 * Cohere Embedding Provider
 */
export class CohereEmbeddingProvider implements EmbeddingProvider {
  private apiKey: string;
  private model: string;
  private baseUrl: string;

  constructor(apiKey: string, model = 'embed-english-v3.0') {
    this.apiKey = apiKey;
    this.model = model;
    this.baseUrl = 'https://api.cohere.ai/v1';
  }

  async generateEmbedding(text: string, options?: EmbeddingOptions): Promise<number[]> {
    const embeddings = await this.generateEmbeddings([text], options);
    return embeddings[0];
  }

  async generateEmbeddings(texts: string[], options?: EmbeddingOptions): Promise<number[][]> {
    const data = await fetchJsonWithLimits(`${this.baseUrl}/embed`, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        texts: texts,
        model: options?.model || this.model,
        input_type: 'search_document',
        truncate: options?.truncate ? 'END' : 'NONE',
      }),
    }, 'Cohere');

    return data.embeddings;
  }
}

/**
 * Mock Embedding Provider for testing
 */
export class MockEmbeddingProvider implements EmbeddingProvider {
  private dimensions: number;

  constructor(dimensions = 1536) {
    this.dimensions = dimensions;
  }

  async generateEmbedding(text: string, options?: EmbeddingOptions): Promise<number[]> {
    // Generate deterministic mock embedding based on text
    const dim = options?.dimensions || this.dimensions;
    const embedding = new Array(dim);
    
    for (let i = 0; i < dim; i++) {
      // Simple hash-based deterministic values
      const hash = text.charCodeAt(i % text.length) * (i + 1);
      embedding[i] = Math.sin(hash) * 0.5 + 0.5;
    }
    
    return embedding;
  }

  async generateEmbeddings(texts: string[], options?: EmbeddingOptions): Promise<number[][]> {
    return Promise.all(texts.map(text => this.generateEmbedding(text, options)));
  }
}

/**
 * Factory for creating embedding providers
 */
export class EmbeddingProviderFactory {
  static create(
    provider: 'openai' | 'cloudflare' | 'cohere' | 'mock',
    config?: any
  ): EmbeddingProvider {
    switch (provider) {
      case 'openai':
        if (!config?.apiKey) {
          throw new Error('OpenAI API key required');
        }
        return new OpenAIEmbeddingProvider(config.apiKey, config.model);
      
      case 'cloudflare':
        if (!config?.ai) {
          throw new Error('Cloudflare AI binding required');
        }
        return new CloudflareAIEmbeddingProvider(config.ai);
      
      case 'cohere':
        if (!config?.apiKey) {
          throw new Error('Cohere API key required');
        }
        return new CohereEmbeddingProvider(config.apiKey, config.model);
      
      case 'mock':
        return new MockEmbeddingProvider(config?.dimensions);
      
      default:
        throw new Error(`Unknown embedding provider: ${provider}`);
    }
  }
}