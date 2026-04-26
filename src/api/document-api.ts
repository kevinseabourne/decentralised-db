/**
 * Document API with Optional Vector Search
 * Example endpoints showing how to use the vector search capabilities
 */

/// <reference path="../../types/launch-runtime.d.ts" />

import { EnhancedDatabase } from '../database/enhanced-database';
import { VectorizeConfig } from '../types/vectorize.types';
import {
  authenticateRequest,
  enforceRateLimit,
  getConfiguredMaxBytes,
  readContentLength,
} from '../../cloudflare-workers/src/handlers/sdk-security';

const DEFAULT_SEARCH_LIMIT = 10;
const MAX_SEARCH_LIMIT = 100;
const MAX_SEARCH_QUERY_LENGTH = 4096;
const DEFAULT_MAX_DOCUMENT_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAX_BATCH_DOCUMENTS = 64;
const DEFAULT_DOCUMENT_API_RETRY_AFTER_SECONDS = 60;
const textDecoder = new TextDecoder();

function documentApiJsonHeaders(): HeadersInit {
  return {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  };
}

function getRateLimitOperation(path: string): string {
  if (path.startsWith('/search')) {
    return 'search';
  }

  if (path.startsWith('/vectors')) {
    return 'vectors';
  }

  if (path.startsWith('/documents')) {
    return 'documents';
  }

  return 'other';
}

function enforceDocumentApiRateLimit(env: Env, userId: string, path: string): Promise<Response | null> {
  return enforceRateLimit(env, 'SDK_DOCUMENT_API_RATE_LIMITER', ['document-api', getRateLimitOperation(path), 'user', userId], {
    error: 'Document API rate limit exceeded',
    retryAfterSeconds: DEFAULT_DOCUMENT_API_RETRY_AFTER_SECONDS,
  });
}

export interface Env {
  D1: D1Database;
  R2: R2Bucket;
  VECTORIZE?: any;
  AI?: any;
  VECTOR_ENABLED: string;
  VECTOR_PROVIDER: string;
  VECTOR_DIMENSIONS: string;
  VECTOR_ALLOW_CONTENT_EMBEDDING?: string;
  OPENAI_API_KEY?: string;
  COHERE_API_KEY?: string;
  JWT_SECRET?: string;
  JWT_SECRET_KEY?: string;
  SESSIONS?: KVNamespace;
  SDK_MAX_DOCUMENT_BYTES?: string;
}

interface AuthenticatedApiContext {
  userId: string;
}

type DocumentKind = 'text' | 'pdf' | 'markdown' | 'html';

class DocumentApiValidationError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = 'DocumentApiValidationError';
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    const vectorConfig: VectorizeConfig = {
      enabled: env.VECTOR_ENABLED === 'true',
      provider: (env.VECTOR_PROVIDER as any) || 'cloudflare',
      dimensions: parseInt(env.VECTOR_DIMENSIONS || '768', 10),
      apiKey: env.OPENAI_API_KEY || env.COHERE_API_KEY,
      allowContentEmbedding: env.VECTOR_ALLOW_CONTENT_EMBEDDING === 'true',
    };

    const db = new EnhancedDatabase({
      d1: env.D1,
      r2: env.R2,
      vectorize: vectorConfig,
      env,
    });

    try {
      const authContext = path === '/health'
        ? null
        : await authenticateApiRequest(request, env);
      if (authContext instanceof Response) {
        return authContext;
      }

      if (path === '/health') {
        return handleHealthCheck(db);
      }

      const rateLimitResponse = await enforceDocumentApiRateLimit(env, authContext!.userId, path);
      if (rateLimitResponse) {
        return rateLimitResponse;
      }

      if (path === '/documents' && request.method === 'POST') {
        return await handleDocumentUpload(request, db, authContext!.userId, env);
      }

      if (path === '/documents/batch' && request.method === 'POST') {
        return await handleBatchUpload(request, db, authContext!.userId, env);
      }

      if (path === '/search' && request.method === 'GET') {
        return await handleSearch(request, db, authContext!.userId);
      }

      if (path === '/search/hybrid' && request.method === 'POST') {
        return await handleHybridSearch(request, db, authContext!.userId, env);
      }

      if (path === '/search/semantic' && request.method === 'GET') {
        return await handleSemanticSearch(request, db, authContext!.userId);
      }

      if (path.startsWith('/documents/') && request.method === 'PUT') {
        const id = path.split('/')[2];
        return await handleDocumentUpdate(request, db, env.D1, id, authContext!.userId, env);
      }

      if (path.startsWith('/documents/') && request.method === 'DELETE') {
        const id = path.split('/')[2];
        return await handleDocumentDelete(db, env.D1, id, authContext!.userId);
      }

      if (path === '/vectors/stats') {
        return await handleVectorStats(db, authContext!.userId);
      }

      return new Response(
        JSON.stringify({ error: 'Not Found' }),
        { status: 404, headers: documentApiJsonHeaders() },
      );
    } catch (error) {
      if (error instanceof DocumentApiValidationError) {
        return new Response(
          JSON.stringify({ error: error.message }),
          {
            status: error.status,
            headers: documentApiJsonHeaders(),
          },
        );
      }

      console.error('API Error:', error);
      return new Response(
        JSON.stringify({ error: 'Internal server error' }),
        {
          status: 500,
          headers: documentApiJsonHeaders(),
        },
      );
    }
  },
};

async function handleHealthCheck(db: EnhancedDatabase): Promise<Response> {
  return new Response(
    JSON.stringify({
      status: 'healthy',
      vectorSearch: {
        enabled: db.hasVectorSearch(),
      },
      timestamp: new Date().toISOString(),
    }),
    {
      status: 200,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function authenticateApiRequest(request: Request, env: Env): Promise<AuthenticatedApiContext | Response> {
  const auth = await authenticateRequest(request, env);
  if ('response' in auth && auth.response) {
    return auth.response;
  }

  return { userId: auth.claims.sub };
}

function parseSearchLimit(value: unknown): number {
  const parsed = typeof value === 'number'
    ? value
    : Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_SEARCH_LIMIT;
  }

  return Math.min(Math.trunc(parsed), MAX_SEARCH_LIMIT);
}

function normalizeSearchQuery(query: string | null | undefined): string {
  if (typeof query !== 'string' || query.trim() === '') {
    throw new DocumentApiValidationError(400, 'Query parameter required');
  }

  const normalized = query.trim();
  if (normalized.length > MAX_SEARCH_QUERY_LENGTH) {
    throw new DocumentApiValidationError(413, 'Query too large');
  }

  return normalized;
}

function resolveMaxDocumentBodyBytes(env: Env): number {
  return getConfiguredMaxBytes(env, 'SDK_MAX_DOCUMENT_BYTES', DEFAULT_MAX_DOCUMENT_BODY_BYTES);
}

function normalizeDocumentType(rawType: unknown): DocumentKind {
  return rawType === 'pdf' || rawType === 'markdown' || rawType === 'html' ? rawType : 'text';
}

async function readRequestBodyBytes(request: Request, maxBytes: number): Promise<Uint8Array> {
  const contentLength = readContentLength(request);
  if (contentLength !== null && contentLength > maxBytes) {
    throw new DocumentApiValidationError(413, 'Request body too large');
  }

  const reader = request.body?.getReader();
  if (!reader) {
    return new Uint8Array();
  }

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }

    if (!(value instanceof Uint8Array)) {
      continue;
    }

    totalBytes += value.byteLength;
    if (totalBytes > maxBytes) {
      throw new DocumentApiValidationError(413, 'Request body too large');
    }

    chunks.push(value);
  }

  const buffer = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    buffer.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return buffer;
}

async function readBoundedJsonBody<T>(request: Request, maxBytes: number): Promise<T> {
  const contentType = request.headers.get('Content-Type') || '';
  if (!contentType.toLowerCase().includes('application/json')) {
    throw new DocumentApiValidationError(415, 'Content-Type must be application/json');
  }

  const bodyBytes = await readRequestBodyBytes(request, maxBytes);
  if (bodyBytes.byteLength === 0) {
    return {} as T;
  }

  try {
    return JSON.parse(textDecoder.decode(bodyBytes)) as T;
  } catch {
    throw new DocumentApiValidationError(400, 'Invalid JSON body');
  }
}

async function readBoundedFormData(request: Request, maxBytes: number): Promise<FormData> {
  const contentType = request.headers.get('Content-Type') || '';
  if (!contentType.toLowerCase().includes('multipart/form-data')) {
    throw new DocumentApiValidationError(415, 'Content-Type must be multipart/form-data');
  }

  const bodyBytes = await readRequestBodyBytes(request, maxBytes);
  try {
    const boundedRequest = new Request(request.url, {
      method: request.method,
      headers: request.headers,
      body: bodyBytes,
    });
    return await boundedRequest.formData();
  } catch {
    throw new DocumentApiValidationError(400, 'Invalid multipart form body');
  }
}

function parseMetadata(raw: FormDataEntryValue | null): Record<string, unknown> {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return {};
  }

  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    throw new DocumentApiValidationError(400, 'metadata must be valid JSON');
  }
}

async function documentBelongsToUser(d1: D1Database, id: string, userId: string): Promise<boolean> {
  let result: { owner_user_id?: string | null; metadata: string | null } | null;

  try {
    result = await d1.prepare(
      'SELECT owner_user_id, metadata FROM documents WHERE id = ? LIMIT 1',
    ).bind(id).first<{ owner_user_id?: string | null; metadata: string | null }>();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (!/owner_user_id|no such column/i.test(message)) {
      throw error;
    }

    result = await d1.prepare(
      'SELECT metadata FROM documents WHERE id = ? LIMIT 1',
    ).bind(id).first<{ metadata: string | null }>();
  }

  if (!result) {
    return false;
  }

  if (typeof result.owner_user_id === 'string' && result.owner_user_id !== '') {
    return result.owner_user_id === userId;
  }

  try {
    const metadata = JSON.parse(result.metadata || '{}') as Record<string, unknown>;
    return metadata.userId === userId;
  } catch {
    return false;
  }
}

async function handleDocumentUpload(
  request: Request,
  db: EnhancedDatabase,
  userId: string,
  env: Env,
): Promise<Response> {
  const maxBodyBytes = resolveMaxDocumentBodyBytes(env);
  const formData = await readBoundedFormData(request, maxBodyBytes);

  const id = crypto.randomUUID();
  const title = typeof formData.get('title') === 'string' ? (formData.get('title') as string) : '';
  const content = typeof formData.get('content') === 'string' ? (formData.get('content') as string) : '';
  const type = normalizeDocumentType(formData.get('type'));
  const fileEntry = formData.get('file');
  const file = fileEntry instanceof File ? fileEntry : null;
  const metadata = {
    ...parseMetadata(formData.get('metadata')),
    userId,
  };

  let fileBuffer: ArrayBuffer | undefined;
  if (file) {
    if (file.size > maxBodyBytes) {
      throw new DocumentApiValidationError(413, 'Uploaded file too large');
    }
    fileBuffer = await file.arrayBuffer();
  }

  const result = await db.saveDocument({
    id,
    title,
    content,
    type,
    file: fileBuffer,
    metadata,
  });

  return new Response(
    JSON.stringify({
      success: true,
      id: result.id,
      vectorized: result.vectorized,
      message: result.vectorized
        ? 'Document saved and vectorized'
        : 'Document saved (vectors disabled)',
    }),
    {
      status: 201,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function handleBatchUpload(
  request: Request,
  db: EnhancedDatabase,
  userId: string,
  env: Env,
): Promise<Response> {
  const { documents } = await readBoundedJsonBody<{ documents?: Array<Record<string, unknown>> }>(
    request,
    resolveMaxDocumentBodyBytes(env),
  );

  if (!Array.isArray(documents)) {
    return new Response(
      JSON.stringify({ error: 'Documents array required' }),
      { status: 400, headers: documentApiJsonHeaders() },
    );
  }
  if (documents.length > DEFAULT_MAX_BATCH_DOCUMENTS) {
    return new Response(
      JSON.stringify({ error: `Batch uploads are limited to ${DEFAULT_MAX_BATCH_DOCUMENTS} documents` }),
      { status: 413, headers: documentApiJsonHeaders() },
    );
  }

  const docsWithIds = documents.map((doc) => ({
    id: crypto.randomUUID(),
    title: typeof doc.title === 'string' ? doc.title : '',
    content: typeof doc.content === 'string' ? doc.content : '',
    type: normalizeDocumentType(doc.type),
    metadata: {
      ...(doc.metadata && typeof doc.metadata === 'object' ? doc.metadata : {}),
      userId,
    },
  }));

  const result = await db.saveDocuments(docsWithIds);

  return new Response(
    JSON.stringify({
      success: true,
      saved: result.saved,
      vectorized: result.vectorized,
      message: `Saved ${result.saved} documents, vectorized ${result.vectorized}`,
    }),
    {
      status: 201,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function handleSearch(
  request: Request,
  db: EnhancedDatabase,
  userId: string,
): Promise<Response> {
  const url = new URL(request.url);
  const query = normalizeSearchQuery(url.searchParams.get('q'));
  const limit = parseSearchLimit(url.searchParams.get('limit'));
  const category = url.searchParams.get('category');

  const results = await db.searchDocuments(query, {
    topK: limit,
    filter: {
      userId,
      category,
    },
    fallbackToSQL: true,
  });

  return new Response(
    JSON.stringify({
      query,
      results,
      count: results.length,
      searchType: db.hasVectorSearch() ? 'vector' : 'sql',
    }),
    {
      status: 200,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function handleHybridSearch(
  request: Request,
  db: EnhancedDatabase,
  userId: string,
  env: Env,
): Promise<Response> {
  const body = await readBoundedJsonBody<Record<string, unknown>>(request, resolveMaxDocumentBodyBytes(env));
  const query = normalizeSearchQuery(typeof body.query === 'string' ? body.query : null);
  const vectorWeight = typeof body.vectorWeight === 'number' && Number.isFinite(body.vectorWeight)
    ? Math.min(Math.max(body.vectorWeight, 0), 1)
    : 0.5;
  const filters = body.filters;
  const limit = parseSearchLimit(body.limit);

  const results = await db.hybridSearch({
    query,
    vectorWeight,
    sqlFilters: {
      ...(filters && typeof filters === 'object' && !Array.isArray(filters) ? filters : {}),
      userId,
    },
    limit,
  });

  return new Response(
    JSON.stringify({
      query,
      results,
      count: results.length,
      searchType: 'hybrid',
      vectorWeight,
    }),
    {
      status: 200,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function handleSemanticSearch(
  request: Request,
  db: EnhancedDatabase,
  userId: string,
): Promise<Response> {
  if (!db.hasVectorSearch()) {
    return new Response(
      JSON.stringify({
        error: 'Vector search not enabled',
        hint: 'Set VECTOR_ENABLED=true in your environment',
      }),
      { status: 400, headers: documentApiJsonHeaders() },
    );
  }

  const url = new URL(request.url);
  const query = normalizeSearchQuery(url.searchParams.get('q'));
  const limit = parseSearchLimit(url.searchParams.get('limit'));
  const rawMinScore = Number.parseFloat(url.searchParams.get('minScore') || '0.7');
  const minScore = Number.isFinite(rawMinScore)
    ? Math.min(Math.max(rawMinScore, 0), 1)
    : 0.7;

  const results = await db.searchDocuments(query, {
    topK: limit,
    minScore,
    includeMetadata: true,
    filter: { userId },
    fallbackToSQL: false,
  });

  return new Response(
    JSON.stringify({
      query,
      results,
      count: results.length,
      searchType: 'semantic',
      minScore,
    }),
    {
      status: 200,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function handleDocumentUpdate(
  request: Request,
  db: EnhancedDatabase,
  d1: D1Database,
  id: string,
  userId: string,
  env: Env,
): Promise<Response> {
  if (!(await documentBelongsToUser(d1, id, userId))) {
    return new Response(
      JSON.stringify({ error: 'Document not found' }),
      { status: 404, headers: documentApiJsonHeaders() },
    );
  }

  const updates = await readBoundedJsonBody<Record<string, unknown>>(request, resolveMaxDocumentBodyBytes(env));
  const result = await db.updateDocument(id, {
    title: typeof updates.title === 'string' ? updates.title : undefined,
    content: typeof updates.content === 'string' ? updates.content : undefined,
    metadata: {
      ...(updates?.metadata && typeof updates.metadata === 'object' ? updates.metadata : {}),
      userId,
    },
  }, userId);

  return new Response(
    JSON.stringify({
      success: true,
      id,
      updated: result.updated,
      vectorized: result.vectorized,
    }),
    {
      status: 200,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function handleDocumentDelete(
  db: EnhancedDatabase,
  d1: D1Database,
  id: string,
  userId: string,
): Promise<Response> {
  if (!(await documentBelongsToUser(d1, id, userId))) {
    return new Response(
      JSON.stringify({ error: 'Document not found' }),
      { status: 404, headers: documentApiJsonHeaders() },
    );
  }

  const deleted = await db.deleteDocument(id, userId);

  if (!deleted) {
    return new Response(
      JSON.stringify({ error: 'Document not found' }),
      { status: 404, headers: documentApiJsonHeaders() },
    );
  }

  return new Response(
    JSON.stringify({
      success: true,
      id,
      message: 'Document and vectors deleted',
    }),
    {
      status: 200,
      headers: documentApiJsonHeaders(),
    },
  );
}

async function handleVectorStats(db: EnhancedDatabase, userId: string): Promise<Response> {
  const stats = await db.getVectorStats(userId);
  const { namespaces: _ignoredNamespaces, ...safeStats } = stats || {};

  return new Response(
    JSON.stringify({
      vectorSearch: db.hasVectorSearch(),
      stats: safeStats,
    }),
    {
      status: 200,
      headers: documentApiJsonHeaders(),
    },
  );
}
