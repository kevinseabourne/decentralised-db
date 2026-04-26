/**
 * SDK CRDT Handlers
 * Matches npm SDK expectations: POST /api/crdt, PUT /api/crdt/:id, GET /api/crdt/:collection
 */

import {
  authenticateRequest,
  buildScopedCollectionPrefix,
  buildScopedDocumentId,
  enforceRateLimit,
  getConfiguredMaxBytes,
  jsonResponse,
  readJsonBody,
  stripScopedDocumentId,
  validateIdentifier,
} from './sdk-security';

interface CreateDocumentRequest {
  document_id: string;
  collection: string;
  data: any;
  vector_clock?: any;
  encrypted: boolean;
}

interface UpdateDocumentRequest {
  collection: string;
  data: any;
  vector_clock?: any;
  encrypted: boolean;
}

interface DocumentResponse {
  id: string;
  data: any;
  version: number;
  updated_at: number;
}

const DEFAULT_MAX_DOCUMENT_BYTES = 1024 * 1024;
const DEFAULT_DOCUMENT_REQUEST_OVERHEAD_BYTES = 64 * 1024;
const DEFAULT_RETRY_AFTER_SECONDS = 60;
const textEncoder = new TextEncoder();

function buildLogicalDocumentId(collection: string, documentId: string): string {
  return `${collection}:${documentId}`;
}

function getMaxDocumentBytes(env: any): number {
  const parsed = Number.parseInt(env.SDK_MAX_DOCUMENT_BYTES || '', 10);
  if (Number.isFinite(parsed) && parsed > 0) {
    return parsed;
  }

  return DEFAULT_MAX_DOCUMENT_BYTES;
}

function getDocumentRequestMaxBytes(env: any): number {
  return getConfiguredMaxBytes(
    env,
    'SDK_DOCUMENT_REQUEST_MAX_BYTES',
    getMaxDocumentBytes(env) + DEFAULT_DOCUMENT_REQUEST_OVERHEAD_BYTES,
  );
}

function serializeDocumentPayload(env: any, data: any, vectorClock: any): { dataJson: string; vectorClockJson: string } | null {
  const dataJson = JSON.stringify(data);
  const vectorClockJson = JSON.stringify(vectorClock || {});
  const totalBytes = textEncoder.encode(dataJson).byteLength + textEncoder.encode(vectorClockJson).byteLength;

  if (totalBytes > getMaxDocumentBytes(env)) {
    return null;
  }

  return { dataJson, vectorClockJson };
}

function parseStoredDocumentId(userId: string, storedDocumentId: string): { collection: string; id: string } | null {
  const logicalDocumentId = stripScopedDocumentId(userId, storedDocumentId);
  if (!logicalDocumentId) {
    return null;
  }

  const separatorIndex = logicalDocumentId.indexOf(':');
  if (separatorIndex === -1) {
    return null;
  }

  return {
    collection: logicalDocumentId.slice(0, separatorIndex),
    id: logicalDocumentId.slice(separatorIndex + 1),
  };
}

async function enforceDocumentWriteRateLimit(env: any, userId: string): Promise<Response | null> {
  return enforceRateLimit(
    env,
    'SDK_DOCUMENT_WRITE_RATE_LIMITER',
    ['documents', 'write', userId],
    {
      error: 'Document write rate limit exceeded',
      retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
    },
  );
}

async function enforceDocumentReadRateLimit(env: any, userId: string): Promise<Response | null> {
  return enforceRateLimit(
    env,
    'SDK_DOCUMENT_READ_RATE_LIMITER',
    ['documents', 'read', userId],
    {
      error: 'Document read rate limit exceeded',
      retryAfterSeconds: DEFAULT_RETRY_AFTER_SECONDS,
    },
  );
}

/**
 * POST /api/crdt
 * Create new CRDT document
 */
export async function handleSDKCreateDocument(
  request: Request,
  env: any,
  executionContext?: { waitUntil?(promise: Promise<unknown>): void },
): Promise<Response> {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentWriteRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const { body: parsedBody, response: bodyError } = await readJsonBody<CreateDocumentRequest>(request, {
      maxBytes: getDocumentRequestMaxBytes(env),
      invalidBodyMessage: 'Invalid document payload',
    });
    if (bodyError) {
      return bodyError;
    }
    const body = parsedBody as CreateDocumentRequest;
    
    if (!validateIdentifier(body.document_id) || !validateIdentifier(body.collection)) {
      return jsonResponse({ error: 'Missing or invalid document_id/collection' }, 400);
    }

    const logicalDocumentId = buildLogicalDocumentId(body.collection, body.document_id);
    const scopedDocumentId = buildScopedDocumentId(auth.claims.sub, logicalDocumentId);
    const now = Date.now();
    const serialized = serializeDocumentPayload(env, body.data, body.vector_clock);
    if (!serialized) {
      return jsonResponse({ error: 'Document payload too large' }, 413);
    }
    const { dataJson, vectorClockJson } = serialized;

    // Store in D1 Database
    await env.DB.prepare(`
      INSERT OR REPLACE INTO sdk_documents 
      (document_id, data, version, vector_clock, encrypted, created_at, updated_at, deleted)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      scopedDocumentId,
      dataJson,
      1, // version
      vectorClockJson,
      body.encrypted ? 1 : 0,
      now,
      now,
      0 // not deleted
    ).run();

    // Cache in KV
    const cacheWrite = env.CACHE.put(`doc:${scopedDocumentId}`, dataJson, {
      expirationTtl: 300 // 5 minutes
    });
    if (executionContext?.waitUntil) {
      executionContext.waitUntil(cacheWrite.catch((error: unknown) => {
        console.error('SDK Create Document cache write failed:', error);
      }));
    } else {
      await cacheWrite;
    }

    return jsonResponse({
      id: body.document_id,
      data: body.data,
      version: 1,
      updated_at: now
    }, 201);

  } catch (error) {
    console.error('SDK Create Document error:', error);
    return jsonResponse({ error: 'Document creation failed' }, 500);
  }
}

/**
 * PUT /api/crdt/:id
 * Update existing CRDT document
 */
export async function handleSDKUpdateDocument(
  documentId: string,
  request: Request,
  env: any,
  executionContext?: { waitUntil?(promise: Promise<unknown>): void },
): Promise<Response> {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentWriteRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const { body: parsedBody, response: bodyError } = await readJsonBody<UpdateDocumentRequest>(request, {
      maxBytes: getDocumentRequestMaxBytes(env),
      invalidBodyMessage: 'Invalid document payload',
    });
    if (bodyError) {
      return bodyError;
    }
    const body = parsedBody as UpdateDocumentRequest;

    if (!validateIdentifier(documentId) || !validateIdentifier(body.collection)) {
      return jsonResponse({ error: 'Missing or invalid document_id/collection' }, 400);
    }
    const logicalDocumentId = buildLogicalDocumentId(body.collection, documentId);
    const scopedDocumentId = buildScopedDocumentId(auth.claims.sub, logicalDocumentId);

    // Get current version
    const current = await env.DB.prepare(`
      SELECT version FROM sdk_documents WHERE document_id = ?
    `).bind(scopedDocumentId).first();

    if (!current) {
      return jsonResponse({ error: 'Document not found' }, 404);
    }

    const newVersion = (current.version as number) + 1;
    const now = Date.now();
    const serialized = serializeDocumentPayload(env, body.data, body.vector_clock);
    if (!serialized) {
      return jsonResponse({ error: 'Document payload too large' }, 413);
    }
    const { dataJson, vectorClockJson } = serialized;

    // Update document
    await env.DB.prepare(`
      UPDATE sdk_documents 
      SET data = ?, version = ?, vector_clock = ?, updated_at = ?
      WHERE document_id = ?
    `).bind(dataJson, newVersion, vectorClockJson, now, scopedDocumentId).run();

    // Update cache
    const cacheWrite = env.CACHE.put(`doc:${scopedDocumentId}`, dataJson, {
      expirationTtl: 300
    });
    if (executionContext?.waitUntil) {
      executionContext.waitUntil(cacheWrite.catch((error: unknown) => {
        console.error('SDK Update Document cache write failed:', error);
      }));
    } else {
      await cacheWrite;
    }

    return jsonResponse({
      id: documentId,
      data: body.data,
      version: newVersion,
      updated_at: now
    });

  } catch (error) {
    console.error('SDK Update Document error:', error);
    return jsonResponse({ error: 'Document update failed' }, 500);
  }
}

/**
 * DELETE /api/crdt/:id
 * Soft delete CRDT document
 */
export async function handleSDKDeleteDocument(
  documentId: string,
  request: Request,
  env: any,
  executionContext?: { waitUntil?(promise: Promise<unknown>): void },
): Promise<Response> {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentWriteRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const url = new URL(request.url);
    const collection = url.searchParams.get('collection');
    if (!validateIdentifier(documentId) || !validateIdentifier(collection)) {
      return jsonResponse({ error: 'Missing or invalid document_id/collection' }, 400);
    }

    const logicalDocumentId = buildLogicalDocumentId(collection, documentId);
    const scopedDocumentId = buildScopedDocumentId(auth.claims.sub, logicalDocumentId);
    const now = Date.now();

    // Soft delete
    await env.DB.prepare(`
      UPDATE sdk_documents 
      SET deleted = 1, updated_at = ?
      WHERE document_id = ?
    `).bind(now, scopedDocumentId).run();

    // Remove from cache
    const cacheDelete = env.CACHE.delete(`doc:${scopedDocumentId}`);
    if (executionContext?.waitUntil) {
      executionContext.waitUntil(cacheDelete.catch((error: unknown) => {
        console.error('SDK Delete Document cache delete failed:', error);
      }));
    } else {
      await cacheDelete;
    }

    return new Response(null, { status: 204 });

  } catch (error) {
    console.error('SDK Delete Document error:', error);
    return jsonResponse({ error: 'Document deletion failed' }, 500);
  }
}

/**
 * GET /api/crdt/:collection
 * Query documents by collection
 */
export async function handleSDKQueryDocuments(collection: string, request: Request, env: any): Promise<Response> {
  try {
    const auth = await authenticateRequest(request, env);
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentReadRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    if (!validateIdentifier(collection)) {
      return jsonResponse({ error: 'Invalid collection' }, 400);
    }

    const scopedCollectionPrefix = buildScopedCollectionPrefix(auth.claims.sub, collection);

    // Query documents scoped to the authenticated user and collection.
    const results = await env.DB.prepare(`
      SELECT document_id, data, version, updated_at 
      FROM sdk_documents 
      WHERE substr(document_id, 1, ?) = ? AND deleted = 0
      LIMIT 100
    `).bind(scopedCollectionPrefix.length, scopedCollectionPrefix).all();

    const documents: DocumentResponse[] = (results.results || [])
      .map((row: any) => {
        const parsed = parseStoredDocumentId(auth.claims.sub, row.document_id);
        if (!parsed || parsed.collection !== collection) {
          return null;
        }

        return {
          id: parsed.id,
          data: JSON.parse(row.data),
          version: row.version,
          updated_at: row.updated_at
        } satisfies DocumentResponse;
      })
      .filter((document): document is DocumentResponse => document !== null);

    return jsonResponse(documents);

  } catch (error) {
    console.error('SDK Query Documents error:', error);
    return jsonResponse({ error: 'Query failed' }, 500);
  }
}

/**
 * GET /api/crdt/user/:userId
 * Bootstrap every cloud document for the authenticated user.
 */
export async function handleSDKGetAllUserData(userId: string, request: Request, env: any): Promise<Response> {
  try {
    const auth = await authenticateRequest(request, env, { expectedUserId: userId });
    if ('response' in auth) {
      return auth.response;
    }

    const rateLimitResponse = await enforceDocumentReadRateLimit(env, auth.claims.sub);
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    if (!validateIdentifier(userId)) {
      return jsonResponse({ error: 'Invalid user id' }, 400);
    }

    const scopedUserPrefix = buildScopedDocumentId(auth.claims.sub, '');
    const results = await env.DB.prepare(`
      SELECT document_id, data, version, updated_at
      FROM sdk_documents
      WHERE substr(document_id, 1, ?) = ? AND deleted = 0
      ORDER BY updated_at ASC
    `).bind(scopedUserPrefix.length, scopedUserPrefix).all();

    const documentsByCollection: Record<string, DocumentResponse[]> = {};
    for (const row of results.results || []) {
      const parsed = parseStoredDocumentId(auth.claims.sub, row.document_id);
      if (!parsed) {
        continue;
      }

      if (!documentsByCollection[parsed.collection]) {
        documentsByCollection[parsed.collection] = [];
      }

      documentsByCollection[parsed.collection].push({
        id: parsed.id,
        data: JSON.parse(row.data),
        version: row.version,
        updated_at: row.updated_at,
      });
    }

    return jsonResponse(documentsByCollection);
  } catch (error) {
    console.error('SDK bootstrap error:', error);
    return jsonResponse({ error: 'Bootstrap failed' }, 500);
  }
}
