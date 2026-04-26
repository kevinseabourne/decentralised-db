import { beforeEach, describe, expect, it, vi } from 'vitest';

const getVectorStatsMock = vi.fn();
const saveDocumentMock = vi.fn();
const saveDocumentsMock = vi.fn();
const searchDocumentsMock = vi.fn();
const hybridSearchMock = vi.fn();
const updateDocumentMock = vi.fn();
const deleteDocumentMock = vi.fn();

vi.mock('../database/enhanced-database', () => ({
  EnhancedDatabase: class MockEnhancedDatabase {
    hasVectorSearch(): boolean {
      return true;
    }

    getVectorStats(userId?: string): Promise<unknown> {
      return getVectorStatsMock(userId);
    }

    saveDocument(document: unknown): Promise<unknown> {
      return saveDocumentMock(document);
    }

    saveDocuments(documents: unknown): Promise<unknown> {
      return saveDocumentsMock(documents);
    }

    searchDocuments(query: string, options: unknown): Promise<unknown> {
      return searchDocumentsMock(query, options);
    }

    hybridSearch(options: unknown): Promise<unknown> {
      return hybridSearchMock(options);
    }

    updateDocument(id: string, updates: unknown, ownerUserId?: string): Promise<unknown> {
      return updateDocumentMock(id, updates, ownerUserId);
    }

    deleteDocument(id: string, ownerUserId: string): Promise<unknown> {
      return deleteDocumentMock(id, ownerUserId);
    }
  },
}));

vi.mock('../../cloudflare-workers/src/handlers/sdk-security', async () => {
  const actual = await vi.importActual<typeof import('../../cloudflare-workers/src/handlers/sdk-security')>(
    '../../cloudflare-workers/src/handlers/sdk-security'
  );

  return {
    ...actual,
    authenticateRequest: vi.fn(),
    enforceRateLimit: vi.fn(),
  };
});

import documentApi from './document-api';
import { authenticateRequest, enforceRateLimit } from '../../cloudflare-workers/src/handlers/sdk-security';

function buildEnv() {
  return {
    D1: {},
    R2: {},
    VECTOR_ENABLED: 'true',
    VECTOR_PROVIDER: 'cloudflare',
    VECTOR_DIMENSIONS: '768',
  };
}

describe('document-api hardening', () => {
  beforeEach(() => {
    vi.mocked(authenticateRequest).mockResolvedValue({
      claims: { sub: 'user-1' },
    } as Awaited<ReturnType<typeof authenticateRequest>>);
    vi.mocked(enforceRateLimit).mockResolvedValue(null);
    getVectorStatsMock.mockReset();
    saveDocumentMock.mockReset();
    saveDocumentsMock.mockReset();
    searchDocumentsMock.mockReset();
    hybridSearchMock.mockReset();
    updateDocumentMock.mockReset();
    deleteDocumentMock.mockReset();
  });

  it('does not expose vector stats on the public health endpoint', async () => {
    getVectorStatsMock.mockResolvedValue({
      totalVectors: 12,
      namespaces: ['user-1', 'user-2'],
    });

    const response = await documentApi.fetch(
      new Request('https://api.example.com/health'),
      buildEnv(),
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      status: 'healthy',
      vectorSearch: {
        enabled: true,
      },
      timestamp: expect.any(String),
    });
    expect(getVectorStatsMock).not.toHaveBeenCalled();
  });

  it('returns only caller-scoped vector stats without namespaces', async () => {
    getVectorStatsMock.mockResolvedValue({
      enabled: true,
      totalVectors: 4,
      indexSize: 12288,
      namespaces: ['user-1', 'user-2'],
      lastUpdated: new Date('2026-04-23T00:00:00.000Z'),
    });

    const response = await documentApi.fetch(
      new Request('https://api.example.com/vectors/stats', {
        headers: {
          Authorization: 'Bearer token',
        },
      }),
      buildEnv(),
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      vectorSearch: true,
      stats: {
        enabled: true,
        totalVectors: 4,
        indexSize: 12288,
        lastUpdated: '2026-04-23T00:00:00.000Z',
      },
    });
    expect(getVectorStatsMock).toHaveBeenCalledWith('user-1');
  });

  it('rate-limits authenticated document API hot paths per caller before database work', async () => {
    vi.mocked(enforceRateLimit).mockResolvedValue(
      new Response(JSON.stringify({ error: 'Document API rate limit exceeded' }), {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': '60',
        },
      }),
    );

    const response = await documentApi.fetch(
      new Request('https://api.example.com/search?q=patient', {
        headers: {
          Authorization: 'Bearer token',
        },
      }),
      buildEnv(),
    );

    expect(response.status).toBe(429);
    await expect(response.json()).resolves.toEqual({ error: 'Document API rate limit exceeded' });
    expect(enforceRateLimit).toHaveBeenCalledWith(
      buildEnv(),
      'SDK_DOCUMENT_API_RATE_LIMITER',
      ['document-api', 'search', 'user', 'user-1'],
      {
        error: 'Document API rate limit exceeded',
        retryAfterSeconds: 60,
      },
    );
    expect(searchDocumentsMock).not.toHaveBeenCalled();
  });

  it('routes semantic search through canonical owner-filtered document lookup', async () => {
    searchDocumentsMock.mockResolvedValue([
      { id: 'doc-1', title: 'Patient note', score: 0.92 },
    ]);

    const response = await documentApi.fetch(
      new Request('https://api.example.com/search/semantic?q=patient&limit=5&minScore=0.8', {
        headers: {
          Authorization: 'Bearer token',
        },
      }),
      buildEnv(),
    );

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({
      count: 1,
      searchType: 'semantic',
      results: [{ id: 'doc-1', title: 'Patient note', score: 0.92 }],
    });
    expect(searchDocumentsMock).toHaveBeenCalledWith('patient', {
      topK: 5,
      minScore: 0.8,
      includeMetadata: true,
      filter: { userId: 'user-1' },
      fallbackToSQL: false,
    });
  });

  it('forces hybrid search filters to the authenticated caller', async () => {
    hybridSearchMock.mockResolvedValue([{ id: 'doc-1', score: 1 }]);

    const response = await documentApi.fetch(
      new Request('https://api.example.com/search/hybrid', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          query: 'patient',
          filters: { userId: 'attacker', category: 'finance' },
          limit: 5,
        }),
      }),
      buildEnv(),
    );

    expect(response.status).toBe(200);
    expect(hybridSearchMock).toHaveBeenCalledWith({
      query: 'patient',
      vectorWeight: 0.5,
      sqlFilters: {
        userId: 'user-1',
        category: 'finance',
      },
      limit: 5,
    });
  });

  it('defaults unsafe hybrid search limit and clamps vector weight', async () => {
    hybridSearchMock.mockResolvedValue([]);

    const response = await documentApi.fetch(
      new Request('https://api.example.com/search/hybrid', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          query: 'patient',
          filters: [{ userId: 'attacker' }],
          limit: -5,
          vectorWeight: 2,
        }),
      }),
      buildEnv(),
    );

    expect(response.status).toBe(200);
    expect(hybridSearchMock).toHaveBeenCalledWith({
      query: 'patient',
      vectorWeight: 1,
      sqlFilters: {
        userId: 'user-1',
      },
      limit: 10,
    });
  });

  it('uses owner_user_id as the source of truth for document update ownership', async () => {
    const first = vi.fn(async () => ({
      owner_user_id: 'user-2',
      metadata: JSON.stringify({ userId: 'user-1' }),
    }));
    const bind = vi.fn(() => ({ first }));
    const prepare = vi.fn(() => ({ bind }));

    const response = await documentApi.fetch(
      new Request('https://api.example.com/documents/doc-1', {
        method: 'PUT',
        headers: {
          Authorization: 'Bearer token',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ title: 'blocked' }),
      }),
      {
        ...buildEnv(),
        D1: { prepare },
      },
    );

    expect(response.status).toBe(404);
    await expect(response.json()).resolves.toEqual({ error: 'Document not found' });
    expect(prepare).toHaveBeenCalledWith('SELECT owner_user_id, metadata FROM documents WHERE id = ? LIMIT 1');
    expect(updateDocumentMock).not.toHaveBeenCalled();
  });

  it('passes the authenticated caller into service-level document deletion', async () => {
    const first = vi.fn(async () => ({
      owner_user_id: 'user-1',
      metadata: JSON.stringify({ userId: 'user-1' }),
    }));
    const bind = vi.fn(() => ({ first }));
    const prepare = vi.fn(() => ({ bind }));
    deleteDocumentMock.mockResolvedValue(true);

    const response = await documentApi.fetch(
      new Request('https://api.example.com/documents/doc-1', {
        method: 'DELETE',
        headers: {
          Authorization: 'Bearer token',
        },
      }),
      {
        ...buildEnv(),
        D1: { prepare },
      },
    );

    expect(response.status).toBe(200);
    expect(deleteDocumentMock).toHaveBeenCalledWith('doc-1', 'user-1');
  });

  it('rejects oversized multipart uploads before parsing form data', async () => {
    const response = await documentApi.fetch(
      new Request('https://api.example.com/documents', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token',
          'Content-Type': 'multipart/form-data; boundary=test',
          'Content-Length': '32',
        },
        body: '--test',
      }),
      {
        ...buildEnv(),
        SDK_MAX_DOCUMENT_BYTES: '8',
      },
    );

    expect(response.status).toBe(413);
    await expect(response.json()).resolves.toEqual({ error: 'Request body too large' });
    expect(saveDocumentMock).not.toHaveBeenCalled();
  });

  it('rejects oversized batch JSON bodies before processing documents', async () => {
    const response = await documentApi.fetch(
      new Request('https://api.example.com/documents/batch', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token',
          'Content-Type': 'application/json',
          'Content-Length': '64',
        },
        body: JSON.stringify({ documents: [{ title: 'large' }] }),
      }),
      {
        ...buildEnv(),
        SDK_MAX_DOCUMENT_BYTES: '8',
      },
    );

    expect(response.status).toBe(413);
    await expect(response.json()).resolves.toEqual({ error: 'Request body too large' });
    expect(saveDocumentsMock).not.toHaveBeenCalled();
  });

  it('rejects oversized search queries before calling the vector/sql search layer', async () => {
    const response = await documentApi.fetch(
      new Request(`https://api.example.com/search?q=${'x'.repeat(5000)}`, {
        headers: {
          Authorization: 'Bearer token',
        },
      }),
      buildEnv(),
    );

    expect(response.status).toBe(413);
    await expect(response.json()).resolves.toEqual({ error: 'Query too large' });
    expect(searchDocumentsMock).not.toHaveBeenCalled();
  });

  it('does not reflect raw backend exception text to API callers', async () => {
    saveDocumentMock.mockRejectedValue(new Error('database DSN leaked'));

    const formData = new FormData();
    formData.set('title', 'Secure');
    formData.set('content', 'Body');

    const response = await documentApi.fetch(
      new Request('https://api.example.com/documents', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer token',
        },
        body: formData,
      }),
      buildEnv(),
    );

    expect(response.status).toBe(500);
    await expect(response.json()).resolves.toEqual({ error: 'Internal server error' });
  });
});
