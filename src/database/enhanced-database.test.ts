import { beforeEach, describe, expect, it, vi } from 'vitest';

const addDocumentMock = vi.fn();
const updateDocumentMock = vi.fn();
const deleteDocumentMock = vi.fn();
const searchMock = vi.fn();
const hybridSearchMock = vi.fn();
const isEnabledMock = vi.fn(() => true);

vi.mock('../services/vectorize-service', () => ({
  VectorizeService: class MockVectorizeService {
    isEnabled(): boolean {
      return isEnabledMock();
    }

    addDocument(doc: unknown): Promise<void> {
      return addDocumentMock(doc);
    }

    updateDocument(doc: unknown): Promise<void> {
      return updateDocumentMock(doc);
    }

    deleteDocument(docId: string): Promise<void> {
      return deleteDocumentMock(docId);
    }

    search(query: string, options: unknown): Promise<unknown> {
      return searchMock(query, options);
    }

    hybridSearch(options: unknown): Promise<unknown> {
      return hybridSearchMock(options);
    }
  },
}));

import { EnhancedDatabase } from './enhanced-database';

interface FakeDocumentRow {
  id: string;
  owner_user_id?: string | null;
  title: string;
  content: string;
  type: string;
  metadata: string;
}

function getOwnerFromMetadata(row: FakeDocumentRow): string | null {
  try {
    const metadata = JSON.parse(row.metadata || '{}') as Record<string, unknown>;
    return typeof metadata.userId === 'string' ? metadata.userId : null;
  } catch {
    return null;
  }
}

function createFakeD1(rows: FakeDocumentRow[]) {
  const preparedSql: string[] = [];

  return {
    preparedSql,
    prepare(sql: string) {
      preparedSql.push(sql);

      const statement = {
        bind(...params: unknown[]) {
          return {
            run: async () => {
              if (/INSERT INTO documents/i.test(sql)) {
                rows.push({
                  id: String(params[0]),
                  owner_user_id: typeof params[1] === 'string' ? params[1] : null,
                  title: String(params[2]),
                  content: String(params[3]),
                  type: String(params[4]),
                  metadata: String(params[5]),
                });
              }

              if (/UPDATE documents/i.test(sql)) {
                const row = rows.find((item) => item.id === String(params[5]));
                const ownerScoped = params.length > 6;
                const ownerUserId = ownerScoped ? String(params[6]) : null;
                const owned = row && (!ownerUserId || row.owner_user_id === ownerUserId || (!row.owner_user_id && getOwnerFromMetadata(row) === ownerUserId));
                if (row && owned) {
                  row.title = String(params[0]);
                  row.content = String(params[1]);
                  row.metadata = String(params[2]);
                  row.owner_user_id = typeof params[3] === 'string' ? params[3] : null;
                }
              }

              if (/DELETE FROM documents/i.test(sql)) {
                const ownerScoped = params.length > 1;
                const ownerUserId = ownerScoped ? String(params[1]) : null;
                const index = rows.findIndex((item) => item.id === String(params[0]) && (!ownerUserId || item.owner_user_id === ownerUserId || (!item.owner_user_id && getOwnerFromMetadata(item) === ownerUserId)));
                if (index !== -1) {
                  rows.splice(index, 1);
                }
              }

              return {};
            },
            first: async () => {
              if (/FROM documents/i.test(sql) && /WHERE id = \?/i.test(sql)) {
                const row = rows.find((item) => item.id === String(params[0])) ?? null;
                if (!row) {
                  return null;
                }

                const ownerScoped = params.length > 1;
                if (!ownerScoped) {
                  return row;
                }

                const ownerUserId = String(params[1]);
                return row.owner_user_id === ownerUserId || (!row.owner_user_id && getOwnerFromMetadata(row) === ownerUserId)
                  ? row
                  : null;
              }

              return null;
            },
            all: async () => {
              if (!/FROM documents/i.test(sql)) {
                return { results: [] };
              }

              const ownerScoped = /owner_user_id/i.test(sql) || /json_extract/i.test(sql);
              const idScoped = /WHERE id IN/i.test(sql);
              const ownerUserId = ownerScoped
                ? String(params[idScoped ? params.length - 2 : 0])
                : null;
              const ids = idScoped
                ? params.slice(0, ownerScoped ? -2 : undefined).map(String)
                : [];

              return {
                results: rows.filter((row) => {
                  if (idScoped && !ids.includes(row.id)) {
                    return false;
                  }

                  if (!ownerUserId) {
                    return true;
                  }

                  return row.owner_user_id === ownerUserId || (!row.owner_user_id && getOwnerFromMetadata(row) === ownerUserId);
                }),
              };
            },
          };
        },
        run: async () => ({}),
      };

      return statement;
    },
    batch: vi.fn(),
  };
}

function createDatabase(
  d1: ReturnType<typeof createFakeD1>,
  r2: { delete: ReturnType<typeof vi.fn>; put?: ReturnType<typeof vi.fn> } = { delete: vi.fn(), put: vi.fn() },
): EnhancedDatabase {
  return new EnhancedDatabase({
    d1,
    r2,
    vectorize: {
      enabled: true,
      provider: 'cloudflare' as never,
      dimensions: 768,
    },
    env: {
      D1: d1,
      VECTORIZE: {},
      SDK_DOCUMENT_ENCRYPTION_KEY: 'test-document-encryption-key-32-bytes-long',
      SDK_DOCUMENT_ALLOW_LEGACY_PLAINTEXT_READS: 'true',
    },
  });
}

describe('EnhancedDatabase vector ownership hardening', () => {
  beforeEach(() => {
    addDocumentMock.mockReset();
    updateDocumentMock.mockReset();
    deleteDocumentMock.mockReset();
    searchMock.mockReset();
    hybridSearchMock.mockReset();
    isEnabledMock.mockReturnValue(true);
  });

  it('blocks legacy plaintext document reads by default', async () => {
    const d1 = createFakeD1([
      {
        id: 'legacy-doc',
        owner_user_id: 'user-1',
        title: 'Legacy plaintext title',
        content: 'Legacy plaintext content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-1' }),
      },
    ]);

    const database = new EnhancedDatabase({
      d1,
      r2: { delete: vi.fn(), put: vi.fn() },
      env: {
        SDK_DOCUMENT_ENCRYPTION_KEY: 'test-document-encryption-key-32-bytes-long',
      },
    });

    await expect(database.searchDocuments('', {
      filter: { userId: 'user-1' },
      fallbackToSQL: true,
    })).rejects.toThrow('Legacy plaintext document reads are disabled');
  });

  it('drops vector search hits that are not backed by caller-owned canonical documents', async () => {
    searchMock.mockResolvedValue([
      {
        id: 'foreign-doc',
        score: 0.99,
        metadata: { userId: 'user-2', diagnosis: 'should-not-leak' },
      },
      {
        id: 'owned-doc',
        score: 0.88,
        metadata: { userId: 'user-1', stale: 'vector-index-copy' },
      },
    ]);
    const d1 = createFakeD1([
      {
        id: 'owned-doc',
        owner_user_id: 'user-1',
        title: 'Canonical title',
        content: 'Canonical content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-1', source: 'd1' }),
      },
      {
        id: 'foreign-doc',
        owner_user_id: 'user-2',
        title: 'Foreign title',
        content: 'Foreign content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-2', diagnosis: 'private' }),
      },
    ]);

    const results = await createDatabase(d1).searchDocuments('patient', {
      filter: { userId: 'user-1' },
      fallbackToSQL: false,
    });

    expect(results).toEqual([
      {
        id: 'owned-doc',
        title: 'Canonical title',
        content: 'Canonical content',
        type: 'text',
        metadata: { userId: 'user-1', source: 'd1' },
        score: 0.88,
      },
    ]);
    expect(searchMock).toHaveBeenCalledWith('patient', {
      filter: { userId: 'user-1' },
      fallbackToSQL: false,
      namespace: 'user-1',
    });
    expect(JSON.stringify(results)).not.toContain('should-not-leak');
    expect(JSON.stringify(results)).not.toContain('Foreign');
  });

  it('rehydrates hybrid search results from caller-owned canonical documents', async () => {
    hybridSearchMock.mockResolvedValue([
      {
        id: 'foreign-doc',
        score: 0.99,
        vectorScore: 0.99,
        document: { id: 'foreign-doc', content: 'vector metadata leak' },
      },
      {
        id: 'owned-doc',
        score: 0.75,
        vectorScore: 0.7,
        sqlScore: 0.8,
        document: { id: 'owned-doc', content: 'stale vector copy' },
      },
    ]);
    const d1 = createFakeD1([
      {
        id: 'owned-doc',
        owner_user_id: 'user-1',
        title: 'Canonical title',
        content: 'Canonical content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-1' }),
      },
      {
        id: 'foreign-doc',
        owner_user_id: 'user-2',
        title: 'Foreign title',
        content: 'Foreign content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-2' }),
      },
    ]);

    const results = await createDatabase(d1).hybridSearch({
      query: 'patient',
      sqlFilters: { userId: 'user-1' },
      limit: 10,
    });

    expect(results).toEqual([
      {
        id: 'owned-doc',
        score: 0.75,
        vectorScore: 0.7,
        sqlScore: 0.8,
        document: {
          id: 'owned-doc',
          title: 'Canonical title',
          content: 'Canonical content',
          type: 'text',
          metadata: { userId: 'user-1' },
        },
      },
    ]);
    expect(JSON.stringify(results)).not.toContain('vector metadata leak');
    expect(JSON.stringify(results)).not.toContain('Foreign');
  });

  it('allows document updates to clear title and content to empty strings', async () => {
    const rows: FakeDocumentRow[] = [
      {
        id: 'doc-1',
        owner_user_id: 'user-1',
        title: 'Original title',
        content: 'Original content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-1' }),
      },
    ];
    const d1 = createFakeD1(rows);

    await createDatabase(d1).updateDocument('doc-1', { title: '', content: '' });

    expect(rows[0].title).toMatch(/^ddbenc:v1:/);
    expect(rows[0].content).toMatch(/^ddbenc:v1:/);
    expect(rows[0].title).not.toContain('Original title');
    expect(rows[0].content).not.toContain('Original content');
    expect(updateDocumentMock).toHaveBeenCalledWith({
      id: 'doc-1',
      title: '',
      content: '',
      metadata: { userId: 'user-1' },
    });
  });

  it('blocks service-level updates for documents outside the caller owner scope', async () => {
    const rows: FakeDocumentRow[] = [
      {
        id: 'doc-1',
        owner_user_id: 'user-2',
        title: 'Foreign title',
        content: 'Foreign content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-2' }),
      },
    ];
    const d1 = createFakeD1(rows);

    await expect(createDatabase(d1).updateDocument('doc-1', { title: 'blocked' }, 'user-1')).rejects.toThrow('Document not found');

    expect(rows[0].title).toBe('Foreign title');
    expect(updateDocumentMock).not.toHaveBeenCalled();
  });

  it('blocks service-level deletes for documents outside the caller owner scope', async () => {
    const rows: FakeDocumentRow[] = [
      {
        id: 'doc-1',
        owner_user_id: 'user-2',
        title: 'Foreign title',
        content: 'Foreign content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-2' }),
      },
    ];
    const d1 = createFakeD1(rows);
    const r2 = { delete: vi.fn() };

    await expect(createDatabase(d1, r2).deleteDocument('doc-1', 'user-1')).resolves.toBe(false);

    expect(rows).toHaveLength(1);
    expect(r2.delete).not.toHaveBeenCalled();
    expect(deleteDocumentMock).not.toHaveBeenCalled();
  });

  it('deletes only caller-owned document storage and vector state', async () => {
    const rows: FakeDocumentRow[] = [
      {
        id: 'doc-1',
        owner_user_id: 'user-1',
        title: 'Owned title',
        content: 'Owned content',
        type: 'text',
        metadata: JSON.stringify({ userId: 'user-1' }),
      },
    ];
    const d1 = createFakeD1(rows);
    const r2 = { delete: vi.fn() };
    deleteDocumentMock.mockResolvedValue(undefined);

    await expect(createDatabase(d1, r2).deleteDocument('doc-1', 'user-1')).resolves.toBe(true);

    expect(rows).toHaveLength(0);
    expect(r2.delete).toHaveBeenCalledWith('documents/doc-1');
    expect(deleteDocumentMock).toHaveBeenCalledWith('doc-1');
  });

  it('awaits vector metadata schema before indexing first document', async () => {
    const rows: FakeDocumentRow[] = [];
    const d1 = createFakeD1(rows);
    addDocumentMock.mockImplementation(async () => {
      expect(d1.preparedSql).toContain('CREATE INDEX IF NOT EXISTS idx_vector_metadata_user_id ON vector_metadata(user_id)');
    });

    const result = await createDatabase(d1).saveDocument({
      id: 'doc-1',
      title: 'Patient note',
      content: 'Protected content',
      metadata: { userId: 'user-1' },
    });

    expect(result).toEqual({ id: 'doc-1', vectorized: true });
    expect(rows[0].title).toMatch(/^ddbenc:v1:/);
    expect(rows[0].content).toMatch(/^ddbenc:v1:/);
    expect(rows[0].metadata).toMatch(/^ddbenc:v1:/);
    expect(JSON.stringify(rows[0])).not.toContain('Patient note');
    expect(JSON.stringify(rows[0])).not.toContain('Protected content');
    expect(addDocumentMock).toHaveBeenCalledWith({
      id: 'doc-1',
      title: 'Patient note',
      content: 'Protected content',
      type: undefined,
      metadata: { userId: 'user-1' },
    });
  });

  it('encrypts attached file bytes before writing R2 storage', async () => {
    const d1 = createFakeD1([]);
    const r2 = { delete: vi.fn(), put: vi.fn() };
    addDocumentMock.mockResolvedValue(undefined);

    await createDatabase(d1, r2).saveDocument({
      id: 'file-doc',
      title: 'Attachment',
      content: 'Attachment metadata',
      file: new TextEncoder().encode('raw medical attachment').buffer,
      metadata: { userId: 'user-1' },
    });

    expect(r2.put).toHaveBeenCalledWith(
      'documents/file-doc',
      expect.any(ArrayBuffer),
      expect.objectContaining({
        metadata: expect.objectContaining({
          encrypted: 'true',
          algorithm: 'AES-GCM',
          keyId: 'document-at-rest:v1',
          iv: expect.any(String),
        }),
      }),
    );
    expect(new TextDecoder().decode(r2.put.mock.calls[0][1])).not.toContain('raw medical attachment');
  });

  it('uses D1-compatible vector metadata indexes outside CREATE TABLE', async () => {
    const d1 = createFakeD1([]);
    createDatabase(d1);

    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();

    const createTableSql = d1.preparedSql.find((sql) => /CREATE TABLE IF NOT EXISTS vector_metadata/i.test(sql));
    expect(createTableSql).toBeDefined();
    expect(createTableSql).not.toContain('INDEX idx_');
    expect(d1.preparedSql).toContain('CREATE INDEX IF NOT EXISTS idx_vector_metadata_user_id ON vector_metadata(user_id)');
    expect(d1.preparedSql).toContain('CREATE INDEX IF NOT EXISTS idx_vector_metadata_category ON vector_metadata(category)');
    expect(d1.preparedSql).toContain('CREATE INDEX IF NOT EXISTS idx_vector_metadata_created_at ON vector_metadata(created_at)');
  });

  it('caches schema probes per D1 binding across request-scoped database instances', async () => {
    const d1 = createFakeD1([]);
    addDocumentMock.mockResolvedValue(undefined);

    await createDatabase(d1).saveDocument({
      id: 'doc-1',
      content: 'Protected content 1',
      metadata: { userId: 'user-1' },
    });
    await createDatabase(d1).saveDocument({
      id: 'doc-2',
      content: 'Protected content 2',
      metadata: { userId: 'user-1' },
    });

    const normalizedSql = d1.preparedSql.map((sql) => sql.replace(/\s+/g, ' ').trim());
    expect(normalizedSql.filter((sql) => sql === 'ALTER TABLE documents ADD COLUMN owner_user_id TEXT')).toHaveLength(1);
    expect(normalizedSql.filter((sql) => sql.startsWith('CREATE TABLE IF NOT EXISTS vector_metadata'))).toHaveLength(1);
  });
});
