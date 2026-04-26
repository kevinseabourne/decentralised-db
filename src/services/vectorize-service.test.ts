import { describe, expect, it, vi } from 'vitest';

import { VectorizeService } from './vectorize-service';

function createService(query = vi.fn()) {
  const service = new VectorizeService({
    enabled: true,
    provider: 'custom',
    dimensions: 3,
  });

  (service as unknown as {
    embeddingProvider: {
      generateEmbedding: ReturnType<typeof vi.fn>;
      generateEmbeddings: ReturnType<typeof vi.fn>;
    };
    vectorizeIndex: { query: ReturnType<typeof vi.fn> };
  }).embeddingProvider = {
    generateEmbedding: vi.fn(async () => [0.1, 0.2, 0.3]),
    generateEmbeddings: vi.fn(async () => [[0.1, 0.2, 0.3]]),
  };
  (service as unknown as { vectorizeIndex: { query: ReturnType<typeof vi.fn> } }).vectorizeIndex = { query };

  return service;
}

describe('VectorizeService query boundary handling', () => {
  it('normalizes Cloudflare Vectorize query response objects', async () => {
    const query = vi.fn(async () => ({
      count: 1,
      matches: [{ id: 'doc-1', score: 0.91, metadata: { userId: 'user-1' } }],
    }));

    const results = await createService(query).search('patient', {
      topK: 5,
      namespace: 'user-1',
      filter: { userId: 'user-1' },
      includeMetadata: true,
      minScore: 0.8,
    });

    expect(query).toHaveBeenCalledWith([0.1, 0.2, 0.3], {
      topK: 5,
      namespace: 'user-1',
      filter: { userId: 'user-1' },
      returnMetadata: 'all',
    });
    expect(results).toEqual([{ id: 'doc-1', score: 0.91, metadata: { userId: 'user-1' } }]);
  });

  it('keeps legacy array query responses working and clamps invalid limits', async () => {
    const query = vi.fn(async () => [{ id: 'doc-1', score: 0.91 }]);

    const results = await createService(query).search('patient', {
      topK: -5,
      includeMetadata: false,
    });

    expect(query).toHaveBeenCalledWith([0.1, 0.2, 0.3], {
      topK: 10,
      namespace: undefined,
      filter: undefined,
      returnMetadata: 'none',
    });
    expect(results).toEqual([{ id: 'doc-1', score: 0.91 }]);
  });

  it('requires explicit raw-text egress approval before provider embedding generation', async () => {
    const run = vi.fn(async () => ({ data: [[0.1, 0.2, 0.3]] }));
    const service = new VectorizeService(
      { enabled: true, provider: 'cloudflare', dimensions: 3 },
      { AI: { run } },
    );

    expect(service.isEnabled()).toBe(false);
    await expect(service.generateEmbedding('sensitive patient note')).rejects.toThrow('raw text egress');
    expect(run).not.toHaveBeenCalled();
  });

  it('does not persist raw titles, content previews, categories, or tags in vector metadata', async () => {
    const service = new VectorizeService({ enabled: true, provider: 'custom', dimensions: 3 });
    const insert = vi.fn(async () => undefined);
    const run = vi.fn(async () => undefined);
    const bind = vi.fn(() => ({ run }));
    const prepare = vi.fn(() => ({ bind }));

    (service as unknown as {
      embeddingProvider: { generateEmbedding: ReturnType<typeof vi.fn> };
      vectorizeIndex: { insert: ReturnType<typeof vi.fn> };
      d1: { prepare: typeof prepare };
    }).embeddingProvider = { generateEmbedding: vi.fn(async () => [0.1, 0.2, 0.3]) };
    (service as unknown as { vectorizeIndex: { insert: ReturnType<typeof vi.fn> } }).vectorizeIndex = { insert };
    (service as unknown as { d1: { prepare: typeof prepare } }).d1 = { prepare };

    await service.addDocument({
      id: 'doc-1',
      title: 'Patient diagnosis',
      content: 'raw medical content',
      metadata: { userId: 'user-1', category: 'health', tags: ['cardiology'], createdAt: new Date('2026-04-25T00:00:00.000Z') },
    });

    expect(insert).toHaveBeenCalledWith([
      {
        id: 'doc-1',
        values: [0.1, 0.2, 0.3],
        metadata: { userId: 'user-1', createdAt: '2026-04-25T00:00:00.000Z' },
        namespace: 'user-1',
      },
    ]);
    expect(bind).toHaveBeenCalledWith(
      'doc-1',
      '',
      '',
      'text',
      'user-1',
      null,
      '[]',
      '2026-04-25T00:00:00.000Z',
    );
    expect(JSON.stringify(insert.mock.calls)).not.toContain('Patient diagnosis');
    expect(JSON.stringify(bind.mock.calls)).not.toContain('raw medical content');
    expect(JSON.stringify(bind.mock.calls)).not.toContain('cardiology');
  });

  it('deletes metadata even when a Vectorize binding has no delete method', async () => {
    const service = new VectorizeService({ enabled: true, provider: 'custom', dimensions: 3 });
    const run = vi.fn(async () => ({}));
    const bind = vi.fn(() => ({ run }));
    const prepare = vi.fn(() => ({ bind }));

    (service as unknown as { vectorizeIndex: Record<string, never>; d1: { prepare: typeof prepare } }).vectorizeIndex = {};
    (service as unknown as { d1: { prepare: typeof prepare } }).d1 = { prepare };

    await service.deleteDocument('doc-1');

    expect(prepare).toHaveBeenCalledWith('DELETE FROM vector_metadata WHERE doc_id = ?');
    expect(bind).toHaveBeenCalledWith('doc-1');
    expect(run).toHaveBeenCalled();
  });
});
