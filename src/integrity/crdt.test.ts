import { afterEach, describe, expect, it, vi } from 'vitest';

import { CRDTDocument } from './crdt';

function serializeDocument(document: CRDTDocument): any {
  return JSON.parse(JSON.stringify(document));
}

function getFieldState(document: CRDTDocument, key: string): any {
  return (document as any).fields.get(key);
}

afterEach(() => {
  vi.useRealTimers();
});

describe('CRDTDocument serialization', () => {
  it('round-trips typed fields through JSON serialization', () => {
    const original = new CRDTDocument('node_a');
    original.setField('title', 'Enterprise Notes');
    original.setField('count', 3, 'counter');
    original.setField('tags', ['secure', 'audited'], 'set');
    original.setField('ops', ['create', 'replicate'], 'list');

    const restored = CRDTDocument.fromJSON(serializeDocument(original));

    expect(restored.getField('title')).toBe('Enterprise Notes');
    expect(restored.getField('count')).toBe(3);
    expect(restored.getField('tags')).toEqual(['secure', 'audited']);
    expect(restored.getField('ops')).toEqual(['create', 'replicate']);
    expect(restored.getClock().toJSON()).toEqual(original.getClock().toJSON());
  });

  it('preserves LWW metadata so stale snapshots cannot overwrite newer values', () => {
    vi.useFakeTimers();

    const original = new CRDTDocument('node_a');

    vi.setSystemTime(new Date('2024-01-01T00:00:01.000Z'));
    original.setField('title', 'draft');
    const staleSnapshot = serializeDocument(original);

    vi.setSystemTime(new Date('2024-01-01T00:00:02.000Z'));
    original.setField('title', 'approved');
    const latestSnapshot = serializeDocument(original);

    vi.setSystemTime(new Date('2024-01-01T00:01:00.000Z'));
    const restored = CRDTDocument.fromJSON(latestSnapshot);

    vi.setSystemTime(new Date('2024-01-01T00:02:00.000Z'));
    restored.merge(CRDTDocument.fromJSON(staleSnapshot));

    expect(restored.getField('title')).toBe('approved');
  });

  it('preserves PN-counter component state across roundtrip merges', () => {
    const original = new CRDTDocument('node_a');
    original.setField('count', 5, 'counter');

    const counter = getFieldState(original, 'count');
    counter.decrement(2);
    const earlierSnapshot = serializeDocument(original);

    counter.decrement(2);
    const laterSnapshot = serializeDocument(original);

    const restored = CRDTDocument.fromJSON(earlierSnapshot);
    restored.merge(CRDTDocument.fromJSON(laterSnapshot));

    expect(restored.getField('count')).toBe(1);
  });

  it('preserves OR-Set tombstones across roundtrip merges', () => {
    const original = new CRDTDocument('node_a');
    original.setField('tags', ['secure', 'legacy'], 'set');
    const staleSnapshot = serializeDocument(original);

    const tags = getFieldState(original, 'tags');
    tags.remove('legacy');
    const removalSnapshot = serializeDocument(original);

    const restored = CRDTDocument.fromJSON(removalSnapshot);
    restored.merge(CRDTDocument.fromJSON(staleSnapshot));

    expect((restored.getField<string[]>('tags') || []).slice().sort()).toEqual(['secure']);
  });

  it('preserves RGA element identity and tombstones across roundtrip merges', () => {
    const original = new CRDTDocument('node_a');
    original.setField('ops', ['create', 'update', 'delete'], 'list');
    const staleSnapshot = serializeDocument(original);

    const operations = getFieldState(original, 'ops');
    operations.remove(1);
    const removalSnapshot = serializeDocument(original);

    const restored = CRDTDocument.fromJSON(removalSnapshot);
    restored.merge(CRDTDocument.fromJSON(staleSnapshot));

    expect(restored.getField('ops')).toEqual(['create', 'delete']);
  });

  it('accepts the legacy flattened field format for backward compatibility', () => {
    const restored = CRDTDocument.fromJSON({
      nodeId: 'node_a',
      vectorClock: { node_a: 4 },
      fields: {
        title: { type: 'lww', value: 'legacy-title' },
        count: { type: 'counter', value: 3 },
        tags: { type: 'set', value: ['secure'] },
        ops: { type: 'list', value: ['create', 'ship'] },
        raw: { type: 'raw', value: { level: 'audit' } },
      },
    });

    expect(restored.getField('title')).toBe('legacy-title');
    expect(restored.getField('count')).toBe(3);
    expect(restored.getField('tags')).toEqual(['secure']);
    expect(restored.getField('ops')).toEqual(['create', 'ship']);
    expect(restored.getField('raw')).toEqual({ level: 'audit' });
    expect(restored.getClock().toJSON()).toEqual({ node_a: 4 });
  });
});
