import 'fake-indexeddb/auto';

import { afterEach, describe, expect, it } from 'vitest';

import { DecentralizedDB, LocalDatabase } from './index';

function uniqueDbName(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

async function deleteDatabase(name: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const request = indexedDB.deleteDatabase(name);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
    request.onblocked = () => resolve();
  });
}

describe('DecentralizedDB encrypted local document flow', () => {
  const databaseNames: string[] = [];

  afterEach(async () => {
    await Promise.all(databaseNames.splice(0).map(deleteDatabase));
  });

  it('returns decrypted documents while keeping the IndexedDB payload encrypted', async () => {
    const dbName = uniqueDbName('encrypted-local-docs');
    databaseNames.push(dbName);

    const db = new DecentralizedDB({ name: dbName, encryption: true });
    await db.connect();
    await db.createIdentity('encrypted alpha bravo charlie delta echo');

    const created = await db.create('notes', {
      title: 'First note',
      nested: { count: 1 },
    });

    expect(created.data).toEqual({
      title: 'First note',
      nested: { count: 1 },
    });

    const rawDb = new LocalDatabase(dbName);
    await rawDb.init();
    const rawStoredDocs = await rawDb.find('notes', {});
    expect(rawStoredDocs).toHaveLength(1);
    expect(typeof rawStoredDocs[0]?.data).toBe('string');
    expect(rawStoredDocs[0]?.data).not.toContain('First note');

    const found = await db.find('notes');
    expect(found).toHaveLength(1);
    expect(found[0]?.data).toEqual({
      title: 'First note',
      nested: { count: 1 },
    });

    const updated = await db.update('notes', created.id, {
      data: {
        nested: { count: 2 },
      },
    });

    expect(updated.data).toEqual({
      title: 'First note',
      nested: { count: 2 },
    });

    const rawUpdatedDocs = await rawDb.find('notes', {});
    expect(typeof rawUpdatedDocs[0]?.data).toBe('string');
    expect(rawUpdatedDocs[0]?.data).not.toContain('First note');
  });
});
