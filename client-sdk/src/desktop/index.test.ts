import { describe, expect, it } from 'vitest';

import {
  createDesktopCredentialStoreAdapter,
  createDesktopSqliteDriver,
  createNodeSqliteSyncDriver,
} from './index';

class FakeCredentialStore {
  readonly values = new Map<string, string>();

  async getPassword(service: string, account: string): Promise<string | null> {
    return this.values.get(`${service}:${account}`) ?? null;
  }

  async setPassword(service: string, account: string, password: string): Promise<void> {
    this.values.set(`${service}:${account}`, password);
  }

  async deletePassword(service: string, account: string): Promise<boolean> {
    return this.values.delete(`${service}:${account}`);
  }
}

class FakeDesktopSqliteDatabase {
  execCalls: string[] = [];
  runCalls: Array<{ sql: string; params: unknown[] | Record<string, unknown> | undefined }> = [];
  getCalls: Array<{ sql: string; params: unknown[] | Record<string, unknown> | undefined }> = [];
  allCalls: Array<{ sql: string; params: unknown[] | Record<string, unknown> | undefined }> = [];

  exec(sql: string): void {
    this.execCalls.push(sql);
  }

  run(sql: string, params?: unknown[] | Record<string, unknown>): void {
    this.runCalls.push({ sql, params });
  }

  get<T>(sql: string, params?: unknown[] | Record<string, unknown>): T | undefined {
    this.getCalls.push({ sql, params });
    return { ok: true } as T;
  }

  all<T>(sql: string, params?: unknown[] | Record<string, unknown>): T[] {
    this.allCalls.push({ sql, params });
    return [{ ok: true }] as T[];
  }
}

class FakePreparedStatement<T = Record<string, unknown>> {
  constructor(private readonly rows: T[] = []) {}

  run(..._params: unknown[]): unknown {
    return undefined;
  }

  get(..._params: unknown[]): T | undefined {
    return this.rows[0];
  }

  all(..._params: unknown[]): T[] {
    return this.rows;
  }
}

class FakeNodeSqliteDatabase {
  readonly preparedSql: string[] = [];
  readonly executedSql: string[] = [];

  exec(sql: string): void {
    this.executedSql.push(sql);
  }

  prepare(sql: string): FakePreparedStatement {
    this.preparedSql.push(sql);
    return new FakePreparedStatement([{ sql }]);
  }
}

describe('Desktop native adapters', () => {
  it('creates a credential-store adapter', async () => {
    const credentialStore = new FakeCredentialStore();
    const adapter = createDesktopCredentialStoreAdapter(credentialStore, {
      service: 'db-service',
      accountPrefix: 'app:',
    });

    await adapter.setItem('token', 'value');
    expect(await adapter.getItem('token')).toBe('value');
    await adapter.removeItem('token');
    expect(await adapter.getItem('token')).toBeNull();
  });

  it('adapts promise-friendly desktop sqlite databases', async () => {
    const database = new FakeDesktopSqliteDatabase();
    const driver = createDesktopSqliteDriver(database);

    await driver.execAsync('CREATE TABLE demo');
    await driver.runAsync('INSERT INTO demo VALUES (?)', ['value']);
    expect(await driver.getFirstAsync<{ ok: boolean }>('SELECT * FROM demo')).toEqual({ ok: true });
    expect(await driver.getAllAsync<{ ok: boolean }>('SELECT * FROM demo')).toEqual([{ ok: true }]);

    expect(database.execCalls).toEqual(['CREATE TABLE demo']);
    expect(database.runCalls).toEqual([{ sql: 'INSERT INTO demo VALUES (?)', params: ['value'] }]);
  });

  it('adapts Node sqlite DatabaseSync-style databases', async () => {
    const database = new FakeNodeSqliteDatabase();
    const driver = createNodeSqliteSyncDriver(database);

    await driver.execAsync('CREATE TABLE demo');
    await driver.runAsync('INSERT INTO demo VALUES (?)', ['value']);
    expect(await driver.getFirstAsync<{ sql: string }>('SELECT * FROM demo')).toEqual({
      sql: 'SELECT * FROM demo',
    });
    expect(await driver.getAllAsync<{ sql: string }>('SELECT * FROM demo')).toEqual([
      { sql: 'SELECT * FROM demo' },
    ]);

    expect(database.executedSql).toEqual(['CREATE TABLE demo']);
    expect(database.preparedSql).toEqual([
      'INSERT INTO demo VALUES (?)',
      'SELECT * FROM demo',
      'SELECT * FROM demo',
    ]);
  });
});
