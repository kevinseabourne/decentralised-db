declare interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  run(): Promise<unknown>;
  first<T = any>(): Promise<T | null>;
  all<T = any>(): Promise<{ results: T[] }>;
  raw<T = any[]>(): Promise<T[]>;
}

declare interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch(statements: D1PreparedStatement[]): Promise<unknown>;
  exec(query: string): Promise<unknown>;
}

declare interface R2Bucket {
  put(key: string, value: unknown, options?: Record<string, unknown>): Promise<unknown>;
  get(key: string): Promise<unknown>;
  delete(key: string): Promise<void>;
  list(options?: Record<string, unknown>): Promise<unknown>;
}

declare interface KVNamespace {
  get(key: string, type?: string): Promise<any>;
  put(key: string, value: string | ArrayBuffer | ArrayBufferView, options?: Record<string, unknown>): Promise<void>;
  delete(key: string): Promise<void>;
}

declare module 'cassandra-driver' {
  export class Client {
    constructor(config?: any);
    execute(query: string, params?: any[], options?: any): Promise<{ rows: any[] }>;
    shutdown(): Promise<void>;
  }

  export const auth: {
    PlainTextAuthProvider: new (username: string, password: string) => any;
  };

  export const types: {
    distance: {
      local: string;
      remote: string;
    };
  };
}
