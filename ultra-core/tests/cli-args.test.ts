import { describe, expect, it } from 'vitest';

import { getCliArgs } from '../src/cli.js';

describe('cli args', () => {
  it('strips pnpm injected separator after the command', () => {
    const originalArgv = process.argv;
    process.argv = [
      '/usr/local/bin/node',
      '/repo/ultra-core/dist/cli.js',
      'inspect-state',
      '--',
      '--project',
      'decentralised-db',
      '--session',
      'ultra-auto-py-fix',
    ];

    expect(getCliArgs()).toEqual([
      'inspect-state',
      '--project',
      'decentralised-db',
      '--session',
      'ultra-auto-py-fix',
    ]);

    process.argv = originalArgv;
  });

  it('leaves normal direct invocations untouched', () => {
    const originalArgv = process.argv;
    process.argv = [
      '/usr/local/bin/node',
      '/repo/ultra-core/dist/cli.js',
      'append-event',
      '--project',
      'decentralised-db',
      '--content',
      'hello',
    ];

    expect(getCliArgs()).toEqual([
      'append-event',
      '--project',
      'decentralised-db',
      '--content',
      'hello',
    ]);

    process.argv = originalArgv;
  });

  it('keeps inspect-routing command arguments intact', () => {
    const originalArgv = process.argv;
    process.argv = [
      '/usr/local/bin/node',
      '/repo/ultra-core/dist/cli.js',
      'inspect-routing',
      '--change-surface',
      'shared',
      '--auth',
      '--research',
    ];

    expect(getCliArgs()).toEqual([
      'inspect-routing',
      '--change-surface',
      'shared',
      '--auth',
      '--research',
    ]);

    process.argv = originalArgv;
  });

  it('keeps inspect-run command arguments intact', () => {
    const originalArgv = process.argv;
    process.argv = [
      '/usr/local/bin/node',
      '/repo/ultra-core/dist/cli.js',
      'inspect-run',
      '--user-facing',
      '--design',
      '--mobile',
    ];

    expect(getCliArgs()).toEqual([
      'inspect-run',
      '--user-facing',
      '--design',
      '--mobile',
    ]);

    process.argv = originalArgv;
  });
});
