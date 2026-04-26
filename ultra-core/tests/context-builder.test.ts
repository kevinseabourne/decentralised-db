import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { DEFAULT_SETTINGS } from '../src/config.js';
import { buildContextPack } from '../src/context-builder.js';
import { InMemoryMemoryBackend } from '../src/memory-adapter.js';
import { ThreadStateStore } from '../src/thread-state.js';

describe('context builder', () => {
  it('builds a bounded context pack without destructive compaction', async () => {
    const backend = new InMemoryMemoryBackend(
      [
        { id: '1', role: 'user', content: 'hello', timestamp: '2026-04-08T00:00:00.000Z' },
        { id: '2', role: 'assistant', content: 'hi', timestamp: '2026-04-08T00:00:01.000Z' },
      ],
      [
        { id: 'o1', summary: 'User prefers no destructive compaction', confidence: 0.99, tags: ['memory'] },
      ],
      {
        summary: 'Continue phase 2 ultra-core work',
        activeTasks: ['Scaffold runtime'],
        importantDecisions: ['Keep canonical history append-only'],
        source: 'memory-stack',
      },
      {
        id: 'plan-1',
        title: 'Phase 2B',
        content: 'Implement adapter and CLI',
        status: 'active',
      },
      [
        {
          id: 'task-1',
          title: 'Implement adapter',
          status: 'in_progress',
          percentComplete: 50,
        },
      ],
    );

    const pack = await buildContextPack({
      backend,
      settings: DEFAULT_SETTINGS,
      activeTask: 'Implement ultra-core',
      observationTags: ['memory'],
      query: 'compaction',
    });

    expect(pack.activeTask).toBe('Implement ultra-core');
    expect(pack.recentEvents).toHaveLength(2);
    expect(pack.recalledObservations).toHaveLength(1);
    expect(pack.brief?.importantDecisions).toContain('Keep canonical history append-only');
    expect(pack.activePlan?.title).toBe('Phase 2B');
    expect(pack.openTasks[0]?.title).toBe('Implement adapter');
    expect(pack.systemDirectives[0]).toMatch(/append-only/i);
  });

  it('derives a local brief when none exists upstream', async () => {
    const backend = new InMemoryMemoryBackend(
      [
        { id: '1', role: 'assistant', content: 'Last meaningful update', timestamp: '2026-04-08T00:00:01.000Z' },
      ],
      [],
      null,
      {
        id: 'plan-2',
        title: 'Runtime hardening',
        content: 'Make thread state durable',
      },
      [
        {
          id: 'task-2',
          title: 'Persist thread state',
          status: 'open',
        },
      ],
    );

    const pack = await buildContextPack({
      backend,
      settings: DEFAULT_SETTINGS,
      activeTask: 'Persist thread state',
    });

    expect(pack.brief?.source).toBe('generated-local');
    expect(pack.brief?.summary).toMatch(/Active task:/);
  });

  it('persists thread state event counts across immediate read-after-write flows', async () => {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ultra-core-state-'));
    const store = new ThreadStateStore(stateDir);

    await store.save({
      userId: 'local-user',
      projectId: 'decentralised-db',
      sessionId: 'fresh-session',
      agentId: 'ultra',
      activeTask: null,
      updatedAt: '2026-04-08T00:00:00.000Z',
      lastBrief: null,
      eventCount: 1,
    });

    const loaded = await store.load('decentralised-db', 'fresh-session');

    expect(loaded?.eventCount).toBe(1);
    expect(loaded?.sessionId).toBe('fresh-session');
  });
});
