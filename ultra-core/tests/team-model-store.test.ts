import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { DEFAULT_SETTINGS } from '../src/config.js';
import { resolveModel } from '../src/model-registry.js';
import { TeamModelStore } from '../src/team-model-store.js';

describe('team model store', () => {
  it('persists and clears team model overrides', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ultra-core-models-'));
    const store = new TeamModelStore(path.join(tempDir, 'team-models.json'));

    await store.set('ultra', 'openai/gpt-5.4');
    await store.set('execute', 'anthropic/claude-opus-4-6');

    expect(await store.load()).toEqual({
      ultra: 'openai/gpt-5.4',
      execute: 'anthropic/claude-opus-4-6',
    });

    await store.clear('execute');

    expect(await store.load()).toEqual({
      ultra: 'openai/gpt-5.4',
    });
  });

  it('uses team overrides ahead of defaults in model resolution', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ultra-core-models-resolve-'));
    const store = new TeamModelStore(path.join(tempDir, 'team-models.json'));
    const teamModels = await store.set('execute', 'custom:ollama-llama3');

    const resolved = resolveModel({
      target: 'execute',
      roleFallback: 'general',
      teamModels,
      settings: DEFAULT_SETTINGS,
      availableModels: new Set(['openai/gpt-5.4']),
    });

    expect(resolved).toEqual({
      modelId: 'custom:ollama-llama3',
      source: 'team-override',
    });
  });
});
